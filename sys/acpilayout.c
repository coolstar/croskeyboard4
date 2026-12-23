/*++

Module Name:

    acpilayout.c

Abstract:

    Finds out which layout the keyboard has. coreboot describes the keyboard in
    the "linux,keymap" and "function-row-physmap" ACPI device properties.

Environment:

    Kernel mode only.

--*/

#include "croskeyboard.h"

#define MAX_KEYMAP_ENTRIES 256

#define ACPI_PROPERTY_TIMEOUT_MS 2000

static NTSTATUS ReadIntegerArray(
    _In_ WDFIOTARGET Target,
    _In_z_ const char* Name,
    _Out_writes_to_(MaxValues, *Count) UINT32* Values,
    _In_ ULONG MaxValues,
    _Out_ ULONG* Count
) {
    //Device properties UUID {DAFFD814-6EBA-4D8C-8A91-BC9BBF4AA301}
    static const GUID propertiesGuid = { 0xdaffd814, 0x6eba, 0x4d8c, { 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01 } };

    NTSTATUS status;
    PACPI_EVAL_OUTPUT_BUFFER output = NULL;
    size_t nameLen = strlen(Name) + 1;
    ULONG inputLen = (ULONG)(sizeof(ACPI_GET_DEVICE_SPECIFIC_DATA) + nameLen);

    *Count = 0;

    ACPI_GET_DEVICE_SPECIFIC_DATA* input = ExAllocatePoolZero(NonPagedPoolNx, inputLen, KBFILTER_POOL_TAG);
    if (!input) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    input->Signature = IOCTL_ACPI_GET_DEVICE_SPECIFIC_DATA_SIGNATURE;
    input->Section = propertiesGuid;
    input->PropertyNameLength = (ULONG)nameLen;
    RtlCopyMemory(input->PropertyName, Name, nameLen);

    WDF_REQUEST_SEND_OPTIONS options;
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_MS(ACPI_PROPERTY_TIMEOUT_MS));

    WDF_MEMORY_DESCRIPTOR inputDesc;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inputDesc, input, inputLen);

    //The first request only asks for the size
    ACPI_EVAL_OUTPUT_BUFFER sizeBuffer = { 0 };
    WDF_MEMORY_DESCRIPTOR outputDesc;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outputDesc, &sizeBuffer, sizeof(sizeBuffer));

    status = WdfIoTargetSendInternalIoctlSynchronously(Target, NULL, IOCTL_ACPI_GET_DEVICE_SPECIFIC_DATA,
        &inputDesc, &outputDesc, &options, NULL);
    if (status != STATUS_BUFFER_OVERFLOW) {
        if (NT_SUCCESS(status)) {
            status = STATUS_ACPI_INVALID_DATA;
        }
        goto exit;
    }

    if (sizeBuffer.Length < sizeof(ACPI_EVAL_OUTPUT_BUFFER) || sizeBuffer.Length > PAGE_SIZE * 4) {
        status = STATUS_ACPI_INVALID_DATA;
        goto exit;
    }

    ULONG outputLen = sizeBuffer.Length + sizeof(ACPI_METHOD_ARGUMENT);
    output = ExAllocatePoolZero(NonPagedPoolNx, outputLen, KBFILTER_POOL_TAG);
    if (!output) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto exit;
    }

    ULONG_PTR bytesReturned = 0;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outputDesc, output, outputLen);
    status = WdfIoTargetSendInternalIoctlSynchronously(Target, NULL, IOCTL_ACPI_GET_DEVICE_SPECIFIC_DATA,
        &inputDesc, &outputDesc, &options, &bytesReturned);
    if (!NT_SUCCESS(status)) {
        goto exit;
    }

    if (output->Signature != ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE || bytesReturned > outputLen) {
        status = STATUS_ACPI_INVALID_DATA;
        goto exit;
    }

    const UCHAR* end = (const UCHAR*)output + bytesReturned;
    const ACPI_METHOD_ARGUMENT UNALIGNED* arg = output->Argument;
    ULONG argCount = output->Count;

    //The array itself may come as one package
    if (argCount == 1 && (const UCHAR*)arg + FIELD_OFFSET(ACPI_METHOD_ARGUMENT, Data) <= end &&
        arg->Type == ACPI_METHOD_ARGUMENT_PACKAGE) {
        const UCHAR* packageEnd = arg->Data + arg->DataLength;
        if (packageEnd < end) {
            end = packageEnd;
        }
        arg = (const ACPI_METHOD_ARGUMENT UNALIGNED*)arg->Data;
        argCount = MAXULONG;
    }

    for (ULONG i = 0; i < argCount && *Count < MaxValues; i++) {
        if ((const UCHAR*)arg + FIELD_OFFSET(ACPI_METHOD_ARGUMENT, Data) + sizeof(ULONG) > end) {
            break;
        }
        if (arg->Type != ACPI_METHOD_ARGUMENT_INTEGER) {
            status = STATUS_ACPI_INVALID_DATA;
            *Count = 0;
            goto exit;
        }
        Values[*Count] = arg->Argument;
        (*Count)++;
        arg = ACPI_METHOD_NEXT_ARGUMENT(arg);
    }

exit:
    if (output) {
        ExFreePoolWithTag(output, KBFILTER_POOL_TAG);
    }
    ExFreePoolWithTag(input, KBFILTER_POOL_TAG);
    return status;
}

static ULONG QueryOverride(WDFKEY Key, PCUNICODE_STRING Name) {
    ULONG value = 0;
    if (!NT_SUCCESS(WdfRegistryQueryULong(Key, Name, &value))) {
        return 0;
    }
    return value;
}

void DetectKeyboardLayout(PDEVICE_EXTENSION filterExt)
/*++

Routine Description:

    Sets the engine's layout, function row and overrides. Leaves the defaults
    alone if ACPI doesn't describe the keyboard. Call at PASSIVE_LEVEL.

--*/
{
    NTSTATUS status;
    KIRQL oldIrql;
    WDFIOTARGET target = NULL;
    WDFKEY key;
    ULONG keymapCount = 0;
    ULONG physmapCount = 0;
    UINT32 physmap[KB_MAX_TOP_ROW] = { 0 };
    KeySetting row[KB_MAX_TOP_ROW] = { 0 };
    KB_LAYOUT layout = KbLayoutAuto;
    ULONG layoutOverride = 0;
    BOOLEAN volumeOverride = FALSE;
    BOOLEAN actionsFirst = FALSE;

    UINT32* keymap = ExAllocatePoolZero(NonPagedPoolNx, sizeof(UINT32) * MAX_KEYMAP_ENTRIES, KBFILTER_POOL_TAG);

    status = WdfIoTargetCreate(filterExt->WdfDevice, WDF_NO_OBJECT_ATTRIBUTES, &target);
    if (keymap && NT_SUCCESS(status)) {
        //i8042prt sits in between and doesn't pass ACPI requests on, so go to the ACPI device directly
        WDF_IO_TARGET_OPEN_PARAMS openParams;
        WDF_IO_TARGET_OPEN_PARAMS_INIT_EXISTING_DEVICE(&openParams, WdfDeviceWdmGetPhysicalDevice(filterExt->WdfDevice));

        status = WdfIoTargetOpen(target, &openParams);
        if (NT_SUCCESS(status)) {
            NTSTATUS keymapStatus = ReadIntegerArray(target, "linux,keymap", keymap, MAX_KEYMAP_ENTRIES, &keymapCount);
            NTSTATUS physmapStatus = ReadIntegerArray(target, "function-row-physmap", physmap, KB_MAX_TOP_ROW, &physmapCount);

            if (keymapCount > 0 || physmapCount > 0) {
                layout = KbLayoutFromPs2Keymap(keymap, keymapCount, physmapCount);
            }
            else {
                DbgPrint("croskeyboard: no keymap in ACPI (0x%x, 0x%x)\n", keymapStatus, physmapStatus);
            }
            WdfIoTargetClose(target);
        }
    }
    if (target) {
        WdfObjectDelete(target);
    }
    if (keymap) {
        ExFreePoolWithTag(keymap, KBFILTER_POOL_TAG);
    }

    if (filterExt->isWilco && layout == KbLayoutFn) {
        layout = KbLayoutAuto; //Wilco handles its Fn key by itself
    }

    //Overrides from the "Device Parameters" key. KeyboardLayout is a KB_LAYOUT value
    if (NT_SUCCESS(WdfDeviceOpenRegistryKey(filterExt->WdfDevice, PLUGPLAY_REGKEY_DEVICE, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        DECLARE_CONST_UNICODE_STRING(layoutName, L"KeyboardLayout");
        DECLARE_CONST_UNICODE_STRING(volumeName, L"VolumeKeysAlwaysVolume");
        DECLARE_CONST_UNICODE_STRING(actionsName, L"TopRowActionsFirst");
        layoutOverride = QueryOverride(key, &layoutName);
        volumeOverride = QueryOverride(key, &volumeName) != 0;
        actionsFirst = QueryOverride(key, &actionsName) != 0;
        WdfRegistryClose(key);
    }
    if (layoutOverride >= KbLayoutLegacy && layoutOverride <= KbLayoutFn) {
        layout = (KB_LAYOUT)layoutOverride;
    }

    KbFunctionRowFromPs2Physmap(physmap, physmapCount, row);

    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    filterExt->engine.layout = layout;
    filterExt->engine.volumeKeysAlwaysVolume = volumeOverride;
    filterExt->engine.topRowActionsFirst = actionsFirst;
    if (physmapCount == 0 && layout == KbLayoutFn) {
        KbEngineClearFunctionRow(&filterExt->engine); //The default top row would only be a guess
    }
    KbEngineSetFunctionRow(&filterExt->engine, row, physmapCount);
    filterExt->functionRowFromAcpi = (physmapCount > 0);
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);

    DbgPrint("croskeyboard: layout %d, %d top row keys\n", layout, physmapCount);
}
