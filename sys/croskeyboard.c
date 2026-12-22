/*--

Copyright (c) Microsoft Corporation.  All rights reserved.

    THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF ANY
    KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A PARTICULAR
    PURPOSE.


Module Name:

    croskeyboard.c

Abstract: This is an upper device filter driver sample for PS/2 keyboard. This
        driver layers in between the KbdClass driver and i8042prt driver and
        hooks the callback routine that moves keyboard inputs from the port
        driver to class driver. With this filter, you can remove or insert
        additional keys into the stream. This sample also creates a raw
        PDO and registers an interface so that application can talk to
        the filter driver directly without going thru the PS/2 devicestack.
        The reason for providing this additional interface is because the keyboard
        device is an exclusive secure device and it's not possible to open the
        device from usermode and send custom ioctls.

        If you want to filter keyboard inputs from all the keyboards (ps2, usb)
        plugged into the system then you can install this driver as a class filter
        and make it sit below the kbdclass filter driver by adding the service
        name of this filter driver before the kbdclass filter in the registry at
        " HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Class\
        {4D36E96B-E325-11CE-BFC1-08002BE10318}\UpperFilters"


Environment:

    Kernel mode only.

--*/

#include "croskeyboard.h"
#include <stdlib.h>

#ifdef ALLOC_PRAGMA
#pragma alloc_text (INIT, DriverEntry)
#pragma alloc_text (PAGE, KbFilter_EvtDeviceAdd)
#pragma alloc_text (PAGE, KbFilter_EvtIoInternalDeviceControl)
#endif

ULONG InstanceNo = 0;

NTSTATUS
DriverEntry(
    IN PDRIVER_OBJECT  DriverObject,
    IN PUNICODE_STRING RegistryPath
    )
/*++

Routine Description:

    Installable driver initialization entry point.
    This entry point is called directly by the I/O system.

Arguments:

    DriverObject - pointer to the driver object

    RegistryPath - pointer to a unicode string representing the path,
                   to driver-specific key in the registry.

Return Value:

    STATUS_SUCCESS if successful,
    STATUS_UNSUCCESSFUL otherwise.

--*/
{
    WDF_DRIVER_CONFIG               config;
    NTSTATUS                        status;

    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    DebugPrint(("Keyboard Filter Driver Sample - Driver Framework Edition.\n"));
    DebugPrint(("Built %s %s\n", __DATE__, __TIME__));

    //
    // Initialize driver config to control the attributes that
    // are global to the driver. Note that framework by default
    // provides a driver unload routine. If you create any resources
    // in the DriverEntry and want to be cleaned in driver unload,
    // you can override that by manually setting the EvtDriverUnload in the
    // config structure. In general xxx_CONFIG_INIT macros are provided to
    // initialize most commonly used members.
    //

    WDF_DRIVER_CONFIG_INIT(
        &config,
        KbFilter_EvtDeviceAdd
    );

    //
    // Create a framework driver object to represent our driver.
    //
    status = WdfDriverCreate(DriverObject,
                            RegistryPath,
                            WDF_NO_OBJECT_ATTRIBUTES,
                            &config,
                            WDF_NO_HANDLE); // hDriver optional
    if (!NT_SUCCESS(status)) {
        DebugPrint(("WdfDriverCreate failed with status 0x%x\n", status));
    }

    return status;
}

int CSVivaldiArg2;

VOID CSVivaldiRegisterEndpoint(PDEVICE_EXTENSION  pDevice) {
    CSVivaldiSettingsArg newArg;
    RtlZeroMemory(&newArg, sizeof(CSVivaldiSettingsArg));
    newArg.argSz = sizeof(CSVivaldiSettingsArg);
    newArg.settingsRequest = CSVivaldiRequestEndpointRegister;
    ExNotifyCallback(pDevice->CSSettingsCallback, &newArg, &CSVivaldiArg2);
}

VOID CsVivaldiCallbackFunction(
    PDEVICE_EXTENSION pDevice,
    CSVivaldiSettingsArg* arg,
    PVOID Argument2
) {
    if (!pDevice) {
        return;
    }
    if (Argument2 == &CSVivaldiArg2) {
        return;
    }

    CSVivaldiSettingsArg localArg;
    RtlZeroMemory(&localArg, sizeof(CSVivaldiSettingsArg));
    RtlCopyMemory(&localArg, arg, min(arg->argSz, sizeof(CSVivaldiSettingsArg)));

    if (localArg.settingsRequest == CSVivaldiRequestEndpointRegister) {
        CSVivaldiRegisterEndpoint(pDevice);
    } else if (localArg.settingsRequest == CSVivaldiRequestLoadSettings) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&pDevice->SettingsLock, &oldIrql);
        if (!pDevice->functionRowFromAcpi) {
            KbEngineSetFunctionRow(&pDevice->engine, localArg.args.settings.functionRowKeys, localArg.args.settings.functionRowCount);
        }
        KeReleaseSpinLock(&pDevice->SettingsLock, oldIrql);
    }
    else if (localArg.settingsRequest == CSVivaldiRequestUpdateTabletMode) {
        pDevice->engine.tabletMode = (localArg.args.tabletmode.tabletmode != 0);
    }
}

#define MAX_DEVICE_REG_VAL_LENGTH 0x100
NTSTATUS GetSmbiosName(WCHAR systemProductName[MAX_DEVICE_REG_VAL_LENGTH]) {
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    HANDLE parentKey = NULL;
    UNICODE_STRING ParentKeyName;
    OBJECT_ATTRIBUTES  ObjectAttributes;
    RtlInitUnicodeString(&ParentKeyName, L"\\Registry\\Machine\\Hardware\\DESCRIPTION\\System\\BIOS");

    InitializeObjectAttributes(&ObjectAttributes,
        &ParentKeyName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,    // handle
        NULL);

    status = ZwOpenKey(&parentKey, KEY_READ, &ObjectAttributes);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ULONG ResultLength;
    PKEY_VALUE_PARTIAL_INFORMATION KeyValueInfo = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolZero(NonPagedPool, sizeof(KEY_VALUE_PARTIAL_INFORMATION) + MAX_DEVICE_REG_VAL_LENGTH, KBFILTER_POOL_TAG);
    if (!KeyValueInfo) {
        status = STATUS_NO_MEMORY;
        goto exit;
    }

    UNICODE_STRING SystemProductNameValue;
    RtlInitUnicodeString(&SystemProductNameValue, L"SystemProductName");
    status = ZwQueryValueKey(parentKey, &SystemProductNameValue, KeyValuePartialInformation, KeyValueInfo, sizeof(KEY_VALUE_PARTIAL_INFORMATION) + MAX_DEVICE_REG_VAL_LENGTH, &ResultLength);
    if (!NT_SUCCESS(status)) {
        goto exit;
    }

    if (KeyValueInfo->DataLength > MAX_DEVICE_REG_VAL_LENGTH) {
        status = STATUS_BUFFER_OVERFLOW;
        goto exit;
    }

    RtlZeroMemory(systemProductName, sizeof(systemProductName));
    RtlCopyMemory(systemProductName, &KeyValueInfo->Data, KeyValueInfo->DataLength);

exit:
    if (KeyValueInfo) {
        ExFreePoolWithTag(KeyValueInfo, KBFILTER_POOL_TAG);
    }
    return status;
}

#include <stddef.h>
#include "firmware.h"

//Reads the settings file for this layout. *Settings is NULL if there isn't one, and
//that's only an error if the file exists but can't be used
static NTSTATUS ReadRemapCfgs(KB_LAYOUT layout, PRemapCfgs* Settings) {
    PRemapCfgs remapCfgs = NULL;

    *Settings = NULL;

    const struct firmware* fw;
    NTSTATUS status = request_firmware(&fw, KbSettingsPath(layout));
    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        DbgPrint("croskeyboard: no settings file for layout %d\n", layout);
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        DbgPrint("Error: failed to read the settings file for layout %d: 0x%x\n", layout, status);
        return status;
    }

    status = STATUS_FILE_INVALID;

    if (fw->size < offsetof(RemapCfgs, cfg)) {
        DbgPrint("Error: settings file is too small!\n");
        goto out;
    }
    else {
        PRemapCfgs initialCfgs = fw->data;
        if (initialCfgs->magic != REMAP_CFG_MAGIC) {
            DbgPrint("Error: settings file has invalid file magic!\n");
            goto out;
        }
        else if (fw->size < (offsetof(RemapCfgs, cfg) + sizeof(RemapCfg) * initialCfgs->remappings)) {
            DbgPrint("Error: settings file is too small for %d remappings!\n", initialCfgs->remappings);
            goto out;
        }
        else {
            size_t cfgSize = offsetof(RemapCfgs, cfg) + sizeof(RemapCfg) * initialCfgs->remappings;
            remapCfgs = (PRemapCfgs)ExAllocatePoolZero(NonPagedPool, cfgSize, KBFILTER_POOL_TAG);
            if (!remapCfgs) {
                DbgPrint("Error: Failed to allocate memory for settings file!\n");
                status = STATUS_NO_MEMORY;
                goto out;
            }

            RtlCopyMemory(remapCfgs, fw->data, cfgSize);
            *Settings = remapCfgs;
            status = STATUS_SUCCESS;
        }
    }

out:
    free_firmware(fw);
    return status;
}

static BOOLEAN ApplyOverride(RemapCfgOverride override, BOOLEAN detected) {
    if (override == RemapCfgOverrideAutoDetect) {
        return detected;
    }
    return override == RemapCfgOverrideEnable;
}

//Identifies the boards that need special handling and selects the default top row
static void DetectBoard(PDEVICE_EXTENSION filterExt) {
    KIRQL oldIrql;

    WCHAR SmbiosName[MAX_DEVICE_REG_VAL_LENGTH] = { 0 };
    NTSTATUS status = GetSmbiosName(SmbiosName);
    if (NT_SUCCESS(status)) {
        filterExt->isPixelbook = wcscmp(SmbiosName, L"Eve") == 0 || wcscmp(SmbiosName, L"Atlas") == 0;
        filterExt->isWilco = wcscmp(SmbiosName, L"Arcada") == 0 || wcscmp(SmbiosName, L"Sarien") == 0 || wcscmp(SmbiosName, L"Drallion") == 0;
    }
    else {
        DbgPrint("croskeyboard: board detection failed 0x%x, using defaults\n", status);
    }

    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    if (filterExt->isPixelbook) {
        KbEngineUsePixelbookRow(&filterExt->engine);
    }
    KbEngineResetFunctionRow(&filterExt->engine);
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);
}

/*++

Routine Description:

    Reads the settings file for the detected layout. Keys can arrive while this
    runs, so nothing in the engine changes until everything is known.
    If the file can't be used, the current settings stay.
    Call at PASSIVE_LEVEL, after DetectBoard and DetectKeyboardLayout.

--*/
void LoadSettings(PDEVICE_EXTENSION filterExt) {
    BOOLEAN hasAssistantKey = filterExt->isPixelbook || filterExt->isWilco;
    BOOLEAN isNonChromeEC = filterExt->isWilco;
    PRemapCfgs remapCfgs, oldCfgs;
    KIRQL oldIrql;

    if (!NT_SUCCESS(ReadRemapCfgs(filterExt->engine.layout, &remapCfgs)) && filterExt->engine.remapCfgs) {
        return;
    }
    if (remapCfgs) {
        hasAssistantKey = ApplyOverride(remapCfgs->HasAssistantKey, hasAssistantKey);
        isNonChromeEC = ApplyOverride(remapCfgs->IsNonChromeEC, isNonChromeEC);
    }

    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    filterExt->engine.hasAssistantKey = hasAssistantKey;
    filterExt->engine.isNonChromeEC = isNonChromeEC;
    oldCfgs = filterExt->engine.remapCfgs;
    filterExt->engine.remapCfgs = remapCfgs;
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);

    //KbFilter_ServiceCallback can't be using them any more
    if (oldCfgs) {
        ExFreePoolWithTag(oldCfgs, KBFILTER_POOL_TAG);
    }
}

static void RegisterSettingsCallback(PDEVICE_EXTENSION filterExt) {
    NTSTATUS status;
    UNICODE_STRING CSKeyboardSettingsCallbackAPI;
    RtlInitUnicodeString(&CSKeyboardSettingsCallbackAPI, L"\\CallBack\\CsKeyboardSettingsCallbackAPI");

    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes,
        &CSKeyboardSettingsCallbackAPI,
        OBJ_KERNEL_HANDLE | OBJ_OPENIF | OBJ_CASE_INSENSITIVE | OBJ_PERMANENT,
        NULL,
        NULL
    );
    status = ExCreateCallback(&filterExt->CSSettingsCallback, &attributes, TRUE, TRUE);
    if (!NT_SUCCESS(status)) {
        DbgPrint("croskeyboard: ExCreateCallback failed 0x%x, using the default top row\n", status);
        filterExt->CSSettingsCallback = NULL;
        return;
    }

    filterExt->CSSettingsCallbackObj = ExRegisterCallback(filterExt->CSSettingsCallback,
        CsVivaldiCallbackFunction,
        filterExt
    );
    if (!filterExt->CSSettingsCallbackObj) {
        DbgPrint("croskeyboard: ExRegisterCallback failed, using the default top row\n");
        ObDereferenceObject(filterExt->CSSettingsCallback);
        filterExt->CSSettingsCallback = NULL;
        return;
    }

    CSVivaldiRegisterEndpoint(filterExt);
}

NTSTATUS
OnPrepareHardware(
    _In_  WDFDEVICE     FxDevice,
    _In_  WDFCMRESLIST  FxResourcesRaw,
    _In_  WDFCMRESLIST  FxResourcesTranslated
)
/*++

Routine Description:

    Sets up everything OnReleaseHardware tears down. This also runs again after
    a resource rebalance, which EvtDeviceSelfManagedIoInit does not.

    Everything here is optional for basic typing, so failures are logged and
    never returned: an error would stop the whole keyboard stack from starting.

--*/
{
    PDEVICE_EXTENSION       filterExt;

    UNREFERENCED_PARAMETER(FxResourcesRaw);
    UNREFERENCED_PARAMETER(FxResourcesTranslated);

    filterExt = FilterGetData(FxDevice);

    DetectBoard(filterExt);
    DetectKeyboardLayout(filterExt);

    //After detection, as the layout decides which file is used
    LoadSettings(filterExt);

    //After detection, as the top row from crosecvivaldi is only used if ACPI didn't have one here
    RegisterSettingsCallback(filterExt);

    return STATUS_SUCCESS;
}

NTSTATUS
OnReleaseHardware(
    _In_  WDFDEVICE     FxDevice,
    _In_  WDFCMRESLIST  FxResourcesTranslated
)
{
    PDEVICE_EXTENSION       filterExt;
    UNREFERENCED_PARAMETER(FxResourcesTranslated);

    filterExt = FilterGetData(FxDevice);

    if (filterExt->CSSettingsCallbackObj) {
        ExUnregisterCallback(filterExt->CSSettingsCallbackObj);
        filterExt->CSSettingsCallbackObj = NULL;
    }

    if (filterExt->CSSettingsCallback) {
        ObfDereferenceObject(filterExt->CSSettingsCallback);
        filterExt->CSSettingsCallback = NULL;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    PRemapCfgs oldCfgs = filterExt->engine.remapCfgs;
    filterExt->engine.remapCfgs = NULL;
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);

    if (oldCfgs) {
        ExFreePoolWithTag(oldCfgs, KBFILTER_POOL_TAG);
    }
    return STATUS_SUCCESS;
}

static void SendToClass(PDEVICE_EXTENSION devExt, PKEYBOARD_INPUT_DATA keys, int count) {
    ULONG dataConsumed = 0;

    if (count > 0) {
        (*(PSERVICE_CALLBACK_ROUTINE)(ULONG_PTR)devExt->UpperConnectData.ClassService)(
            devExt->UpperConnectData.ClassDeviceObject,
            keys,
            keys + count,
            &dataConsumed);
    }
}

NTSTATUS
OnD0Entry(
    _In_  WDFDEVICE               FxDevice,
    _In_  WDF_POWER_DEVICE_STATE  FxPreviousState
)
{
    PDEVICE_EXTENSION filterExt = FilterGetData(FxDevice);
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(FxPreviousState);

    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    filterExt->poweredDown = FALSE;
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);

    return STATUS_SUCCESS;
}

NTSTATUS
OnD0Exit(
    _In_  WDFDEVICE               FxDevice,
    _In_  WDF_POWER_DEVICE_STATE  FxTargetState
)
/*++

Routine Description:

    A key let go while the keyboard is off may never be reported, and a stuck
    Fn or Ctrl changes what the other keys do. So release everything now.

    i8042prt below powers down after this, so it can still send keys. Those are
    ignored until OnD0Entry.

--*/
{
    PDEVICE_EXTENSION filterExt = FilterGetData(FxDevice);
    KB_OUTPUT output;
    KIRQL oldIrql;

    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    filterExt->poweredDown = TRUE;
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);

    //i8042prt sends keys from a DPC. One that's already past the check above must
    //finish first, or its press could reach Windows after the release
    KeFlushQueuedDpcs();

    KeAcquireSpinLock(&filterExt->SettingsLock, &oldIrql);
    KbEngineReleaseAll(&filterExt->engine, &output);
    KeReleaseSpinLock(&filterExt->SettingsLock, oldIrql);

    //Not when the device is being removed, as the class driver may be gone
    if (filterExt->UpperConnectData.ClassService &&
        (FxTargetState == WdfPowerDeviceD1 || FxTargetState == WdfPowerDeviceD2 ||
         FxTargetState == WdfPowerDeviceD3 || FxTargetState == WdfPowerDevicePrepareForHibernation)) {
        //The class driver expects to be called from a DPC
        KeRaiseIrql(DISPATCH_LEVEL, &oldIrql);
        SendToClass(filterExt, output.report, output.reportCount);
        KeLowerIrql(oldIrql);
    }

    return STATUS_SUCCESS;
}

NTSTATUS
KbFilter_EvtDeviceAdd(
    IN WDFDRIVER        Driver,
    IN PWDFDEVICE_INIT  DeviceInit
    )
/*++
Routine Description:

    EvtDeviceAdd is called by the framework in response to AddDevice
    call from the PnP manager. Here you can query the device properties
    using WdfFdoInitWdmGetPhysicalDevice/IoGetDeviceProperty and based
    on that, decide to create a filter device object and attach to the
    function stack.

    If you are not interested in filtering this particular instance of the
    device, you can just return STATUS_SUCCESS without creating a framework
    device.

Arguments:

    Driver - Handle to a framework driver object created in DriverEntry

    DeviceInit - Pointer to a framework-allocated WDFDEVICE_INIT structure.

Return Value:

    NTSTATUS

--*/
{
    WDF_OBJECT_ATTRIBUTES   deviceAttributes;
    NTSTATUS                status;
    WDFDEVICE               hDevice;
    WDFQUEUE                hQueue;
    PDEVICE_EXTENSION       filterExt;
    WDF_IO_QUEUE_CONFIG     ioQueueConfig;

    UNREFERENCED_PARAMETER(Driver);

    PAGED_CODE();

    DebugPrint(("Enter FilterEvtDeviceAdd \n"));

    //
    // Tell the framework that you are filter driver. Framework
    // takes care of inherting all the device flags & characterstics
    // from the lower device you are attaching to.
    //
    WdfFdoInitSetFilter(DeviceInit);

    WdfDeviceInitSetDeviceType(DeviceInit, FILE_DEVICE_KEYBOARD);

    {
        WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
        WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);

        pnpCallbacks.EvtDevicePrepareHardware = OnPrepareHardware;
        pnpCallbacks.EvtDeviceReleaseHardware = OnReleaseHardware;
        pnpCallbacks.EvtDeviceD0Entry = OnD0Entry;
        pnpCallbacks.EvtDeviceD0Exit = OnD0Exit;

        WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCallbacks);
    }

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&deviceAttributes, DEVICE_EXTENSION);

    //
    // Create a framework device object.  This call will in turn create
    // a WDM deviceobject, attach to the lower stack and set the
    // appropriate flags and attributes.
    //
    status = WdfDeviceCreate(&DeviceInit, &deviceAttributes, &hDevice);
    if (!NT_SUCCESS(status)) {
        DebugPrint(("WdfDeviceCreate failed with status code 0x%x\n", status));
        return status;
    }

    filterExt = FilterGetData(hDevice);

    filterExt->WdfDevice = hDevice;
    KbEngineInit(&filterExt->engine);
    KeInitializeSpinLock(&filterExt->SettingsLock);

    //
    // Configure the default queue to be Parallel. Do not use sequential queue
    // if this driver is going to be filtering PS2 ports because it can lead to
    // deadlock. The PS2 port driver sends a request to the top of the stack when it
    // receives an ioctl request and waits for it to be completed. If you use a
    // a sequential queue, this request will be stuck in the queue because of the 
    // outstanding ioctl request sent earlier to the port driver.
    //
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&ioQueueConfig,
                             WdfIoQueueDispatchParallel);

    //
    // Framework by default creates non-power managed queues for
    // filter drivers.
    //
    ioQueueConfig.EvtIoInternalDeviceControl = KbFilter_EvtIoInternalDeviceControl;

    status = WdfIoQueueCreate(hDevice,
                            &ioQueueConfig,
                            WDF_NO_OBJECT_ATTRIBUTES,
                            WDF_NO_HANDLE // pointer to default queue
                            );
    if (!NT_SUCCESS(status)) {
        DebugPrint( ("WdfIoQueueCreate failed 0x%x\n", status));
        return status;
    }

    //
    // Create a new queue to handle IOCTLs that will be forwarded to us from
    // the rawPDO. 
    //
    WDF_IO_QUEUE_CONFIG_INIT(&ioQueueConfig,
                             WdfIoQueueDispatchParallel);

    //
    // Framework by default creates non-power managed queues for
    // filter drivers.
    //
    ioQueueConfig.EvtIoDeviceControl = KbFilter_EvtIoDeviceControlFromRawPdo;

    status = WdfIoQueueCreate(hDevice,
                            &ioQueueConfig,
                            WDF_NO_OBJECT_ATTRIBUTES,
                            &hQueue
                            );
    if (!NT_SUCCESS(status)) {
        DebugPrint( ("WdfIoQueueCreate failed 0x%x\n", status));
        return status;
    }

    filterExt->rawPdoQueue = hQueue;

    // Create a HID pdo
    status = KbFiltr_CreateHIDPdo(hDevice, ++InstanceNo);

    //
    // Create a RAW pdo so we can provide a sideband communication with
    // the application. Please note that not filter drivers desire to
    // produce such a communication and not all of them are contrained
    // by other filter above which prevent communication thru the device
    // interface exposed by the main stack. So use this only if absolutely
    // needed. Also look at the toaster filter driver sample for an alternate
    // approach to providing sideband communication.
    //
    //status = KbFiltr_CreateRawPdo(hDevice, ++InstanceNo);

    return status;
}

VOID
KbFilter_EvtIoDeviceControlFromRawPdo(
    IN WDFQUEUE      Queue,
    IN WDFREQUEST    Request,
    IN size_t        OutputBufferLength,
    IN size_t        InputBufferLength,
    IN ULONG         IoControlCode
    )
/*++

Routine Description:

    This routine is the dispatch routine for device control requests.

Arguments:

    Queue - Handle to the framework queue object that is associated
            with the I/O request.
    Request - Handle to a framework request object.

    OutputBufferLength - length of the request's output buffer,
                        if an output buffer is available.
    InputBufferLength - length of the request's input buffer,
                        if an input buffer is available.

    IoControlCode - the driver-defined or system-defined I/O control code
                    (IOCTL) that is associated with the request.

Return Value:

   VOID

--*/
{
    NTSTATUS status = STATUS_SUCCESS;
    WDFDEVICE hDevice;
    WDFMEMORY outputMemory;
    PDEVICE_EXTENSION devExt;
    size_t bytesTransferred = 0;

    UNREFERENCED_PARAMETER(InputBufferLength);

    DebugPrint(("Entered KbFilter_EvtIoInternalDeviceControl\n"));

    hDevice = WdfIoQueueGetDevice(Queue);
    devExt = FilterGetData(hDevice);

    //
    // Process the ioctl and complete it when you are done.
    //

    switch (IoControlCode) {
    case IOCTL_KBFILTR_GET_KEYBOARD_ATTRIBUTES:
        
        //
        // Buffer is too small, fail the request
        //
        if (OutputBufferLength < sizeof(KEYBOARD_ATTRIBUTES)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = WdfRequestRetrieveOutputMemory(Request, &outputMemory);
        
        if (!NT_SUCCESS(status)) {
            DebugPrint(("WdfRequestRetrieveOutputMemory failed %x\n", status));
            break;
        }
        
        status = WdfMemoryCopyFromBuffer(outputMemory,
                                    0,
                                    &devExt->KeyboardAttributes,
                                    sizeof(KEYBOARD_ATTRIBUTES));

        if (!NT_SUCCESS(status)) {
            DebugPrint(("WdfMemoryCopyFromBuffer failed %x\n", status));
            break;
        }

        bytesTransferred = sizeof(KEYBOARD_ATTRIBUTES);
        
        break;    
    default:
        status = STATUS_NOT_IMPLEMENTED;
        break;
    }
    
    WdfRequestCompleteWithInformation(Request, status, bytesTransferred);

    return;
}

VOID
KbFilter_EvtIoInternalDeviceControl(
    IN WDFQUEUE      Queue,
    IN WDFREQUEST    Request,
    IN size_t        OutputBufferLength,
    IN size_t        InputBufferLength,
    IN ULONG         IoControlCode
    )
/*++

Routine Description:

    This routine is the dispatch routine for internal device control requests.
    There are two specific control codes that are of interest:

    IOCTL_INTERNAL_KEYBOARD_CONNECT:
        Store the old context and function pointer and replace it with our own.
        This makes life much simpler than intercepting IRPs sent by the RIT and
        modifying them on the way back up.

    IOCTL_INTERNAL_I8042_HOOK_KEYBOARD:
        Add in the necessary function pointers and context values so that we can
        alter how the ps/2 keyboard is initialized.

    NOTE:  Handling IOCTL_INTERNAL_I8042_HOOK_KEYBOARD is *NOT* necessary if
           all you want to do is filter KEYBOARD_INPUT_DATAs.  You can remove
           the handling code and all related device extension fields and
           functions to conserve space.

Arguments:

    Queue - Handle to the framework queue object that is associated
            with the I/O request.
    Request - Handle to a framework request object.

    OutputBufferLength - length of the request's output buffer,
                        if an output buffer is available.
    InputBufferLength - length of the request's input buffer,
                        if an input buffer is available.

    IoControlCode - the driver-defined or system-defined I/O control code
                    (IOCTL) that is associated with the request.

Return Value:

   VOID

--*/
{
    PDEVICE_EXTENSION               devExt;
    PINTERNAL_I8042_HOOK_KEYBOARD   hookKeyboard = NULL;
    PCONNECT_DATA                   connectData = NULL;
    NTSTATUS                        status = STATUS_SUCCESS;
    size_t                          length;
    WDFDEVICE                       hDevice;
    BOOLEAN                         forwardWithCompletionRoutine = FALSE;
    BOOLEAN                         ret = TRUE;
    WDFCONTEXT                      completionContext = WDF_NO_CONTEXT;
    WDF_REQUEST_SEND_OPTIONS        options;
    WDFMEMORY                       outputMemory;
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);


    PAGED_CODE();

    DebugPrint(("Entered KbFilter_EvtIoInternalDeviceControl\n"));

    hDevice = WdfIoQueueGetDevice(Queue);
    devExt = FilterGetData(hDevice);

    switch (IoControlCode) {

    //
    // Connect a keyboard class device driver to the port driver.
    //
    case IOCTL_INTERNAL_KEYBOARD_CONNECT:
        //
        // Only allow one connection.
        //
        if (devExt->UpperConnectData.ClassService != NULL) {
            status = STATUS_SHARING_VIOLATION;
            break;
        }

        //
        // Get the input buffer from the request
        // (Parameters.DeviceIoControl.Type3InputBuffer).
        //
        status = WdfRequestRetrieveInputBuffer(Request,
                                    sizeof(CONNECT_DATA),
                                    &connectData,
                                    &length);
        if(!NT_SUCCESS(status)){
            DebugPrint(("WdfRequestRetrieveInputBuffer failed %x\n", status));
            break;
        }

        NT_ASSERT(length == InputBufferLength);

        devExt->UpperConnectData = *connectData;

        //
        // Hook into the report chain.  Everytime a keyboard packet is reported
        // to the system, KbFilter_ServiceCallback will be called
        //

        connectData->ClassDeviceObject = WdfDeviceWdmGetDeviceObject(hDevice);

#pragma warning(disable:4152)  //nonstandard extension, function/data pointer conversion

        connectData->ClassService = KbFilter_ServiceCallback;

#pragma warning(default:4152)

        break;

    //
    // Disconnect a keyboard class device driver from the port driver.
    //
    case IOCTL_INTERNAL_KEYBOARD_DISCONNECT:

        //
        // Clear the connection parameters in the device extension.
        //
        // devExt->UpperConnectData.ClassDeviceObject = NULL;
        // devExt->UpperConnectData.ClassService = NULL;

        status = STATUS_NOT_IMPLEMENTED;
        break;

    //
    // Attach this driver to the initialization and byte processing of the
    // i8042 (ie PS/2) keyboard.  This is only necessary if you want to do PS/2
    // specific functions, otherwise hooking the CONNECT_DATA is sufficient
    //
    case IOCTL_INTERNAL_I8042_HOOK_KEYBOARD:

        DebugPrint(("hook keyboard received!\n"));

        //
        // Get the input buffer from the request
        // (Parameters.DeviceIoControl.Type3InputBuffer)
        //
        status = WdfRequestRetrieveInputBuffer(Request,
                            sizeof(INTERNAL_I8042_HOOK_KEYBOARD),
                            &hookKeyboard,
                            &length);
        if(!NT_SUCCESS(status)){
            DebugPrint(("WdfRequestRetrieveInputBuffer failed %x\n", status));
            break;
        }

        NT_ASSERT(length == InputBufferLength);

        //
        // Enter our own initialization routine and record any Init routine
        // that may be above us.  Repeat for the isr hook
        //
        devExt->UpperContext = hookKeyboard->Context;

        //
        // replace old Context with our own
        //
        hookKeyboard->Context = (PVOID) devExt;

        if (hookKeyboard->InitializationRoutine) {
            devExt->UpperInitializationRoutine =
                hookKeyboard->InitializationRoutine;
        }
        hookKeyboard->InitializationRoutine =
            (PI8042_KEYBOARD_INITIALIZATION_ROUTINE)
            KbFilter_InitializationRoutine;

        if (hookKeyboard->IsrRoutine) {
            devExt->UpperIsrHook = hookKeyboard->IsrRoutine;
        }
        hookKeyboard->IsrRoutine = (PI8042_KEYBOARD_ISR) KbFilter_IsrHook;

        //
        // Store all of the other important stuff
        //
        devExt->IsrWritePort = hookKeyboard->IsrWritePort;
        devExt->QueueKeyboardPacket = hookKeyboard->QueueKeyboardPacket;
        devExt->CallContext = hookKeyboard->CallContext;

        status = STATUS_SUCCESS;
        break;


    case IOCTL_KEYBOARD_QUERY_ATTRIBUTES:
        forwardWithCompletionRoutine = TRUE;
        completionContext = devExt;
        break;
        
    //
    // Might want to capture these in the future.  For now, then pass them down
    // the stack.  These queries must be successful for the RIT to communicate
    // with the keyboard.
    //
    case IOCTL_KEYBOARD_QUERY_INDICATOR_TRANSLATION:
    case IOCTL_KEYBOARD_QUERY_INDICATORS:
    case IOCTL_KEYBOARD_SET_INDICATORS:
    case IOCTL_KEYBOARD_QUERY_TYPEMATIC:
    case IOCTL_KEYBOARD_SET_TYPEMATIC:
        break;
    }

    if (!NT_SUCCESS(status)) {
        WdfRequestComplete(Request, status);
        return;
    }

    //
    // Forward the request down. WdfDeviceGetIoTarget returns
    // the default target, which represents the device attached to us below in
    // the stack.
    //

    if (forwardWithCompletionRoutine) {

        //
        // Format the request with the output memory so the completion routine
        // can access the return data in order to cache it into the context area
        //
        
        status = WdfRequestRetrieveOutputMemory(Request, &outputMemory); 

        if (!NT_SUCCESS(status)) {
            DebugPrint(("WdfRequestRetrieveOutputMemory failed: 0x%x\n", status));
            WdfRequestComplete(Request, status);
            return;
        }

        status = WdfIoTargetFormatRequestForInternalIoctl(WdfDeviceGetIoTarget(hDevice),
                                                         Request,
                                                         IoControlCode,
                                                         NULL,
                                                         NULL,
                                                         outputMemory,
                                                         NULL);

        if (!NT_SUCCESS(status)) {
            DebugPrint(("WdfIoTargetFormatRequestForInternalIoctl failed: 0x%x\n", status));
            WdfRequestComplete(Request, status);
            return;
        }
    
        // 
        // Set our completion routine with a context area that we will save
        // the output data into
        //
        WdfRequestSetCompletionRoutine(Request,
                                    KbFilterRequestCompletionRoutine,
                                    completionContext);

        ret = WdfRequestSend(Request,
                             WdfDeviceGetIoTarget(hDevice),
                             WDF_NO_SEND_OPTIONS);

        if (ret == FALSE) {
            status = WdfRequestGetStatus (Request);
            DebugPrint( ("WdfRequestSend failed: 0x%x\n", status));
            WdfRequestComplete(Request, status);
        }

    }
    else
    {

        //
        // We are not interested in post processing the IRP so 
        // fire and forget.
        //
        WDF_REQUEST_SEND_OPTIONS_INIT(&options,
                                      WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);

        ret = WdfRequestSend(Request, WdfDeviceGetIoTarget(hDevice), &options);

        if (ret == FALSE) {
            status = WdfRequestGetStatus (Request);
            DebugPrint(("WdfRequestSend failed: 0x%x\n", status));
            WdfRequestComplete(Request, status);
        }
        
    }

    return;
}

NTSTATUS
KbFilter_InitializationRoutine(
    IN PVOID                           InitializationContext,
    IN PVOID                           SynchFuncContext,
    IN PI8042_SYNCH_READ_PORT          ReadPort,
    IN PI8042_SYNCH_WRITE_PORT         WritePort,
    OUT PBOOLEAN                       TurnTranslationOn
    )
/*++

Routine Description:

    This routine gets called after the following has been performed on the kb
    1)  a reset
    2)  set the typematic
    3)  set the LEDs

    i8042prt specific code, if you are writing a packet only filter driver, you
    can remove this function

Arguments:

    DeviceObject - Context passed during IOCTL_INTERNAL_I8042_HOOK_KEYBOARD

    SynchFuncContext - Context to pass when calling Read/WritePort

    Read/WritePort - Functions to synchronoulsy read and write to the kb

    TurnTranslationOn - If TRUE when this function returns, i8042prt will not
                        turn on translation on the keyboard

Return Value:

    Status is returned.

--*/
{
    PDEVICE_EXTENSION   devExt;
    NTSTATUS            status = STATUS_SUCCESS;

    devExt = (PDEVICE_EXTENSION)InitializationContext;

    //
    // Do any interesting processing here.  We just call any other drivers
    // in the chain if they exist.  Make sure Translation is turned on as well
    //
    if (devExt->UpperInitializationRoutine) {
        status = (*devExt->UpperInitializationRoutine) (
                        devExt->UpperContext,
                        SynchFuncContext,
                        ReadPort,
                        WritePort,
                        TurnTranslationOn
                        );

        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    *TurnTranslationOn = TRUE;
    return status;
}

BOOLEAN
KbFilter_IsrHook(
    PVOID                  IsrContext,
    PKEYBOARD_INPUT_DATA   CurrentInput,
    POUTPUT_PACKET         CurrentOutput,
    UCHAR                  StatusByte,
    PUCHAR                 DataByte,
    PBOOLEAN               ContinueProcessing,
    PKEYBOARD_SCAN_STATE   ScanState
    )
/*++

Routine Description:

    This routine gets called at the beginning of processing of the kb interrupt.

    i8042prt specific code, if you are writing a packet only filter driver, you
    can remove this function

Arguments:

    DeviceObject - Our context passed during IOCTL_INTERNAL_I8042_HOOK_KEYBOARD

    CurrentInput - Current input packet being formulated by processing all the
                    interrupts

    CurrentOutput - Current list of bytes being written to the keyboard or the
                    i8042 port.

    StatusByte    - Byte read from I/O port 60 when the interrupt occurred

    DataByte      - Byte read from I/O port 64 when the interrupt occurred.
                    This value can be modified and i8042prt will use this value
                    if ContinueProcessing is TRUE

    ContinueProcessing - If TRUE, i8042prt will proceed with normal processing of
                         the interrupt.  If FALSE, i8042prt will return from the
                         interrupt after this function returns.  Also, if FALSE,
                         it is this functions responsibilityt to report the input
                         packet via the function provided in the hook IOCTL or via
                         queueing a DPC within this driver and calling the
                         service callback function acquired from the connect IOCTL

Return Value:

    Status is returned.

--*/
{
    PDEVICE_EXTENSION devExt;
    BOOLEAN           retVal = TRUE;

    devExt = (PDEVICE_EXTENSION)IsrContext;

    if (devExt->UpperIsrHook) {
        retVal = (*devExt->UpperIsrHook) (
                        devExt->UpperContext,
                        CurrentInput,
                        CurrentOutput,
                        StatusByte,
                        DataByte,
                        ContinueProcessing,
                        ScanState
                        );

        if (!retVal || !(*ContinueProcessing)) {
            return retVal;
        }
    }

    //
    // The Chrome EC reports each power button press twice: as the ACPI fixed
    // power button and as the PS/2 Power key. i8042prt turns the key into a
    // second system power button event, which wakes the system straight after
    // the first one put it to sleep. Drop the key (make and break) here, as
    // i8042prt acts on it before the class service callback sees it.
    //
    // i8042prt has already consumed the E0 prefix, so undo what it recorded or
    // the next scancode would be treated as an extended key.
    //
    if (!devExt->engine.isNonChromeEC &&
        *ScanState == GotE0 &&
        (*DataByte & 0x7F) == K_POWER) {
        *ScanState = Normal;
        CurrentInput->Flags &= ~(KEY_E0 | KEY_E1 | KEY_BREAK);
        *ContinueProcessing = FALSE;
        return TRUE;
    }

    *ContinueProcessing = TRUE;
    return retVal;
}

VOID
KbFilter_ServiceCallback(
    IN PDEVICE_OBJECT  DeviceObject,
    IN PKEYBOARD_INPUT_DATA InputDataStart,
    IN PKEYBOARD_INPUT_DATA InputDataEnd,
    IN OUT PULONG InputDataConsumed
    )
/*++

Routine Description:

    Called when there are keyboard packets to report to the Win32 subsystem.
    You can do anything you like to the packets.  For instance:

    o Drop a packet altogether
    o Mutate the contents of a packet
    o Insert packets into the stream

Arguments:

    DeviceObject - Context passed during the connect IOCTL

    InputDataStart - First packet to be reported

    InputDataEnd - One past the last packet to be reported.  Total number of
                   packets is equal to InputDataEnd - InputDataStart

    InputDataConsumed - Set to the total number of packets consumed by the RIT
                        (via the function pointer we replaced in the connect
                        IOCTL)

Return Value:

    Status is returned.

--*/
{
    PDEVICE_EXTENSION   devExt;
    WDFDEVICE   hDevice;

    hDevice = WdfWdmDeviceGetWdfDeviceHandle(DeviceObject);

    devExt = FilterGetData(hDevice);

    KB_OUTPUT output;
    KIRQL oldIrql;

    *InputDataConsumed = (ULONG)(InputDataEnd - InputDataStart);

    //Windows can deliver several events at once
    for (PKEYBOARD_INPUT_DATA input = InputDataStart; input < InputDataEnd; input++) {
        //Must be released before calling into the HID helper or the class driver
        KeAcquireSpinLock(&devExt->SettingsLock, &oldIrql);
        if (devExt->poweredDown) {
            KeReleaseSpinLock(&devExt->SettingsLock, oldIrql);
            return;
        }
        KbEngineProcess(&devExt->engine, input, &output);
        KeReleaseSpinLock(&devExt->SettingsLock, oldIrql);

        if (!output.handled) {
            continue;
        }

        if (devExt->HidReportProcessCallback) {
            CrosKBHIDRemapperMediaReport mediaReport = { 0 };
            mediaReport.ReportID = REPORTID_MEDIA;
            mediaReport.ControlCode = output.hidKeys;
            size_t bytesWritten;
            (*devExt->HidReportProcessCallback)(devExt->HIDContext, &mediaReport, sizeof(mediaReport), &bytesWritten);
        }

        SendToClass(devExt, output.before, output.beforeCount);
        SendToClass(devExt, output.report, output.reportCount);
        SendToClass(devExt, output.after, output.afterCount);
    }
}

VOID
KbFilterRequestCompletionRoutine(
    WDFREQUEST                  Request,
    WDFIOTARGET                 Target,
    PWDF_REQUEST_COMPLETION_PARAMS CompletionParams,
    WDFCONTEXT                  Context
   )
/*++

Routine Description:

    Completion Routine

Arguments:

    Target - Target handle
    Request - Request handle
    Params - request completion params
    Context - Driver supplied context


Return Value:

    VOID

--*/
{
    WDFMEMORY   buffer = CompletionParams->Parameters.Ioctl.Output.Buffer;
    NTSTATUS    status = CompletionParams->IoStatus.Status;

    UNREFERENCED_PARAMETER(Target);
 
    //
    // Save the keyboard attributes in our context area so that we can return
    // them to the app later.
    //
    if (NT_SUCCESS(status) && 
        CompletionParams->Type == WdfRequestTypeDeviceControlInternal &&
        CompletionParams->Parameters.Ioctl.IoControlCode == IOCTL_KEYBOARD_QUERY_ATTRIBUTES) {

        if( CompletionParams->Parameters.Ioctl.Output.Length >= sizeof(KEYBOARD_ATTRIBUTES)) {
            
            status = WdfMemoryCopyToBuffer(buffer,
                                           CompletionParams->Parameters.Ioctl.Output.Offset,
                                           &((PDEVICE_EXTENSION)Context)->KeyboardAttributes,
                                            sizeof(KEYBOARD_ATTRIBUTES)
                                          );
        }
    }

    WdfRequestComplete(Request, status);

    return;
}


