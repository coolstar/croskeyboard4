/*++

Module Name:

    kbhid.c

Abstract:

    Turns what kbengine wants to press into HID reports. See kbhid.h.

--*/

#include "kbhid.h"
#include <string.h>

#define HID_ERROR_ROLLOVER 0x01

//Set-1 make code -> keyboard page usage, for keys without KEY_E0
static const UINT8 plainUsages[0x80] = {
    0x00, 0x29, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2D, 0x2E, 0x2A, 0x2B, //00: Esc, 1 - 0, - =, Backspace, Tab
    0x14, 0x1A, 0x08, 0x15, 0x17, 0x1C, 0x18, 0x0C, 0x12, 0x13, 0x2F, 0x30, 0x28, 0x00, 0x04, 0x16, //10: Q - P, [ ], Enter, A, S
    0x07, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x33, 0x34, 0x35, 0x00, 0x31, 0x1D, 0x1B, 0x06, 0x19, //20: D - L, ; ' `, \, Z - V
    0x05, 0x11, 0x10, 0x36, 0x37, 0x38, 0x00, 0x55, 0x00, 0x2C, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, //30: B N M , . /, KP *, Space, Caps, F1 - F5
    0x3F, 0x40, 0x41, 0x42, 0x43, 0x53, 0x47, 0x5F, 0x60, 0x61, 0x56, 0x5C, 0x5D, 0x5E, 0x57, 0x59, //40: F6 - F10, Num, Scroll, keypad
    0x5A, 0x5B, 0x62, 0x63, 0x00, 0x00, 0x64, 0x44, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //50: keypad, ISO \, F11, F12
    0x00, 0x00, 0x00, 0x00, 0x68, 0x69, 0x6A, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //60: F13 - F16
    0x88, 0x00, 0x00, 0x87, 0x00, 0x00, 0x00, 0x00, 0x00, 0x8A, 0x00, 0x8B, 0x00, 0x89, 0x00, 0x00, //70: Japanese keys
};

typedef struct E0_KEY {
    UINT8 makeCode;
    UINT16 value;
} E0_KEY;

static const E0_KEY e0Usages[] = {
    { 0x1C, 0x58 },         //Keypad Enter
    { 0x35, 0x54 },         //Keypad /
    { 0x37, 0x46 },         //Print Screen
    { K_HOME, 0x4A },
    { K_UP, 0x52 },
    { K_PGUP, 0x4B },
    { K_LEFT, 0x50 },
    { K_RIGHT, 0x4F },
    { K_END, 0x4D },
    { K_DOWN, 0x51 },
    { K_PGDN, 0x4E },
    { 0x52, 0x49 },         //Insert
    { K_DELETE, 0x4C },
    { VIVALDI_MENU, 0x65 },
};

static const E0_KEY consumerKeys[] = {
    { VIVALDI_BACK, KB_HID_BACK },
    { VIVALDI_FWD, KB_HID_FORWARD },
    { VIVALDI_REFRESH, KB_HID_REFRESH },
    { WINDOWS_BROWSER_HOME, KB_HID_BROWSER_HOME },
    { VIVALDI_HOME, KB_HID_BROWSER_HOME }, //kbengine only converts it with KbLayoutFn
    { VIVALDI_MUTE, KB_HID_MUTE },
    { VIVALDI_VOLUP, KB_HID_VOLUME_UP },
    { VIVALDI_VOLDN, KB_HID_VOLUME_DOWN },
    { WINDOWS_PLAYPAUSE, KB_HID_PLAYPAUSE },
    { VIVALDI_NEXT_TRACK, KB_HID_NEXT_TRACK },
    { VIVALDI_PREV_TRACK, KB_HID_PREV_TRACK },
};

static UINT16 FindKey(const E0_KEY* table, UINT32 count, USHORT makeCode) {
    for (UINT32 i = 0; i < count; i++) {
        if (table[i].makeCode == makeCode) {
            return table[i].value;
        }
    }
    return 0;
}

static UINT8 ModifierBit(KeySetting key) {
    if (key.Flags == 0) {
        switch (key.MakeCode) {
        case K_LCTRL: return 0x01;
        case K_LSHFT: return 0x02;
        case K_LALT:  return 0x04;
        case K_RSHFT: return 0x20;
        }
    }
    else if (key.Flags == KEY_E0) {
        switch (key.MakeCode) {
        case K_LWIN:  return 0x08;
        case K_RCTRL: return 0x10;
        case K_RALT:  return 0x40;
        case 0x5C:    return 0x80; //Right Windows
        }
    }
    return 0;
}

static KeySetting KeyOf(const KEYBOARD_INPUT_DATA* data) {
    KeySetting key;
    key.MakeCode = data->MakeCode;
    key.Flags = data->Flags & KEY_TYPES;
    return key;
}

static BOOLEAN SameKey(KeySetting a, KeySetting b) {
    return a.MakeCode == b.MakeCode && a.Flags == b.Flags;
}

static void SetKeyboardUsage(PKB_HID hid, UINT8 usage, BOOLEAN pressed) {
    int count = 0;

    //Kept in the order they were pressed, without gaps
    for (int i = 0; i < MAX_CURRENT_KEYS && hid->keys[i] != 0; i++) {
        if (hid->keys[i] == usage) {
            if (pressed) {
                return;
            }
            continue;
        }
        hid->keys[count++] = hid->keys[i];
    }
    if (pressed && count < MAX_CURRENT_KEYS) {
        hid->keys[count++] = usage;
    }
    if (count < MAX_CURRENT_KEYS) {
        memset(&hid->keys[count], 0, sizeof(hid->keys[0]) * (MAX_CURRENT_KEYS - count));
    }
}

static void SetConsumerKeys(PKB_HID hid, UINT16 keys, BOOLEAN pressed) {
    hid->consumerKeys = (UINT16)(pressed ? (hid->consumerKeys | keys) : (hid->consumerKeys & ~keys));
}

static void SetKey(PKB_HID hid, KeySetting key, BOOLEAN pressed) {
    UINT8 modifier = ModifierBit(key);
    UINT16 usage;

    if (modifier) {
        hid->modifiers = (UINT8)(pressed ? (hid->modifiers | modifier) : (hid->modifiers & ~modifier));
        return;
    }

    if (key.Flags == 0) {
        usage = key.MakeCode < ARRAYSIZE(plainUsages) ? plainUsages[key.MakeCode] : 0;
    }
    else if (key.Flags == KEY_E0) {
        usage = FindKey(consumerKeys, ARRAYSIZE(consumerKeys), key.MakeCode);
        if (usage) {
            SetConsumerKeys(hid, usage, pressed);
            return;
        }
        usage = FindKey(e0Usages, ARRAYSIZE(e0Usages), key.MakeCode);
    }
    else {
        usage = 0;
    }

    if (usage) { //Otherwise Windows has nothing for it (like microphone mute)
        SetKeyboardUsage(hid, (UINT8)usage, pressed);
    }
}

static void SendReports(PKB_HID hid, BOOLEAN always) {
    KB_HID_REPORT keyboard;
    KB_HID_REPORT consumer;

    memset(&keyboard, 0, sizeof(keyboard));
    keyboard.modifiers = hid->modifiers;
    if (hid->keys[KB_HID_KEYS] != 0) {
        memset(keyboard.keys, HID_ERROR_ROLLOVER, sizeof(keyboard.keys));
    }
    else {
        memcpy(keyboard.keys, hid->keys, sizeof(keyboard.keys));
    }

    memset(&consumer, 0, sizeof(consumer));
    consumer.isConsumer = TRUE;
    consumer.consumerKeys = hid->consumerKeys;

    if (always || memcmp(&keyboard, &hid->lastKeyboard, sizeof(keyboard)) != 0) {
        hid->lastKeyboard = keyboard;
        hid->send(hid->context, &keyboard);
    }
    if (always || memcmp(&consumer, &hid->lastConsumer, sizeof(consumer)) != 0) {
        hid->lastConsumer = consumer;
        hid->send(hid->context, &consumer);
    }
}

static void ApplyKeys(PKB_HID hid, const KEYBOARD_INPUT_DATA* keys, int count) {
    for (int i = 0; i < count; i++) {
        SetKey(hid, KeyOf(&keys[i]), (keys[i].Flags & KEY_BREAK) == 0);
    }
    SendReports(hid, FALSE);
}

static void RestoreModifiers(PKB_HID hid) {
    for (int i = 0; i < hid->restoreCount; i++) {
        SetKey(hid, hid->restore[i], TRUE);
    }
    hid->restoreCount = 0;
    SendReports(hid, FALSE);
}

static void ProcessRelease(PKB_HID hid, KeySetting physical, const KB_OUTPUT* output) {
    BOOLEAN ownerReleased = FALSE;

    if (hid->hidKeys && SameKey(physical, hid->hidKeysOwner)) {
        SetConsumerKeys(hid, hid->hidKeys, FALSE);
        hid->hidKeys = 0;
    }

    for (int i = 0; i < output->reportCount; i++) {
        KeySetting key = KeyOf(&output->report[i]);
        int kept = 0;

        if (!(output->report[i].Flags & KEY_BREAK)) {
            continue; //The engine repeats the last key if it has nothing else to say
        }

        SetKey(hid, key, FALSE);
        if (hid->restoreCount && SameKey(key, hid->restoreOwner)) {
            ownerReleased = TRUE;
        }

        //The modifier itself was let go, so there's nothing to restore
        for (int j = 0; j < hid->restoreCount; j++) {
            if (!SameKey(hid->restore[j], key)) {
                hid->restore[kept++] = hid->restore[j];
            }
        }
        hid->restoreCount = kept;
    }
    SendReports(hid, FALSE);

    if (ownerReleased) {
        RestoreModifiers(hid);
    }
}

static void ProcessPress(PKB_HID hid, KeySetting physical, const KB_OUTPUT* output) {
    BOOLEAN addedKeys = FALSE;

    RestoreModifiers(hid);

    //Separate reports, so Windows sees the modifiers first
    ApplyKeys(hid, output->before, output->beforeCount);

    if (output->hidKeys) {
        SetConsumerKeys(hid, hid->hidKeys, FALSE);
        hid->hidKeys = output->hidKeys;
        hid->hidKeysOwner = physical;
        SetConsumerKeys(hid, hid->hidKeys, TRUE);
    }
    ApplyKeys(hid, output->report, output->reportCount);

    //crosecservice acts on every report with these keys, so they are only in one per press
    SetConsumerKeys(hid, CROSKBHID_KBLT_UP | CROSKBHID_KBLT_DN | CROSKBHID_KBLT_TOGGLE, FALSE);

    if (output->afterCount == 0) {
        return;
    }

    for (int i = 0; i < output->afterCount; i++) {
        if (output->after[i].Flags & KEY_BREAK) {
            addedKeys = TRUE;
        }
    }

    if (!addedKeys && output->reportCount > 0) {
        hid->restoreOwner = KeyOf(&output->report[output->reportCount - 1]);
        for (int i = 0; i < output->afterCount; i++) {
            hid->restore[i] = KeyOf(&output->after[i]);
        }
        hid->restoreCount = output->afterCount;
        return;
    }

    //Shortcuts like Windows + L are only tapped. If the key stayed pressed,
    //Windows would repeat it without the keys the shortcut added.
    for (int i = 0; i < output->reportCount; i++) {
        SetKey(hid, KeyOf(&output->report[i]), FALSE);
    }
    SendReports(hid, FALSE);
    ApplyKeys(hid, output->after, output->afterCount);
}

void KbHidInit(PKB_HID hid, PKB_HID_SEND send, void* context) {
    memset(hid, 0, sizeof(*hid));
    hid->send = send;
    hid->context = context;
    hid->lastConsumer.isConsumer = TRUE;
}

void KbHidProcess(PKB_HID hid, PKB_ENGINE engine, const KEYBOARD_INPUT_DATA* event, PKB_OUTPUT output) {
    KEYBOARD_INPUT_DATA input = *event;

    KbEngineProcess(engine, &input, output);
    if (!output->handled) {
        return;
    }

    if (event->Flags & KEY_BREAK) {
        ProcessRelease(hid, KeyOf(event), output);
    }
    else {
        ProcessPress(hid, KeyOf(event), output);
    }
}

void KbHidResend(PKB_HID hid) {
    SendReports(hid, TRUE);
}
