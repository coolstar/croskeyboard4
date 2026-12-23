/*++

Module Name:

    kbengine.c

Abstract:

    Keyboard layout and remapping engine for Chromebook keyboards.
    See kbengine.h.

--*/

#include "kbengine.h"
#include <string.h>

static const UINT8 fnKeys_set1[KB_MAX_TOP_ROW] = {
    0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58,

    //F13 - F16
    0x64, 0x65, 0x66, 0x67
};

static const UINT8 legacyVivaldiDefault[KB_LEGACY_TOP_ROW] = {
    VIVALDI_BACK, VIVALDI_FWD, VIVALDI_REFRESH, VIVALDI_FULLSCREEN, VIVALDI_OVERVIEW, VIVALDI_BRIGHTNESSDN, VIVALDI_BRIGHTNESSUP, VIVALDI_MUTE, VIVALDI_VOLDN, VIVALDI_VOLUP
};

static const UINT8 legacyVivaldiPixelbook[KB_LEGACY_TOP_ROW] = {
    VIVALDI_BACK, VIVALDI_REFRESH, VIVALDI_FULLSCREEN, VIVALDI_OVERVIEW, VIVALDI_BRIGHTNESSDN, VIVALDI_BRIGHTNESSUP, VIVALDI_PLAYPAUSE, VIVALDI_MUTE, VIVALDI_VOLDN, VIVALDI_VOLUP
};

//
// Windows equivalents for the actions on keyboards with an Fn key. These see
// the keys after MapFnLayout, so an action code here means Fn is held, or isn't
// with topRowActionsFirst.
// croskbsettings-fn.bin replaces all of them.
//

#define ANY RemapCfgKeyStateNoDetect
#define YES RemapCfgKeyStateEnforce
#define NOT RemapCfgKeyStateEnforceNot

#define FN_REMAP(alt, search, shift, code, flags, newCode, newFlags, ...) \
    { ANY, alt, search, ANY, shift, ANY, ANY, ANY, { code, flags }, FALSE, { newCode, newFlags }, { __VA_ARGS__ } }

#define NO_EXTRA    { 0, 0 }
#define WITH_WIN    { K_LWIN, KEY_E0 }
#define WITH_SHIFT  { K_LSHFT, 0 }
#define DROP_SHIFT  { K_LSHFT, KEY_BREAK }
#define DROP_ALT    { K_LALT, KEY_BREAK }

//Search is the G key here. Don't press Windows again if it's already held
static const RemapCfg fnLayoutRemaps[] = {
    //Fullscreen -> F11, Shift + Fullscreen -> Windows + P
    FN_REMAP(ANY, ANY, NOT, VIVALDI_FULLSCREEN, KEY_E0, 0x57, 0, NO_EXTRA),
    FN_REMAP(ANY, NOT, YES, VIVALDI_FULLSCREEN, KEY_E0, 0x19, 0, DROP_SHIFT, WITH_WIN),
    FN_REMAP(ANY, YES, YES, VIVALDI_FULLSCREEN, KEY_E0, 0x19, 0, DROP_SHIFT),

    //Overview -> Windows + Tab, Shift + Overview -> Windows + Shift + S
    FN_REMAP(ANY, NOT, NOT, VIVALDI_OVERVIEW, KEY_E0, K_TAB, 0, WITH_WIN),
    FN_REMAP(ANY, YES, NOT, VIVALDI_OVERVIEW, KEY_E0, K_TAB, 0, NO_EXTRA),
    FN_REMAP(ANY, NOT, YES, VIVALDI_OVERVIEW, KEY_E0, 0x1F, 0, WITH_WIN),
    FN_REMAP(ANY, YES, YES, VIVALDI_OVERVIEW, KEY_E0, 0x1F, 0, NO_EXTRA),

    //Snapshot -> Windows + Shift + S
    FN_REMAP(ANY, NOT, NOT, VIVALDI_SNAPSHOT, KEY_E0, 0x1F, 0, WITH_WIN, WITH_SHIFT),
    FN_REMAP(ANY, YES, NOT, VIVALDI_SNAPSHOT, KEY_E0, 0x1F, 0, WITH_SHIFT),
    FN_REMAP(ANY, NOT, YES, VIVALDI_SNAPSHOT, KEY_E0, 0x1F, 0, WITH_WIN),
    FN_REMAP(ANY, YES, YES, VIVALDI_SNAPSHOT, KEY_E0, 0x1F, 0, NO_EXTRA),

    //Alt + Brightness -> Keyboard brightness
    FN_REMAP(YES, ANY, ANY, VIVALDI_BRIGHTNESSDN, KEY_E0, VIVALDI_KBD_BKLIGHT_DOWN, KEY_E0, NO_EXTRA),
    FN_REMAP(YES, ANY, ANY, VIVALDI_BRIGHTNESSUP, KEY_E0, VIVALDI_KBD_BKLIGHT_UP, KEY_E0, NO_EXTRA),

    //Lock -> Windows + L
    FN_REMAP(ANY, NOT, ANY, K_LOCK, 0, 0x26, 0, WITH_WIN),
    FN_REMAP(ANY, YES, ANY, K_LOCK, 0, 0x26, 0, NO_EXTRA),
    FN_REMAP(ANY, NOT, ANY, K_SCREENLOCK_E0, KEY_E0, 0x26, 0, WITH_WIN),
    FN_REMAP(ANY, YES, ANY, K_SCREENLOCK_E0, KEY_E0, 0x26, 0, NO_EXTRA),

    //Dictate -> Windows + H, Accessibility -> Windows + U, Do Not Disturb -> Windows + N
    FN_REMAP(ANY, NOT, ANY, VIVALDI_DICTATE, KEY_E0, 0x23, 0, WITH_WIN),
    FN_REMAP(ANY, YES, ANY, VIVALDI_DICTATE, KEY_E0, 0x23, 0, NO_EXTRA),
    FN_REMAP(ANY, NOT, ANY, VIVALDI_ACCESSIBILITY, KEY_E0, 0x16, 0, WITH_WIN),
    FN_REMAP(ANY, YES, ANY, VIVALDI_ACCESSIBILITY, KEY_E0, 0x16, 0, NO_EXTRA),
    FN_REMAP(ANY, NOT, ANY, VIVALDI_DONOTDISTURB, KEY_E0, 0x31, 0, WITH_WIN),
    FN_REMAP(ANY, YES, ANY, VIVALDI_DONOTDISTURB, KEY_E0, 0x31, 0, NO_EXTRA),
};

static void garbageCollect(PKB_ENGINE devExt);

//
// Setup
//

PCWSTR KbSettingsPath(KB_LAYOUT layout) {
    if (layout == KbLayoutFn) {
        return L"\\SystemRoot\\system32\\DRIVERS\\croskbsettings-fn.bin";
    }
    return L"\\SystemRoot\\system32\\DRIVERS\\croskbsettings.bin";
}

UINT32 KbEngineGetFnShortcuts(const RemapCfg** shortcuts) {
    *shortcuts = fnLayoutRemaps;
    return ARRAYSIZE(fnLayoutRemaps);
}

void KbEngineResetFunctionRow(PKB_ENGINE engine) {
    memset(engine->functionRowKeys, 0, sizeof(engine->functionRowKeys));
    engine->functionRowCount = KB_LEGACY_TOP_ROW;
    for (int i = 0; i < KB_LEGACY_TOP_ROW; i++) {
        engine->functionRowKeys[i].MakeCode = engine->legacyVivaldi[i];
        engine->functionRowKeys[i].Flags = KEY_E0;
    }
}

void KbEngineInit(PKB_ENGINE engine) {
    memset(engine, 0, sizeof(*engine));
    memcpy(engine->legacyVivaldi, legacyVivaldiDefault, sizeof(engine->legacyVivaldi));
    KbEngineResetFunctionRow(engine);
}

void KbEngineUsePixelbookRow(PKB_ENGINE engine) {
    memcpy(engine->legacyVivaldi, legacyVivaldiPixelbook, sizeof(engine->legacyVivaldi));
}

void KbEngineSetFunctionRow(PKB_ENGINE engine, const KeySetting* keys, UINT32 count) {
    if (count == 0) {
        return;
    }
    if (count > KB_MAX_TOP_ROW) {
        count = KB_MAX_TOP_ROW;
    }

    memset(engine->functionRowKeys, 0, sizeof(engine->functionRowKeys));
    memcpy(engine->functionRowKeys, keys, sizeof(keys[0]) * count);
    engine->functionRowCount = (UINT8)count;
}

void KbEngineClearFunctionRow(PKB_ENGINE engine) {
    memset(engine->functionRowKeys, 0, sizeof(engine->functionRowKeys));
    engine->functionRowCount = 0;
}

//
// Layout detection
//

#define LINUX_KEY_F1        59
#define LINUX_KEY_FN        464
#define LINUX_KEY_ASSISTANT 583

KB_LAYOUT KbLayoutFromPs2Keymap(const UINT32* keymap, UINT32 keymapCount, UINT32 physmapCount) {
    BOOLEAN hasFKeys = FALSE;
    BOOLEAN hasAssistant = FALSE;

    for (UINT32 i = 0; i < keymapCount; i++) {
        switch (keymap[i] & 0xFFFF) {
        case LINUX_KEY_FN:
            return KbLayoutFn;
        case LINUX_KEY_F1:
            hasFKeys = TRUE;
            break;
        case LINUX_KEY_ASSISTANT:
            hasAssistant = TRUE;
            break;
        }
    }

    //coreboot only lists the Fn key itself if the board configures a scancode
    //for it. Every EC board with an Fn key sets both of these capabilities.
    if (hasFKeys && hasAssistant) {
        return KbLayoutFn;
    }

    return physmapCount > 0 ? KbLayoutVivaldi : KbLayoutLegacy;
}

UINT32 KbFunctionRowFromPs2Physmap(const UINT32* physmap, UINT32 count, KeySetting row[KB_MAX_TOP_ROW]) {
    if (count > KB_MAX_TOP_ROW) {
        count = KB_MAX_TOP_ROW;
    }

    memset(row, 0, sizeof(row[0]) * KB_MAX_TOP_ROW);
    for (UINT32 i = 0; i < count; i++) {
        row[i].MakeCode = (USHORT)(physmap[i] & 0x7F);
        row[i].Flags = (physmap[i] & 0x80) ? KEY_E0 : 0;
    }
    return count;
}

//
// Keyboards with an Fn key
//

static BOOLEAN isVolumePassthrough(PKB_ENGINE devExt, USHORT makeCode, USHORT flags) {
    //With the keyboard folded away the volume keys can only be the side buttons
    return (devExt->tabletMode || devExt->volumeKeysAlwaysVolume) &&
        (flags & KEY_TYPES) == KEY_E0 &&
        (makeCode == VIVALDI_VOLDN || makeCode == VIVALDI_VOLUP);
}

static INT32 IdxOfFnKey(PKB_ENGINE devExt, USHORT makeCode, USHORT flags) {
    if (flags != KEY_E0 || makeCode == 0) {
        return -1;
    }

    for (int i = 0; i < devExt->functionRowCount; i++) {
        if (devExt->functionRowKeys[i].MakeCode == makeCode) {
            return i;
        }
    }

    return -1;
}

static INT32 IdxOfFCode(USHORT makeCode, USHORT flags) {
    if (flags != 0) {
        return -1;
    }

    if (makeCode >= K_EC_F13 && makeCode <= K_EC_F15) {
        return 12 + (makeCode - K_EC_F13);
    }

    for (int i = 0; i < KB_MAX_TOP_ROW; i++) {
        if (fnKeys_set1[i] == makeCode) {
            return i;
        }
    }

    return -1;
}

static KeyStruct makeKey(USHORT makeCode, USHORT flags) {
    KeyStruct key = { 0 };
    key.MakeCode = makeCode;
    key.Flags = flags;
    return key;
}

//What a key becomes. Has to give the same result for both kinds of EC:
// - most always send the action code and report Fn as a key
// - some handle Fn themselves, and send the action code or (with Fn) the F code
static KeyStruct MapFnLayout(PKB_ENGINE devExt, KeyStruct key) {
    BOOLEAN wantsAction = (devExt->FnPressed != devExt->topRowActionsFirst);
    INT32 idx;

    if (isVolumePassthrough(devExt, key.MakeCode, key.Flags)) {
        return key;
    }

    idx = IdxOfFnKey(devExt, key.MakeCode, key.Flags);
    if (idx != -1) {
        if (!wantsAction) {
            return makeKey(fnKeys_set1[idx], 0);
        }
    }
    else {
        idx = IdxOfFCode(key.MakeCode, key.Flags);
        if (idx != -1) {
            if (!devExt->topRowSendsFnKeys) {
                wantsAction = !devExt->topRowActionsFirst; //The EC only sends these with Fn
            }
            if (!wantsAction || idx >= devExt->functionRowCount || devExt->functionRowKeys[idx].MakeCode == 0) {
                return makeKey(fnKeys_set1[idx], 0);
            }
            key = makeKey(devExt->functionRowKeys[idx].MakeCode, devExt->functionRowKeys[idx].Flags);
        }
    }

    if (key.Flags == KEY_E0) {
        switch (key.MakeCode) {
        case K_CAPSPOS_E0:
            return makeKey(K_CAPSLOCK, 0);
        case VIVALDI_HOME: //Windows would take E0 2A for the fake shift of the navigation keys
            return makeKey(WINDOWS_BROWSER_HOME, KEY_E0);
        }

        if (devExt->FnPressed) {
            switch (key.MakeCode) {
            case K_UP:
                return makeKey(K_PGUP, KEY_E0);
            case K_DOWN:
                return makeKey(K_PGDN, KEY_E0);
            case K_LEFT:
                return makeKey(K_HOME, KEY_E0);
            case K_RIGHT:
                return makeKey(K_END, KEY_E0);
            }
        }
    }
    else if (key.Flags == 0) {
        if (key.MakeCode == K_CAPSPOS) {
            return makeKey(K_CAPSLOCK, 0);
        }
        if (key.MakeCode == K_BACKSP && devExt->FnPressed) {
            return makeKey(K_DELETE, KEY_E0);
        }
    }

    return key;
}

//Returns FALSE if the event should be dropped
static BOOLEAN ApplyFnLayout(PKB_ENGINE devExt, PKEYBOARD_INPUT_DATA data) {
    BOOLEAN released = (data->Flags & KEY_BREAK) != 0;
    KeyStruct key = makeKey(data->MakeCode, data->Flags & KEY_TYPES);
    KeyStruct mapped;
    int slot = -1;
    int freeSlot = -1;

    if (key.MakeCode == K_FN && key.Flags == 0) {
        devExt->FnPressed = !released;
        return FALSE;
    }

    //A held key keeps its meaning until it's released, even if Fn changes first
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (devExt->layoutKeys[i].origKey.MakeCode == 0) {
            if (freeSlot == -1) {
                freeSlot = i;
            }
        }
        else if (devExt->layoutKeys[i].origKey.MakeCode == key.MakeCode &&
            devExt->layoutKeys[i].origKey.Flags == key.Flags) {
            slot = i;
            break;
        }
    }

    if (slot != -1) {
        mapped = devExt->layoutKeys[slot].remappedKey;
        if (released) {
            memset(&devExt->layoutKeys[slot], 0, sizeof(devExt->layoutKeys[slot]));
        }
    }
    else {
        mapped = MapFnLayout(devExt, key);
        if (!released && freeSlot != -1) {
            devExt->layoutKeys[freeSlot].origKey = key;
            devExt->layoutKeys[freeSlot].remappedKey = mapped;
        }
    }

    data->MakeCode = mapped.MakeCode;
    data->Flags = mapped.Flags | (data->Flags & ~KEY_TYPES);
    return TRUE;
}

//
// Remapping
//

static void updateKey(PKB_ENGINE devExt, KeyStruct data) {
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (devExt->currentKeys[i].InternalFlags & INTFLAG_REMOVED) {
            memset(&devExt->currentKeys[i], 0, sizeof(devExt->currentKeys[0])); //Remove any keys marked to be removed
        }
    }

    KeyStruct origData = data;
    //Apply any remaps if they were done
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (devExt->remappedKeys[i].origKey.MakeCode == data.MakeCode &&
            devExt->remappedKeys[i].origKey.Flags == (data.Flags & KEY_TYPES)) {
            data.MakeCode = devExt->remappedKeys[i].remappedKey.MakeCode;
            data.Flags = devExt->remappedKeys[i].remappedKey.Flags | (data.Flags & ~KEY_TYPES);
            break;
        }
    }

    garbageCollect(devExt);

    data.Flags = data.Flags & (KEY_TYPES | KEY_BREAK);
    if (data.Flags & KEY_BREAK) { //remove
        data.Flags = data.Flags & KEY_TYPES;
        origData.Flags = origData.Flags & KEY_TYPES;
        //lastKeyPressed is the key before remapping
        if ((devExt->lastKeyPressed.MakeCode == data.MakeCode &&
            devExt->lastKeyPressed.Flags == data.Flags) ||
            (devExt->lastKeyPressed.MakeCode == origData.MakeCode &&
            devExt->lastKeyPressed.Flags == origData.Flags)) {
            memset(&devExt->lastKeyPressed, 0, sizeof(devExt->lastKeyPressed));
        }

        for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
            if (devExt->currentKeys[i].MakeCode == data.MakeCode &&
                devExt->currentKeys[i].Flags == data.Flags) {
                for (int j = 0; j < MAX_CURRENT_KEYS; j++) { //Remove any remaps if the original key is to be removed
                    if (devExt->remappedKeys[j].origKey.MakeCode == origData.MakeCode &&
                        devExt->remappedKeys[j].origKey.Flags == origData.Flags) {
                        memset(&devExt->remappedKeys[j], 0, sizeof(devExt->remappedKeys[0]));
                    }
                }

                devExt->currentKeys[i].InternalFlags |= INTFLAG_REMOVED;
            }
        }
    }
    else if (!devExt->tabletMode || isVolumePassthrough(devExt, data.MakeCode, data.Flags)) {
        for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
            if (devExt->currentKeys[i].Flags == 0x00 && devExt->currentKeys[i].MakeCode == 0x00) {
                devExt->currentKeys[i] = data;
                devExt->currentKeys[i].InternalFlags |= INTFLAG_NEW;
                devExt->numKeysPressed++;
                devExt->lastKeyPressed = data;
                break;
            }
            else if (devExt->currentKeys[i].Flags == data.Flags && devExt->currentKeys[i].MakeCode == data.MakeCode) {
                break;
            }
        }
    }
}

static void applyRemap(PKB_ENGINE devExt, RemappedKeyStruct remap) {
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (devExt->currentKeys[i].MakeCode == remap.origKey.MakeCode &&
            devExt->currentKeys[i].Flags == remap.origKey.Flags) {
            devExt->currentKeys[i].MakeCode = remap.remappedKey.MakeCode;
            devExt->currentKeys[i].Flags = remap.remappedKey.Flags;
            break;
        }
    }
}

static BOOLEAN addRemap(PKB_ENGINE devExt, RemappedKeyStruct remap) {
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (devExt->remappedKeys[i].origKey.MakeCode == remap.origKey.MakeCode &&
            devExt->remappedKeys[i].origKey.Flags == remap.origKey.Flags) {
            if (memcmp(&devExt->remappedKeys[i], &remap, sizeof(remap)) == 0) {
                applyRemap(devExt, remap); //already exists, but the current key still needs updating
                return TRUE;
            }
            else {
                return FALSE; //existing remap exists but not the same
            }
        }
    }

    garbageCollect(devExt);

    const RemappedKeyStruct emptyStruct = { 0 };
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (memcmp(&devExt->remappedKeys[i], &emptyStruct, sizeof(emptyStruct)) == 0) {
            devExt->remappedKeys[i] = remap;
            applyRemap(devExt, remap);
            return TRUE;
        }
    }
    return FALSE; //no slot found
}

static void garbageCollect(PKB_ENGINE devExt) {
    //Clear out any empty remap slots
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        RemappedKeyStruct keyRemaps[MAX_CURRENT_KEYS] = { 0 };
        const RemappedKeyStruct emptyStruct = { 0 };
        int j = 0;
        for (int k = 0; k < MAX_CURRENT_KEYS; k++) {
            if (memcmp(&devExt->remappedKeys[k], &emptyStruct, sizeof(emptyStruct)) != 0) {
                keyRemaps[j] = devExt->remappedKeys[k];
                j++;
            }
        }
        devExt->numRemaps = j;
        memcpy(&devExt->remappedKeys, keyRemaps, sizeof(keyRemaps));
    }

    //Clear out any empty key slots
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        KeyStruct keyCodes[MAX_CURRENT_KEYS] = { 0 };
        int j = 0;
        for (int k = 0; k < MAX_CURRENT_KEYS; k++) {
            if (devExt->currentKeys[k].Flags != 0 ||
                devExt->currentKeys[k].MakeCode != 0) {
                keyCodes[j] = devExt->currentKeys[k];
                j++;
            }
        }
        devExt->numKeysPressed = j;
        memcpy(&devExt->currentKeys, keyCodes, sizeof(keyCodes));
    }
}

static UINT8 MapHIDKeys(KEYBOARD_INPUT_DATA report[MAX_CURRENT_KEYS], int* reportSize) {
    UINT8 flag = 0;
    for (int i = 0; i < *reportSize; i++) {
        if ((report[i].Flags & KEY_TYPES) == KEY_E0) {
            switch (report[i].MakeCode) {
            case VIVALDI_BRIGHTNESSDN:
                if (!(report[i].Flags & KEY_BREAK))
                    flag |= CROSKBHID_BRIGHTNESS_DN;
                break;
            case VIVALDI_BRIGHTNESSUP:
                if (!(report[i].Flags & KEY_BREAK))
                    flag |= CROSKBHID_BRIGHTNESS_UP;
                break;
            case VIVALDI_KBD_BKLIGHT_DOWN:
                if (!(report[i].Flags & KEY_BREAK))
                    flag |= CROSKBHID_KBLT_DN;
                break;
            case VIVALDI_KBD_BKLIGHT_UP:
                if (!(report[i].Flags & KEY_BREAK))
                    flag |= CROSKBHID_KBLT_UP;
                break;
            case VIVALDI_KBD_BKLIGHT_TOGGLE:
                if (!(report[i].Flags & KEY_BREAK))
                    flag |= CROSKBHID_KBLT_TOGGLE;
                break;
            default:
                continue;
            }
            report[i].MakeCode = 0;
            report[i].Flags = 0;
        }
    }

    //GC the new Report
    KEYBOARD_INPUT_DATA newReport[MAX_CURRENT_KEYS];
    int newSize = 0;
    for (int i = 0; i < *reportSize; i++) {
        if (report[i].Flags != 0 || report[i].MakeCode != 0) {
            newReport[newSize] = report[i];
            newSize++;
        }
    }

    memcpy(report, newReport, sizeof(newReport[0]) * newSize);
    *reportSize = newSize;

    return flag;
}

static BOOLEAN addKey(KEYBOARD_INPUT_DATA key, KEYBOARD_INPUT_DATA data[MAX_CURRENT_KEYS]) {
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (data[i].MakeCode == key.MakeCode &&
            data[i].Flags == (key.Flags & KEY_TYPES)) {
            return data[i].Flags == key.Flags; //If both contain the same bit value of BREAK, we're ok. Otherwise we're not
        }
        else if (data[i].MakeCode == 0 && data[i].Flags == 0) {
            data[i] = key;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN validateBool(RemapCfgKeyState keyState, BOOLEAN containerBOOL) {
    if (keyState == RemapCfgKeyStateNoDetect) {
        return TRUE;
    }

    if ((keyState == RemapCfgKeyStateEnforce && containerBOOL) ||
        (keyState == RemapCfgKeyStateEnforceNot && !containerBOOL)) {
        return TRUE;
    }

    return FALSE;
}

//Shortcuts like Windows + L must not repeat: only the last key would, without Windows
static BOOLEAN addsKeys(const RemapCfg* cfg) {
    for (int i = 0; i < ARRAYSIZE(cfg->additionalKeys); i++) {
        if (cfg->additionalKeys[i].MakeCode != 0 && (cfg->additionalKeys[i].Flags & KEY_BREAK) == 0) {
            return TRUE;
        }
    }
    return FALSE;
}

static void RemapLoaded(PKB_ENGINE devExt, KEYBOARD_INPUT_DATA data[MAX_CURRENT_KEYS], KEYBOARD_INPUT_DATA dataBefore[MAX_CURRENT_KEYS], KEYBOARD_INPUT_DATA dataAfter[MAX_CURRENT_KEYS]) {
    const RemapCfg* cfgs;
    UINT32 cfgCount;

    if (devExt->remapCfgs && devExt->remapCfgs->magic == REMAP_CFG_MAGIC) {
        cfgs = devExt->remapCfgs->cfg;
        cfgCount = devExt->remapCfgs->remappings;
    }
    else if (devExt->layout == KbLayoutFn) {
        cfgCount = KbEngineGetFnShortcuts(&cfgs);
    }
    else {
        return;
    }

    for (int i = 0; i < devExt->numKeysPressed; i++) {
        if (isVolumePassthrough(devExt, data[i].MakeCode, data[i].Flags))
            continue;

        for (UINT32 j = 0; j < cfgCount; j++) {
            RemapCfg cfg = cfgs[j];

            if (!validateBool(cfg.LeftCtrl, devExt->LeftCtrlPressed))
                continue;
            if (!validateBool(cfg.LeftAlt, devExt->LeftAltPressed))
                continue;
            if (!validateBool(cfg.LeftShift, devExt->LeftShiftPressed))
                continue;
            if (!validateBool(cfg.Assistant, devExt->AssistantPressed))
                continue;
            if (!validateBool(cfg.Search, devExt->SearchPressed))
                continue;
            if (!validateBool(cfg.RightCtrl, devExt->RightCtrlPressed))
                continue;
            if (!validateBool(cfg.RightAlt, devExt->RightAltPressed))
                continue;
            if (!validateBool(cfg.RightShift, devExt->RightShiftPressed))
                continue;

            if (data[i].MakeCode == cfg.originalKey.MakeCode &&
                (cfg.originalKey.Flags & KEY_TYPES) == (data[i].Flags & KEY_TYPES)) {

                RemappedKeyStruct remappedStruct = { 0 };
                remappedStruct.origKey.MakeCode = data[i].MakeCode;
                remappedStruct.origKey.Flags = data[i].Flags;

                INT32 fnKeyIdx = IdxOfFnKey(devExt, cfg.originalKey.MakeCode, cfg.originalKey.Flags);
                if (cfg.remapVivaldiToFnKeys && fnKeyIdx == -1 &&
                    cfg.remappedKey.MakeCode == 0 && cfg.remappedKey.Flags == 0) {
                    continue; //Not on the top row (like a side button), so there's no F key to turn it into
                }

                if (cfg.remapVivaldiToFnKeys && fnKeyIdx != -1) {
                    remappedStruct.remappedKey.MakeCode = fnKeys_set1[fnKeyIdx];
                    remappedStruct.remappedKey.Flags = 0;
                    if (addRemap(devExt, remappedStruct)) {
                        data[i].Flags &= ~KEY_TYPES;
                        data[i].MakeCode = fnKeys_set1[fnKeyIdx];
                    }
                }
                else {
                    remappedStruct.remappedKey.MakeCode = cfg.remappedKey.MakeCode;
                    remappedStruct.remappedKey.Flags = (cfg.remappedKey.Flags & KEY_TYPES);
                    remappedStruct.noRepeat = (devExt->layout == KbLayoutFn && addsKeys(&cfg));
                    if (addRemap(devExt, remappedStruct)) {
                        data[i].Flags = (cfg.remappedKey.Flags & KEY_TYPES);
                        data[i].MakeCode = cfg.remappedKey.MakeCode;
                    }

                    for (int k = 0; k < sizeof(cfg.additionalKeys) / sizeof(cfg.additionalKeys[0]); k++) {
                        if ((cfg.additionalKeys[k].Flags & (KEY_TYPES | KEY_BREAK)) == 0 && cfg.additionalKeys[k].MakeCode == 0) {
                            break;
                        }

                        KEYBOARD_INPUT_DATA addData = { 0 };
                        addData.MakeCode = cfg.additionalKeys[k].MakeCode;
                        addData.Flags = cfg.additionalKeys[k].Flags & (KEY_TYPES | KEY_BREAK);
                        addKey(addData, dataBefore);

                        KEYBOARD_INPUT_DATA removeData = { 0 };
                        removeData.MakeCode = addData.MakeCode;
                        removeData.Flags = cfg.additionalKeys[k].Flags & KEY_TYPES;
                        if ((addData.Flags & KEY_BREAK) == 0) {
                            removeData.Flags |= KEY_BREAK;
                        }
                        addKey(removeData, dataAfter);
                    }
                }

                break;
            }
        }
    }
}

//Tracks modifiers and upgrades legacy keys. Returns FALSE if the event should be dropped
static BOOLEAN PrepareKey(PKB_ENGINE devExt, PKEYBOARD_INPUT_DATA pData) {
    BOOLEAN pressed = (pData->Flags & KEY_BREAK) == 0;

    if (pData->MakeCode == WILCO_ASSISTANT && (pData->Flags & KEY_TYPES) == KEY_E0) { //Wilco uses different Assistant Key
        pData->MakeCode = K_ASSISTANT;
    }
    if (devExt->layout != KbLayoutFn && devExt->hasAssistantKey && devExt->remapCfgs != NULL && devExt->remapCfgs->FlipSearchAndAssistantOnPixelbook) {
        if (pData->MakeCode == K_ASSISTANT && (pData->Flags & KEY_TYPES) == KEY_E0) {
            pData->MakeCode = K_LWIN;
        }
        else if (pData->MakeCode == K_LWIN && (pData->Flags & KEY_TYPES) == KEY_E0) {
            pData->MakeCode = K_ASSISTANT;
        }
    }

    if (devExt->layout == KbLayoutFn && !ApplyFnLayout(devExt, pData)) {
        return FALSE;
    }

    if ((pData->Flags & KEY_TYPES) == 0) {
        switch (pData->MakeCode)
        {
        case K_LCTRL:
            devExt->LeftCtrlPressed = pressed;
            break;
        case K_LALT:
            devExt->LeftAltPressed = pressed;
            break;
        case K_LSHFT:
            devExt->LeftShiftPressed = pressed;
            break;
        case K_RSHFT:
            devExt->RightShiftPressed = pressed;
            break;
        default:
            if (!devExt->isNonChromeEC && devExt->layout != KbLayoutFn) {
                for (int i = 0; i < KB_LEGACY_TOP_ROW; i++) {
                    if (pData->MakeCode == fnKeys_set1[i]) {
                        pData->MakeCode = devExt->legacyVivaldi[i];
                        pData->Flags |= KEY_E0; //All legacy vivaldi upgrades use E0 modifier
                        break;
                    }
                }
            }
            break;
        }
    }
    else if ((pData->Flags & KEY_TYPES) == KEY_E0) {
        switch (pData->MakeCode)
        {
        case K_ASSISTANT:
            devExt->AssistantPressed = pressed;
            break;
        case K_LWIN: //Search Key
            devExt->SearchPressed = pressed;
            break;
        case K_RCTRL:
            devExt->RightCtrlPressed = pressed;
            break;
        case K_RALT:
            devExt->RightAltPressed = pressed;
            break;
        }
    }

    return TRUE;
}

static int countKeys(const KEYBOARD_INPUT_DATA data[MAX_CURRENT_KEYS]) {
    int count = 0;
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (data[i].Flags != 0 || data[i].MakeCode != 0) {
            count++;
        }
    }
    return count;
}

//Always override Vivaldi Play/Pause to Windows native equivalent
static void useWindowsPlayPause(PKEYBOARD_INPUT_DATA key) {
    if (key->MakeCode == VIVALDI_PLAYPAUSE && (key->Flags & KEY_TYPES) == KEY_E0) {
        key->MakeCode = WINDOWS_PLAYPAUSE;
    }
}

void KbEngineReleaseAll(PKB_ENGINE devExt, PKB_OUTPUT output) {
    int count = 0;

    memset(output, 0, sizeof(*output));

    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        KeyStruct key = devExt->currentKeys[i];
        if ((key.MakeCode != 0 || key.Flags != 0) && !(key.InternalFlags & INTFLAG_REMOVED)) {
            output->report[count].MakeCode = key.MakeCode;
            output->report[count].Flags = key.Flags | KEY_BREAK;
            useWindowsPlayPause(&output->report[count]);
            count++;
        }
    }
    MapHIDKeys(output->report, &count);
    output->reportCount = count;
    output->handled = (count > 0);

    devExt->FnPressed = FALSE;
    devExt->LeftCtrlPressed = FALSE;
    devExt->LeftAltPressed = FALSE;
    devExt->LeftShiftPressed = FALSE;
    devExt->AssistantPressed = FALSE;
    devExt->SearchPressed = FALSE;
    devExt->RightCtrlPressed = FALSE;
    devExt->RightAltPressed = FALSE;
    devExt->RightShiftPressed = FALSE;

    memset(devExt->currentKeys, 0, sizeof(devExt->currentKeys));
    memset(&devExt->lastKeyPressed, 0, sizeof(devExt->lastKeyPressed));
    devExt->numKeysPressed = 0;
    memset(devExt->remappedKeys, 0, sizeof(devExt->remappedKeys));
    devExt->numRemaps = 0;
    memset(devExt->layoutKeys, 0, sizeof(devExt->layoutKeys));
}

//Whether a press is for the key that would repeat. It's already held, so this is the keyboard repeating it
static BOOLEAN isLastKey(PKB_ENGINE devExt, const KEYBOARD_INPUT_DATA* key) {
    USHORT flags = key->Flags & KEY_TYPES;
    KeyStruct last = devExt->lastKeyPressed;

    if ((key->Flags & KEY_BREAK) || (last.MakeCode == 0 && last.Flags == 0)) {
        return FALSE;
    }
    if (last.MakeCode == key->MakeCode && last.Flags == flags) {
        return TRUE;
    }

    //lastKeyPressed can also be what the key was remapped to
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (devExt->remappedKeys[i].origKey.MakeCode == key->MakeCode && devExt->remappedKeys[i].origKey.Flags == flags) {
            return devExt->remappedKeys[i].remappedKey.MakeCode == last.MakeCode && devExt->remappedKeys[i].remappedKey.Flags == last.Flags;
        }
    }
    return FALSE;
}

void KbEngineProcess(PKB_ENGINE devExt, PKEYBOARD_INPUT_DATA input, PKB_OUTPUT output) {
    PKEYBOARD_INPUT_DATA newReport = output->report;
    BOOLEAN repeat;

    memset(output, 0, sizeof(*output));

    if (!PrepareKey(devExt, input)) {
        return; //Only Fn. Carrying on would repeat the last key
    }

    output->handled = TRUE;

    //Now make the data HID-like for easier handling
    updateKey(devExt, makeKey(input->MakeCode, input->Flags));
    repeat = isLastKey(devExt, input);

    //Add new keys
    for (int i = 0, j = 0; i < devExt->numKeysPressed; i++) { //Prepare new report for remapper to sort through
        if (devExt->currentKeys[i].InternalFlags & INTFLAG_NEW) {
            newReport[j].MakeCode = devExt->currentKeys[i].MakeCode;
            newReport[j].Flags = devExt->currentKeys[i].Flags;
            devExt->currentKeys[i].InternalFlags &= ~INTFLAG_NEW;
            j++;
        }
    }

    //Do whichever remap was chosen
    RemapLoaded(devExt, newReport, output->before, output->after);

    //Remove any empty keys
    int newReportKeysPresent = 0;
    for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
        if (newReport[i].Flags != 0 ||
            newReport[i].MakeCode != 0) {
            newReport[newReportKeysPresent] = newReport[i];
            newReportKeysPresent++;
        }
    }

    for (int i = newReportKeysPresent; i < MAX_CURRENT_KEYS; i++) {
        memset(&newReport[i], 0, sizeof(newReport[i]));
    }

    //Now add all the removed keys
    int reportSize = newReportKeysPresent;
    for (int i = 0; i < devExt->numKeysPressed && reportSize < MAX_CURRENT_KEYS; i++) {
        if (devExt->currentKeys[i].InternalFlags & INTFLAG_REMOVED) {
            newReport[reportSize].MakeCode = devExt->currentKeys[i].MakeCode;
            newReport[reportSize].Flags = devExt->currentKeys[i].Flags | KEY_BREAK;
            reportSize++;
        }
    }

    //If empty report keys, repeat the last key. Not for ignored events of other keys
    if (reportSize == 0 && repeat) {
        newReport[reportSize].MakeCode = devExt->lastKeyPressed.MakeCode;
        newReport[reportSize].Flags = devExt->lastKeyPressed.Flags;

        for (int i = 0; i < MAX_CURRENT_KEYS; i++) {
            if (devExt->remappedKeys[i].origKey.MakeCode == devExt->lastKeyPressed.MakeCode &&
                devExt->remappedKeys[i].origKey.Flags == (devExt->lastKeyPressed.Flags & KEY_TYPES)) {
                newReport[reportSize].MakeCode = devExt->remappedKeys[i].remappedKey.MakeCode;
                newReport[reportSize].Flags = devExt->remappedKeys[i].remappedKey.Flags | (newReport[reportSize].Flags & ~KEY_TYPES);
                repeat = !devExt->remappedKeys[i].noRepeat;
                break;
            }
        }

        if (repeat) {
            reportSize++;
        }
    }

    //Now prepare the report
    for (int i = 0; i < reportSize; i++) {
        newReport[i].UnitId = input->UnitId;
        useWindowsPlayPause(&newReport[i]);
    }

    output->hidKeys = MapHIDKeys(newReport, &reportSize);
    output->reportCount = reportSize;
    output->beforeCount = countKeys(output->before);
    output->afterCount = countKeys(output->after);
}
