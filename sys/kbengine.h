/*++

Module Name:

    kbengine.h

Abstract:

    Keyboard layout and remapping engine for Chromebook keyboards.

    Plain C with no driver dependencies: the same files are compiled into
    croskeyboard4, croskeyboard3-arm and VivaldiKeyboardTester. croskeyboard4\sys
    holds the master copy. Copy kbengine.*, kbmatrix.* and kbhid.* to the other two
    after changing them.

    The engine decides what each key becomes. The caller feeds it key events and
    delivers the result (PS/2 packets, HID reports, ...).

--*/

#ifndef KBENGINE_H
#define KBENGINE_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif
#include <ntddkbd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KEY_TYPES (KEY_E0 | KEY_E1 | KEY_RIM_VKEY | KEY_FROM_KEYBOARD_OVERRIDER)

//
// Set-1 make codes
//

#define K_LCTRL     0x1D
#define K_LALT      0x38
#define K_LSHFT     0x2A
#define K_ASSISTANT 0x58 //Uses KEY_E0
#define WILCO_ASSISTANT 0x54
#define K_LWIN      0x5B //Uses KEY_E0

#define K_RCTRL     0x1D
#define K_RALT      0x38
#define K_RSHFT     0x36

#define K_TAB       0x0F
#define K_CAPSLOCK  0x3A
#define K_BACKSP    0xE
#define K_DELETE    0x53
#define K_LOCK      0x5D
#define K_POWER     0x5E //Uses KEY_E0
#define K_NUMLCK    0x45

#define K_UP        0x48
#define K_DOWN      0x50
#define K_LEFT      0x4B
#define K_RIGHT     0x4D

#define K_PGUP      0x49
#define K_HOME      0x47
#define K_END       0x4F
#define K_PGDN      0x51

//Keyboards with an Fn key. No KEY_E0: E0 5E is Power
#define K_FN            0x5E
#define K_CAPSPOS       0x5C //Key in the Caps Lock position (Quick Insert)
#define K_CAPSPOS_E0    0x2C //Same key on newer ECs, uses KEY_E0
#define K_SCREENLOCK_E0 0x2B //Uses KEY_E0
#define K_EC_F13        0x59 //The EC sends F13 - F15 as 59 - 5B, Windows wants 64 - 66
#define K_EC_F15        0x5B

//ALL VIVALDI USES KEY_E0

//values from https://github.com/coreboot/chrome-ec/blob/1b359bdd91da15ea25aaffd0d940ff63b9d72bc5/include/keyboard_8042_sharedlib.h#L116
#define VIVALDI_BACK                0x6A
#define VIVALDI_FWD                 0x69
#define VIVALDI_REFRESH             0x67
#define VIVALDI_FULLSCREEN          0x11
#define VIVALDI_OVERVIEW            0x12
#define VIVALDI_SNAPSHOT            0x13
#define VIVALDI_BRIGHTNESSDN        0x14
#define VIVALDI_BRIGHTNESSUP        0x15
#define VIVALDI_PRIVACY_TOGGLE      0x16
#define VIVALDI_KBD_BKLIGHT_DOWN    0x17
#define VIVALDI_KBD_BKLIGHT_UP      0x18
#define VIVALDI_KBD_BKLIGHT_TOGGLE  0x1e
#define VIVALDI_PLAYPAUSE           0x1A
#define VIVALDI_MUTE                0x20
#define VIVALDI_VOLDN               0x2e
#define VIVALDI_VOLUP               0x30
#define VIVALDI_NEXT_TRACK          0x19
#define VIVALDI_PREV_TRACK          0x10
#define VIVALDI_MICMUTE             0x1b
#define VIVALDI_DICTATE             0x27
#define VIVALDI_DONOTDISTURB        0x28
#define VIVALDI_ACCESSIBILITY       0x29
#define VIVALDI_HOME                0x2A
#define VIVALDI_MENU                0x5D

#define WINDOWS_PLAYPAUSE           0x22
#define WINDOWS_BROWSER_HOME        0x32

//Wilco uses slightly different keys. Just here for reference as it has a dedicated Fn key
#define WILCO_FULLSCREEN 0x55
#define WILCO_OVERVIEW 0x56
#define WILCO_BRIGHTNESSDN 0x15
#define WILCO_BRIGHTNESSUP 0x11
#define WILCO_PROJECT 0xb

//
// Keys Windows only accepts from a HID device
//

#define CROSKBHID_BRIGHTNESS_UP 0x01
#define CROSKBHID_BRIGHTNESS_DN 0x02
#define CROSKBHID_KBLT_UP       0x04
#define CROSKBHID_KBLT_DN       0x08
#define CROSKBHID_KBLT_TOGGLE   0x10

//
// croskbsettings.bin, and croskbsettings-fn.bin for keyboards with an Fn key.
// Both have the same format. See KbSettingsPath
//

#define REMAP_CFG_MAGIC 'CrKB'

#include <pshpack1.h>

typedef struct RemapCfgKey {
    USHORT MakeCode;
    USHORT Flags;
} RemapCfgKey, * PRemapCfgKey;

typedef enum RemapCfgOverride {
    RemapCfgOverrideAutoDetect,
    RemapCfgOverrideEnable,
    RemapCfgOverrideDisable
} RemapCfgOverride, *PRemapCfgOverride;

typedef enum RemapCfgKeyState {
    RemapCfgKeyStateNoDetect,
    RemapCfgKeyStateEnforce,
    RemapCfgKeyStateEnforceNot
} RemapCfgKeyState, *PRemapCfgKeyState;

typedef struct RemapCfg {
    RemapCfgKeyState LeftCtrl;
    RemapCfgKeyState LeftAlt;
    RemapCfgKeyState Search;
    RemapCfgKeyState Assistant;
    RemapCfgKeyState LeftShift;
    RemapCfgKeyState RightCtrl;
    RemapCfgKeyState RightAlt;
    RemapCfgKeyState RightShift;
    RemapCfgKey originalKey;
    BOOLEAN remapVivaldiToFnKeys;
    RemapCfgKey remappedKey;
    RemapCfgKey additionalKeys[8];
} RemapCfg, * PRemapCfg;

typedef struct RemapCfgs {
    UINT32 magic;
    UINT32 remappings;
    BOOLEAN FlipSearchAndAssistantOnPixelbook;
    RemapCfgOverride HasAssistantKey;
    RemapCfgOverride IsNonChromeEC;
    RemapCfg cfg[1];
} RemapCfgs, * PRemapCfgs;

#include <poppack.h>

//
// Layouts
//

typedef enum KB_LAYOUT {
    KbLayoutAuto,       //Not known. Treated like the two older layouts
    KbLayoutLegacy,     //Before Vivaldi: the EC sends F1 - F10
    KbLayoutVivaldi,    //The EC sends action codes. Left Ctrl + top row for actions
    KbLayoutFn          //Fn key: the top row is F1 - F15 unless Fn is held, see topRowActionsFirst
} KB_LAYOUT;

#define KB_LEGACY_TOP_ROW 10
#define KB_MAX_TOP_ROW 16

typedef struct KeySetting {
    USHORT MakeCode;
    USHORT Flags;
} KeySetting, *PKeySetting;

#define INTFLAG_NEW 0x1
#define INTFLAG_REMOVED 0x2

typedef struct KeyStruct {
    USHORT MakeCode;
    USHORT Flags;
    USHORT InternalFlags;
} KeyStruct, * PKeyStruct;

typedef struct RemappedKeyStruct {
    struct KeyStruct origKey;
    struct KeyStruct remappedKey;
    USHORT noRepeat; //USHORT so there is no padding, as these are compared with memcmp
} RemappedKeyStruct, * PRemappedKeyStruct;

#define MAX_CURRENT_KEYS 20

typedef struct KB_ENGINE {
    //
    // Configuration
    //
    KB_LAYOUT layout;
    BOOLEAN tabletMode;
    BOOLEAN hasAssistantKey;
    BOOLEAN isNonChromeEC;
    BOOLEAN volumeKeysAlwaysVolume; //Never turn the volume keys into F keys
    BOOLEAN topRowSendsFnKeys;      //KbLayoutFn only: F codes mean the key itself, not Fn + key
    BOOLEAN topRowActionsFirst;     //KbLayoutFn only: the top row is actions unless Fn is held. Only set by the user

    UINT8 legacyVivaldi[KB_LEGACY_TOP_ROW];

    UINT8 functionRowCount;
    KeySetting functionRowKeys[KB_MAX_TOP_ROW];

    //Owned by the caller. Must come from the file for this layout. If it's NULL,
    //KbLayoutFn uses built-in shortcuts and the other layouts don't remap anything
    PRemapCfgs remapCfgs;

    //
    // State
    //
    BOOLEAN FnPressed;

    BOOLEAN LeftCtrlPressed;
    BOOLEAN LeftAltPressed;
    BOOLEAN LeftShiftPressed;
    BOOLEAN AssistantPressed;
    BOOLEAN SearchPressed;

    BOOLEAN RightCtrlPressed;
    BOOLEAN RightAltPressed;
    BOOLEAN RightShiftPressed;

    KeyStruct currentKeys[MAX_CURRENT_KEYS];
    KeyStruct lastKeyPressed;
    int numKeysPressed;

    RemappedKeyStruct remappedKeys[MAX_CURRENT_KEYS];
    int numRemaps;

    RemappedKeyStruct layoutKeys[MAX_CURRENT_KEYS]; //What each held key became with KbLayoutFn
} KB_ENGINE, *PKB_ENGINE;

typedef struct KB_OUTPUT {
    BOOLEAN handled;    //FALSE if there is nothing to deliver
    UINT8 hidKeys;      //CROSKBHID_*

    //Deliver in this order
    int beforeCount;
    int reportCount;
    int afterCount;
    KEYBOARD_INPUT_DATA before[MAX_CURRENT_KEYS];
    KEYBOARD_INPUT_DATA report[MAX_CURRENT_KEYS];
    KEYBOARD_INPUT_DATA after[MAX_CURRENT_KEYS];
} KB_OUTPUT, *PKB_OUTPUT;

//The settings file for a layout. A file for one kind of keyboard is wrong on the other
PCWSTR KbSettingsPath(KB_LAYOUT layout);

//The shortcuts KbLayoutFn uses without a settings file. Returns how many there are
UINT32 KbEngineGetFnShortcuts(const RemapCfg** shortcuts);

//Clears everything and selects the default top row
void KbEngineInit(PKB_ENGINE engine);

//Selects the Pixelbook top row as the legacy top row. Doesn't change the function row
void KbEngineUsePixelbookRow(PKB_ENGINE engine);

//Fills the function row from the legacy top row
void KbEngineResetFunctionRow(PKB_ENGINE engine);

//Ignored if count is 0. Entries with MakeCode 0 are positions with an unknown action
void KbEngineSetFunctionRow(PKB_ENGINE engine, const KeySetting* keys, UINT32 count);

//For keyboards whose top row isn't known. F codes then stay F keys with KbLayoutFn
void KbEngineClearFunctionRow(PKB_ENGINE engine);

//Forgets every key, including Fn. The output releases the ones Windows thinks are held.
//For when the real releases might not arrive, like when the keyboard loses power
void KbEngineReleaseAll(PKB_ENGINE engine, PKB_OUTPUT output);

//Processes one key event, which is used as scratch space. Deliver the output before the
//next one: a release is only in the output of its own event
void KbEngineProcess(PKB_ENGINE engine, PKEYBOARD_INPUT_DATA input, PKB_OUTPUT output);

//
// ACPI _DSD of x86 PS/2 keyboards (coreboot acpigen_ps2_keybd.c).
// Scancodes are condensed: 0x80 is set if the key uses KEY_E0
//
KB_LAYOUT KbLayoutFromPs2Keymap(const UINT32* keymap, UINT32 keymapCount, UINT32 physmapCount);
UINT32 KbFunctionRowFromPs2Physmap(const UINT32* physmap, UINT32 count, KeySetting row[KB_MAX_TOP_ROW]);

#ifdef __cplusplus
}
#endif

#endif  // KBENGINE_H
