/*++

Module Name:

    kbhid.h

Abstract:

    Turns what kbengine wants to press into HID reports, for keyboards that are
    HID devices (ARM Chromebooks). Plain C with no driver dependencies. Not used
    by croskeyboard4 itself.

--*/

#ifndef KBHID_H
#define KBHID_H

#include "kbengine.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KB_HID_KEYS 6

//
// Consumer keys, one bit each. The low byte has the CROSKBHID_* keys in the same
// place as croskbhidremapper's media report, so that crosecservice can read it.
// It ignores the other bits.
//
#define KB_HID_NEXT_TRACK   0x0020
#define KB_HID_PREV_TRACK   0x0040
#define KB_HID_BACK         0x0100
#define KB_HID_FORWARD      0x0200
#define KB_HID_REFRESH      0x0400
#define KB_HID_BROWSER_HOME 0x0800
#define KB_HID_MUTE         0x1000
#define KB_HID_VOLUME_UP    0x2000
#define KB_HID_VOLUME_DOWN  0x4000
#define KB_HID_PLAYPAUSE    0x8000

typedef struct KB_HID_REPORT {
    BOOLEAN isConsumer;
    //Keyboard page. All keys are ErrorRollOver if more are held than fit
    UINT8 modifiers;
    UINT8 keys[KB_HID_KEYS];
    //KB_HID_* and CROSKBHID_*
    UINT16 consumerKeys;
} KB_HID_REPORT, *PKB_HID_REPORT;

typedef void (*PKB_HID_SEND)(void* context, const KB_HID_REPORT* report);

typedef struct KB_HID {
    PKB_HID_SEND send;
    void* context;

    //Pressed as far as Windows should know
    UINT8 modifiers;
    UINT8 keys[MAX_CURRENT_KEYS];
    UINT16 consumerKeys;

    //CROSKBHID_* keys, which kbengine only reports when pressed
    UINT8 hidKeys;
    KeySetting hidKeysOwner; //The key on the keyboard

    //Modifiers a shortcut released (like Ctrl for Ctrl + Backspace -> Delete).
    //Windows repeats the last key pressed, so they stay released until the
    //shortcut is, or another key is pressed.
    int restoreCount;
    KeySetting restore[MAX_CURRENT_KEYS];
    KeySetting restoreOwner; //The key the shortcut pressed

    KB_HID_REPORT lastKeyboard;
    KB_HID_REPORT lastConsumer;
} KB_HID, *PKB_HID;

void KbHidInit(PKB_HID hid, PKB_HID_SEND send, void* context);

//Runs one key event through the engine and sends the reports that changed.
//output is scratch space, as it's large for a kernel stack.
void KbHidProcess(PKB_HID hid, PKB_ENGINE engine, const KEYBOARD_INPUT_DATA* event, PKB_OUTPUT output);

//Sends both reports even if nothing changed
void KbHidResend(PKB_HID hid);

#ifdef __cplusplus
}
#endif

#endif  // KBHID_H
