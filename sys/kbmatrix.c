/*++

Module Name:

    kbmatrix.c

Abstract:

    Turns key matrix snapshots (ARM Chromebooks) into key events for kbengine.
    See kbmatrix.h.

--*/

#include "kbmatrix.h"
#include <string.h>

#define MATRIX_KEY_ROW(v) (((v) >> 24) & 0xFF)
#define MATRIX_KEY_COL(v) (((v) >> 16) & 0xFF)
#define MATRIX_KEY_CODE(v) ((UINT16)((v) & 0xFFFF))

typedef struct KEYCODE_MAP {
    UINT16 keycode;
    KeySetting key;
} KEYCODE_MAP;

//Top row actions, by Linux keycode
static const KEYCODE_MAP actionKeycodes[] = {
    { 99,  { VIVALDI_SNAPSHOT, KEY_E0 } },              //KEY_SYSRQ
    { 113, { VIVALDI_MUTE, KEY_E0 } },
    { 114, { VIVALDI_VOLDN, KEY_E0 } },
    { 115, { VIVALDI_VOLUP, KEY_E0 } },
    { 120, { VIVALDI_OVERVIEW, KEY_E0 } },              //KEY_SCALE
    { 158, { VIVALDI_BACK, KEY_E0 } },
    { 159, { VIVALDI_FWD, KEY_E0 } },
    { 163, { VIVALDI_NEXT_TRACK, KEY_E0 } },
    { 164, { VIVALDI_PLAYPAUSE, KEY_E0 } },
    { 165, { VIVALDI_PREV_TRACK, KEY_E0 } },
    { 172, { VIVALDI_HOME, KEY_E0 } },
    { 173, { VIVALDI_REFRESH, KEY_E0 } },
    { 224, { VIVALDI_BRIGHTNESSDN, KEY_E0 } },
    { 225, { VIVALDI_BRIGHTNESSUP, KEY_E0 } },
    { 228, { VIVALDI_KBD_BKLIGHT_TOGGLE, KEY_E0 } },
    { 229, { VIVALDI_KBD_BKLIGHT_DOWN, KEY_E0 } },
    { 230, { VIVALDI_KBD_BKLIGHT_UP, KEY_E0 } },
    { 248, { VIVALDI_MICMUTE, KEY_E0 } },
    { 372, { VIVALDI_FULLSCREEN, KEY_E0 } },            //KEY_FULL_SCREEN / KEY_ZOOM
    { 579, { VIVALDI_MENU, KEY_E0 } },                  //KEY_CONTROLPANEL
    { 586, { VIVALDI_DICTATE, KEY_E0 } },
    { 590, { VIVALDI_ACCESSIBILITY, KEY_E0 } },
    { 591, { VIVALDI_DONOTDISTURB, KEY_E0 } },
    { 633, { VIVALDI_PRIVACY_TOGGLE, KEY_E0 } },
};

//Keycodes 1 - 83 are the same as set-1 make codes
static const KEYCODE_MAP otherKeycodes[] = {
    { 86,  { 0x56, 0 } },                               //KEY_102ND
    { 87,  { 0x57, 0 } },                               //KEY_F11
    { 88,  { 0x58, 0 } },                               //KEY_F12
    { 89,  { 0x73, 0 } },                               //KEY_RO
    { 92,  { 0x79, 0 } },                               //KEY_HENKAN
    { 93,  { 0x70, 0 } },                               //KEY_KATAKANAHIRAGANA
    { 94,  { 0x7B, 0 } },                               //KEY_MUHENKAN
    { 96,  { 0x1C, KEY_E0 } },                          //KEY_KPENTER
    { 97,  { K_RCTRL, KEY_E0 } },
    { 98,  { 0x35, KEY_E0 } },                          //KEY_KPSLASH
    { 100, { K_RALT, KEY_E0 } },
    { 102, { K_HOME, KEY_E0 } },
    { 103, { K_UP, KEY_E0 } },
    { 104, { K_PGUP, KEY_E0 } },
    { 105, { K_LEFT, KEY_E0 } },
    { 106, { K_RIGHT, KEY_E0 } },
    { 107, { K_END, KEY_E0 } },
    { 108, { K_DOWN, KEY_E0 } },
    { 109, { K_PGDN, KEY_E0 } },
    { 110, { 0x52, KEY_E0 } },                          //KEY_INSERT
    { 111, { K_DELETE, KEY_E0 } },
    { 124, { 0x7D, 0 } },                               //KEY_YEN
    { 125, { K_LWIN, KEY_E0 } },                        //Search, or the G key
    { 126, { 0x5C, KEY_E0 } },                          //KEY_RIGHTMETA
    { 127, { 0x5D, KEY_E0 } },                          //KEY_COMPOSE
    { 142, { K_LOCK, 0 } },                             //KEY_SLEEP
    { 152, { K_SCREENLOCK_E0, KEY_E0 } },
    { 183, { K_EC_F13, 0 } },
    { 184, { K_EC_F13 + 1, 0 } },
    { 185, { K_EC_F15, 0 } },
    { 464, { K_FN, 0 } },
    { 583, { K_CAPSPOS, 0 } },                          //KEY_ASSISTANT
    { 597, { K_CAPSPOS_E0, KEY_E0 } },                  //KEY_CONTEXTUAL_INSERT
};

static BOOLEAN FindKeycode(const KEYCODE_MAP* map, UINT32 count, UINT16 keycode, KeySetting* key) {
    for (UINT32 i = 0; i < count; i++) {
        if (map[i].keycode == keycode) {
            *key = map[i].key;
            return TRUE;
        }
    }
    return FALSE;
}

//Position of KEY_F1 - KEY_F15 on the top row, or -1
static INT32 IdxOfFKeycode(UINT16 keycode) {
    if (keycode >= 59 && keycode <= 68) {
        return keycode - 59;
    }
    if (keycode == 87 || keycode == 88) {
        return 10 + (keycode - 87);
    }
    if (keycode >= 183 && keycode <= 185) {
        return 12 + (keycode - 183);
    }
    return -1;
}

BOOLEAN KbMatrixLoadKeymap(PKB_MATRIX matrix, PKB_ENGINE engine,
    const UINT32* keymap, UINT32 keymapCount, const UINT32* physmap, UINT32 physmapCount) {
    KeySetting row[KB_MAX_TOP_ROW];
    BOOLEAN hasFn = FALSE;
    BOOLEAN hasActions = FALSE;

    memset(matrix, 0, sizeof(*matrix));
    memset(row, 0, sizeof(row));

    if (keymapCount == 0) {
        return FALSE;
    }

    //Some keymaps list top row cells twice, as the F key and as the action. The action wins,
    //as kbengine can get the F key back from its position.
    for (UINT32 i = 0; i < keymapCount; i++) {
        UINT32 r = MATRIX_KEY_ROW(keymap[i]);
        UINT32 c = MATRIX_KEY_COL(keymap[i]);
        UINT16 keycode = MATRIX_KEY_CODE(keymap[i]);
        KeySetting key = { 0 };

        if (r >= KB_MATRIX_ROWS * 2 || c >= KB_MATRIX_COLS) {
            return FALSE;
        }
        if (r >= KB_MATRIX_ROWS) {
            continue; //Fn layer, see below
        }

        if (FindKeycode(actionKeycodes, ARRAYSIZE(actionKeycodes), keycode, &key)) {
            hasActions = TRUE;
            matrix->keymap[r][c] = key;
            continue;
        }

        if (keycode >= 1 && keycode <= 83) {
            key.MakeCode = keycode;
        }
        else if (!FindKeycode(otherKeycodes, ARRAYSIZE(otherKeycodes), keycode, &key)) {
            continue;
        }

        if (key.MakeCode == K_FN && key.Flags == 0) {
            hasFn = TRUE;
        }
        if (matrix->keymap[r][c].MakeCode == 0) {
            matrix->keymap[r][c] = key;
        }
    }

    //Fn layer. The action goes in the cell itself, the same as when it's listed twice
    for (UINT32 i = 0; hasFn && i < keymapCount; i++) {
        UINT32 r = MATRIX_KEY_ROW(keymap[i]);
        UINT32 c = MATRIX_KEY_COL(keymap[i]);
        KeySetting key = { 0 };

        if (r < KB_MATRIX_ROWS || !FindKeycode(actionKeycodes, ARRAYSIZE(actionKeycodes), MATRIX_KEY_CODE(keymap[i]), &key)) {
            continue;
        }
        r -= KB_MATRIX_ROWS;
        for (UINT32 j = 0; j < physmapCount && j < KB_MAX_TOP_ROW; j++) {
            if (MATRIX_KEY_ROW(physmap[j]) == r && MATRIX_KEY_COL(physmap[j]) == c) {
                matrix->keymap[r][c] = key;
                break;
            }
        }
    }

    engine->layout = hasFn ? KbLayoutFn : (hasActions ? KbLayoutVivaldi : KbLayoutLegacy);
    engine->topRowSendsFnKeys = hasFn;

    if (engine->layout != KbLayoutFn) { //Otherwise kbengine does this
        for (UINT32 r = 0; r < KB_MATRIX_ROWS; r++) {
            for (UINT32 c = 0; c < KB_MATRIX_COLS; c++) {
                KeySetting* key = &matrix->keymap[r][c];
                if ((key->MakeCode == K_CAPSPOS && key->Flags == 0) || (key->MakeCode == K_CAPSPOS_E0 && key->Flags == KEY_E0)) {
                    key->MakeCode = K_CAPSLOCK;
                    key->Flags = 0;
                }
            }
        }
    }

    if (engine->layout == KbLayoutLegacy) {
        KbEngineResetFunctionRow(engine);
        return TRUE;
    }

    if (physmapCount > KB_MAX_TOP_ROW) {
        physmapCount = KB_MAX_TOP_ROW;
    }
    for (UINT32 i = 0; i < physmapCount; i++) {
        UINT32 r = MATRIX_KEY_ROW(physmap[i]);
        UINT32 c = MATRIX_KEY_COL(physmap[i]);

        //Without KEY_E0 it's an F key with no known action
        if (r < KB_MATRIX_ROWS && c < KB_MATRIX_COLS && matrix->keymap[r][c].Flags == KEY_E0) {
            row[i] = matrix->keymap[r][c];
        }
    }
    if (physmapCount == 0 && engine->layout == KbLayoutFn) {
        KbEngineClearFunctionRow(engine); //The default top row would only be a guess

        //Cells listed as both an F key and an action, on either layer, still tell where that action is
        for (UINT32 i = 0; i < keymapCount; i++) {
            INT32 idx = IdxOfFKeycode(MATRIX_KEY_CODE(keymap[i]));
            KeySetting key = matrix->keymap[MATRIX_KEY_ROW(keymap[i]) % KB_MATRIX_ROWS][MATRIX_KEY_COL(keymap[i])];
            if (idx != -1 && key.Flags == KEY_E0) {
                row[idx] = key;
                if (physmapCount <= (UINT32)idx) {
                    physmapCount = idx + 1;
                }
            }
        }
    }
    KbEngineSetFunctionRow(engine, row, physmapCount);
    return TRUE;
}

void KbMatrixRemoveGhosts(PKB_MATRIX matrix, UINT8* snapshot, UINT32 columns) {
    UINT8 keys[KB_MATRIX_COLS] = { 0 };
    UINT8 unsure[KB_MATRIX_COLS] = { 0 };

    if (columns > KB_MATRIX_COLS) {
        columns = KB_MATRIX_COLS;
    }

    //A corner without a key can only be a ghost, and is ignored anyway
    for (UINT32 c = 0; c < columns; c++) {
        for (UINT32 r = 0; r < KB_MATRIX_ROWS; r++) {
            if (matrix->keymap[r][c].MakeCode != 0) {
                keys[c] |= snapshot[c] & (1u << r);
            }
        }
    }

    for (UINT32 i = 0; i < columns; i++) {
        for (UINT32 j = i + 1; j < columns; j++) {
            UINT8 common = keys[i] & keys[j];
            if (common & (common - 1)) { //At least 2 rows
                unsure[i] |= common;
                unsure[j] |= common;
            }
        }
    }

    for (UINT32 c = 0; c < columns; c++) {
        snapshot[c] &= ~unsure[c] | matrix->pressed[c];
    }
}

void KbMatrixKeepHeld(PKB_MATRIX matrix, UINT8* snapshot, UINT32 columns) {
    for (UINT32 c = 0; c < columns; c++) {
        snapshot[c] &= c < KB_MATRIX_COLS ? matrix->pressed[c] : 0;
    }
}

static BOOLEAN IsModifier(KeySetting key) {
    if (key.Flags == 0) {
        return key.MakeCode == K_FN || key.MakeCode == K_LCTRL || key.MakeCode == K_LALT ||
            key.MakeCode == K_LSHFT || key.MakeCode == K_RSHFT;
    }
    return key.Flags == KEY_E0 &&
        (key.MakeCode == K_LWIN || key.MakeCode == K_RCTRL || key.MakeCode == K_RALT);
}

//The same key can be at two positions
static BOOLEAN IsHeldElsewhere(PKB_MATRIX matrix, KeySetting key, UINT32 row, UINT32 col) {
    for (UINT32 c = 0; c < KB_MATRIX_COLS; c++) {
        for (UINT32 r = 0; r < KB_MATRIX_ROWS; r++) {
            if ((matrix->pressed[c] & (1u << r)) && !(r == row && c == col) &&
                matrix->keymap[r][c].MakeCode == key.MakeCode && matrix->keymap[r][c].Flags == key.Flags) {
                return TRUE;
            }
        }
    }
    return FALSE;
}

ULONG KbMatrixUpdate(PKB_MATRIX matrix, const UINT8* snapshot, UINT32 columns,
    PKEYBOARD_INPUT_DATA events, ULONG maxEvents) {
    ULONG count = 0;

    for (int pass = 0; pass < 3; pass++) { //Releases, modifiers, other keys
        for (UINT32 c = 0; c < KB_MATRIX_COLS; c++) {
            UINT8 now = c < columns ? snapshot[c] : 0;
            UINT8 changed = (UINT8)(pass == 0 ? (matrix->pressed[c] & ~now) : (now & ~matrix->pressed[c]));

            for (UINT32 r = 0; r < KB_MATRIX_ROWS; r++) {
                KeySetting key = matrix->keymap[r][c];

                if (!(changed & (1u << r)) || (pass == 1 && !IsModifier(key))) {
                    continue;
                }

                if (key.MakeCode != 0 && !IsHeldElsewhere(matrix, key, r, c)) {
                    if (count == maxEvents) {
                        return count;
                    }
                    memset(&events[count], 0, sizeof(events[count]));
                    events[count].MakeCode = key.MakeCode;
                    events[count].Flags = key.Flags | (pass == 0 ? KEY_BREAK : 0);
                    count++;
                }

                matrix->pressed[c] ^= (UINT8)(1u << r);
            }
        }
    }

    return count;
}
