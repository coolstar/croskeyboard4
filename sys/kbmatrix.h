/*++

Module Name:

    kbmatrix.h

Abstract:

    Turns key matrix snapshots (ARM Chromebooks) into key events for kbengine.
    Plain C with no driver dependencies. Not used by croskeyboard4 itself.

--*/

#ifndef KBMATRIX_H
#define KBMATRIX_H

#include "kbengine.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KB_MATRIX_ROWS 8
#define KB_MATRIX_COLS 18

typedef struct KB_MATRIX {
    KeySetting keymap[KB_MATRIX_ROWS][KB_MATRIX_COLS];
    UINT8 pressed[KB_MATRIX_COLS]; //Cells reported as pressed so far, one bit per row
} KB_MATRIX, *PKB_MATRIX;

//Reads the ACPI "keymap" and "function-row-physmap" properties (Linux MATRIX_KEY
//values) and sets the engine's layout and function row. Returns FALSE if an entry
//is outside of the matrix or there are none.
//As in Linux, rows 8 - 15 are what the keys on rows 0 - 7 do with Fn. Only top row
//actions are used from there, as kbengine has its own shortcuts for other keys.
//Which layer has the F keys doesn't matter: only topRowActionsFirst swaps the top row.
BOOLEAN KbMatrixLoadKeymap(PKB_MATRIX matrix, PKB_ENGINE engine,
    const UINT32* keymap, UINT32 keymapCount, const UINT32* physmap, UINT32 physmapCount);

//Three keys on the corners of a rectangle look the same as four, so new presses there are
//removed from the snapshot. Keys that are already pressed stay, and releases still count.
void KbMatrixRemoveGhosts(PKB_MATRIX matrix, UINT8* snapshot, UINT32 columns);

//Removes new presses from the snapshot, for when it could be ahead of queued ones
void KbMatrixKeepHeld(PKB_MATRIX matrix, UINT8* snapshot, UINT32 columns);

//Returns how many events were written. Call again with the same snapshot until it returns 0.
//Releases come first, then modifiers and Fn, then other keys.
ULONG KbMatrixUpdate(PKB_MATRIX matrix, const UINT8* snapshot, UINT32 columns,
    PKEYBOARD_INPUT_DATA events, ULONG maxEvents);

#ifdef __cplusplus
}
#endif

#endif  // KBMATRIX_H
