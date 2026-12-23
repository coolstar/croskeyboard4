# croskeyboard4
Windows keyboard filter driver with function key override support for Chromebooks

# Compatibility
Works on the Chromebook Pixel and any chromebook released after the Pixel, though works best on chromebooks that support Vivaldi

# Installation
First you need to install croskeyboard4 on top of the existing keyboard device (ACPI\GOOG000A)

If your chromebook supports Vivaldi, you should also install https://github.com/coolstar/crosecvivaldi to ACPI\GOOG0007. It handles side volume buttons, and provides the top row if the firmware only describes it there
Also make sure to install croskbhidremapper to CROSKB\HID0000 in order to get support for brightness keys and settings

# Settings

Settings are loaded from C:\Windows\system32\drivers\croskbsettings.bin

A sample binary has been provided here https://github.com/coolstar/croskeyboard4/blob/master/croskbsettings.bin with settings matching croskeyboard3 / croskbremap. To load settings, drag the binary in and either reboot, or run croskbreload to hot-reload settings.

To create your own settings, you may use https://github.com/coolstar/VivaldiKeyboardTester and search for croskbsettings.bin in VivaldiKeyboardTester.cpp.

A GUI tool will be coming soon to support generating your own remap files.

## Keyboards with an Fn key

These use croskbsettings-fn.bin in the same folder instead, and never croskbsettings.bin. The file is optional: without it, built-in shortcuts are used, like Win + Tab for the overview key and Win + Shift + S for snapshot. With it, the shortcuts in the file replace all of the built-in ones.

VivaldiKeyboardTester writes a croskbsettings-fn.bin with the built-in shortcuts. To change them, edit fnLayoutRemaps in its copy of kbengine.c. An action code there means that Fn is held. The top row, Fn + arrows, Fn + Backspace and Caps Lock can't be turned off with the file, but the keys they send can be remapped.

# Keyboard layouts

croskeyboard4 reads the layout from ACPI when it starts:

| Layout | Top row | Actions |
|---|---|---|
| 1: before Vivaldi | F1 - F10 | Left Ctrl + top row |
| 2: Vivaldi | F1 - F13 | Left Ctrl + top row |
| 3: keyboards with an Fn key | F1 - F15 | Fn + top row |

On keyboards with an Fn key, the G key is the Windows key, the key in the Caps Lock position is Caps Lock, Fn + arrows are Page Up, Page Down, Home and End, and Fn + Backspace is Delete. The other two layouts only work like this with croskbsettings.bin: without it nothing is remapped.

To override this, add a DWORD to the "Device Parameters" registry key of the keyboard device and restart:

- `KeyboardLayout`: 1, 2 or 3 from the table above
- `VolumeKeysAlwaysVolume`: 1 to never turn the volume keys into F keys. Useful on convertibles where the side volume buttons act as F12 and F13
- `TopRowActionsFirst`: 1 to swap the top row on keyboards with an Fn key: actions, and F keys with Fn

The layout and remapping code is in sys/kbengine.c. sys/kbmatrix.c and sys/kbhid.c are only used on ARM and by the tester. croskeyboard3-arm and VivaldiKeyboardTester have copies of these files, so copy them there after changing them.
