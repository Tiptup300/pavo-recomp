# Building

This repository holds no part of the Zune HD's firmware, and neither do the APKs built
from it. You need your own copy of the Zune HD 4.5 firmware to build the app and to run it.

## What you need

- **The firmware:** `PavoBaseline.cab`, the Zune HD 4.5 update. Its SHA-1 must be
  `de8292e27ac1bbc671daea660b8013c9c3b307e9` (`tools/firmware.sha1`).
- **Python 3.12** or later.
- **Ghidra 12.2** and a **JDK 25**, both unpacked into `third_party/` (the scripts look for
  `third_party/ghidra_*_PUBLIC` and `third_party/jdk-25*`).
- **[wince-decompr](https://github.com/KodaSec/wince-decompr)** (MIT), cloned into
  `third_party/wince-decompr`: the Windows CE decompressor for the ROM's files.
- **The Android SDK** under `$LOCALAPPDATA/Android/Sdk`, with an NDK in its `ndk` folder
  (the build takes the first it finds; NDK 30 is tested), and **Gradle 9.5.1** with a
  **JDK 17** for the app.
- **PowerShell** (Windows' own, or `pwsh`) for the Ghidra scripts.
- To unpack the cabinet: Windows' own `expand.exe` (or `cabextract`, where it's installed).

The build runs on Windows only for now (the scripts find the NDK's `.exe` tools under
`LOCALAPPDATA`), tested on Windows 11 with Git Bash. The app needs Android 13 or later on
an arm64 phone.

## Build

```sh
sh tools/build.sh path/to/PavoBaseline.cab
```

The script works in stages, and each one starts from the results of the one before:

| Stage | What it does | Time |
|---|---|---|
| `cab` | checks the firmware's SHA-1, unpacks its four images | seconds |
| `extract` | every module and file out of the ROM, modules as PE files | about a minute |
| `decompile` | Ghidra, headless: each of the eight kept modules to C | about 3 minutes |
| `fix` | Ghidra until the prototypes agree (about five runs), then the C fixed and compiled | about 35 minutes |
| `link` | the modules, the shim and the runtime linked into one program | about a minute |
| `apk` | the app | a few minutes |

To pick up from a stage, add `--from STAGE`, for example
`sh tools/build.sh PavoBaseline.cab --from link`.

The APK lands in `android/host/build/outputs/apk/debug/zune-host-debug.apk`. Before the
build, `tools/apk.sh` checks that no file going into the APK is one of the firmware's.

Everything the build makes goes where git ignores it: `firmware/`, `extracted/`, `decomp/`
and `ghidra/project/`.

## First run

On its first start, the app asks for the firmware file. It checks the file's SHA-1, then
`zfirm` (`android/host/src/main/c/zfirm.c`) rebuilds the firmware's files on the phone,
following the recipe that the build put in the APK. Each piece is checked against the
checksum recorded at build time, and the app keeps the firmware file, so a newer APK can
unpack it again without asking. Nothing leaves the phone.

## Testing without a phone

`tools/zrun.py` runs the program on a headless Android emulator, with scripted taps, and
saves its frames as pictures. `tools/apptest.py` does the same for the whole app.
[docs/testing.md](docs/testing.md) explains both.
