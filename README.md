<p align="center"><img src="docs/img/hero.svg" alt="Pavo Recompiled: the Zune HD's own software, rebuilt to run on Android" width="100%"></p>

**Pavo Recompiled** (Pavo was the Zune HD's code name) is the Zune HD's interface, running
natively on an Android phone. This isn't a lookalike or an
emulator. The firmware's own programs were decompiled to C and recompiled for arm64, on top
of a small layer that stands in for Windows CE. Music, videos, pictures, podcasts,
audiobooks, Now Playing, quickplay and its history work from the phone's own library.
It needs Android 13 or later on an arm64 phone.

> **You need your own copy of the Zune HD 4.5 firmware.** This repository and its releases
> contain no part of it: no code, no pictures, no fonts.

## Legal

This project isn't affiliated with or endorsed by Microsoft. Zune is a trademark of
Microsoft Corporation. The repository and its releases contain no firmware code or assets,
and building or running it requires a copy of the firmware that you got lawfully. The code
here is this project's own, under the [MIT license](LICENSE), apart from the third-party
tools that you fetch yourself
([Ghidra](https://github.com/NationalSecurityAgency/ghidra), Apache 2.0;
[wince-decompr](https://github.com/KodaSec/wince-decompr), MIT).

## AI agent usage disclaimer

AI agents were used in creating this project: in the decompiling and fixing work, the
code, the tools and the documentation. Their work was directed and tested by the project's
author, but expect mistakes, and check anything that matters to you.

## How it works

<p align="center"><img src="docs/img/build.svg" alt="On the PC: your firmware file is unpacked, decompiled by Ghidra, fixed by rules and linked into an APK with no firmware inside" width="100%"></p>

The build runs on a PC. It unpacks the firmware, decompiles its eight programs with
Ghidra, and makes the C build for arm64 Android. Every change to the decompiled code is a
rule in `tools/fixc.py` that runs again on each build, so the generated C never goes into
git and is never edited by hand. The result is linked with the runtime (`android/runtime`)
and the layer that stands in for the Zune's system (`android/shim`): files, the registry,
drawing through OpenGL ES, sound, video and touch.

<p align="center"><img src="docs/img/phone.svg" alt="On the phone: the APK asks for your firmware file once, checks it, rebuilds what it needs, then runs" width="100%"></p>

The APK carries only the recompiled program and a recipe. On its first run it asks for
your firmware file and checks its SHA-1. Then `zfirm` rebuilds the firmware's data and
files on the phone, checking every piece against the build's own record. That takes a few
seconds, once.

## Build

```sh
sh tools/build.sh path/to/PavoBaseline.cab
```

The build runs on Windows for now, with Python, Ghidra, the Android SDK and NDK.
[BUILDING.md](BUILDING.md) lists everything, the stages and how long each takes.

## Using it

- **First run:** tap *Choose the firmware file* and pick `PavoBaseline.cab`
  (SHA-1 `de8292e27ac1bbc671daea660b8013c9c3b307e9`).
- **Your library:** songs, videos and pictures come from the phone's media library.
  Podcasts and audiobooks are recognized by their tags or by their folder names.
- **Scale:** *display* on the main menu sets the size, from 1x (the Zune's own 272
  pixels wide) to 2x, 1.5x to begin with; the app restarts at the new size.
- **History, likes, play counts and pins:** kept in the firmware's database on the phone,
  saved every 15 seconds and whenever the app goes out of sight.

## Status

This is a personal project, and it has been tested on a Pixel 7 and the Android
emulator. Radio, Social and Internet are off the main menu (the phone has its own radio
and browser, and the services behind Social are gone), and Settings is down to About.
Fitting the 272-by-480 pages to taller and wider screens is done by rules in
`android/shim/xuitree.c`, and some pages may still need work.

## Layout

| Where | What |
|---|---|
| `android/host` | the Android app (Kotlin), and `zfirm` |
| `android/runtime` | the loader and the process model |
| `android/shim` | Windows CE, the Zune's drivers and its UI library, on Android's APIs |
| `tools` | the pipeline: unpacking, the fix rules, linking, testing on the emulator |
| `ghidra/scripts` | the headless Ghidra scripts |
| `names` | function names found so far, applied on each decompile |
| `docs` | notes on the firmware's structure and on testing |
