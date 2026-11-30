# Conflicts, constraints and discrepancies

Found 2026-11-30 while reviewing the screen decisions in `screens.md` against `PLAN.md`.
These are unverified until the extraction (step 1) and the cut-line catalog (step 2)
confirm them.

## Big (they change the architecture)

1. **No sync means no library.** The firmware reads its own media database, which the
   Zune PC software filled over USB sync. Sync is dropped, so that database has to be
   built from Android's MediaStore, either by writing it in the Zune format or by
   putting the shim at the database's API.
2. **Background playback.** On Android, music only keeps playing with the screen off
   or the app closed if it runs in a foreground service with a MediaSession and a
   notification. The native engine has to live in the service, not in the screen
   (Activity).
3. **Lock screen.** Android apps can't replace the phone's lock screen. The Zune lock
   screen can only be the app's own sleep/wake screen, while Android's lock screen
   shows the standard media controls.
4. **32-bit vs 64-bit phone (4a).** Decides the memory model, and whether the 4f hybrid
   is possible at all.
5. **Unknown graphics API.** If the UI draws through an NVIDIA-specific Tegra API
   instead of a standard one, the graphics shim is much bigger.

## Medium (they need a decision)

6. **Omitted screens are still in the code.** The menu, Quickplay pins and Settings will
   still offer Radio, Marketplace, Social, Apps and Internet. Those entries have to be
   hidden by patching menu data or the registry, or blocked in the shim. Removing
   screens also doesn't shrink the decompile if they share the shell executable.
7. **Hardware buttons.** The Zune HD had a Home button, a power button and a media
   button. On a phone, Android's Home leaves the app, so Zune Home maps to Back, a
   gesture or nothing.
8. **Screen size.** The Zune HD's native screen is 272×480. Two options: render at
   native resolution and scale up (soft, with letterboxing), or patch the layout
   constants for phone resolutions (sharp, more work).
9. **Codecs.** Most phones' MediaCodec doesn't decode WMA or WMV, so those need a
   software decoder (FFmpeg). DRM-protected tracks (old Zune Pass downloads) won't
   play at all.
10. **Podcasts have no source.** Podcasts came through PC sync and the Marketplace,
    both gone. Choices: play only podcast files already on the phone, or write new RSS
    feed code that isn't from the firmware.
11. **Artist backgrounds.** The Now Playing background photos came from Zune servers
    during sync. Without them, Now Playing shows only the embedded album art, or a
    new image source gets added.
12. **Library search without the Zune keyboard.** Use Android's keyboard, or leave
    search out (still open).

## Small (just to note)

13. **Settings contents.** Many items are for dropped features (wireless, sync,
    radio region, firmware update, reset). They get hidden, leaving display and
    about.
14. **"Sound/EQ" in the screen list may be wrong.** The Zune HD may not have had a
    real equalizer. Check it against the extracted firmware.
15. **Firmware build.** The plan uses 4.5 build 109. The final 4.5(114) wasn't found,
    so any bug fixes from 114 are missing.
16. **Fonts and assets.** Segoe/Zegoe and the Zune art are Microsoft's, so the APK can
    only be personal, never shared or published.

## Decisions (2026-11-30)

| # | Item | Decision |
|---|---|---|
| 1 | Library | Add a **library bridge**: a toy version modeled on Phocid now, Phocid's full library layer later (see PLAN.md step 5). New logic that reads music through Android's allowed routes (MediaStore with the READ_MEDIA_AUDIO permission), builds and maintains the Zune database from it, and keeps it current when files change. |
| 2 | Background playback | Deferred. |
| 3 | Lock screen | Ignored for now. |
| 4 | 32/64-bit | The phone is a Pixel 7: 64-bit only. Use the arena memory model. The 4f hybrid is dropped. |
| 5 | Graphics | Agreed. Accuracy and simplicity come first. Shim at the lowest *standard* API the firmware itself calls, so the firmware's own code does all the drawing and the shim is a thin translation. If it's OpenGL ES, map it almost 1:1 to Android GLES. If it's 2D (GDI/DirectDraw-style), use Skia or a small software rasterizer. Decide after step 2. (Skia isn't a public NDK API, so it would have to be bundled.) |
| 6 | Omitted screens | No hiding work. Selecting one may crash, which is fine for now. |
| 7 | Zune Home button | Maps to Android Back. |
| 8 | Screen size | Simplest: render at the native 272×480 and scale up to fit the phone (soft, letterboxed). No layout patching. |
| 9 | Codecs | Drop all firmware codec work. Playback goes through AndroidX Media3 (ExoPlayer), the library Phocid uses, for AAC, MP3, FLAC, Ogg/Vorbis, Opus and similar. The audio cut line moves up to the firmware's player-control level (open, play, pause, seek, position, track info), which is bridged to Media3 over JNI. WMA, WMV and DRM aren't supported. |
| 10 | Podcasts | No source. Selecting them may crash, which is fine for now. |
| 11 | Artist backgrounds | Album art only, which is fine. |
| 12 | Library search | Keep. When the firmware opens its keyboard, the shim shows the phone's normal Android keyboard and passes the typed text back. |
| 13 | Settings | Cull obsolete settings. |
