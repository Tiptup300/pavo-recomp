# Zune HD 4.5 software architecture (as found in step 2)

Found 2026-11-30 from the rebuilt PE files' import and export tables and their strings.
The module-by-module detail is in `inventory.md`, and every boundary function is in
`cut-line.md`.

## Layers

```
 gemstone.exe ── the shell: every screen, scenes loaded from *.gem files (XUIZ format)
   │  uses
   ├─ xuidll.dll ── XUI UI framework (529 exports): scene graph, elements, animation, input
   │     ├─ text: GDI (CreateFontIndirect / ExtTextOut into DIB sections) → glyph textures
   │     └─ UI sounds: waveOut
   ├─ zd3d.dll ── Direct3D-style render API (62 exports), built on OpenGL ES 2.0
   │     └─ compclient.dll ── gl*/egl* + Comp* window API; an IPC client to compositor.exe,
   │                          which calls the real NVIDIA libGLESv2/libEGL
   ├─ xmllite.dll ── XML parser
   └─ services, opened as device handles (CreateFile + DeviceIoControl):
         ZME0: zmedia_serv.dll    tracklist queue and playback (DirectShow underneath)
         ZCN0: zcontent_serv.dll  content store: activates zcblock.dll and mounts the volume
                                  holding zunedb.dat (library database), zconfig.dat, ...
         ZCO0: zconfig_serv.dll   settings
         ZAM0: zam_serv.dll       audio manager: volume, accessories
         ZHD0: zhud_serv.dll      HUD overlays (volume/media overlay, lock screen)
         ZNE0: znet_serv.dll      network/Marketplace/social (omitted → stub)
         ZCR0: zcredentials_serv  Zune account (omitted → stub)
     plus hardware channels: ZTP1: touch, ACL1: accelerometer, DSP1: display,
     BAT1: battery, CPU1:, KEY1:, DWX1:, ZAF1:, MTP0:, HDR1:
```

## What this means for the plan

- **Graphics cut:** exactly at `compclient.dll`: 51 `gl*` and 13 `egl*` functions go to
  Android GLES2/EGL almost 1:1, and 6 `Comp*` window calls go to the Android surface.
  `zd3d.dll` is kept and decompiled. This matches the "lowest standard API" decision.
- **Text rendering is a separate integration:** `xuidll.dll` draws text with GDI into
  bitmaps (16 GDI functions). On Android that needs a TrueType rasterizer (bundled
  FreeType, or Android's Canvas over JNI) plus the Zegoe UI fonts in
  `extracted/EXT/files/`.
- **UI sounds:** `xuidll.dll` plays them through `waveOut` (7 functions), which goes to
  AAudio.
- **Services stay in-process:** the kept services (ZME, ZCN, ZCO, ZAM, ZHD) get linked
  into the same native process. The shim's `CreateFile`/`DeviceIoControl` routes their
  device names straight to their `XXX_Open`/`XXX_IOControl` exports, and omitted services
  get stub handlers.
- **Library database:** `zunedb.dat` on the content volume. The library bridge (toy now,
  Phocid later) has to produce this file or answer the code that reads it. Which module
  parses it is the first question for naming pass 2.
- **Playback:** `zmedia_serv.dll` builds DirectShow graphs through `CoCreateInstance`.
  The Media3 bridge sits behind those COM interfaces (graph builder, media control,
  seeking): standard interfaces at the player-control level.
- **IPC plumbing:** message queues (6 functions) and caller buffers (9) are CE kernel IPC
  primitives the services use; the shim implements them in-process.

## Size of the job

- 10 keep-modules: about 1.9 MB of ARM code and data.
- 388 functions cross the cut line, 253 calls stay between keep-modules, and no ordinal
  is left unresolved.
- 17 service channels: 5 kept (in-process), 12 stubbed or mapped to Android.
