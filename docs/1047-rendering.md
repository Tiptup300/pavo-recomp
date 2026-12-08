# 1047: frames that stay on the graphics chip (the plan; the owner's yes, 2026-12-08)

The owner: "Can we make the rendering more efficient", "is it not a waste of time to have
the firmware draw its own, then we copy it all and redraw it again", OpenGL ES over Vulkan,
no measuring step, then "go over all of our code and all of the logic over again before
writing up a plan in great detail ... refine it ... start doing the plan, this is my
permission."

## 1. How a frame travels now (read again, 2026-12-08)

The firmware already draws on the phone's graphics chip. zd3d (the firmware's Direct3D
Mobile) calls OpenGL ES 2; android/shim/gles.c passes the calls to Android's GLES with
firmware addresses made host pointers, and shaders.c makes Tegra's shader binaries GLSL.
The drawing scale ZSCALE (Firmware.scale: the phone's width over 272, about 3.97 on the
Pixel 7) makes every window surface, the viewport and scissor on it (gles.c scaled_now),
and every render target that many times bigger, so frames come at the phone's resolution
(about 1080 by 2282, 9.9 MB each).

Two processes draw, each with its own EGL context on its drawing thread: gemstone.exe (the
pages) and services.exe (zhud_serv: the media controllers and the lock screen, the HUD).
services.exe's player (dshow.c) makes the video picture. Per frame, egl.c then does:

1. gemstone's eglSwapBuffers: glReadPixels of the whole pbuffer (read_frame), which also
   makes the processor wait for the chip; rows flipped into the shared UI layer
   (screen_show); every layer blended per pixel on the processor (compose: video, UI, HUD,
   a division per channel) into the screen file; the count bumped.
2. The HUD's swap: the same read-back into the HUD layer, and compose again.
3. Each video frame (dshow.c show): YUV to RGB per pixel on the processor, rotated and
   scaled into the full-screen video layer, holding the layer lock, then compose again.
4. Also every frame whose number is a power of two, and every 32nd frame: another
   read-back and a 7 MB PPM picture written to the run folder (for tools/zrun.py and
   tools/apptest.py; on the phone nobody reads them).
5. The app (Screen.kt): on every display frame it polls the count; on a new frame it copies
   the 9.9 MB into a Bitmap (copyPixelsFromBuffer) while zrun may already be writing the
   next frame into the same bytes (the tearing, 1045); Android uploads that Bitmap to the
   chip again and draws it.

So a scrolling frame moves about 40 MB through the processor, and the app can show a frame
that is half one and half the next.

## 2. The new path

Frames stay on the chip from the firmware's drawing to the phone's screen, and Android's
compositor stacks the layers.

- The app (a small JNI library, libzscreen.so) makes the frame buffers: per layer three
  Android hardware buffers (AHardwareBuffer, RGBA 8888, the surface's size). zrun is a
  separate program the app starts (no Binder), so the buffers go to it over a Unix socket
  (AHardwareBuffer_sendHandleToUnixSocket). The app allocating them is the safe direction:
  allocation goes through Android's allocator service, which an app process surely
  reaches; zrun only imports them.
- zrun draws into them. Each buffer becomes an EGLImage (eglGetNativeClientBufferANDROID,
  eglCreateImageKHR), a texture (glEGLImageTargetTexture2DOES) and a framebuffer object.
  The firmware's framebuffer 0 (the window) means the current buffer's framebuffer: the
  shim binds that when the firmware binds 0, after eglMakeCurrent and after each swap,
  and keeps 0 as the firmware's own name for it (scaled_now stays as is).
- At a swap zrun hands the finished buffer to the app with a fence (EGL native fence sync,
  so neither side waits for the chip on the processor), takes a free buffer, and goes on.
  No read-back, no copies.
- The app puts each layer's buffer on screen with Android's SurfaceControl
  (ASurfaceTransaction_setBuffer), as children of a SurfaceView: the video at the bottom,
  the pages above, the HUD on top, over a black backdrop (a colour layer). SurfaceFlinger
  (often the display hardware's own planes) does the stacking that compose did. The pages
  blend as the compositor does (premultiplied): over black that shows exactly what
  compose's opaque pages showed, with no flag to change when a video starts.
- A buffer comes back to zrun when SurfaceFlinger lets it go (the transaction's
  on-complete callback, with its release fence), so zrun can't draw ahead of the display:
  the frame rate follows the screen's (90 Hz on the Pixel 7) instead of running loose.

## 3. The pieces

### zrun side (android/shim, built by tools/zlink.py)

- **present.c (new).** One presenter per shown layer, owned by the thread that uses it.
  - `present_open(layer, w, h)`: connects to $ZSOCKET (SOCK_SEQPACKET, abstract name),
    sends HELLO {"ZSHL", version 1, layer (0 pages, 1 HUD, 2 video), w, h, pid}, and
    receives BUFFERS {"ZSBF", n} and n buffers (AHardwareBuffer_recvHandleFromUnixSocket),
    within 2 s. Failure: NULL, and the caller keeps the old path.
  - `present_bind(p, dpy, cfg)`: in the drawing context, the EGLImages, textures and
    framebuffers (a depth/stencil renderbuffer only if the firmware's config has depth or
    stencil: zd3d only ever clears colour); each framebuffer checked complete. Failure:
    the caller falls back (below).
  - `present_fb(p)`: the current buffer's framebuffer (for gles.c's bind of 0).
  - `present_swap(p)`: a native fence (eglCreateSyncKHR EGL_SYNC_NATIVE_FENCE_ANDROID,
    glFlush, eglDupNativeFenceFDANDROID; glFinish and no fence if missing), FRAME {"ZSFR",
    k} with the fence as SCM_RIGHTS; then FREE messages drained without waiting; the next
    buffer is a free one, waiting with poll() when none is (that is the pacing). A FREE's
    release fence becomes a GPU-side wait (eglWaitSyncKHR) on the buffer before drawing.
    Safety valve: no FREE within 250 ms (the app gone, frozen, or something wrong): the
    oldest buffer handed over is taken back anyway, with a log line once; the firmware's
    drawing thread is never stuck.
  - `present_hide(p)`: HIDE {"ZSHD"}: the layer off (the video stopped, or the HUD's frame
    empty).
  - Video: `present_lock(p, &stride)` / `present_unlock(p)`: the next free video buffer
    locked for the processor (AHardwareBuffer_lock) and handed over as a frame.
  - Each buffer's lap (zrun counts its hand-overs, FRAME and FREE carry it): a FREE for an
    earlier lap (the buffer taken back by the valve meanwhile) is ignored on both sides.
  - The names follow the shim's: z_present_open, z_present_bind, ... (shim.h).
  - LOG {"ZSLG", text} from the app go into zrun.log ("zrt: screen: ..."), so the app's
    side shows in the log the phone tools read; the presenter also logs once a minute:
    frames handed over, frames the app dropped (newer ones came first), waits, valve uses.
- **egl.c.**
  - eglCreateWindowSurface: with $ZSOCKET, in gemstone (pages) or services (HUD), opens a
    presenter at the scaled size; then the EGL surface is a 1 by 1 pbuffer (only for
    eglMakeCurrent), else the full pbuffer as now. The table entry keeps the presenter.
  - eglMakeCurrent: for a presenter's surface, present_bind, then the current buffer's
    framebuffer bound. If binding fails: a full-size pbuffer replaces the 1 by 1 one, the
    presenter is closed, and the surface goes the old way (logged).
  - eglSwapBuffers with a presenter: no read_frame, screen_show or compose; present_swap.
    The pictures (PPM, step frames, traces) only when `frames_on`: no $ZSCREEN (zrun.py on
    the PC) or a file `frames` in $ZFS (apptest.py puts it there). That also stops the
    7 MB PPMs every 32 frames on the phone in the old path.
  - read_frame reads the window as the firmware sees it: the presenter's current
    framebuffer, not GL's 0.
  - The screen file stays for the report's picture (Report.kt) and for the old path, with
    a header of eight words: "ZSC2", width, height, count, mode (1: presented, 0: the
    old path), want, done, 0. With a presenter, a frame goes into the file only when the
    app asks (want != done, every 5 s while the app is open) and for the first frame: the
    old read-back and compose then, for that one frame.
  - The HUD's layer is hidden when its frame drew nothing after a clear to transparent
    (gles.c counts draws since the last clear): the compositor then skips a full-screen
    transparent layer.
- **gles.c.** shim_glBindFramebuffer(t, 0) binds present_fb of the thread's surface;
  glClear and the draws keep the count of draws since the last colour clear.
- **dshow.c.** show() writes through the stride it is given:
  `uint32_t *z_video_begin(int *stride)`; with a video presenter (services.exe opens one
  at the first picture) that is a locked hardware buffer; else the shared layer as now.
  z_video_off() hides the video layer (video_stop). The conversion stays on the processor
  for now (phase 2).
- **tools/zlink.py.** -lnativewindow on both link lines.

### App side (android/host)

- **src/main/c/zscreen.c (new), libzscreen.so.** Built by tools/zscreen.py (new) with the
  NDK's clang, target android33 (the app's minSdk), -Wall -Werror, -landroid
  -lnativewindow -llog; tools/apk.sh stages it beside libzrun.so.
  - `start(name)`: listens on the abstract socket (per app process: "zune.host.screen."
    and the pid, so an old zrun never finds a new app); one thread polls the listener, the
    connections and an eventfd for the UI thread's calls.
  - On HELLO: allocates three buffers (pages and HUD: GPU_FRAMEBUFFER, GPU_SAMPLED_IMAGE,
    COMPOSER_OVERLAY; video: CPU_WRITE_OFTEN, GPU_SAMPLED_IMAGE, COMPOSER_OVERLAY), sends
    them. A new HELLO for a layer replaces the old connection's buffers.
  - `attach(surface)`, `detach()`, `place(l, t, r, b)` from Kotlin: child SurfaceControls
    of the SurfaceView's surface (ASurfaceControl_createFromWindow), z-ordered video 0,
    pages 1, HUD 2; geometry: the buffer into the frame's rectangle (Screen.place), the
    pages and HUD mirrored vertically (GL draws bottom row first; the video's rows are top
    first); dataspace sRGB.
  - Per layer the buffers are free (zrun's), ready (handed over, not yet sent), pending (in
    a transaction not yet complete), shown, or held (going back). A frame goes out in a
    transaction at once when none is pending, else it waits in order with the other ready
    ones (built: no dropping while the app is in front, since dropping would let zrun draw
    as fast as it can with the extra frames thrown away; in order, the returns pace it as
    Android's own triple buffering does). On complete (a binder thread, which only queues
    it: its own mutex and the eventfd), the buffer it replaced comes back to zrun with its
    release fence, and the next ready one goes out. A HIDE gives the ready ones back
    unshown.
  - Found on the phone (2026-12-08): waiting for each frame's completion (once presented,
    about two refreshes) held the pages near 38 frames a second (2270 in a minute, zrun
    waiting for a buffer on three frames in four). Now the next frame goes at the previous
    one's commit (ASurfaceTransaction_setOnCommit: taken for the next refresh), and the
    completion only gives back the frame replaced: a frame a refresh at most. The owner:
    "It does feel a lot snapper".
  - Also found on the phone: coming back to the app showed nothing until a scroll (the
    firmware draws only when something changes, and the detach had given every frame back):
    each layer now keeps its newest frame across a detach. And the valve's 250 ms counted
    from a buffer's hand-over, so after any still moment it took back the frame on screen;
    it counts from the start of the wait.
  - Detached (the app in the background): the newest frame of each layer is kept for the
    next attach and the others come back to zrun 100 ms after they came, so the firmware
    draws ten to twenty frames a second unseen. HIDE and FRAME keep the layer's state.
  - `frames()`: the count of page frames shown (Kotlin's first-frame check).
  - Errors go back to the producer as LOG lines (into zrun.log).
- **Zscreen.kt (new).** The JNI calls (System.loadLibrary("zscreen")), the socket name,
  and the SurfaceView's callbacks (surfaceCreated and surfaceChanged: attach, nothing for
  the same surface; surfaceDestroyed: detach, only the surface the layers are on, so an
  activity made again can't take them off its successor's).
- **Screen.kt.** Stays the view on top: touches, the start-up bar, the report's picture.
  The frame's rectangle comes from the header's width and height (not from a Bitmap).
  Mode 1: the tick ends at the first frame (Zscreen.frames() > 0: onFirstFrame, the
  "screen: shown at" line apptest.py aims with), onDraw then paints only the black around
  the frame, and the rectangle goes to Zscreen.place on every layout. frame() (the report)
  asks for a picture (want + 1) and returns the last one in the file. Mode 0: as now.
- **MainActivity.kt.** The content: the SurfaceView, Screen over it, the status line.
  Zscreen.start before Firmware.start.
- **Firmware.kt.** $ZSOCKET.
- **tools/apptest.py.** Puts the `frames` file in the root, so the emulator runs keep
  their pictures.

### Found on the second pass

- **The viewport.** A context's first eglMakeCurrent sets the viewport and scissor box to
  the surface's size, and the surface is now 1 by 1: present_bind sets both to the scaled
  window's size, as a full-size surface would have, before the firmware draws.
- **The firmware's error checks.** zd3d calls glGetError and eglGetError; the presenter's
  own GL and EGL calls must leave no error behind, so each of its steps ends by draining
  both. Its texture binding (making the EGLImage textures) is put back as it was.
- **Touches.** Screen.onTouchEvent starts with `bitmap ?: return true`, and the new path
  has no Bitmap: touches go by the frame's rectangle (place(Firmware.WIDTH,
  Firmware.height), the one the start-up bar uses) once the first frame is shown.
- **All or nothing.** If the pages' presenter fails, gemstone sets a flag in the shared
  layer memory and writes mode 0; the HUD's presenter sees it at its next swap and goes
  the old way too (its read-back into the HUD layer, which compose needs), so the old
  path never loses the HUD. One routine does that change for both cases (a full-size
  pbuffer, made current, the presenter closed).
- **The video's buffers.** The release fence goes straight into AHardwareBuffer_lock,
  which waits on it; AHardwareBuffer_unlock's fence goes with the frame.
- **The app's state across a detach.** A detach reparents the children away in one
  transaction; the buffers shown or pending come back to zrun when it completes. Each
  transaction's callback carries the attach's generation, and a stale one is ignored.
  detach() waits for the server thread (the parent surface goes when surfaceDestroyed
  returns); ANativeWindow_fromSurface happens on the UI thread, the SurfaceControls on
  the server thread.
- **Screen.kt's file mapping** becomes read-write (the app writes `want`).

## 4. Checks

Light first (the build, then the phone's log): zlink's build compiles the shim with -Wall
-Werror; apk.sh builds libzscreen.so and the Kotlin. On the phone, the log should show per
layer "zrt: screen: pages: 3 buffers 1080x2282 from the app", the framebuffers complete,
then the minute lines (frames, drops, waits, no valve uses). Then the owner: scrolling,
the media controls (volume) over a page, a video with its controls.

## 5. Risks, and what each falls back to

- zrun can't import the buffers, or EGLImages fail: the old path, logged (the screen as
  today, without the PPMs).
- The picture upside down: the mirror flag the other way (one line).
- Edges of the HUD's see-through parts look different: compose blended them as straight
  alpha, the compositor as premultiplied. zd3d's separate-alpha blend (ONE,
  ONE_MINUS_SRC_ALPHA) over a transparent clear gives premultiplied colour, so the new way
  is likely the truer one; if not, a one-draw pass multiplies the colour by the alpha
  before the hand-over.
- The firmware counting on the last frame's pixels (drawing only what changed): zd3d
  never asks for preserved buffers (no eglSurfaceAttrib) and clears colour, so it draws
  whole frames, as Tegra's window buffers needed; if not, the last frame is copied into
  the new buffer first.
- The report's picture: up to one change late, the video not in it.

## 6. Phase 2 (after the owner's say on phase 1)

- The video decoded straight into buffers the compositor shows (MediaCodec to an
  AImageReader, the rotation and scaling as SurfaceControl geometry): no YUV conversion on
  the processor.
- The firmware told the display is off while the app is in the background, as the Zune's
  own screen timeout does, so it stops drawing altogether.

Not in this: 1045's touch side, 1041 (a wider screen).
