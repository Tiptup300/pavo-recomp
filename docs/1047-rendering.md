# 1047: rendering without the copies (plan, for the owner's yes)

The owner (2026-12-07/08): "Can we make the rendering more efficient", "is it not a waste of
time to have the firmware draw its own, then we copy it all and redraw it again", OpenGL ES
over Vulkan, and no measuring step ("I just don't care for it").

## How it is now

The firmware already draws on the phone's graphics chip: zd3d's calls go to Android's
OpenGL ES 2 (android/shim/gles.c, egl.c; Tegra shader binaries made GLSL, shaders.c). What
wastes time is everything after the drawing, every frame:

1. The window surface is a pbuffer, and eglSwapBuffers reads the whole frame back to the
   processor with glReadPixels (egl.c), which also makes the processor wait for the chip.
2. The processor blends that frame over the video layer (shared memory) into the screen
   file (screen_show).
3. The app (Screen.kt) copies the file into a Bitmap on every new frame count, while zrun
   may already be writing the next frame into the same bytes: the tearing in 1045.
4. Android's chip then draws that Bitmap scaled to the phone's screen.

## The change

Frames stay on the graphics chip from the firmware's drawing to the phone's screen.

1. **Shared frame buffers.** zrun makes three Android hardware buffers (AHardwareBuffer,
   the frame's size, RGBA) and renders into them: the window surface becomes a framebuffer
   whose colour is the current buffer (eglCreateImageKHR from the buffer's client buffer,
   EGL_ANDROID_get_native_client_buffer). zd3d keeps binding framebuffer 0, so the shim
   maps 0 to that framebuffer. On a swap: a fence, then the next buffer; the finished
   buffer's number goes in the screen file's header (the file stays, for the header only).
2. **The buffers to the app.** zrun is a separate process the app starts; it sends the three
   buffers once over a Unix socket in the run folder (AHardwareBuffer_sendHandleToUnixSocket).
   A small JNI library in the app (libzscreen.so, built with zrun's clang) receives them and
   hands Kotlin each one as a HardwareBuffer.
3. **The app shows them without a copy.** Screen.kt wraps each buffer once
   (Bitmap.wrapHardwareBuffer) and draws the newest finished one, scaled, on the hardware
   canvas, only when a new one comes. Three buffers mean the firmware never draws into the
   one on screen: no tearing.
4. **Video on the chip.** The video layer is uploaded as a texture each video frame and
   drawn under gemstone's frame in the swap, replacing the processor blend.
5. **What stays.** The report's screen picture every 5 s (Report.kt) copies one frame then,
   from the hardware bitmap. The emulator and tools/zrun.py keep today's path (pbuffer,
   glReadPixels, PPM frames) behind a switch (no ZSOCKET: the old path), so the light tests
   still work.

## Order and checks

Steps 1-3 together (one build), checked with the build and the phone's log (a line per
start: buffers made, sent, received; frames shown); then the owner's feel of scrolling.
Step 4 next (a video playing). If the buffers can't be shared on the phone, the fallback is
the old path with two frame slots in the file (no tearing, the copies stay).

Not in this: 1045's touch side (Android's batched moves), 1041 (a wider screen).
