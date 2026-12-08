/* The shims: the WinCE imports the first slice calls, over Android (step 5, docs/arena.md).
 *
 * tools/zlink.py renames each import to shim_<Name> in the module objects and generates a
 * stub (log the name once, return 0) for every shim this folder doesn't define. Each
 * shim_<Name> keeps its import's prototype from the fixed headers, in register classes:
 * pointers and 32-bit values as uint32_t (firmware addresses: Z_MEM gives the host
 * pointer), floats and doubles as themselves, 64-bit values at their width. */
#ifndef SHIM_H
#define SHIM_H
#include <stddef.h>
#include <stdint.h>
#include "zrt.h"

#define W16(a) ((uint16_t *)Z_MEM(a))        /* a firmware wide string: 16-bit units */
#define U32(a) ((uint32_t *)Z_MEM(a))

/* WinCE's pseudo-handle for the current process (GetCurrentProcess(): SH_CURPROC 2 plus
 * SYS_HANDLE_BASE 64); gemstone calls TerminateProcess((HANDLE)0x42, code). */
#define CURRENT_PROCESS 0x42u

/* Made-up handles: never memory, above the made-up import addresses (Z_SHIM_LO): heaps
 * from Z_HANDLE_LO (memory.c), kernel objects from Z_OBJ_LO (kobj.c), windows from
 * Z_HWND_LO and GDI objects from Z_GDI_LO (gwes.c), EGL objects from Z_EGL_LO (egl.c). */
#define Z_HANDLE_LO 0xf1000000u
#define Z_OBJ_LO    0xf2000000u
#define Z_HWND_LO   0xf3000000u
#define Z_GDI_LO    0xf4000000u
#define Z_EGL_LO    0xf5000000u
/* imaging.c: the methods of COM objects the shim makes (z_mod_host): z_call reaches them */
#define Z_HOST_LO   0xf6000000u
/* dshow.c: the filter graph's methods (z_mod_dshow) */
#define Z_DSHOW_LO  0xf6100000u

/* GetLastError codes */
#define ERROR_SUCCESS             0u
#define ERROR_FILE_NOT_FOUND      2u
#define ERROR_PATH_NOT_FOUND      3u
#define ERROR_ACCESS_DENIED       5u
#define ERROR_INVALID_HANDLE      6u
#define ERROR_NOT_ENOUGH_MEMORY   8u
#define ERROR_OUTOFMEMORY         14u
#define ERROR_NO_MORE_FILES       18u
#define ERROR_GEN_FAILURE         31u
#define ERROR_NOT_SUPPORTED       50u
#define ERROR_FILE_EXISTS         80u
#define ERROR_INVALID_PARAMETER   87u
#define ERROR_DISK_FULL           112u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_INVALID_NAME        123u
#define ERROR_MOD_NOT_FOUND       126u
#define ERROR_PROC_NOT_FOUND      127u
#define ERROR_NEGATIVE_SEEK       131u
#define ERROR_DIR_NOT_EMPTY       145u
#define ERROR_ALREADY_EXISTS      183u
#define ERROR_FILENAME_EXCED_RANGE 206u
#define ERROR_PIPE_NOT_CONNECTED  233u
#define ERROR_NOT_OWNER           288u
#define ERROR_FILE_INVALID        1006u
#define ERROR_RESOURCE_NAME_NOT_FOUND 1814u
#define ERROR_TIMEOUT             1460u

#define WAIT_TIMEOUT 0x102u
#define WAIT_FAILED  0xffffffffu
#define INFINITE     0xffffffffu
#define INVALID_HANDLE_VALUE 0xffffffffu

/* kobj.c: the kinds of object behind a handle. Files, finds and mappings belong to
 * files.c, keys to reg.c, devices to devices.c: z_handle gives a new handle to data, close(data) runs when the last handle or
 * hold goes; z_hold finds the object behind h (0 with ERROR_INVALID_HANDLE if it isn't of
 * that kind) and keeps it until z_drop, so a CloseHandle on another thread can't free it
 * while it's in use. */
enum { K_MUTEX = 1, K_EVENT, K_SEMAPHORE, K_THREAD, K_QUEUE, K_FILE, K_FIND, K_MAPPING, K_KEY, K_DEVICE, K_NOTIFY,
       K_STORE, K_DRIVER };
struct obj;
uint32_t z_handle(int kind, void *data, void (*close)(void *data));
struct obj *z_hold(uint32_t h, int kind);
void *z_data(struct obj *o);
void z_drop(struct obj *o);
uint32_t shim_CloseHandle(uint32_t h);
/* kobj.c: fn(a[0..3]) on a new thread (a process's entry); its handle is signaled when fn
 * returns; *second is another handle to it. */
uint32_t z_spawn(uint32_t fn, const uint32_t a[4], uint32_t *tid, uint32_t *second);
/* process.c: start an exe in its process (CreateProcessW, and zrun.c); the processes
 * started so far (zrun.c waits for them). */
void z_create_process(const struct z_mod *m, uint32_t args, uint32_t *h, uint32_t *thread, uint32_t *tid);
int z_launched(void);
void z_wait_launched(void);

/* kobj.c: wait for any of n kernel-object handles (WAIT_OBJECT_0 + i), or for more()
 * to return nonzero (n), up to ms milliseconds (WAIT_TIMEOUT). more() runs with the
 * objects' lock held; whatever it watches calls z_wake() when it changes. */
uint32_t z_wait(uint32_t n, const uint32_t *handles, uint32_t ms, int (*more)(void));
void z_wake(void);
/* kobj.c: put a message on a queue through any handle to it, without waiting (1, or 0 when
 * it's full or the message too long). */
int z_post(uint32_t queue, const void *data, uint32_t size);

/* sync.c */
void z_set_error(uint32_t e);                /* SetLastError, for a shim that fails */
uint32_t shim_GetLastError(void);
uint32_t z_thread_id(void);                  /* GetCurrentThreadId */
uint32_t z_process_id(void);                 /* GetCurrentProcessId */

/* files.c: the host path for a firmware path (see there): 1; 0 when a folder on the way
 * isn't there; -1 for a bad or too long name. */
#define Z_PATH_MAX 1024
int z_host_path(const uint16_t *path, char out[Z_PATH_MAX]);

/* reg.c: reads for the shim itself, ASCII paths under HKEY_LOCAL_MACHINE: the i-th subkey
 * of path, a REG_DWORD and a string value (as ASCII); 1 when there. */
int z_reg_subkey(const char *path, unsigned i, char *name, size_t size);
int z_reg_dword(const char *path, const char *value, uint32_t *out);
int z_reg_string(const char *path, const char *value, char *out, size_t size);

/* devices.c: start the services in the build (zrun.c, before the program's entry), and
 * open a channel such as "ZCO0:" for CreateFileW: a handle, or 0 when no service in the
 * build answers to that name. */
void z_start_services(void);
uint32_t z_open_device(const uint16_t *name, uint32_t access, uint32_t share);
uint32_t shim_DeviceIoControl(uint32_t h, uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout,
                              uint32_t nret, uint32_t overlapped);
/* drivers.c: the hardware channels "DSP1:", "ZTP1:" and "BAT1:": a handle, or 0 for
 * another name; and DeviceIoControl on one (1, or 0 with the last error set). */
uint32_t z_open_driver(const uint16_t *name);
uint32_t z_driver_ioctl(void *data, uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout,
                        uint32_t nret);
/* touch.c: play \taps.txt's taps to zam_serv, as the touch driver would (services.exe). */
void z_start_taps(void);
/* setup.c: clear the shell's "never synced" config value, as a first PC sync did (services.exe). */
void z_first_setup(void);

/* gwes.c: a window's client size (1), or 0 when h isn't a window. */
int z_window_size(uint32_t h, int *w, int *ht);
/* gwes.c: the screen's size in the firmware's pixels (ZWIDTH, ZHEIGHT: 272 by 480 or bigger). */
int z_screen_w(void);
int z_screen_h(void);

/* egl.c: the drawing scale (ZSCALE, 1 to 8), a length of the firmware's pixels at it, and
 * the screen's size at it (the video layer's). */
extern float z_scale;
int z_scaled(int v);
void z_layer_size(int *w, int *h);
/* egl.c: the framebuffer the window's frames go to on this thread now (0: the surface's own,
 * without the app's buffers), which gles.c binds for the firmware's 0. gles.c: the window's
 * framebuffer changed (bound when the firmware's is 0), and whether nothing was drawn since
 * the last full clear to transparent black (an empty HUD frame). */
unsigned z_window_fb(void);
void z_gl_window(void);
int z_gl_empty(void);

/* present.c: a shown layer's buffers from the host app (1047, docs/1047-rendering.md), for
 * egl.c and dshow.c: open (0 without the app, or when it says no); for a window surface,
 * bind (in the drawing context: dpy and cfg are its EGLDisplay and EGLConfig), the current
 * buffer's framebuffer, swap (hand it over, take the next); hide the layer; for the video,
 * lock the next buffer for the processor (rows *stride pixels apart) and unlock it, handed
 * over. 0 from any of them: the app is gone or the buffers can't be used, so close it and
 * go the old way. */
enum { Z_PAGES, Z_HUD, Z_VIDEO };
struct present;
struct present *z_present_open(int layer, int w, int h);
int z_present_bind(struct present *p, void *dpy, void *cfg);
unsigned z_present_fb(const struct present *p);
int z_present_swap(struct present *p);
int z_present_hide(struct present *p);
uint32_t *z_present_lock(struct present *p, int *stride);
int z_present_unlock(struct present *p);
void z_present_close(struct present *p);
/* The video's pictures in buffers of zrun's own (phase 2: the decoder's, dshow.c): open
 * (back() takes each tag the app gives back, with the fence its reading ends with, or -1;
 * 0 without the app or when it says no); put one on (geom: the picture's part of the buffer,
 * left top right bottom; where it goes on the layer, the same; Android's buffer transform;
 * Android's dataspace), taking the fence (0: the app is gone, and tag wasn't taken); poll
 * the app's messages, waiting up to ms (0: the app is gone); reclaim the one at the app
 * longest (no word from it: the valve). z_present_close gives back what is still out. */
struct AHardwareBuffer;
struct present *z_present_own(int layer, int w, int h, void (*back)(void *tag, int fence));
int z_present_put(struct present *p, struct AHardwareBuffer *hb, int fence, const int32_t *geom, void *tag);
int z_present_poll(struct present *p, int ms);
void z_present_reclaim(struct present *p);
/* touch.c: whether the app is out of sight (it said "screen off"): the firmware was told the
 * display is off, and the video draws nothing (dshow.c) */
int z_screen_off(void);
void z_screen_dark(int dark);                /* egl.c: kept in the memory every process shares */
/* egl.c: the frames gemstone's pages and the HUD have drawn so far */
void z_frames_drawn(unsigned *pages, unsigned *hud);
/* glyphs.c: text at the scale */
void z_glyph_drawn(uint8_t *lo, int bw, int bh, uint8_t *hi, int hw, int hh);
int z_glyph_image(uint32_t level, uint32_t fmt, uint32_t w, uint32_t h, const uint8_t *px, int stride);
int z_glyph_subimage(uint32_t level, uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t fmt, const uint8_t *px,
                     int stride);
void z_glyph_deleted(uint32_t tex);

/* shaders.c: the GLSL that stands in for one of zd3d's Tegra shader binaries (0 if it isn't
 * one), GL_VERTEX_SHADER or GL_FRAGMENT_SHADER, and the blend it was built for (gles.c). */
const char *z_glsl(uint32_t binary, uint32_t length, int *kind, int *blend);

/* time.c */
uint32_t shim_GetTickCount(void);

/* wstr.c */
uint32_t z_wlen(uint32_t s);                 /* wcslen of a firmware wide string */
#endif
