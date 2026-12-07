/* The hardware driver channels outside HKLM\Services (docs/cut-line.md): "DSP1:" the display,
 * "ZTP1:" the touch panel and "BAT1:" the battery. The drivers aren't in the firmware's
 * slice (zdisplay.dll, ztouch.dll), so each request the slice sends is answered here from
 * what its callers do with the answer. Settings are kept (shared by the processes) for the
 * Android side to apply; a request no caller in the slice sends fails with
 * ERROR_NOT_SUPPORTED. "HDR1:" (HD Radio, omitted) stays "no driver" (files.c), as on a
 * Zune without the radio chip: zmedia_serv's FUN_41a3a830 checks the open.
 *
 * DSP1:
 *   0x100 (in 4)   set the backlight level: zam_serv's FUN_4189f0d8 at start (from setting
 *                  0x7d2, FUN_4189345c) and gemstone's FUN_000709d0 map setting 1, 2, 3 to
 *                  50, 125, 200 (the words at 0x418a727c and 0x96fac);
 *   0x102 (out 4)  the level: gemstone's FUN_00070b4c maps it back to 1, 2, 3 (0 if none);
 *   0x104 (in 4)   set the video output, 0x105 (out 4) read it: zam_serv's FUN_41895afc
 *                  answers 2 for 0 and 3 otherwise, and FUN_41896a20 (TV out, through the
 *                  dock) sets it after ChangeDisplaySettingsEx. Only the device's own screen
 *                  (0) is here; another output fails;
 *   0x106 (in 4)   output protection: zmedia_serv's FUN_41a46f90 passes a DRM output
 *                  protection level, FUN_41a46604 clears it. Nothing to protect: accepted;
 *   0x108 (out 4)  FUN_41896a20 needs it nonzero for TV modes 3 to 5 (else E_ACCESSDENIED):
 *                  0, there's no such output.
 * ZTP1:
 *   0x103 (in 8)   {item, value}: zam_serv's FUN_4189bbc0 and FUN_4189bc0c switch item 13
 *                  on with the first user and off with the last. Kept; touch comes from
 *                  Android's MotionEvents, which have no such switch.
 * BAT1:
 *   0x291404 (in 2) two bytes: zam_serv's FUN_4189f2b4 passes (setting 0x1b5a - 1, the
 *                  setting + 2) and gemstone's FUN_000869bc (90, 101). Kept; an app can't
 *                  change Android's charging. */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include "shim.h"

enum { DSP, ZTP, BAT, NDRIVERS };
static const char *const names[NDRIVERS] = {"DSP1", "ZTP1", "BAT1"};

struct drivers {
    uint32_t backlight;                      /* 0 until the firmware sets a level */
    uint32_t protection;
    uint32_t touch[32];                      /* ZTP1 item -> value */
    uint8_t charge[2];
};
static struct drivers *st;

__attribute__((constructor)) static void init(void) { st = z_shalloc(sizeof *st); }

uint32_t z_open_driver(const uint16_t *name) {
    for (int i = 0; i < NDRIVERS; i++) {
        int same = 1;
        for (int j = 0; same && j < 4; j++)
            same = (name[j] | (j < 3 ? 0x20 : 0)) == (names[i][j] | (j < 3 ? 0x20 : 0));
        if (same)
            return z_handle(K_DRIVER, (void *)(uintptr_t)(i + 1), 0);
    }
    return 0;
}

/* Each request once in the log, the first value it carried, and whether it was answered. */
static void told(int drv, uint32_t code, uint32_t value, uint32_t ok) {
    static uint32_t seen[32];
    static int nseen;
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    uint32_t key = code ^ (uint32_t)drv << 28;
    pthread_mutex_lock(&m);
    int i = 0;
    while (i < nseen && seen[i] != key)
        i++;
    if (i == nseen && nseen < 32) {
        seen[nseen++] = key;
        fprintf(stderr, "zrt: ioctl %s 0x%x (0x%x): %s\n", names[drv], code, value, ok ? "ok" : "not supported");
    }
    pthread_mutex_unlock(&m);
}

/* DeviceIoControl on a driver channel: 1, or 0 with the last error set. */
uint32_t z_driver_ioctl(void *data, uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout,
                        uint32_t nret) {
    int drv = (int)(uintptr_t)data - 1;
    uint32_t got = 0, ok = 1;
    if (drv == DSP && code == 0x100 && in && nin >= 4)
        __atomic_store_n(&st->backlight, U32(in)[0], __ATOMIC_RELAXED);
    else if (drv == DSP && (code == 0x102 || code == 0x105 || code == 0x108) && out && nout >= 4) {
        U32(out)[0] = code == 0x102 ? __atomic_load_n(&st->backlight, __ATOMIC_RELAXED) : 0;
        got = 4;
    } else if (drv == DSP && code == 0x104 && in && nin >= 4) {
        if (U32(in)[0]) {
            z_set_error(ERROR_NOT_SUPPORTED);
            ok = 0;
        }
    } else if (drv == DSP && code == 0x106 && in && nin >= 4)
        __atomic_store_n(&st->protection, U32(in)[0], __ATOMIC_RELAXED);
    else if (drv == ZTP && code == 0x103 && in && nin >= 8) {
        uint32_t item = U32(in)[0];
        if (item < 32)
            __atomic_store_n(&st->touch[item], U32(in)[1], __ATOMIC_RELAXED);
    } else if (drv == BAT && code == 0x291404 && in && nin >= 2)
        memcpy(st->charge, Z_MEM(in), 2);
    else {
        z_set_error(ERROR_NOT_SUPPORTED);
        ok = 0;
    }
    uint32_t value = got ? U32(out)[0] : in && nin >= 4 ? U32(in)[0] : in && nin >= 2 ? W16(in)[0] : 0;
    told(drv, code, value, ok);
    if (nret)
        U32(nret)[0] = got;
    return ok;
}
