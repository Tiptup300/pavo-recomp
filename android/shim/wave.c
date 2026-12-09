/* The wave output device's volume (MMSYSERR_NOERROR is 0). zam_serv sets it at start
 * (0x66666666: 40% on each channel, the low word left, the high word right); the stream
 * calls (waveOutOpen and the rest) come with playback. The music player (dshow.c) plays
 * at this volume: z_wave_volume. Under the host app ZVOLUME=phone leaves the volume to
 * Android's own (its buttons and overlay, MainActivity.kt): the device plays at full. */
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

static uint32_t *volume;

uint32_t shim_waveOutSetVolume(uint32_t hwo, uint32_t v) {
    __atomic_store_n(volume, v, __ATOMIC_RELAXED);
    return 0;
}

uint32_t shim_waveOutGetVolume(uint32_t hwo, uint32_t out) {
    if (!out)
        return 11;                           /* MMSYSERR_INVALPARAM */
    U32(out)[0] = __atomic_load_n(volume, __ATOMIC_RELAXED);
    return 0;
}

/* The device volume (the left channel's word) as a level in millibels, 0 at full. */
int32_t z_wave_volume(void) {
    static int phone = -1;
    if (phone < 0)
        phone = getenv("ZVOLUME") && !strcmp(getenv("ZVOLUME"), "phone");
    if (phone)
        return 0;
    uint32_t left = __atomic_load_n(volume, __ATOMIC_RELAXED) & 0xffff;
    return left ? (int32_t)lrint(2000.0 * log10(left / 65535.0)) : -10000;
}

/* The gain on top (1028), in millibels: a song plays louder than full through its own
 * decoding and a limiter (sound.c). What drives it is the owner's choice, still open (the
 * Zune's volume steps, 30 as +15 dB, 15 as 0, 0 as -15, are no longer the phone's buttons
 * since 1008); until then $ZGAIN, for the tests, else 0. */
int32_t z_wave_gain(void) {
    static int32_t gain = -1;
    if (gain < 0) {
        const char *e = getenv("ZGAIN");
        gain = e ? atoi(e) : 0;
        if (gain < 0 || gain > 2400)
            gain = 0;
    }
    return gain;
}

__attribute__((constructor)) static void init(void) {
    volume = z_shalloc(sizeof *volume);
    *volume = 0xffffffffu;
}
