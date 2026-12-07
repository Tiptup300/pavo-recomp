/* The wave output device's volume (MMSYSERR_NOERROR is 0). zam_serv sets it at start
 * (0x66666666: 40% on each channel, the low word left, the high word right); the stream
 * calls (waveOutOpen and the rest) come with playback. */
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

__attribute__((constructor)) static void init(void) {
    volume = z_shalloc(sizeof *volume);
    *volume = 0xffffffffu;
}
