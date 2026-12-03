/* Time: the tick count and the performance counter, both from the monotonic clock. The
 * performance counter counts microseconds. */
#include <string.h>
#include <time.h>
#include "shim.h"

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

uint32_t shim_GetTickCount(void) { return (uint32_t)(now_ns() / 1000000u); }

uint32_t shim_QueryPerformanceFrequency(uint32_t out) {
    uint64_t f = 1000000u;
    memcpy(Z_MEM(out), &f, sizeof f);
    return 1;
}

uint32_t shim_QueryPerformanceCounter(uint32_t out) {
    uint64_t c = now_ns() / 1000u;
    memcpy(Z_MEM(out), &c, sizeof c);
    return 1;
}
