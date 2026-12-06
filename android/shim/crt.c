/* The C runtime: mem*, the ARM compiler's helpers (__rt_*), libm, rand, and the stack
 * cookie. The helpers' prototypes are the fixed headers' (tools/zt_harness.c's real()
 * has the same rules): __rt_sdiv and __rt_udiv take the divisor first and return the
 * quotient in the low word and the remainder in the high word. */
#include <math.h>
#include <string.h>
#include <sys/random.h>
#include "shim.h"

uint32_t shim_memset(uint32_t d, uint32_t c, uint32_t n) {
    memset(Z_MEM(d), (uint8_t)c, n);
    return d;
}

uint32_t shim_memcpy(uint32_t d, uint32_t s, uint32_t n) {
    memmove(Z_MEM(d), Z_MEM(s), n);
    return d;
}

uint32_t shim_memmove(uint32_t d, uint32_t s, uint32_t n) {
    memmove(Z_MEM(d), Z_MEM(s), n);
    return d;
}

uint32_t shim_memcmp(uint32_t a, uint32_t b, uint32_t n) {
    int r = memcmp(Z_MEM(a), Z_MEM(b), n);
    return r < 0 ? 0xffffffffu : r > 0;
}

/* ---- the ARM compiler's helpers ---- */

uint64_t shim___rt_udiv(uint32_t d, uint32_t x) {
    if (!d)
        z_stop("__rt_udiv: division by zero");
    return (uint64_t)(x % d) << 32 | x / d;
}

uint64_t shim___rt_sdiv(uint32_t d, uint32_t x) {
    uint32_t q, m;
    if (!d)
        z_stop("__rt_sdiv: division by zero");
    if ((int32_t)d == -1) {                  /* INT_MIN / -1 wraps */
        q = 0u - x;
        m = 0;
    } else {
        q = (uint32_t)((int32_t)x / (int32_t)d);
        m = (uint32_t)((int32_t)x % (int32_t)d);
    }
    return (uint64_t)m << 32 | q;
}

int64_t shim___rt_sdiv64by64(int64_t x, int64_t d) {
    if (!d)
        z_stop("__rt_sdiv64by64: division by zero");
    return d == -1 ? (int64_t)(0 - (uint64_t)x) : x / d;
}

uint64_t shim___rt_udiv64by64(uint64_t x, uint64_t d) {
    if (!d)
        z_stop("__rt_udiv64by64: division by zero");
    return x / d;
}

int64_t shim___rt_srsh(int64_t x, uint32_t n) { return n >= 64 ? x >> 63 : x >> n; }
double shim___i64tod(int64_t x) { return (double)x; }
double shim___u64tod(uint64_t x) { return (double)x; }

/* ---- libm ---- */

float shim_fabsf(float x) { return fabsf(x); }
float shim_sqrtf(float x) { return sqrtf(x); }
float shim_fmodf(float x, float y) { return fmodf(x, y); }
double shim_fabs(double x) { return fabs(x); }
double shim_ceil(double x) { return ceil(x); }
double shim_floor(double x) { return floor(x); }
double shim_sin(double x) { return sin(x); }
double shim_cos(double x) { return cos(x); }
double shim_acos(double x) { return acos(x); }
double shim_atan2(double y, double x) { return atan2(y, x); }
double shim_log(double x) { return log(x); }
double shim_pow(double x, double y) { return pow(x, y); }
uint32_t shim__finite(double x) { return isfinite(x) != 0; }

double shim_modf(double x, uint32_t whole) {
    double w, r = modf(x, &w);
    memcpy(Z_MEM(whole), &w, sizeof w);
    return r;
}

/* ---- rand: the MSVC generator (15 bits, RAND_MAX 0x7fff), its seed per thread ---- */

static _Thread_local uint32_t seed = 1;

void shim_srand(uint32_t s) { seed = s; }

uint32_t shim_rand(void) {
    seed = seed * 214013u + 2531011u;
    return seed >> 16 & 0x7fff;
}

/* ---- the stack cookie and the runtime's fatal ends ---- */

uint32_t shim___security_gen_cookie2(void) {
    uint32_t c;
    if (getrandom(&c, sizeof c, 0) != sizeof c || !c)
        c = 0x2b992ddfu;                     /* the MSVC runtime's default cookie */
    return c;
}

void shim___report_gsfailure(void) {
    z_stop("__report_gsfailure: a stack cookie was overwritten");
}

uint32_t shim__purecall(void) {
    z_stop("_purecall: a call through a pure virtual function");
}

/* qsort(base, n, size, compare): compare is a firmware function, called through z_call with
 * the two elements' addresses (xuidll sorts with it). A heap sort: no extra memory, and
 * like Microsoft's quicksort it doesn't keep equal elements in order. */
static void swap_bytes(uint8_t *a, uint8_t *b, uint32_t size) {
    while (size--) {
        uint8_t t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

static void sift(uint32_t base, uint32_t size, z_fn *cmp, uint32_t root, uint32_t n) {
    for (;;) {
        uint32_t child = 2 * root + 1;
        if (child >= n)
            return;
        if (child + 1 < n && (int32_t)cmp(base + child * size, base + (child + 1) * size) < 0)
            child++;
        if ((int32_t)cmp(base + root * size, base + child * size) >= 0)
            return;
        swap_bytes(Z_MEM(base + root * size), Z_MEM(base + child * size), size);
        root = child;
    }
}

uint32_t shim_qsort(uint32_t base, uint32_t n, uint32_t size, uint32_t compare) {
    if (n < 2 || !size)
        return 0;
    z_fn *cmp = z_call(compare);
    for (uint32_t i = n / 2; i-- > 0;)
        sift(base, size, cmp, i, n);
    for (uint32_t end = n - 1; end > 0; end--) {
        swap_bytes(Z_MEM(base), Z_MEM(base + end * size), size);
        sift(base, size, cmp, 0, end);
    }
    return 0;
}
