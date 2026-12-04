/* A check of android/shim/printf.c's rules (WinCE's CRT): build with tools/ptest.py, which
 * runs it on the emulator. Firmware memory is a block mapped at 0x30000000. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include "shim.h"

uint32_t shim_StringCchPrintfW(uint32_t dest, uint32_t n, uint32_t fmt, ...);
uint32_t shim_StringCchPrintfA(uint32_t dest, uint32_t n, uint32_t fmt, ...);
uint32_t shim__snwprintf_s(uint32_t buf, uint32_t size, uint32_t count, uint32_t fmt, ...);
uint32_t shim_vswprintf_s(uint32_t buf, uint32_t size, uint32_t fmt, uint32_t list);

/* zrt and shim pieces printf.c doesn't use but shim.h declares are left undefined. */
static uint32_t top = 0x30000000;

static uint32_t wstr(const char *s) {
    uint32_t a = top;
    size_t n = strlen(s);
    for (size_t i = 0; i <= n; i++)
        W16(a)[i] = (uint8_t)s[i];
    top += (uint32_t)(2 * (n + 1) + 7) & ~7u;
    return a;
}

static uint32_t astr(const char *s) {
    uint32_t a = top;
    memcpy(Z_MEM(a), s, strlen(s) + 1);
    top += (uint32_t)(strlen(s) + 8) & ~7u;
    return a;
}

static int fails;

static void check(const char *what, uint32_t buf, const char *want) {
    char got[512];
    size_t i = 0;
    for (; W16(buf)[i] && i < 511; i++)
        got[i] = W16(buf)[i] < 0x80 ? (char)W16(buf)[i] : '?';
    got[i] = 0;
    if (strcmp(got, want)) {
        printf("FAIL %s: got \"%s\", want \"%s\"\n", what, got, want);
        fails++;
    }
}

static uint64_t bits(double d) {
    uint64_t v;
    memcpy(&v, &d, 8);
    return v;
}

int main(void) {
    if (mmap(Z_MEM(top), 0x100000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)
        == MAP_FAILED) {
        printf("can't map the test block\n");
        return 2;
    }
    uint32_t buf = top;
    top += 0x1000;
    uint32_t r;
    r = shim_StringCchPrintfW(buf, 128, wstr("Scene%03d"), (uint32_t)7);
    check("%03d", buf, "Scene007");
    if (r)
        printf("FAIL %%03d: hr 0x%x\n", r), fails++;
    shim_StringCchPrintfW(buf, 128, wstr("%s|%S|%hs|%ls|%c|%C"), wstr("wide"), astr("narrow"), astr("h"),
                          wstr("l"), (uint32_t)'W', (uint32_t)'N');
    check("strings", buf, "wide|narrow|h|l|W|N");
    shim_StringCchPrintfW(buf, 128, wstr("[%5s][%-5s][%.2s][%s]"), wstr("ab"), wstr("cd"), wstr("efgh"), 0u);
    check("string widths", buf, "[   ab][cd   ][ef][(null)]");
    shim_StringCchPrintfW(buf, 128, wstr("%d %i %u %x %X %o %5d %-5d| %05d %+d"), (uint32_t)-5, 6u,
                          0xffffffffu, 255u, 255u, 8u, 42u, 42u, (uint32_t)-42, 3u);
    check("integers", buf, "-5 6 4294967295 ff FF 10    42 42   | -0042 +3");
    shim_StringCchPrintfW(buf, 128, wstr("%I64d %I64x %lld %hd %hu"), (uint64_t)-1234567890123ll,
                          0x123456789abcull, 5ull, 0x12345u, 0x18000u);
    check("sizes", buf, "-1234567890123 123456789abc 5 9029 32768");
    shim_StringCchPrintfW(buf, 128, wstr("%p %#x %*d %.*d"), 0x1234abcu, 26u, 4u, 7u, 3u, 9u);
    check("pointer and stars", buf, "01234ABC 0x1a    7 009");
    shim_StringCchPrintfW(buf, 128, wstr("%f %.2f %e %g %G %10.3f|%-8.1f|"), bits(1.5), bits(2.345), bits(1.5),
                          bits(1e-5), bits(1e20), bits(3.14159), bits(2.0));
    check("floats", buf, "1.500000 2.35 1.500000e+000 1e-005 1E+020      3.142|2.0     |");
    shim_StringCchPrintfW(buf, 128, wstr("100%% %q"));
    check("percent", buf, "100% %q");
    r = shim_StringCchPrintfW(buf, 6, wstr("abcdefgh"));
    check("cut short", buf, "abcde");
    if (r != 0x8007007au)
        printf("FAIL cut short: hr 0x%x\n", r), fails++;
    r = shim_StringCchPrintfW(buf, 6, wstr("abcde"));
    if (r)
        printf("FAIL exact fit: hr 0x%x\n", r), fails++;
    r = shim__snwprintf_s(buf, 10, 0xffffffffu, wstr("%u"), 12345u);
    check("_snwprintf_s", buf, "12345");
    if (r != 5)
        printf("FAIL _snwprintf_s: %d\n", (int)r), fails++;
    r = shim__snwprintf_s(buf, 4, 0xffffffffu, wstr("%u"), 12345u);
    check("_snwprintf_s truncate", buf, "123");
    if (r != 0xffffffffu)
        printf("FAIL _snwprintf_s truncate: %d\n", (int)r), fails++;
    /* a firmware va_list: 32-bit words, the double 8-aligned */
    uint32_t list = top;
    top += 64;
    U32(list)[0] = 3;
    U32(list)[1] = 0;                        /* padding */
    uint64_t d = bits(0.25);
    memcpy(Z_MEM(list + 8), &d, 8);
    U32(list)[4] = wstr("x");
    shim_vswprintf_s(buf, 64, wstr("%d %.2f %s"), list);
    check("va_list", buf, "3 0.25 x");
    uint32_t abuf = top;
    top += 64;
    shim_StringCchPrintfA(abuf, 64, astr("%s-%S-%d"), astr("n"), wstr("w"), 9u);
    if (strcmp(Z_MEM(abuf), "n-w-9"))
        printf("FAIL narrow: got \"%s\"\n", (char *)Z_MEM(abuf)), fails++;
    printf(fails ? "printf_test: %d failed\n" : "printf_test: all passed\n", fails);
    return fails != 0;
}
