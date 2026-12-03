/* Wide strings: WinCE's wchar_t is 16 bits (Android's is 32), so every wcs* function is
 * written here over 16-bit units. Case and class follow bionic's tow* and isw* on each
 * unit; number parsing takes ASCII digits only. Compares return -1, 0 or 1. The _s
 * functions report a short buffer with ERANGE and an empty string (where MSVC's runtime
 * would also call its invalid-parameter handler), and log it. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>
#include "shim.h"

#define STRUNCATE 80
#define TRUNCATE  0xffffffffu                /* _TRUNCATE */

static uint16_t lower(uint16_t c) { return c >= 0xd800 && c < 0xe000 ? c : (uint16_t)towlower(c); }
static uint16_t upper(uint16_t c) { return c >= 0xd800 && c < 0xe000 ? c : (uint16_t)towupper(c); }
static uint32_t sign(int d) { return d < 0 ? 0xffffffffu : d > 0; }

static uint32_t wnlen(const uint16_t *s, uint32_t max) {
    uint32_t n = 0;
    while (n < max && s[n])
        n++;
    return n;
}

uint32_t z_wlen(uint32_t s) { return wnlen(W16(s), 0xffffffffu); }
uint32_t shim_wcslen(uint32_t s) { return z_wlen(s); }
uint32_t shim_wcsnlen(uint32_t s, uint32_t max) { return wnlen(W16(s), max); }

static uint32_t compare(uint32_t a, uint32_t b, uint32_t n, int fold) {
    const uint16_t *x = W16(a), *y = W16(b);
    for (uint32_t i = 0; i < n; i++) {
        uint16_t p = fold ? lower(x[i]) : x[i], q = fold ? lower(y[i]) : y[i];
        if (p != q)
            return sign(p - q);
        if (!p)
            break;
    }
    return 0;
}

uint32_t shim_wcscmp(uint32_t a, uint32_t b) { return compare(a, b, 0xffffffffu, 0); }
uint32_t shim_wcsncmp(uint32_t a, uint32_t b, uint32_t n) { return compare(a, b, n, 0); }
uint32_t shim__wcsicmp(uint32_t a, uint32_t b) { return compare(a, b, 0xffffffffu, 1); }
uint32_t shim__wcsnicmp(uint32_t a, uint32_t b, uint32_t n) { return compare(a, b, n, 1); }

uint32_t shim_wcschr(uint32_t s, uint32_t c) {
    for (const uint16_t *p = W16(s);; p++, s += 2) {
        if (*p == (uint16_t)c)
            return s;
        if (!*p)
            return 0;
    }
}

uint32_t shim_wcsrchr(uint32_t s, uint32_t c) {
    uint32_t found = 0;
    for (const uint16_t *p = W16(s);; p++, s += 2) {
        if (*p == (uint16_t)c)
            found = s;
        if (!*p)
            return found;
    }
}

uint32_t shim_wcsstr(uint32_t s, uint32_t sub) {
    const uint16_t *q = W16(sub);
    for (const uint16_t *p = W16(s);; p++, s += 2) {
        uint32_t i = 0;
        while (q[i] && p[i] == q[i])
            i++;
        if (!q[i])
            return s;
        if (!*p)
            return 0;
    }
}

uint32_t shim_wcspbrk(uint32_t s, uint32_t set) {
    for (const uint16_t *p = W16(s); *p; p++, s += 2)
        for (const uint16_t *q = W16(set); *q; q++)
            if (*p == *q)
                return s;
    return 0;
}

/* ---- the _s copies ---- */

static uint32_t too_small(const char *fn, uint16_t *d) {
    fprintf(stderr, "zrt: %s: the buffer is too small\n", fn);
    d[0] = 0;
    return ERANGE;
}

static uint32_t copy_s(const char *fn, uint32_t dst, uint32_t size, uint32_t src, uint32_t count) {
    uint16_t *d = W16(dst);
    if (!dst || !size)
        return EINVAL;
    if (!src) {
        d[0] = 0;
        return EINVAL;
    }
    uint32_t n = wnlen(W16(src), count);
    if (count == TRUNCATE && n >= size) {
        memmove(d, W16(src), 2 * (size - 1));
        d[size - 1] = 0;
        return STRUNCATE;
    }
    if (n >= size)
        return too_small(fn, d);
    memmove(d, W16(src), 2 * n);
    d[n] = 0;
    return 0;
}

uint32_t shim_wcscpy_s(uint32_t d, uint32_t size, uint32_t s) { return copy_s("wcscpy_s", d, size, s, 0xfffffffeu); }
uint32_t shim_wcsncpy_s(uint32_t d, uint32_t size, uint32_t s, uint32_t n) { return copy_s("wcsncpy_s", d, size, s, n); }

uint32_t shim_wcscat_s(uint32_t dst, uint32_t size, uint32_t src) {
    if (!dst || !size)
        return EINVAL;
    uint32_t n = wnlen(W16(dst), size);
    if (n == size) {
        W16(dst)[0] = 0;
        return EINVAL;
    }
    uint32_t r = copy_s("wcscat_s", dst + 2 * n, size - n, src, 0xfffffffeu);
    if (r)
        W16(dst)[0] = 0;
    return r;
}

uint32_t shim__wcslwr_s(uint32_t s, uint32_t size) {
    if (!s)
        return EINVAL;
    uint16_t *p = W16(s);
    uint32_t n = wnlen(p, size);
    if (n == size) {
        if (size)
            p[0] = 0;
        return EINVAL;
    }
    for (uint32_t i = 0; i < n; i++)
        p[i] = lower(p[i]);
    return 0;
}

/* ---- case and class ---- */

uint32_t shim_towlower(uint32_t c) { return lower((uint16_t)c); }
uint32_t shim_towupper(uint32_t c) { return upper((uint16_t)c); }

/* MSVC's classes: _UPPER 1, _LOWER 2, _DIGIT 4, _SPACE 8, _PUNCT 0x10, _CONTROL 0x20,
 * _BLANK 0x40, _HEX 0x80, and 0x100 for any letter (_ALPHA is 0x103). */
uint32_t shim_iswctype(uint32_t c, uint32_t type) {
    uint16_t u = (uint16_t)c;
    uint32_t m = 0;
    if (u == 0xffff)                         /* WEOF */
        return 0;
    m |= iswupper(u) ? 0x1 : 0;
    m |= iswlower(u) ? 0x2 : 0;
    m |= u >= '0' && u <= '9' ? 0x4 : 0;
    m |= iswspace(u) ? 0x8 : 0;
    m |= iswpunct(u) ? 0x10 : 0;
    m |= iswcntrl(u) ? 0x20 : 0;
    m |= u == ' ' || u == '\t' ? 0x40 : 0;
    m |= iswxdigit(u) ? 0x80 : 0;
    m |= iswalpha(u) ? 0x100 : 0;
    return m & (type & 0xffff);
}

static void change_case(uint16_t *p, uint32_t n, int up) {
    for (uint32_t i = 0; i < n; i++)
        p[i] = up ? upper(p[i]) : lower(p[i]);
}

uint32_t shim_CharLowerBuffW(uint32_t s, uint32_t n) { change_case(W16(s), n, 0); return n; }
uint32_t shim_CharUpperBuffW(uint32_t s, uint32_t n) { change_case(W16(s), n, 1); return n; }

/* CharLowerW and CharUpperW take a string, or one character in the low word. */
uint32_t shim_CharLowerW(uint32_t s) {
    if (s < 0x10000)
        return lower((uint16_t)s);
    change_case(W16(s), z_wlen(s), 0);
    return s;
}

uint32_t shim_CharUpperW(uint32_t s) {
    if (s < 0x10000)
        return upper((uint16_t)s);
    change_case(W16(s), z_wlen(s), 1);
    return s;
}

/* ---- numbers ---- */

/* wcstol and wcstoul: spaces, a sign, a 0x or 0 prefix by base, digits. 32-bit results:
 * wcstol saturates at LONG_MIN and LONG_MAX, wcstoul at ULONG_MAX and negates for '-'. */
static uint32_t to_long(uint32_t str, uint32_t endp, int base, int is_signed) {
    const uint16_t *s = W16(str), *p = s;
    uint64_t v = 0;
    int neg = 0, over = 0, any = 0;
    while (*p && iswspace(*p))
        p++;
    if (*p == '-' || *p == '+')
        neg = *p++ == '-';
    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] | 0x20) == 'x') {
        p += 2;
        base = 16;
    } else if (base == 0)
        base = p[0] == '0' ? 8 : 10;
    for (;; p++) {
        int d = *p >= '0' && *p <= '9' ? *p - '0' : (*p | 0x20) >= 'a' && (*p | 0x20) <= 'z' ? (*p | 0x20) - 'a' + 10 : 99;
        if (d >= base || base < 2 || base > 36)
            break;
        any = 1;
        v = v * base + d;
        if (v > 0xffffffffu)
            over = 1, v = 0xffffffffu;
    }
    if (!any)
        p = s;
    if (endp)
        U32(endp)[0] = str + 2 * (uint32_t)(p - s);
    if (is_signed) {
        if (over || v > (neg ? 0x80000000u : 0x7fffffffu))
            return neg ? 0x80000000u : 0x7fffffffu;
        return neg ? 0u - (uint32_t)v : (uint32_t)v;
    }
    if (over)
        return 0xffffffffu;
    return neg ? 0u - (uint32_t)v : (uint32_t)v;
}

uint32_t shim_wcstol(uint32_t s, uint32_t endp, uint32_t base) { return to_long(s, endp, (int)base, 1); }
uint32_t shim_wcstoul(uint32_t s, uint32_t endp, uint32_t base) { return to_long(s, endp, (int)base, 0); }
uint32_t shim__wtol(uint32_t s) { return to_long(s, 0, 10, 1); }

/* wcstod: decimal only (WinCE's runtime predates hex floats, inf and nan). */
double shim_wcstod(uint32_t str, uint32_t endp) {
    const uint16_t *s = W16(str);
    char buf[128], *end;
    uint32_t n = 0;
    while (n < sizeof buf - 1 && s[n] && (iswspace(s[n]) || (s[n] < 0x80 && strchr("0123456789+-.eE", s[n]))))
        buf[n] = (char)s[n], n++;
    buf[n] = 0;
    double v = strtod(buf, &end);
    if (endp)
        U32(endp)[0] = str + 2 * (uint32_t)(end - buf);
    return v;
}

static uint32_t to_wide(uint64_t v, int neg, uint32_t dst, uint32_t size, uint32_t radix) {
    char tmp[72];
    uint32_t n = 0;
    if (!dst || !size)
        return EINVAL;
    W16(dst)[0] = 0;
    if (radix < 2 || radix > 36)
        return EINVAL;
    do
        tmp[n++] = "0123456789abcdefghijklmnopqrstuvwxyz"[v % radix];
    while (v /= radix);
    if (neg)
        tmp[n++] = '-';
    if (n >= size)
        return ERANGE;
    for (uint32_t i = 0; i < n; i++)
        W16(dst)[i] = (uint8_t)tmp[n - 1 - i];
    W16(dst)[n] = 0;
    return 0;
}

uint32_t shim__itow_s(uint32_t v, uint32_t d, uint32_t size, uint32_t radix) {
    int neg = radix == 10 && (int32_t)v < 0;
    return to_wide(neg ? 0u - v : v, neg, d, size, radix);
}

uint32_t shim__ltow_s(uint32_t v, uint32_t d, uint32_t size, uint32_t radix) { return shim__itow_s(v, d, size, radix); }

/* ---- strsafe: StringCch* ---- */

#define MAX_CCH        2147483647u
#define S_OK           0u
#define E_INVALID      0x80070057u           /* STRSAFE_E_INVALID_PARAMETER */
#define E_INSUFFICIENT 0x8007007au           /* STRSAFE_E_INSUFFICIENT_BUFFER */
#define IGNORE_NULLS     0x100u
#define FILL_BEHIND_NULL 0x200u
#define FILL_ON_FAILURE  0x400u
#define NULL_ON_FAILURE  0x800u
#define NO_TRUNCATION    0x1000u

/* Copy up to max units of s (unit size k: 1 or 2) into d, which has room for cch (>= 1)
 * with the terminator; *n gets the units written. */
static uint32_t cch_copy(uint8_t *d, uint32_t cch, const uint8_t *s, uint32_t max, uint32_t k, uint32_t *n) {
    uint32_t i = 0;
    for (; i < cch - 1 && i < max; i++) {
        uint16_t c = k == 2 ? ((const uint16_t *)s)[i] : s[i];
        if (!c)
            break;
        memcpy(d + k * i, s + k * i, k);
    }
    memset(d + k * i, 0, k);
    *n = i;
    if (i == cch - 1 && i < max && (k == 2 ? ((const uint16_t *)s)[i] : s[i]))
        return E_INSUFFICIENT;
    return S_OK;
}

static uint32_t cch_length(const uint8_t *s, uint32_t max, uint32_t k, uint32_t out) {
    uint32_t n = 0, r = S_OK;
    if (!s || max > MAX_CCH)
        r = E_INVALID;
    else {
        while (n < max && (k == 2 ? ((const uint16_t *)s)[n] : s[n]))
            n++;
        if (n == max)
            r = E_INVALID;
    }
    if (out)
        U32(out)[0] = r ? 0 : n;
    return r;
}

uint32_t shim_StringCchLengthW(uint32_t s, uint32_t max, uint32_t out) { return cch_length(s ? Z_MEM(s) : 0, max, 2, out); }
uint32_t shim_StringCchLengthA(uint32_t s, uint32_t max, uint32_t out) { return cch_length(s ? Z_MEM(s) : 0, max, 1, out); }

static uint32_t cch_copy_n(uint32_t d, uint32_t cch, uint32_t s, uint32_t max, uint32_t k) {
    uint32_t n;
    if (!cch || cch > MAX_CCH)
        return E_INVALID;
    if (max > MAX_CCH) {
        memset(Z_MEM(d), 0, k);
        return E_INVALID;
    }
    return cch_copy(Z_MEM(d), cch, Z_MEM(s), max, k, &n);
}

uint32_t shim_StringCchCopyW(uint32_t d, uint32_t cch, uint32_t s) { return cch_copy_n(d, cch, s, MAX_CCH, 2); }
uint32_t shim_StringCchCopyA(uint32_t d, uint32_t cch, uint32_t s) { return cch_copy_n(d, cch, s, MAX_CCH, 1); }
uint32_t shim_StringCchCopyNW(uint32_t d, uint32_t cch, uint32_t s, uint32_t n) { return cch_copy_n(d, cch, s, n, 2); }

uint32_t shim_StringCchCatW(uint32_t d, uint32_t cch, uint32_t s) {
    if (!cch || cch > MAX_CCH)
        return E_INVALID;
    uint32_t len = wnlen(W16(d), cch);
    if (len == cch)
        return E_INVALID;
    return cch_copy_n(d + 2 * len, cch - len, s, MAX_CCH, 2);
}

/* The Ex forms: the end pointer and the room left, and the flags' low byte as a fill. */
static uint32_t cch_ex(uint32_t d, uint32_t cch, uint32_t s, uint32_t pend, uint32_t prem, uint32_t flags, int cat) {
    uint32_t r = S_OK, len = 0, n = 0;
    static const uint16_t empty = 0;
    const uint8_t *src = s ? Z_MEM(s) : (const uint8_t *)&empty;
    if (flags & ~0x1fffu || cch > MAX_CCH || (!s && !(flags & IGNORE_NULLS)) || (!d && cch))
        r = E_INVALID;
    else if (cat && (len = wnlen(W16(d), cch)) == cch && cch)
        r = E_INVALID;
    else if (!cch)
        r = !d && !(flags & IGNORE_NULLS) ? E_INVALID : *(const uint16_t *)src ? E_INSUFFICIENT : S_OK;
    else {
        r = cch_copy(Z_MEM(d + 2 * len), cch - len, src, MAX_CCH, 2, &n);
        n += len;
        if (!r && (flags & FILL_BEHIND_NULL) && cch - n > 1)
            memset(W16(d) + n + 1, flags & 0xff, 2 * (cch - n - 1));
    }
    if (r && d && cch) {
        if (flags & FILL_ON_FAILURE) {
            memset(W16(d), flags & 0xff, 2 * cch);
            n = flags & 0xff ? cch - 1 : 0;
            W16(d)[n] = 0;
        }
        if (flags & (NULL_ON_FAILURE | NO_TRUNCATION)) {
            n = cat && (flags & NO_TRUNCATION) && !(flags & NULL_ON_FAILURE) ? len : 0;
            W16(d)[n] = 0;
        }
    }
    if (r == S_OK || r == E_INSUFFICIENT) {
        if (pend)
            U32(pend)[0] = d + 2 * n;
        if (prem)
            U32(prem)[0] = cch - n;
    }
    return r;
}

uint32_t shim_StringCchCopyExW(uint32_t d, uint32_t cch, uint32_t s, uint32_t pend, uint32_t prem, uint32_t flags) {
    return cch_ex(d, cch, s, pend, prem, flags, 0);
}

uint32_t shim_StringCchCatExW(uint32_t d, uint32_t cch, uint32_t s, uint32_t pend, uint32_t prem, uint32_t flags) {
    return cch_ex(d, cch, s, pend, prem, flags, 1);
}
