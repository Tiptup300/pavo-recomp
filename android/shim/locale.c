/* The user's locale (English, United States: 0x409, until the shell sets another), code
 * pages and string comparison.
 *
 * Code pages: UTF-8 (65001, surrogate pairs as one 4-byte sequence) and Windows-1252 for
 * everything else (CP_ACP, CP_OEMCP and 1252 itself: WinCE's US ANSI page). */
#include <stdio.h>
#include <string.h>
#include "shim.h"

#define CP_UTF8 65001u
#define LOCALE_USER_DEFAULT 0x400u

static uint32_t user_lcid = 0x409;

uint32_t shim_GetUserDefaultLCID(void) { return __atomic_load_n(&user_lcid, __ATOMIC_RELAXED); }

uint32_t shim_SetUserDefaultLCID(uint32_t lcid) {
    __atomic_store_n(&user_lcid, lcid, __ATOMIC_RELAXED);
    return 1;
}

/* Windows-1252's 0x80-0x9f; the five unassigned bytes map to themselves, as Windows does. */
static const uint16_t cp1252[32] = {
    0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d,
    0x017d, 0x008f, 0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a,
    0x0153, 0x009d, 0x017e, 0x0178};

static int to_1252(uint32_t c) {
    if (c < 0x80 || (c >= 0xa0 && c <= 0xff))
        return (int)c;
    for (int i = 0; i < 32; i++)
        if (cp1252[i] == c)
            return 0x80 + i;
    return -1;
}

/* Bytes into dst (size 0: only count), 0 and ERROR_INSUFFICIENT_BUFFER when it's short. */
static uint32_t put_bytes(uint8_t *dst, uint32_t size, uint32_t *n, const uint8_t *b, uint32_t k) {
    if (size && *n + k > size)
        return 0;
    if (size)
        memcpy(dst + *n, b, k);
    *n += k;
    return 1;
}

uint32_t shim_WideCharToMultiByte(uint32_t cp, uint32_t flags, uint32_t src, uint32_t count, uint32_t dst,
                                  uint32_t size, uint32_t defchar, uint32_t used_default) {
    const uint16_t *w = W16(src);
    uint32_t len = count == 0xffffffffu ? z_wlen(src) + 1 : count, n = 0;
    int used = 0;
    if (!src || (int32_t)size < 0 || (size && !dst)) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint8_t *out = size ? (uint8_t *)Z_MEM(dst) : 0;
    for (uint32_t i = 0; i < len; i++) {
        uint32_t c = w[i];
        uint8_t b[4];
        uint32_t k;
        if (cp == CP_UTF8) {
            if (c >= 0xd800 && c < 0xdc00 && i + 1 < len && w[i + 1] >= 0xdc00 && w[i + 1] < 0xe000)
                c = 0x10000 + ((c - 0xd800) << 10) + (w[++i] - 0xdc00);
            else if (c >= 0xd800 && c < 0xe000)
                c = 0xfffd;
            if (c < 0x80)
                b[0] = (uint8_t)c, k = 1;
            else if (c < 0x800)
                b[0] = (uint8_t)(0xc0 | c >> 6), b[1] = (uint8_t)(0x80 | (c & 0x3f)), k = 2;
            else if (c < 0x10000)
                b[0] = (uint8_t)(0xe0 | c >> 12), b[1] = (uint8_t)(0x80 | (c >> 6 & 0x3f)),
                b[2] = (uint8_t)(0x80 | (c & 0x3f)), k = 3;
            else
                b[0] = (uint8_t)(0xf0 | c >> 18), b[1] = (uint8_t)(0x80 | (c >> 12 & 0x3f)),
                b[2] = (uint8_t)(0x80 | (c >> 6 & 0x3f)), b[3] = (uint8_t)(0x80 | (c & 0x3f)), k = 4;
        } else {
            int x = to_1252(c);
            if (x < 0) {
                x = defchar ? *(uint8_t *)Z_MEM(defchar) : '?';
                used = 1;
            }
            b[0] = (uint8_t)x;
            k = 1;
        }
        if (!put_bytes(out, size, &n, b, k)) {
            z_set_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
    }
    if (used_default)
        U32(used_default)[0] = used;
    return n;
}

uint32_t shim_MultiByteToWideChar(uint32_t cp, uint32_t flags, uint32_t src, uint32_t count, uint32_t dst,
                                  uint32_t size) {
    const uint8_t *s = Z_MEM(src);
    uint32_t len = count == 0xffffffffu ? (uint32_t)strlen((const char *)s) + 1 : count, n = 0;
    if (!src || (int32_t)size < 0 || (size && !dst)) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint16_t *out = size ? W16(dst) : 0;
    for (uint32_t i = 0; i < len;) {
        uint32_t c = s[i++];
        if (cp == CP_UTF8 && c >= 0x80) {
            int k = c >= 0xf0 && c < 0xf8 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : -1;
            uint32_t v = k == 3 ? c & 7 : k == 2 ? c & 15 : c & 31;
            int j = 0;
            for (; j < k && i < len && (s[i] & 0xc0) == 0x80; j++)
                v = v << 6 | (s[i++] & 0x3f);
            c = k < 0 || j < k ? 0xfffd : v;
        } else if (cp != CP_UTF8 && c >= 0x80 && c < 0xa0)
            c = cp1252[c - 0x80];
        uint16_t u[2];
        uint32_t m = 1;
        if (c >= 0x10000 && c < 0x110000) {
            u[0] = (uint16_t)(0xd800 + ((c - 0x10000) >> 10));
            u[1] = (uint16_t)(0xdc00 + ((c - 0x10000) & 0x3ff));
            m = 2;
        } else
            u[0] = (uint16_t)(c < 0x110000 ? c : 0xfffd);
        if (size && n + m > size) {
            z_set_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if (size)
            memcpy(out + n, u, 2 * m);
        n += m;
    }
    return n;
}

/* CPINFO: {MaxCharSize, DefaultChar[2], LeadByte[12]}. */
uint32_t shim_GetCPInfo(uint32_t cp, uint32_t info) {
    uint8_t d[18] = {0};
    d[0] = cp == CP_UTF8 ? 4 : 1;
    d[4] = '?';
    memcpy(Z_MEM(info), d, sizeof d);
    return 1;
}

/* CompareStringW: CSTR_LESS_THAN 1, CSTR_EQUAL 2, CSTR_GREATER_THAN 3; NORM_IGNORECASE (1)
 * folds A-Z and Latin-1's letters. Ordinal otherwise: no linguistic sort. */
static uint32_t fold(uint32_t c) {
    if ((c >= 'A' && c <= 'Z') || (c >= 0xc0 && c <= 0xde && c != 0xd7))
        return c + 0x20;
    return c;
}

uint32_t shim_CompareStringW(uint32_t lcid, uint32_t flags, uint32_t a, uint32_t na, uint32_t b, uint32_t nb) {
    if (!a || !b) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const uint16_t *x = W16(a), *y = W16(b);
    uint32_t la = (int32_t)na < 0 ? z_wlen(a) : na, lb = (int32_t)nb < 0 ? z_wlen(b) : nb;
    for (uint32_t i = 0; i < la && i < lb; i++) {
        uint32_t c = x[i], d = y[i];
        if (flags & 1)
            c = fold(c), d = fold(d);
        if (c != d)
            return c < d ? 1 : 3;
    }
    return la < lb ? 1 : la > lb ? 3 : 2;
}

/* GetLocaleInfoW for English (United States); a type not here is logged once per type. */
uint32_t shim_GetLocaleInfoW(uint32_t lcid, uint32_t type, uint32_t buf, uint32_t n) {
    const char *v = 0;
    switch (type & 0xffff) {
    case 0x01: v = "0409"; break;                    /* LOCALE_ILANGUAGE */
    case 0x02: v = "English (United States)"; break; /* LOCALE_SLANGUAGE */
    case 0x03: v = "ENU"; break;                     /* LOCALE_SABBREVLANGNAME */
    case 0x04: v = "English"; break;                 /* LOCALE_SNATIVELANGNAME */
    case 0x05: v = "1"; break;                       /* LOCALE_ICOUNTRY */
    case 0x06: v = "United States"; break;           /* LOCALE_SCOUNTRY */
    case 0x07: v = "USA"; break;                     /* LOCALE_SABBREVCTRYNAME */
    case 0x0b: v = "437"; break;                     /* LOCALE_IDEFAULTCODEPAGE */
    case 0x0c: v = ","; break;                       /* LOCALE_SLIST */
    case 0x0d: v = "1"; break;                       /* LOCALE_IMEASURE: U.S. */
    case 0x0e: v = "."; break;                       /* LOCALE_SDECIMAL */
    case 0x0f: v = ","; break;                       /* LOCALE_STHOUSAND */
    case 0x10: v = "3;0"; break;                     /* LOCALE_SGROUPING */
    case 0x14: v = "$"; break;                       /* LOCALE_SCURRENCY */
    case 0x1d: v = "/"; break;                       /* LOCALE_SDATE */
    case 0x1e: v = ":"; break;                       /* LOCALE_STIME */
    case 0x1f: v = "M/d/yyyy"; break;                /* LOCALE_SSHORTDATE */
    case 0x20: v = "dddd, MMMM dd, yyyy"; break;     /* LOCALE_SLONGDATE */
    case 0x23: v = "0"; break;                       /* LOCALE_ITIME: 12-hour */
    case 0x28: v = "AM"; break;                      /* LOCALE_S1159 */
    case 0x29: v = "PM"; break;                      /* LOCALE_S2359 */
    case 0x1004: v = "1252"; break;                  /* LOCALE_IDEFAULTANSICODEPAGE */
    case 0x1003: v = "h:mm:ss tt"; break;            /* LOCALE_STIMEFORMAT */
    case 0x59: v = "en"; break;                      /* LOCALE_SISO639LANGNAME */
    case 0x5a: v = "US"; break;                      /* LOCALE_SISO3166CTRYNAME */
    case 0x5c: v = "en-US"; break;                   /* LOCALE_SNAME */
    }
    if (!v) {
        static uint32_t told[32];
        static int ntold;
        int i = 0;
        while (i < ntold && told[i] != type)
            i++;
        if (i == ntold && ntold < 32) {
            told[ntold++] = type;
            fprintf(stderr, "zrt: GetLocaleInfoW(0x%x, 0x%x): not shimmed\n", lcid, type);
        }
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint32_t len = (uint32_t)strlen(v) + 1;
    if (!n)
        return len;
    if (n < len) {
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (uint32_t i = 0; i < len; i++)
        W16(buf)[i] = (uint8_t)v[i];
    return len;
}
