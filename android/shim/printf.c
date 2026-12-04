/* The printf family, with the rules of WinCE's C runtime (Microsoft's):
 *
 *   - in a wide format, %s and %c take a wide (16-bit) string or character and %S and %C a
 *     narrow one; in a narrow format it's the other way round. %hs and %hc are always
 *     narrow, %ls, %ws, %lc and %wc always wide. A null string prints "(null)";
 *   - %I64d (and %lld) takes a 64-bit integer, %I32d a 32-bit one; %h and %hh narrow it;
 *   - %p prints 8 upper-case hex digits, no "0x";
 *   - %e, %E, %g and %G write the exponent with 3 digits (1.500000e+000).
 *
 * Where the arguments come from: a call from the C passes each one in a 64-bit vararg slot
 * (ZuneFixProtos rule F types every argument of a literal format as a 32- or 64-bit
 * integer; a double arrives as its bits); the v* functions get a firmware va_list instead,
 * a pointer to 32-bit words with 64-bit values 8-aligned, as the Zune's compiler laid them
 * out. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "shim.h"

#define S_OK 0u
#define STRSAFE_E_INSUFFICIENT_BUFFER 0x8007007au
#define STRSAFE_E_INVALID_PARAMETER 0x80070057u
#define STRSAFE_MAX_CCH 2147483647u
#define TRUNCATE 0xffffffffu

struct args { va_list *ap; uint32_t p; };    /* p != 0: a firmware va_list */

static uint32_t arg32(struct args *a) {
    if (!a->ap) {
        uint32_t v = U32(a->p)[0];
        a->p += 4;
        return v;
    }
    return (uint32_t)va_arg(*a->ap, uint64_t);
}

static uint64_t arg64(struct args *a) {
    if (!a->ap) {
        uint64_t v;
        a->p = (a->p + 7) & ~7u;
        memcpy(&v, Z_MEM(a->p), 8);
        a->p += 8;
        return v;
    }
    return va_arg(*a->ap, uint64_t);
}

/* The output: units (16-bit when wide, else bytes) up to cap kept, n counts them all. */
struct out { void *buf; uint32_t cap, n; int wide; };

static void put(struct out *o, uint32_t c) {
    if (o->n < o->cap) {
        if (o->wide)
            ((uint16_t *)o->buf)[o->n] = (uint16_t)c;
        else
            ((uint8_t *)o->buf)[o->n] = (uint8_t)c;
    }
    o->n++;
}

static void pad(struct out *o, int n, uint32_t c) {
    while (n-- > 0)
        put(o, c);
}

/* A host string (ASCII: numbers), padded to width. */
static void put_text(struct out *o, const char *s, int width, int left, int zero) {
    int n = (int)strlen(s);
    if (left) {
        for (int i = 0; i < n; i++)
            put(o, (uint8_t)s[i]);
        pad(o, width - n, ' ');
        return;
    }
    if (zero) {                              /* zeros after the sign and any 0x */
        int k = 0;
        if (s[k] == '-' || s[k] == '+' || s[k] == ' ')
            k++;
        if (s[k] == '0' && (s[k + 1] == 'x' || s[k + 1] == 'X'))
            k += 2;
        for (int i = 0; i < k; i++)
            put(o, (uint8_t)s[i]);
        pad(o, width - n, '0');
        for (int i = k; i < n; i++)
            put(o, (uint8_t)s[i]);
        return;
    }
    pad(o, width - n, ' ');
    for (int i = 0; i < n; i++)
        put(o, (uint8_t)s[i]);
}

/* A firmware string (wide or narrow), at most prec units, padded to width. */
static void put_string(struct out *o, uint32_t s, int wide, int prec, int width, int left) {
    static const char null[] = "(null)";
    uint32_t n = 0;
    if (!s) {
        n = 6;
        if (prec >= 0 && (uint32_t)prec < n)
            n = (uint32_t)prec;
    } else
        while ((prec < 0 || n < (uint32_t)prec) && (wide ? W16(s)[n] : ((uint8_t *)Z_MEM(s))[n]))
            n++;
    if (!left)
        pad(o, width - (int)n, ' ');
    for (uint32_t i = 0; i < n; i++)
        put(o, !s ? (uint8_t)null[i] : wide ? W16(s)[i] : ((uint8_t *)Z_MEM(s))[i]);
    if (left)
        pad(o, width - (int)n, ' ');
}

/* Microsoft's 3-digit exponent: "e+05" becomes "e+005". */
static void exponent3(char *s, size_t size) {
    char *e = strpbrk(s, "eE");
    if (!e || (e[1] != '+' && e[1] != '-'))
        return;
    size_t digits = strspn(e + 2, "0123456789");
    if (digits >= 3 || strlen(s) + 2 > size)
        return;
    memmove(e + 3, e + 2, strlen(e + 2) + 1);
    e[2] = '0';
}

static uint32_t unit(const void *fmt, int wide, uint32_t i) {
    return wide ? ((const uint16_t *)fmt)[i] : ((const uint8_t *)fmt)[i];
}

/* Format into o; fmt is a host pointer to the firmware's format. */
static void format(struct out *o, const void *fmt, int wide, struct args *a) {
    for (uint32_t i = 0; unit(fmt, wide, i); i++) {
        uint32_t c = unit(fmt, wide, i);
        if (c != '%') {
            put(o, c);
            continue;
        }
        uint32_t start = i++;
        char flags[8] = "";
        int nf = 0, left = 0, zero = 0, width = 0, prec = -1;
        for (; (c = unit(fmt, wide, i)) && strchr("-+ #0", (int)c); i++) {
            if (nf < 6 && !strchr(flags, (int)c))
                flags[nf++] = (char)c;
            left |= c == '-';
            zero |= c == '0';
        }
        if (unit(fmt, wide, i) == '*') {
            int w = (int)arg32(a);
            i++;
            if (w < 0) {
                left = 1;
                w = -w;
            }
            width = w;
        } else
            for (; (c = unit(fmt, wide, i)) >= '0' && c <= '9'; i++)
                width = width * 10 + (int)(c - '0');
        if (unit(fmt, wide, i) == '.') {
            i++;
            prec = 0;
            if (unit(fmt, wide, i) == '*') {
                prec = (int)arg32(a);
                i++;
            } else
                for (; (c = unit(fmt, wide, i)) >= '0' && c <= '9'; i++)
                    prec = prec * 10 + (int)(c - '0');
        }
        int size = 0;                        /* -2 hh, -1 h, 1 l/w, 2 64-bit */
        c = unit(fmt, wide, i);
        if (c == 'h') {
            size = -1;
            if (unit(fmt, wide, ++i) == 'h') {
                size = -2;
                i++;
            }
        } else if (c == 'l') {
            size = 1;
            if (unit(fmt, wide, ++i) == 'l') {
                size = 2;
                i++;
            }
        } else if (c == 'w' || c == 'L' || c == 'z') {
            size = c == 'w' ? 1 : 0;
            i++;
        } else if (c == 'I') {
            if (unit(fmt, wide, i + 1) == '6' && unit(fmt, wide, i + 2) == '4') {
                size = 2;
                i += 3;
            } else if (unit(fmt, wide, i + 1) == '3' && unit(fmt, wide, i + 2) == '2')
                i += 3;
            else
                i++;
        }
        if (left)
            zero = 0;
        char spec[32], text[512];
        c = unit(fmt, wide, i);
        switch (c) {
        case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': {
            uint64_t v = size == 2 ? arg64(a) : arg32(a);
            int sign = c == 'd' || c == 'i';
            if (size == -1)
                v = sign ? (uint64_t)(int64_t)(int16_t)v : (uint16_t)v;
            else if (size == -2)
                v = sign ? (uint64_t)(int64_t)(int8_t)v : (uint8_t)v;
            else if (size != 2)
                v = sign ? (uint64_t)(int64_t)(int32_t)v : (uint32_t)v;
            if (prec >= 0) {
                snprintf(spec, sizeof spec, "%%%s.%dll%c", flags, prec, (int)c);
                zero = 0;
            } else
                snprintf(spec, sizeof spec, "%%%sll%c", flags, (int)c);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
            snprintf(text, sizeof text, spec, (long long)v);
#pragma clang diagnostic pop
            put_text(o, text, width, left, zero);
            break;
        }
        case 'p':
            snprintf(text, sizeof text, "%08X", arg32(a));
            put_text(o, text, width, left, 0);
            break;
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A': {
            uint64_t bits = arg64(a);
            double d;
            memcpy(&d, &bits, 8);
            char nozero[8] = "";
            for (int k = 0, m = 0; flags[k]; k++)
                if (flags[k] != '0' && flags[k] != '-')
                    nozero[m++] = flags[k];
            if (prec >= 0)
                snprintf(spec, sizeof spec, "%%%s.%d%c", nozero, prec, (int)c);
            else
                snprintf(spec, sizeof spec, "%%%s%c", nozero, (int)c);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
            snprintf(text, sizeof text, spec, d);
#pragma clang diagnostic pop
            if (c == 'e' || c == 'E' || c == 'g' || c == 'G')
                exponent3(text, sizeof text);
            put_text(o, text, width, left, zero);
            break;
        }
        case 'c': case 'C': {
            uint32_t ch = arg32(a);
            int w = size == -1 ? 0 : size == 1 ? 1 : (c == 'c') == (wide != 0);
            if (!left)
                pad(o, width - 1, ' ');
            put(o, w ? (uint16_t)ch : (uint8_t)ch);
            if (left)
                pad(o, width - 1, ' ');
            break;
        }
        case 's': case 'S': {
            uint32_t s = arg32(a);
            int w = size == -1 ? 0 : size == 1 ? 1 : (c == 's') == (wide != 0);
            put_string(o, s, w, prec, width, left);
            break;
        }
        case 'n':
            if ((c = arg32(a)))
                U32(c)[0] = o->n;
            break;
        case '%':
            put(o, '%');
            break;
        default:                             /* not a conversion: copy it as it was */
            for (uint32_t k = start; k <= i && unit(fmt, wide, k); k++)
                put(o, unit(fmt, wide, k));
            if (!unit(fmt, wide, i))
                return;
        }
    }
}

/* ---- the entry points ---- */

/* Format into dest (cap units with room for the 0, which is always written): the length
 * the whole output needs, without the 0. */
static uint32_t into(uint32_t dest, uint32_t cap, uint32_t fmt, int wide, struct args *a) {
    struct out o = {Z_MEM(dest), cap - 1, 0, wide};
    if (fmt)
        format(&o, Z_MEM(fmt), wide, a);
    uint32_t end = o.n < cap - 1 ? o.n : cap - 1;
    if (wide)
        W16(dest)[end] = 0;
    else
        ((uint8_t *)Z_MEM(dest))[end] = 0;
    return o.n;
}

/* StringCchPrintf: S_OK, or STRSAFE_E_INSUFFICIENT_BUFFER with the output cut short. */
static uint32_t cch(uint32_t dest, uint32_t n, uint32_t fmt, int wide, struct args *a) {
    if (!n || n > STRSAFE_MAX_CCH || !dest)
        return STRSAFE_E_INVALID_PARAMETER;
    return into(dest, n, fmt, wide, a) < n ? S_OK : STRSAFE_E_INSUFFICIENT_BUFFER;
}

uint32_t shim_StringCchPrintfW(uint32_t dest, uint32_t n, uint32_t fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    struct args a = {&ap, 0};
    uint32_t r = cch(dest, n, fmt, 1, &a);
    va_end(ap);
    return r;
}

uint32_t shim_StringCchPrintfA(uint32_t dest, uint32_t n, uint32_t fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    struct args a = {&ap, 0};
    uint32_t r = cch(dest, n, fmt, 0, &a);
    va_end(ap);
    return r;
}

/* _snwprintf_s(buffer, size, count, format, ...): at most count units (_TRUNCATE: as many
 * as fit); the length, or -1 when cut short. Output that doesn't fit the buffer when count
 * allowed it is an error: an empty buffer and -1 (the CRT would call its invalid-parameter
 * handler). */
static uint32_t snw(uint32_t buf, uint32_t size, uint32_t count, uint32_t fmt, struct args *a) {
    if (!buf || !size)
        return TRUNCATE;
    uint32_t cap = count != TRUNCATE && count < size ? count + 1 : size;
    uint32_t n = into(buf, cap, fmt, 1, a);
    if (n < cap)
        return n;
    if (count == TRUNCATE || count < size)
        return TRUNCATE;
    W16(buf)[0] = 0;
    return TRUNCATE;
}

uint32_t shim__snwprintf_s(uint32_t buf, uint32_t size, uint32_t count, uint32_t fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    struct args a = {&ap, 0};
    uint32_t r = snw(buf, size, count, fmt, &a);
    va_end(ap);
    return r;
}

uint32_t shim__vsnwprintf_s(uint32_t buf, uint32_t size, uint32_t count, uint32_t fmt, uint32_t list) {
    struct args a = {0, list};
    return snw(buf, size, count, fmt, &a);
}

/* vswprintf_s: the length, or -1 and an empty buffer when it doesn't fit. */
uint32_t shim_vswprintf_s(uint32_t buf, uint32_t size, uint32_t fmt, uint32_t list) {
    struct args a = {0, list};
    if (!buf || !size)
        return TRUNCATE;
    uint32_t n = into(buf, size, fmt, 1, &a);
    if (n < size)
        return n;
    W16(buf)[0] = 0;
    return TRUNCATE;
}

/* The kernel debugger's output: stderr, as UTF-8. */
void shim_NKDbgPrintfW(uint32_t fmt, ...) {
    uint16_t w[512];
    char s[3 * 512];
    va_list ap;
    va_start(ap, fmt);
    struct args a = {&ap, 0};
    struct out o = {w, 511, 0, 1};
    if (fmt)
        format(&o, Z_MEM(fmt), 1, &a);
    va_end(ap);
    uint32_t n = o.n < 511 ? o.n : 511, k = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = w[i];
        if (c < 0x80)
            s[k++] = c == '\r' || c == '\n' ? ' ' : (char)c;
        else if (c < 0x800) {
            s[k++] = (char)(0xc0 | c >> 6);
            s[k++] = (char)(0x80 | (c & 0x3f));
        } else {
            s[k++] = (char)(0xe0 | c >> 12);
            s[k++] = (char)(0x80 | (c >> 6 & 0x3f));
            s[k++] = (char)(0x80 | (c & 0x3f));
        }
    }
    while (k && s[k - 1] == ' ')
        k--;
    s[k] = 0;
    fprintf(stderr, "zrt: debug: %s\n", s);
}
