/* Time: the tick count and the performance counter, both from the monotonic clock (the
 * performance counter counts microseconds); the date and time of day; and conversions
 * between SYSTEMTIME (eight 16-bit fields: year, month, day of week, day, hour, minute,
 * second, millisecond) and FILETIME (100 ns units since 1601-01-01, UTC). */
#include <stdint.h>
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

#define TICKS_PER_DAY 864000000000ull         /* FILETIME units */
#define DAYS_1601_TO_1970 134774

/* Days since 1970-01-01 in the proleptic Gregorian calendar, and back (H. Hinnant's
 * civil-day algorithms). */
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void civil_from_days(int64_t z, int64_t *y, unsigned *m, unsigned *d) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (int64_t)yoe + era * 400 + (*m <= 2);
}

static void put_systemtime(uint32_t out, const struct tm *t, long ms) {
    uint16_t s[8] = {t->tm_year + 1900, t->tm_mon + 1, t->tm_wday, t->tm_mday, t->tm_hour, t->tm_min, t->tm_sec, ms};
    memcpy(Z_MEM(out), s, sizeof s);
}

void shim_GetSystemTime(uint32_t out) {
    struct timespec ts;
    struct tm t;
    clock_gettime(CLOCK_REALTIME, &ts);
    gmtime_r(&ts.tv_sec, &t);
    put_systemtime(out, &t, ts.tv_nsec / 1000000);
}

void shim_GetLocalTime(uint32_t out) {
    struct timespec ts;
    struct tm t;
    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &t);
    put_systemtime(out, &t, ts.tv_nsec / 1000000);
}

/* The day of the week is ignored, as on Windows; a date that doesn't exist fails. */
uint32_t shim_SystemTimeToFileTime(uint32_t st, uint32_t ft) {
    uint16_t s[8];
    int64_t y;
    unsigned m, d;
    memcpy(s, Z_MEM(st), sizeof s);
    int64_t days = days_from_civil(s[0], s[1], s[3]);
    civil_from_days(days, &y, &m, &d);
    if (s[0] < 1601 || s[0] > 30827 || s[1] < 1 || s[1] > 12 || y != s[0] || m != s[1] || d != s[3] || s[4] > 23 ||
        s[5] > 59 || s[6] > 59 || s[7] > 999) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint64_t v = (uint64_t)(days + DAYS_1601_TO_1970) * TICKS_PER_DAY +
                 ((s[4] * 60u + s[5]) * 60u + s[6]) * 10000000ull + s[7] * 10000ull;
    memcpy(Z_MEM(ft), &v, sizeof v);
    return 1;
}

uint32_t shim_FileTimeToSystemTime(uint32_t ft, uint32_t st) {
    uint64_t v;
    int64_t y;
    unsigned m, d;
    memcpy(&v, Z_MEM(ft), sizeof v);
    if (v >> 63) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint64_t days = v / TICKS_PER_DAY, in_day = v % TICKS_PER_DAY / 10000;  /* milliseconds */
    civil_from_days((int64_t)days - DAYS_1601_TO_1970, &y, &m, &d);
    uint16_t s[8] = {y, m, (days + 1) % 7 /* 1601-01-01 was a Monday */, d, in_day / 3600000, in_day / 60000 % 60,
                     in_day / 1000 % 60, in_day % 1000};
    memcpy(Z_MEM(st), s, sizeof s);
    return 1;
}

uint32_t shim_CompareFileTime(uint32_t a, uint32_t b) {
    uint64_t x, y;
    memcpy(&x, Z_MEM(a), sizeof x);
    memcpy(&y, Z_MEM(b), sizeof y);
    return x < y ? (uint32_t)-1 : x > y;
}
