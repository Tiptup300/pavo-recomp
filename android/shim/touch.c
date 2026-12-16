/* Touch, from a script: the touch driver's part, headless.
 *
 * On the Zune the touch driver hands each touch to zam_serv as a raw packet:
 * DeviceIoControl("ZAM0:", 0x207, packet, 36 bytes) (ZAM_IOControl; 0x209 takes a count
 * and up to 8 of them). zam_serv queues it (the object at +0x119c, vtable 0x41891258),
 * its input thread (FUN_4189450c, FUN_41892f54) passes it to FUN_4189c048, and a type 1
 * packet (FUN_4189bf18) goes through the gesture recognisers at +0x750 (FUN_4189d64c,
 * FUN_4189dad0), whose type 3 events reach the shell's queue (FUN_4189b9e0; gemstone reads
 * them with request 37). The packet is nine words, as the recognisers read it:
 *   [0] 1 (touch), [1] 1, [2] the contact, [3] x, [4] y, [5] flags: 1 down, 2 move,
 *   4 up, 0x1000 x and y already in screen pixels (else the calibration at +0x760 maps
 *   them), [8] the time in milliseconds.
 * Word 1 is passed on to the events unread here; 1 is a guess (FUN_4189ba50 builds its own
 * events with 1 there). The recognisers compare the packets' times only with each other: a
 * pan (FUN_4189da78) once the finger is 20 pixels from where it went down, then at every 2,
 * idle after 800 ms without moving 6; a flick (FUN_4189d64c, FUN_4189d174) at the up, its
 * speed over the last ten packets, at least 250 pixels a second and 30 from the down. The
 * Zune's own driver (ZTouch.dll) posts one packet per report of the panel (synaptics.dll,
 * one finger, at the panel's own rate, stamped with the tick count).
 *
 * The buttons come the same way as type 2 packets (FUN_4189bcf8, FUN_4189b3dc): [1] the
 * source (3 would mean "already an XUI key", which gemstone passes through), [2] the
 * virtual key, [3] flags: 1 down, 2 up. gemstone's FUN_0001fb68 turns the flags into
 * keystroke flags and FUN_0006d41c maps the key: VK_BACK 8 to the XUI back key 0x5801,
 * VK_HOME 0x24 to 0x5803, 0xb3 play/pause, 0xae/0xaf volume, 0xb0/0xb1 next/previous.
 * A held key repeats its down every KEY_REPEAT ms, as a keyboard driver does: Now Playing
 * scrubs on a held next or previous (FUN_0004f72c: the first down starts a 500 ms timer, a
 * down after it fast-forwards or rewinds, FUN_0004f5e8; the up plays on, FUN_0004f4d8).
 *
 * The script is \taps.txt at the root of the file system, read once at boot. Each line
 * starts with the milliseconds to wait after the previous line; '#' starts a comment:
 *   WAIT X Y [HOLD]            a tap at a point in screen pixels (272 x 480, or the
 *                              screen's size: gwes.c), the finger down for HOLD ms
 *                              (default 80)
 *   WAIT drag X Y X2 Y2 [MS [HOLD]]  a drag from one point to the other over MS (default
 *                              300), after the finger rests HOLD ms (default 0) at the start,
 *                              a move every 16 ms
 *   WAIT key VK [HOLD]         a button: back, home, play, volup, voldown, next, prev or a
 *                              number, held HOLD ms (repeating)
 *   WAIT hud N                 a request to the HUD (hud(): 0 the media controller)
 *   WAIT skip next|prev        a skip in the queue playing, as Android's (skip())
 *   WAIT gain MB               the gain on top of full, in millibels (wave.c, 1028)
 *   WAIT screen off|on         the display off or on, as the app says it (display())
 *   WAIT down X Y | WAIT up X Y  the finger down, or up, alone: snaps in between see a press
 *   WAIT snap                  nothing but the frame
 *   WAIT tree                  gemstone and services.exe (the HUD) print their element
 *                              trees (xuitree.c)
 * No file, no taps.
 *
 * Under the host app (android/host, Firmware.kt) ZINPUT names a pipe the app writes its
 * touches and buttons to as they happen, a line each, read by live():
 *   down X Y [T] | move X Y [T] | up X Y [T]   the finger, in screen pixels, at the app's
 *                              time T (ms, Android's uptime clock): the packets carry the
 *                              times the finger was there, taken onto the tick count at
 *                              each down, so a flick's speed survives the pipe's bunching
 *   key VK down | key VK up           a button, by name as above or a number
 *   skip next | skip prev             the next or previous song (skip())
 *   gain MB                           the gain on top of full (wave.c: the top half of
 *                                     Android's music volume, Playback.kt)
 *   screen off | screen on            the app out of sight and back: the display (display()) */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "shim.h"

#define IOCTL_ZAM_INPUT 0x207u
#define DOWN 1u
#define MOVE 2u
#define UP 4u
#define KEY_DOWN 1u
#define KEY_UP 2u
#define CALIBRATED 0x1000u

uint32_t shim_GetTickCount(void);
int32_t z_wave_gain(void);                   /* wave.c */
void z_wave_set_gain(int32_t mb);

static void wait_ms(unsigned ms) {
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000L};
    while (nanosleep(&t, &t))
        ;
}

static uint32_t zam;      /* the handle to ZAM0: */
static uint32_t packet;   /* 36 bytes in the arena, the script's */
static uint32_t live_packet;   /* and the app's */

static void post_at(uint32_t packet, int x, int y, uint32_t flags, uint32_t when) {
    uint32_t *p = U32(packet);
    memset(p, 0, 36);
    p[0] = 1;
    p[1] = 1;
    p[2] = 1;
    p[3] = (uint32_t)x;
    p[4] = (uint32_t)y;
    p[5] = flags | CALIBRATED;
    p[8] = when;
    uint32_t ok = shim_DeviceIoControl(zam, IOCTL_ZAM_INPUT, packet, 36, 0, 0, 0, 0);
    if (flags != MOVE)
        fprintf(stderr, "zrt: touch: %s at %d,%d%s\n", flags & DOWN ? "down" : "up", x, y, ok ? "" : " (refused)");
}

static void post_to(uint32_t packet, int x, int y, uint32_t flags) {
    post_at(packet, x, y, flags, shim_GetTickCount());
}

static void post(int x, int y, uint32_t flags) {
    post_to(packet, x, y, flags);
}

/* The display off and on, as the firmware hears of its own going off: a system event (type
 * 6, kind 5, then 1 on or 0 off) through zam_serv's API (request 0x26 on IOCTL 0x204,
 * FUN_41899718: into the first of the shell's queues that takes system events, from where
 * the HUD passes it on). The HUD (FUN_419b7c04, +0x58) and gemstone (FUN_0001ef90, +0xa8)
 * keep it as a flag, and their loops (FUN_0001ff98 and the HUD's) then wait for a message
 * instead of drawing their animations on a timer; back on, the pages are set dirty and
 * drawn. The app says so when it goes out of sight and comes back (MainActivity). */
#define IOCTL_ZAM_API 0x204u
#define ZAM_POST 0x26u

/* A skip to the next or previous song, as the media service's own (1073). Next and previous
 * as keys act only where a scene listens: Now Playing (FUN_0004f7ac), whose press starts a
 * 500 ms timer and skips at the up only while the timer hasn't fired (FUN_0004f72c,
 * FUN_0004f4d8): elsewhere (the main menu) a press did nothing, and an up that came late
 * (the app out of sight, the pipe's bunching) made it a scrub of nothing. A skip from
 * Android (the media session's next and previous: a headset, the notification; a short
 * press of the media keys) goes straight to the playback queue instead, as Now Playing's
 * up does (FUN_00075d08): ZME0: playback request 0x5c, the queue's type at +12 and 1 for
 * next, 0 for previous, at +16 (the service decides whether previous starts the song again).
 * The queue playing is request 0x56's answer at +12, the request passed as the output
 * buffer (FUN_00075ca4, FUN_0006fe2c: a mask, 1 << type, as Now Playing reads it,
 * FUN_0004f428). */
#define IOCTL_ZME_PLAYBACK 0x201u
#define ZME_ACTIVE 0x56u
#define ZME_SKIP 0x5cu

static void skip(int next) {
    static const uint16_t dev[] = {'Z', 'M', 'E', '0', ':', 0};
    static uint32_t zme, req;
    if (!zme)
        zme = z_open_device(dev, 0, 0);
    if (!req)
        req = z_alloc(0x14);
    if (!zme || zme == INVALID_HANDLE_VALUE || !req) {
        fprintf(stderr, "zrt: touch: skip: no ZME0:\n");
        return;
    }
    uint32_t *r = U32(req);
    memset(r, 0, 0x14);
    r[0] = ZME_ACTIVE;
    r[4] = req + 0xc;                        /* where the caller wants it: nonzero, or E_INVALIDARG */
    uint32_t mask = shim_DeviceIoControl(zme, IOCTL_ZME_PLAYBACK, 0, 0, req, 0x14, 0, 0) && (int32_t)r[1] >= 0 ? r[3] : 0;
    if (!mask || (mask & (mask - 1))) {
        fprintf(stderr, "zrt: touch: skip: no queue playing (0x%x)\n", mask);
        return;
    }
    uint32_t type = (uint32_t)__builtin_ctz(mask);
    memset(r, 0, 0x14);
    r[0] = ZME_SKIP;
    r[3] = type;
    r[4] = (uint32_t)next;
    uint32_t ok = shim_DeviceIoControl(zme, IOCTL_ZME_PLAYBACK, req, 0x14, 0, 0, 0, 0);
    fprintf(stderr, "zrt: touch: skip %s in queue %u%s\n", next ? "next" : "previous", type,
            ok && (int32_t)r[1] >= 0 ? "" : " (refused)");
}


static void display(int on) {
    static uint32_t req;                     /* the request, 84 bytes in the arena */
    if (!req && !(req = z_alloc(0x54)))
        return;
    uint32_t *r = U32(req);
    memset(r, 0, 0x54);
    r[0] = ZAM_POST;                         /* the code (16 bits); +4 the answer */
    r[3] = 0;                                /* from queue 0: the first that takes it */
    r[4] = 6, r[6] = 5, r[7] = (uint32_t)on; /* the event (64 bytes at +0x10) */
    r[20] = req + 0x10;                      /* the caller's copy: nonzero, the event is there */
    static unsigned pages, hud;              /* drawn before it went off */
    unsigned p, h;
    z_frames_drawn(&p, &h);
    z_screen_dark(!on);
    uint32_t ok = shim_DeviceIoControl(zam, IOCTL_ZAM_API, 0, 0, req, 0x54, 0, 0);
    if (on)
        fprintf(stderr, "zrt: touch: the display on%s; while it was off %u page frames and %u of the HUD's\n",
                ok ? "" : " (refused)", p - pages, h - hud);
    else
        fprintf(stderr, "zrt: touch: the display off%s\n", ok ? "" : " (refused)");
    pages = p, hud = h;
}

/* A request to the HUD, as the firmware's own callers make them: DeviceIoControl("ZHD0:",
 * 0x208, {u16 code, 0, two words}) (zhud_serv's Services__Hud__Ioctl__Dispatch208): code 0
 * and 1 show the media controller as a volume up or down does (FUN_419b57c0, FUN_419b57f4:
 * request 1 with 1 or 2, then 0x18000001 to MediaControllerRootScene). */
static void hud(unsigned code) {
    static const uint16_t dev[] = {'Z', 'H', 'D', '0', ':', 0};
    static uint32_t zhd, req;
    if (!zhd)
        zhd = z_open_device(dev, 0, 0);
    if (!req)
        req = z_alloc(12);
    if (!zhd || zhd == INVALID_HANDLE_VALUE || !req)
        return;
    memset(U32(req), 0, 12);
    U32(req)[0] = code;
    uint32_t ok = shim_DeviceIoControl(zhd, 0x208, req, 12, 0, 0, 0, 0);
    fprintf(stderr, "zrt: touch: the HUD's request %u%s\n", code, ok ? "" : " (refused)");
}

extern unsigned *z_snap_step;   /* egl.c */
extern unsigned *z_tree_step;   /* xuitree.c */

/* A frame of the screen as it is now, before the next line acts (egl.c saves it). */
static void snap(void) {
    __atomic_add_fetch(z_snap_step, 1, __ATOMIC_RELAXED);
    wait_ms(100);
}

static void key_to(uint32_t packet, unsigned vk, uint32_t flags) {
    uint32_t *p = U32(packet);
    memset(p, 0, 36);
    p[0] = 2;
    p[1] = 1;
    p[2] = vk;
    p[3] = flags;
    uint32_t ok = shim_DeviceIoControl(zam, IOCTL_ZAM_INPUT, packet, 36, 0, 0, 0, 0);
    fprintf(stderr, "zrt: touch: key 0x%x %s%s\n", vk, flags & KEY_DOWN ? "down" : "up", ok ? "" : " (refused)");
}

enum { KEY_REPEAT = 100 };

static void key(unsigned vk, uint32_t flags) {
    key_to(packet, vk, flags);
}

static int key_code(const char *name) {
    static const struct { const char *name; int vk; } names[] = {
        {"back", 8}, {"home", 0x24}, {"play", 0xb3}, {"volup", 0xaf}, {"voldown", 0xae},
        {"next", 0xb0}, {"prev", 0xb1}};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++)
        if (!strcmp(name, names[i].name))
            return names[i].vk;
    return (int)strtol(name, 0, 0);
}

static void drag(int x, int y, int x2, int y2, int ms, int hold) {
    post(x, y, DOWN);
    if (hold > 0)
        wait_ms((unsigned)hold);
    unsigned pages, hud, pages2;             /* the page frames while the finger moves (1049) */
    z_frames_drawn(&pages, &hud);
    uint32_t from = shim_GetTickCount();
    int steps = ms / 16 > 1 ? ms / 16 : 1;
    for (int i = 1; i <= steps; i++) {
        wait_ms(16);
        post(x + (x2 - x) * i / steps, y + (y2 - y) * i / steps, MOVE);
    }
    z_frames_drawn(&pages2, &hud);
    uint32_t took = shim_GetTickCount() - from;
    post(x2, y2, UP);
    fprintf(stderr, "zrt: touch: the drag drew %u page frames in %u ms, %u a second\n", pages2 - pages, took,
            took ? (pages2 - pages) * 1000 / took : 0);
}

static void *run(void *arg) {
    FILE *f = arg;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        char *c = strchr(line, '#');
        if (c)
            *c = 0;
        int wait, x, y, x2, y2, hold = 80, ms = 300, at;
        char word[16];
        if (sscanf(line, "%d %15s %n", &wait, word, &at) < 2)
            continue;
        wait_ms(wait > 0 ? (unsigned)wait : 0);
        if (!strcmp(word, "tree")) {
            __atomic_add_fetch(z_tree_step, 1, __ATOMIC_RELAXED);
            continue;
        }
        snap();
        if (!strcmp(word, "snap"))
            continue;
        if (!strcmp(word, "screen")) {
            display(!strncmp(line + at, "on", 2));
            continue;
        }
        if (!strcmp(word, "drag")) {
            int rest = 0;
            if (sscanf(line + at, "%d %d %d %d %d %d", &x, &y, &x2, &y2, &ms, &rest) >= 4)
                drag(x, y, x2, y2, ms, rest);
            continue;
        }
        if (!strcmp(word, "down") || !strcmp(word, "up")) {
            if (sscanf(line + at, "%d %d", &x, &y) == 2)
                post(x, y, word[0] == 'd' ? DOWN : UP);
            continue;
        }
        if (!strcmp(word, "gain")) {
            z_wave_set_gain(atoi(line + at));
            fprintf(stderr, "zrt: touch: gain %d mB\n", z_wave_gain());
            continue;
        }
        if (!strcmp(word, "skip")) {
            skip(!strncmp(line + at, "next", 4));
            continue;
        }
        if (!strcmp(word, "hud")) {
            if (sscanf(line + at, "%d", &x) == 1)
                hud((unsigned)x);
            continue;
        }
        if (!strcmp(word, "key")) {
            if (sscanf(line + at, "%15s %d", word, &hold) >= 1) {
                int vk = key_code(word);
                key((unsigned)vk, KEY_DOWN);
                for (; hold > KEY_REPEAT; hold -= KEY_REPEAT) {
                    wait_ms(KEY_REPEAT);
                    key((unsigned)vk, KEY_DOWN);
                }
                wait_ms(hold > 0 ? (unsigned)hold : 0);
                key((unsigned)vk, KEY_UP);
            }
            continue;
        }
        if (sscanf(line, "%d %d %d %d", &wait, &x, &y, &hold) < 3)
            continue;
        post(x, y, DOWN);
        wait_ms(hold > 0 ? (unsigned)hold : 0);
        post(x, y, UP);
    }
    fclose(f);
    wait_ms(3000);
    snap();
    fprintf(stderr, "zrt: touch: the script is done\n");
    return 0;
}

/* The app's touches and buttons, as they come (ZINPUT). */
static void *live(void *arg) {
    FILE *f = arg;
    char line[64], word[16], what[16];
    int x, y;
    long long t;
    uint32_t off = 0;                        /* the tick count less the app's clock, from each down */
    unsigned moves = 0;                      /* the stroke's samples, and the first and last times */
    long long first = 0, last = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "screen ", 7)) {
            display(!strncmp(line + 7, "on", 2));
            continue;
        }
        if (sscanf(line, "gain %d", &x) == 1) {
            z_wave_set_gain(x);
            fprintf(stderr, "zrt: touch: gain %d mB\n", z_wave_gain());
        } else if (sscanf(line, "skip %15s", word) == 1) {
            skip(!strcmp(word, "next"));
        } else if (sscanf(line, "key %15s %15s", word, what) == 2) {
            key_to(live_packet, (unsigned)key_code(word), !strcmp(what, "up") ? KEY_UP : KEY_DOWN);
        } else {
            int n = sscanf(line, "%15s %d %d %lld", word, &x, &y, &t);
            uint32_t flags = !strcmp(word, "down") ? DOWN : !strcmp(word, "move") ? MOVE : !strcmp(word, "up") ? UP : 0;
            if (n < 3 || !flags)
                continue;
            if (n < 4) {
                post_to(live_packet, x, y, flags);
                continue;
            }
            if (flags == DOWN)
                off = shim_GetTickCount() - (uint32_t)t, moves = 0, first = t;
            else if (flags == MOVE)
                moves++, last = t;
            post_at(live_packet, x, y, flags, (uint32_t)t + off);
            /* the phone's touch rate (1045): the flick's speed is over the last ten samples */
            if (flags == UP && moves >= 10 && last > first)
                fprintf(stderr, "zrt: touch: %u samples over %lld ms, %lld a second\n", moves, last - first,
                        moves * 1000LL / (last - first));
        }
    }
    fclose(f);
    fprintf(stderr, "zrt: touch: the app's input ended\n");
    return 0;
}

static int open_zam(void) {
    static const uint16_t dev[] = {'Z', 'A', 'M', '0', ':', 0};
    if (!zam)
        zam = z_open_device(dev, 0, 0);
    return zam && zam != INVALID_HANDLE_VALUE;
}

/* The pipe is opened for writing too, so it never reads as ended between the app's writes. */
static void start_live(void) {
    const char *path = getenv("ZINPUT");
    if (!path)
        return;
    int fd = open(path, O_RDWR);
    FILE *f = fd >= 0 ? fdopen(fd, "r") : 0;
    uint64_t t;
    if (!f || !open_zam() || !(live_packet = z_alloc(36)) || z_thread(live, f, &t)) {
        fprintf(stderr, "zrt: touch: no input from the app (%s, ZAM0: 0x%x)\n", path, zam);
        if (f)
            fclose(f);
        else if (fd >= 0)
            close(fd);
        return;
    }
    fprintf(stderr, "zrt: touch: input from %s\n", path);
}

/* In services.exe, after the services start. */
void z_start_taps(void) {
    static const uint16_t name[] = {'\\', 't', 'a', 'p', 's', '.', 't', 'x', 't', 0};
    char path[Z_PATH_MAX];
    start_live();
    FILE *f = z_host_path(name, path) > 0 ? fopen(path, "r") : 0;
    if (!f)
        return;
    packet = z_alloc(36);
    uint64_t t;
    if (!open_zam() || !packet || z_thread(run, f, &t)) {
        fprintf(stderr, "zrt: touch: no feeder (ZAM0: 0x%x)\n", zam);
        fclose(f);
        return;
    }
    fprintf(stderr, "zrt: touch: playing %s\n", path);
}
