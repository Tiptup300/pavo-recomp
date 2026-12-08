/* Files: firmware paths over a folder on the device, file handles, finds and mappings, and
 * CreateFile's service channels ("ZCO0:"), which go to devices.c, or fail when their
 * service isn't in the build.
 *
 * The root is $ZFS (tools/zrun.py sets it; \Windows there holds the firmware's own files
 * from extracted/, pushed once). WinCE has no drive letters and no current directory:
 * every path starts at the root. Names match without case, as on WinCE. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "shim.h"

#define GENERIC_READ  0x80000000u
#define GENERIC_WRITE 0x40000000u
#define CREATE_NEW 1u
#define CREATE_ALWAYS 2u
#define OPEN_EXISTING 3u
#define OPEN_ALWAYS 4u
#define TRUNCATE_EXISTING 5u
#define FILE_FLAG_DELETE_ON_CLOSE 0x04000000u
#define FILE_ATTRIBUTE_READONLY  0x01u
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define FILE_ATTRIBUTE_ARCHIVE   0x20u
#define INVALID_FILE_ATTRIBUTES  0xffffffffu
#define MAX_PATH 260u
#define HOST_MAX Z_PATH_MAX

static const char *root(void) {
    const char *r = getenv("ZFS");
    return r && *r ? r : "fs";
}

static uint32_t win_error(int e) {
    switch (e) {
    case ENOENT: return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EEXIST: return ERROR_ALREADY_EXISTS;
    case EACCES: case EPERM: case EISDIR: case EROFS: case ETXTBSY: return ERROR_ACCESS_DENIED;
    case ENOTEMPTY: return ERROR_DIR_NOT_EMPTY;
    case ENOSPC: return ERROR_DISK_FULL;
    case ENAMETOOLONG: return ERROR_FILENAME_EXCED_RANGE;
    case EBADF: return ERROR_INVALID_HANDLE;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case EINVAL: return ERROR_INVALID_PARAMETER;
    }
    return ERROR_GEN_FAILURE;
}

static int fail(int e) {
    z_set_error(win_error(e));
    return 0;
}

/* ---- names: UTF-16 and UTF-8 ---- */

static size_t put_utf8(char *o, uint32_t c) {
    if (c < 0x80)
        return o[0] = c, 1;
    if (c < 0x800)
        return o[0] = 0xc0 | c >> 6, o[1] = 0x80 | (c & 0x3f), 2;
    if (c < 0x10000)
        return o[0] = 0xe0 | c >> 12, o[1] = 0x80 | (c >> 6 & 0x3f), o[2] = 0x80 | (c & 0x3f), 3;
    o[0] = 0xf0 | c >> 18, o[1] = 0x80 | (c >> 12 & 0x3f), o[2] = 0x80 | (c >> 6 & 0x3f), o[3] = 0x80 | (c & 0x3f);
    return 4;
}

/* A host name as 16-bit units, at most max - 1 of them and a 0. */
static void to_w16(const char *s, uint16_t *o, size_t max) {
    const uint8_t *u = (const uint8_t *)s;
    size_t k = 0;
    while (*u && k + 2 < max) {
        uint32_t c = *u++;
        int more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0;
        c &= more == 3 ? 7 : more == 2 ? 0xf : more == 1 ? 0x1f : 0x7f;
        while (more-- && (*u & 0xc0) == 0x80)
            c = c << 6 | (*u++ & 0x3f);
        if (c >= 0x10000) {
            c -= 0x10000;
            o[k++] = 0xd800 | c >> 10;
            c = 0xdc00 | (c & 0x3ff);
        }
        o[k++] = c;
    }
    o[k] = 0;
}

/* Look for name in dir without case: the name found there, or name as it is. */
static void match(const char *dir, char *name) {
    char p[HOST_MAX];
    struct stat st;
    snprintf(p, sizeof p, "%s/%s", dir, name);
    if (!lstat(p, &st))
        return;
    DIR *d = opendir(dir);
    if (!d)
        return;
    for (struct dirent *e; (e = readdir(d));)
        if (!strcasecmp(e->d_name, name)) {
            strcpy(name, e->d_name);         /* the same length: only ASCII folds */
            break;
        }
    closedir(d);
}

/* The host path for a firmware path: \a\b is <root>/a/b, each part as the folder has it.
 * 1; 0 when a folder on the way isn't there (ERROR_PATH_NOT_FOUND); -1 for a bad or
 * too long name. */
static int host_path(const uint16_t *s, char *out) {
    char part[MAX_PATH * 4];
    size_t n = strlen(root()), base = n, k;
    int missing = 0;
    if (n >= HOST_MAX / 2)
        return -1;
    memcpy(out, root(), n + 1);
    for (;;) {
        while (*s == '\\' || *s == '/')
            s++;
        if (!*s)
            return 1;
        for (k = 0; *s && *s != '\\' && *s != '/';) {
            uint32_t c = *s++;
            if (c >= 0xd800 && c < 0xdc00 && *s >= 0xdc00 && *s < 0xe000)
                c = 0x10000 + ((c - 0xd800) << 10) + (*s++ - 0xdc00);
            if (!c || k + 5 > sizeof part)
                return -1;
            k += put_utf8(part + k, c);
        }
        part[k] = 0;
        if (!strcmp(part, "."))
            continue;
        if (!strcmp(part, "..")) {
            while (n > base && out[--n] != '/')
                ;
            out[n] = 0;
            continue;
        }
        if (missing)
            return 0;
        if (n + 1 + k >= HOST_MAX)
            return -1;
        match(out, part);
        out[n++] = '/';
        memcpy(out + n, part, k + 1);
        n += k;
        struct stat st;
        missing = lstat(out, &st) != 0;
    }
}

int z_host_path(const uint16_t *s, char *out) { return host_path(s, out); }

/* host_path for a firmware address, with its error set. */
static int path(uint32_t name, char *out) {
    int r = name ? host_path(W16(name), out) : -1;
    if (r <= 0)
        z_set_error(r ? ERROR_INVALID_NAME : ERROR_PATH_NOT_FOUND);
    return r > 0;
}

/* ---- service channels: "ZME0:" (three letters, a digit and a colon) ---- */

static int channel(const uint16_t *s) {
    for (int i = 0; i < 3; i++)
        if (!((s[i] | 0x20) >= 'a' && (s[i] | 0x20) <= 'z'))
            return 0;
    return s[3] >= '0' && s[3] <= '9' && s[4] == ':' && !s[5];
}

static void no_driver(const uint16_t *s) {
    static uint64_t seen[64];
    static int nseen;
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    uint64_t key = 0;
    for (int i = 0; i < 4; i++)
        key = key << 16 | s[i];
    pthread_mutex_lock(&m);
    int i = 0;
    while (i < nseen && seen[i] != key)
        i++;
    if (i == nseen && nseen < 64) {
        seen[nseen++] = key;
        fprintf(stderr, "zrt: CreateFileW(\"%c%c%c%c:\"): no driver for this channel in the build\n", s[0], s[1], s[2],
                s[3]);
    }
    pthread_mutex_unlock(&m);
}

/* ---- times and attributes ---- */

static uint64_t filetime(struct timespec t) {
    return (uint64_t)(t.tv_sec + 11644473600LL) * 10000000u + t.tv_nsec / 100;
}

static void put_filetime(uint32_t at, struct timespec t) {
    uint64_t v = filetime(t);
    if (at)
        memcpy(Z_MEM(at), &v, 8);
}

static uint32_t attributes(const struct stat *st) {
    if (S_ISDIR(st->st_mode))
        return FILE_ATTRIBUTE_DIRECTORY;
    return FILE_ATTRIBUTE_ARCHIVE | (st->st_mode & S_IWUSR ? 0 : FILE_ATTRIBUTE_READONLY);
}

/* WIN32_FILE_ATTRIBUTE_DATA, and the start of WinCE's WIN32_FIND_DATAW: attributes,
 * creation, access and write times, size high and low (36 bytes). */
static void put_info(uint8_t *d, const struct stat *st) {
    uint32_t a = attributes(st), hi = (uint64_t)st->st_size >> 32, lo = (uint32_t)st->st_size;
    uint64_t c = filetime(st->st_mtim), x = filetime(st->st_atim), w = filetime(st->st_mtim);
    memcpy(d, &a, 4);
    memcpy(d + 4, &c, 8);
    memcpy(d + 12, &x, 8);
    memcpy(d + 20, &w, 8);
    memcpy(d + 28, &hi, 4);
    memcpy(d + 32, &lo, 4);
}

/* ---- the firmware's own files changed for the phone ---- */

/* Changes made to a firmware file's bytes as ReadFile reads them, each checked against the
 * bytes it replaces (another firmware's file is left whole, with a log line), as zload.c's
 * tailor() does for the images. Bytes as hex.
 *
 * No send button: it sent a song to a Zune friend through the Zune service, which is gone.
 * Four scenes in scenes_standard.gem have one, an XuiButton with the id "send" after play
 * and add: the album's page, the song list's, the song's and the video's. gemstone finds it
 * by that id (FUN_0002d3d4 and the song and video scenes' twins) and shows it for anything
 * sendable (FUN_00028da0), and until then the scene shows it. So each change gives the
 * button its visual's name, "SendButton", as its id (gemstone doesn't find it) and swaps a
 * 4-byte property it doesn't need (its Position, which its flow panel sets, or the song
 * page's Column) for four 1-byte ones: Show 0, ClipChildren 0, Hittable 0, DisableFocus 1.
 * The same size, so nothing else in the file moves. xuidll reads a scene's element
 * (FUN_41857084) as its class (a string index), flags and, with flag 1, its number of
 * property values, then per class from XuiElement down (FUN_41856f30) a byte whose low 3
 * bits count the mask bytes after it, the mask (big-endian, a bit per property) and the
 * values in property order (FUN_41856b28). XuiElement's properties (xuidll's table from
 * 0x41873604): Id 0 (a string index), Width 1, Height 2, Position 3 (a vector index),
 * Show 7, ClipChildren 11, Hittable 12, DisableFocus 13 (a byte each), Column 19. The
 * offsets are the file's: the package's entry plus the scene's DATA section. Each change
 * reads: the number of values, the mask's byte, the mask, Id, Width 100, Height 56, then
 * Position (or Column) becoming the four bytes.
 *
 * No battery or Wi-Fi icons (1023): thirteen, each an XuiProgressBar (a battery) or an
 * XuiControl (a Wi-Fi) whose class override is ZuneBatteryIcon or ZuneWifiIcon, in an icon grid
 * at the top of Now Playing (music, radio), the media controls over every screen
 * (HudScenes.gem: music, radio, video), the lock screen and the sync screen. Each has
 * Hittable 0 and DisableFocus 1; its change trades Hittable (bit 12) for Show (bit 7), whose
 * 0 then sits where Hittable's was (both come between Height and DisableFocus), so only the
 * mask changes. Neither class shows itself (they read XuiElementIsShown; gemstone and
 * zhud_serv only pass them messages). Each change reads: the number of values, the mask's
 * byte, the mask, Id, Width, Height, (a battery's Position,) Hittable, DisableFocus. */
struct change { uint32_t at; const char *was, *now; };
static const struct change scenes_standard[] = {
    /* LibraryAlbumSongList.xur */
    {0x9f42, "0005 1c 0000000f 0014 42c80000 42600000 00000005", "0008 34 00003887 0015 42c80000 42600000 00000001"},
    /* LibrarySong.xur, with a Column 2 after Position */
    {0x18609, "0006 24 0008000f 0013 42c80000 42600000 00000005 00000002",
     "0009 3c 0000388f 0014 42c80000 42600000 00000005 00000001"},
    /* LibrarySongList.xur */
    {0x192fc, "0005 1c 0000000f 0014 42c80000 42600000 00000005", "0008 34 00003887 0015 42c80000 42600000 00000001"},
    /* LibraryVideo.xur */
    {0x1a975, "0005 1c 0000000f 0014 42c80000 42600000 00000005", "0008 34 00003887 0015 42c80000 42600000 00000001"},
    /* NowPlayingMusicMain.xur: battery, Wi-Fi */
    {0x2b192, "000b 3c 0018300f 0047 41c00000 41000000 00000012 00 01", "000b 3c 0018208f 0047 41c00000 41000000 00000012 00 01"},
    {0x2b1ea, "0008 2c 00403007 004d 41800000 41800000 00 01", "0008 2c 00402087 004d 41800000 41800000 00 01"},
    /* NowPlayingRadioMain.xur: battery, Wi-Fi */
    {0x3340f, "000b 3c 0018300f 003b 41c00000 41000000 00000012 00 01", "000b 3c 0018208f 003b 41c00000 41000000 00000012 00 01"},
    {0x33467, "0008 2c 00403007 0041 41800000 41800000 00 01", "0008 2c 00402087 0041 41800000 41800000 00 01"},
    /* Sync.xur: battery */
    {0x3e895, "000b 3c 0018300f 0013 41c00000 41000000 00000005 00 01", "000b 3c 0018208f 0013 41c00000 41000000 00000005 00 01"},
};
static const struct change hud_scenes[] = {
    /* MediaControllerMusic.xur: battery, Wi-Fi */
    {0x5bed, "000b 3c 0018300f 003f 41c00000 41000000 00000030 00 01", "000b 3c 0018208f 003f 41c00000 41000000 00000030 00 01"},
    {0x5c45, "0008 2c 00403007 0045 41800000 41800000 00 01", "0008 2c 00402087 0045 41800000 41800000 00 01"},
    /* MediaControllerRadio.xur: battery, Wi-Fi */
    {0x8071, "000b 3c 0018300f 0037 41c00000 41000000 00000025 00 01", "000b 3c 0018208f 0037 41c00000 41000000 00000025 00 01"},
    {0x80c9, "0008 2c 00403007 003d 41800000 41800000 00 01", "0008 2c 00402087 003d 41800000 41800000 00 01"},
    /* MediaControllerVideo.xur: battery, Wi-Fi */
    {0x9b6b, "000b 3c 0018300f 003e 41c00000 41000000 00000018 00 01", "000b 3c 0018208f 003e 41c00000 41000000 00000018 00 01"},
    {0x9bc3, "0008 2c 00403007 0044 41800000 41800000 00 01", "0008 2c 00402087 0044 41800000 41800000 00 01"},
    /* ScreenLock.xur: battery, Wi-Fi */
    {0xe410, "000b 3c 0018300f 001c 41c00000 41000000 00000005 00 01", "000b 3c 0018208f 001c 41c00000 41000000 00000005 00 01"},
    {0xe468, "0008 2c 00403007 0020 41800000 41800000 00 01", "0008 2c 00402087 0020 41800000 41800000 00 01"},
};
static const struct {
    const char *name;
    const struct change *c;
    int n;
} changed[] = {{"/Windows/scenes_standard.gem", scenes_standard, sizeof scenes_standard / sizeof *scenes_standard},
               {"/Windows/HudScenes.gem", hud_scenes, sizeof hud_scenes / sizeof *hud_scenes}};

static int changed_file(const char *path) {
    size_t n = strlen(path);
    for (int i = 0; i < (int)(sizeof changed / sizeof *changed); i++) {
        size_t k = strlen(changed[i].name);
        if (n >= k && !strcasecmp(path + n - k, changed[i].name))
            return i + 1;
    }
    return 0;
}

/* hex's bytes into out, spaces skipped; returns how many. */
static int unhex(const char *hex, uint8_t *out, int size) {
    int n = 0;
    for (; *hex && n < size; hex++) {
        if (*hex == ' ')
            continue;
        unsigned v;
        if (sscanf(hex, "%2x", &v) != 1)
            break;
        out[n++] = (uint8_t)v;
        hex++;
    }
    return n;
}

/* Applies file `which`'s changes to the bytes [pos, pos + n) just read into buf. */
static void change_read(int which, uint64_t pos, uint8_t *buf, uint32_t n) {
    static char logged[8][16];
    const struct change *c = changed[which - 1].c;
    for (int i = 0; i < changed[which - 1].n; i++) {
        uint8_t was[64], now[64];
        int k = unhex(c[i].was, was, sizeof was);
        if (unhex(c[i].now, now, sizeof now) != k)
            continue;
        uint64_t lo = c[i].at > pos ? c[i].at : pos, hi = c[i].at + k < pos + n ? c[i].at + k : pos + n;
        if (lo >= hi)
            continue;
        if (memcmp(buf + (lo - pos), was + (lo - c[i].at), hi - lo)) {
            if (!logged[which - 1][i]++)
                fprintf(stderr, "zrt: files: %s at 0x%x isn't the one expected; left whole\n", changed[which - 1].name,
                        c[i].at);
            continue;
        }
        memcpy(buf + (lo - pos), now + (lo - c[i].at), hi - lo);
    }
}

/* ---- file handles ---- */

struct file { int fd; char *unlink; int changed; };

static void file_close(void *p) {
    struct file *f = p;
    close(f->fd);
    if (f->unlink) {
        unlink(f->unlink);
        free(f->unlink);
    }
    free(f);
}

static struct file *hold_file(uint32_t h, struct obj **o) {
    *o = z_hold(h, K_FILE);
    return *o ? z_data(*o) : 0;
}

uint32_t shim_CreateFileW(uint32_t name, uint32_t access, uint32_t share, uint32_t sa, uint32_t disp, uint32_t flags,
                          uint32_t tmpl) {
    char p[HOST_MAX];
    struct stat st;
    if (name && channel(W16(name))) {
        uint32_t h = z_open_device(W16(name), access, share);
        if (!h)
            h = z_open_driver(W16(name));
        if (h)
            return h;
        no_driver(W16(name));
        z_set_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if (!path(name, p))
        return INVALID_HANDLE_VALUE;
    int o = O_CLOEXEC | (access & GENERIC_WRITE ? access & GENERIC_READ ? O_RDWR : O_WRONLY : O_RDONLY);
    switch (disp) {
    case CREATE_NEW: o |= O_CREAT | O_EXCL; break;
    case CREATE_ALWAYS: o |= O_CREAT | O_TRUNC; break;
    case OPEN_EXISTING: break;
    case OPEN_ALWAYS: o |= O_CREAT; break;
    case TRUNCATE_EXISTING: o |= O_TRUNC; break;
    default:
        z_set_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    int existed = !stat(p, &st);
    if (existed && S_ISDIR(st.st_mode)) {
        z_set_error(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    int fd = open(p, o, 0666);
    if (fd < 0) {
        /* a firmware file the run folder lacks (a resource a scene loads) */
        if (disp == OPEN_EXISTING && errno == ENOENT)
            fprintf(stderr, "zrt: CreateFileW: no %s\n", p);
        z_set_error(errno == EEXIST ? ERROR_FILE_EXISTS : win_error(errno));
        return INVALID_HANDLE_VALUE;
    }
    struct file *f = calloc(1, sizeof *f);
    f->fd = fd;
    f->changed = changed_file(p);
    if (flags & FILE_FLAG_DELETE_ON_CLOSE)
        f->unlink = strdup(p);
    uint32_t h = z_handle(K_FILE, f, file_close);
    z_set_error(existed && (disp == CREATE_ALWAYS || disp == OPEN_ALWAYS) ? ERROR_ALREADY_EXISTS : ERROR_SUCCESS);
    return h;
}

/* WinCE has no overlapped I/O: the last argument is ignored. */
uint32_t shim_ReadFile(uint32_t h, uint32_t buf, uint32_t n, uint32_t nread, uint32_t overlapped) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    uint32_t done = 0;
    ssize_t r = 0;
    if (nread)
        U32(nread)[0] = 0;
    if (!f)
        return 0;
    off_t pos = f->changed ? lseek(f->fd, 0, SEEK_CUR) : 0;
    while (done < n && ((r = read(f->fd, (char *)Z_MEM(buf) + done, n - done)) > 0 || (r < 0 && errno == EINTR)))
        done += r > 0 ? r : 0;
    int e = errno;
    if (f->changed && pos >= 0 && done)
        change_read(f->changed, (uint64_t)pos, Z_MEM(buf), done);
    z_drop(o);
    if (nread)
        U32(nread)[0] = done;
    return r < 0 ? fail(e) : 1;
}

uint32_t shim_WriteFile(uint32_t h, uint32_t buf, uint32_t n, uint32_t nwritten, uint32_t overlapped) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    uint32_t done = 0;
    ssize_t r = 0;
    if (nwritten)
        U32(nwritten)[0] = 0;
    if (!f)
        return 0;
    while (done < n && ((r = write(f->fd, (const char *)Z_MEM(buf) + done, n - done)) > 0 || (r < 0 && errno == EINTR)))
        done += r > 0 ? r : 0;
    int e = errno;
    z_drop(o);
    if (nwritten)
        U32(nwritten)[0] = done;
    return r < 0 ? fail(e) : 1;
}

/* FILE_BEGIN, FILE_CURRENT and FILE_END are SEEK_SET, SEEK_CUR and SEEK_END. */
uint32_t shim_SetFilePointer(uint32_t h, uint32_t lo, uint32_t hi, uint32_t method) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    if (!f)
        return 0xffffffffu;
    int64_t d = hi ? (int64_t)((uint64_t)U32(hi)[0] << 32 | lo) : (int32_t)lo;
    off_t r = method > 2 ? (errno = EINVAL, -1) : lseek(f->fd, d, (int)method);
    int e = errno;
    z_drop(o);
    if (r < 0) {
        z_set_error(e == EINVAL ? ERROR_NEGATIVE_SEEK : win_error(e));
        return 0xffffffffu;
    }
    if (hi)
        U32(hi)[0] = (uint64_t)r >> 32;
    z_set_error(ERROR_SUCCESS);
    return (uint32_t)r;
}

uint32_t shim_GetFileSize(uint32_t h, uint32_t hi) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    struct stat st;
    if (!f)
        return 0xffffffffu;
    int r = fstat(f->fd, &st), e = errno;
    z_drop(o);
    if (r)
        return fail(e), 0xffffffffu;
    if (hi)
        U32(hi)[0] = (uint64_t)st.st_size >> 32;
    z_set_error(ERROR_SUCCESS);
    return (uint32_t)st.st_size;
}

uint32_t shim_SetEndOfFile(uint32_t h) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    if (!f)
        return 0;
    off_t at = lseek(f->fd, 0, SEEK_CUR);
    int r = at < 0 ? -1 : ftruncate(f->fd, at), e = errno;
    z_drop(o);
    return r ? fail(e) : 1;
}

uint32_t shim_FlushFileBuffers(uint32_t h) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    if (!f)
        return 0;
    int r = fsync(f->fd), e = errno;
    z_drop(o);
    return r ? fail(e) : 1;
}

uint32_t shim_GetFileTime(uint32_t h, uint32_t created, uint32_t accessed, uint32_t written) {
    struct obj *o;
    struct file *f = hold_file(h, &o);
    struct stat st;
    if (!f)
        return 0;
    int r = fstat(f->fd, &st), e = errno;
    z_drop(o);
    if (r)
        return fail(e);
    put_filetime(created, st.st_mtim);
    put_filetime(accessed, st.st_atim);
    put_filetime(written, st.st_mtim);
    return 1;
}

/* ---- names in folders ---- */

uint32_t shim_GetFileAttributesW(uint32_t name) {
    char p[HOST_MAX];
    struct stat st;
    if (!path(name, p))
        return INVALID_FILE_ATTRIBUTES;
    if (stat(p, &st))
        return fail(errno), INVALID_FILE_ATTRIBUTES;
    return attributes(&st);
}

/* GetFileExInfoStandard (0) only: WIN32_FILE_ATTRIBUTE_DATA. */
uint32_t shim_GetFileAttributesExW(uint32_t name, uint32_t level, uint32_t info) {
    char p[HOST_MAX];
    struct stat st;
    if (level != 0 || !info) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!path(name, p))
        return 0;
    if (stat(p, &st))
        return fail(errno);
    put_info(Z_MEM(info), &st);
    return 1;
}

/* Only the read-only attribute is kept, as the file's write permission. */
uint32_t shim_SetFileAttributesW(uint32_t name, uint32_t attrs) {
    char p[HOST_MAX];
    struct stat st;
    if (!path(name, p))
        return 0;
    if (stat(p, &st))
        return fail(errno);
    if (S_ISDIR(st.st_mode))
        return 1;
    mode_t m = attrs & FILE_ATTRIBUTE_READONLY ? st.st_mode & ~0222 : st.st_mode | S_IWUSR;
    return chmod(p, m & 07777) ? fail(errno) : 1;
}

uint32_t shim_DeleteFileW(uint32_t name) {
    char p[HOST_MAX];
    struct stat st;
    if (!path(name, p))
        return 0;
    if (!stat(p, &st) && S_ISDIR(st.st_mode)) {
        z_set_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    return unlink(p) ? fail(errno) : 1;
}

uint32_t shim_CreateDirectoryW(uint32_t name, uint32_t sa) {
    char p[HOST_MAX];
    if (!path(name, p))
        return 0;
    return mkdir(p, 0777) ? fail(errno) : 1;
}

uint32_t shim_RemoveDirectoryW(uint32_t name) {
    char p[HOST_MAX];
    if (!path(name, p))
        return 0;
    return rmdir(p) ? fail(errno) : 1;
}

/* A file or a folder; never over an existing name (MoveFile fails then). */
uint32_t shim_MoveFileW(uint32_t from, uint32_t to) {
    char a[HOST_MAX], b[HOST_MAX];
    struct stat st;
    if (!path(from, a) || !path(to, b))
        return 0;
    if (lstat(a, &st))
        return fail(errno);
    if (!lstat(b, &st)) {
        z_set_error(ERROR_ALREADY_EXISTS);
        return 0;
    }
    return rename(a, b) ? fail(errno) : 1;
}

/* The copy keeps the source's last write time, as CopyFile does. */
uint32_t shim_CopyFileW(uint32_t from, uint32_t to, uint32_t fail_if_exists) {
    char a[HOST_MAX], b[HOST_MAX], buf[65536];
    struct stat st;
    if (!path(from, a) || !path(to, b))
        return 0;
    int in = open(a, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return fail(errno);
    fstat(in, &st);
    int out = open(b, O_WRONLY | O_CREAT | O_CLOEXEC | (fail_if_exists ? O_EXCL : O_TRUNC), 0666);
    if (out < 0) {
        int e = errno;
        close(in);
        z_set_error(e == EEXIST ? ERROR_FILE_EXISTS : win_error(e));
        return 0;
    }
    ssize_t r;
    while ((r = read(in, buf, sizeof buf)) > 0 || (r < 0 && errno == EINTR))
        for (ssize_t done = 0, w; r > 0 && done < r; done += w > 0 ? w : 0)
            if ((w = write(out, buf + done, r - done)) < 0 && errno != EINTR) {
                r = -1;
                break;
            }
    int e = errno;
    struct timespec t[2] = {st.st_atim, st.st_mtim};
    futimens(out, t);
    close(in);
    close(out);
    return r < 0 ? fail(e) : 1;
}

/* PATH\PRE<hex>.tmp, with the first three units of the prefix. With unique 0, numbers are
 * tried until one names no file, and that file is created. */
uint32_t shim_GetTempFileNameW(uint32_t dir, uint32_t prefix, uint32_t unique, uint32_t out) {
    static uint32_t next = 1;
    char p[HOST_MAX], hex[16];
    uint32_t n = z_wlen(dir), k = 0;
    uint16_t *o = W16(out);
    if (!dir || !out || n + 14 >= MAX_PATH) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    memmove(o, W16(dir), 2 * n);
    if (n && o[n - 1] != '\\')
        o[n++] = '\\';
    for (const uint16_t *s = prefix ? W16(prefix) : 0; s && *s && k < 3; k++)
        o[n++] = *s++;
    for (int tries = 0; tries < 0x10000; tries++) {
        uint32_t u = unique ? unique : __atomic_fetch_add(&next, 1, __ATOMIC_RELAXED) & 0xffff;
        if (!u)
            continue;
        int m = snprintf(hex, sizeof hex, "%X.tmp", u);
        for (int i = 0; i <= m; i++)
            o[n + i] = (uint8_t)hex[i];
        if (unique)
            return unique;
        if (host_path(o, p) <= 0) {
            z_set_error(ERROR_PATH_NOT_FOUND);
            return 0;
        }
        int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        if (fd >= 0) {
            close(fd);
            return u;
        }
        if (errno != EEXIST)
            return fail(errno);
    }
    z_set_error(ERROR_FILE_EXISTS);
    return 0;
}

uint32_t shim_GetDiskFreeSpaceExW(uint32_t dir, uint32_t avail, uint32_t total, uint32_t free_) {
    char p[HOST_MAX];
    struct statvfs v;
    if (dir && !path(dir, p))
        return 0;
    if (statvfs(dir ? p : root(), &v))
        return fail(errno);
    uint64_t a = (uint64_t)v.f_bavail * v.f_frsize, t = (uint64_t)v.f_blocks * v.f_frsize,
             f = (uint64_t)v.f_bfree * v.f_frsize;
    if (avail)
        memcpy(Z_MEM(avail), &a, 8);
    if (total)
        memcpy(Z_MEM(total), &t, 8);
    if (free_)
        memcpy(Z_MEM(free_), &f, 8);
    return 1;
}

/* ---- finds: the matching names are read and sorted at FindFirstFileW ---- */

struct find { char dir[HOST_MAX]; char **names; uint32_t n, next; };

static void find_close(void *p) {
    struct find *f = p;
    for (uint32_t i = 0; i < f->n; i++)
        free(f->names[i]);
    free(f->names);
    free(f);
}

static int lower(char c) { return c >= 'A' && c <= 'Z' ? c | 0x20 : c; }

/* Windows' wildcards: * any run, ? one character, without case; "*.*" matches every name. */
static int wild(const char *p, const char *s) {
    for (; *p; p++, s++) {
        if (*p == '*') {
            while (*p == '*')
                p++;
            if (!*p)
                return 1;
            for (; *s; s++)
                if (wild(p, s))
                    return 1;
            return 0;
        }
        if (!*s || (*p != '?' && lower(*p) != lower(*s)))
            return 0;
    }
    return !*s;
}

static int by_name(const void *a, const void *b) { return strcasecmp(*(char *const *)a, *(char *const *)b); }

/* WinCE's WIN32_FIND_DATAW: the 36 bytes of put_info, dwOID, then cFileName[MAX_PATH] at
 * 0x28 (gemstone's FUN_000719c0 reads the name there). */
static int next_found(struct find *f, uint32_t out) {
    while (f->next < f->n) {
        char p[HOST_MAX * 2];
        struct stat st;
        const char *name = f->names[f->next++];
        snprintf(p, sizeof p, "%s/%s", f->dir, name);
        if (stat(p, &st))
            continue;
        uint8_t *d = Z_MEM(out);
        memset(d, 0, 0x28 + 2 * MAX_PATH);
        put_info(d, &st);
        to_w16(name, (uint16_t *)(d + 0x28), MAX_PATH);
        return 1;
    }
    return 0;
}

uint32_t shim_FindFirstFileW(uint32_t name, uint32_t out) {
    char p[HOST_MAX];
    if (!out) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    int r = name ? host_path(W16(name), p) : -1;
    char *slash = strrchr(p, '/');
    if (r < 0 || !slash || slash < p + strlen(root())) {
        z_set_error(r == 0 ? ERROR_PATH_NOT_FOUND : ERROR_INVALID_NAME);
        return INVALID_HANDLE_VALUE;
    }
    struct find *f = calloc(1, sizeof *f);
    char pattern[MAX_PATH * 4];
    snprintf(pattern, sizeof pattern, "%s", strcmp(slash + 1, "*.*") ? slash + 1 : "*");
    *slash = 0;
    snprintf(f->dir, sizeof f->dir, "%s", p);
    DIR *d = r ? opendir(f->dir) : 0;
    if (!d) {
        free(f);
        z_set_error(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    uint32_t cap = 0;
    for (struct dirent *e; (e = readdir(d));) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || !wild(pattern, e->d_name))
            continue;
        if (f->n == cap)
            f->names = realloc(f->names, (cap = cap ? 2 * cap : 16) * sizeof *f->names);
        f->names[f->n++] = strdup(e->d_name);
    }
    closedir(d);
    qsort(f->names, f->n, sizeof *f->names, by_name);
    if (!next_found(f, out)) {
        find_close(f);
        z_set_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    z_set_error(ERROR_SUCCESS);
    return z_handle(K_FIND, f, find_close);
}

uint32_t shim_FindNextFileW(uint32_t h, uint32_t out) {
    struct obj *o = z_hold(h, K_FIND);
    if (!o)
        return 0;
    int ok = next_found(z_data(o), out);
    z_drop(o);
    if (!ok)
        z_set_error(ERROR_NO_MORE_FILES);
    return ok;
}

uint32_t shim_FindClose(uint32_t h) {
    struct obj *o = z_hold(h, K_FIND);
    if (!o)
        return 0;
    z_drop(o);
    return shim_CloseHandle(h);
}

/* ---- mappings: a view is the file mapped over a block of the region heap ---- */

#define PAGE_READONLY  0x02u
#define PAGE_READWRITE 0x04u
#define PAGE_WRITECOPY 0x08u
#define FILE_MAP_WRITE 0x02u

struct mapping { int fd, write; uint64_t size; };

static void mapping_close(void *p) {
    struct mapping *m = p;
    close(m->fd);
    free(m);
}

/* A file handle or INVALID_HANDLE_VALUE (memory of its own). Names aren't shimmed: one
 * process has no one to share a mapping with by name, and none of the slice's calls
 * passes one. */
uint32_t shim_CreateFileMappingW(uint32_t h, uint32_t sa, uint32_t protect, uint32_t size_hi, uint32_t size_lo,
                                 uint32_t name) {
    uint64_t size = (uint64_t)size_hi << 32 | size_lo;
    uint32_t p = protect & 0xff;
    struct stat st;
    int fd;
    if (name)
        z_stop("CreateFileMappingW(name 0x%08x): named mappings aren't shimmed", name);
    if (p != PAGE_READONLY && p != PAGE_READWRITE && p != PAGE_WRITECOPY) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (h == INVALID_HANDLE_VALUE) {
        if (!size) {
            z_set_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        fd = syscall(SYS_memfd_create, "zmap", 1u /* MFD_CLOEXEC; the call is API 30, the build 29 */);
        if (fd < 0 || ftruncate(fd, size)) {
            int e = errno;
            if (fd >= 0)
                close(fd);
            return fail(e);
        }
    } else {
        struct obj *o;
        struct file *f = hold_file(h, &o);
        if (!f)
            return 0;
        int mode = fcntl(f->fd, F_GETFL) & O_ACCMODE;
        fd = fcntl(f->fd, F_DUPFD_CLOEXEC, 0);
        z_drop(o);
        if (fd < 0)
            return fail(errno);
        if (p == PAGE_READWRITE && mode != O_RDWR) {
            close(fd);
            z_set_error(ERROR_ACCESS_DENIED);
            return 0;
        }
        fstat(fd, &st);
        if (!size && !st.st_size) {
            close(fd);
            z_set_error(ERROR_FILE_INVALID);
            return 0;
        }
        if (!size)
            size = st.st_size;
        if (size > (uint64_t)st.st_size && (p != PAGE_READWRITE || ftruncate(fd, size))) {
            close(fd);
            z_set_error(p != PAGE_READWRITE ? ERROR_ACCESS_DENIED : ERROR_DISK_FULL);
            return 0;
        }
    }
    struct mapping *m = malloc(sizeof *m);
    m->fd = fd;
    m->write = p == PAGE_READWRITE;
    m->size = size;
    z_set_error(ERROR_SUCCESS);
    return z_handle(K_MAPPING, m, mapping_close);
}

static struct view { uint32_t at, block, span; } views[256];
static pthread_mutex_t views_lock = PTHREAD_MUTEX_INITIALIZER;

/* Offsets are multiples of 64 KB, as on WinCE; 0 bytes maps to the mapping's end. A write
 * view writes through to the file. */
uint32_t shim_MapViewOfFile(uint32_t h, uint32_t access, uint32_t off_hi, uint32_t off_lo, uint32_t n) {
    struct obj *o = z_hold(h, K_MAPPING);
    if (!o)
        return 0;
    struct mapping *m = z_data(o);
    uint64_t off = (uint64_t)off_hi << 32 | off_lo, len = n ? n : m->size - off;
    int write = (access & FILE_MAP_WRITE) != 0;
    uint32_t e = (off & 0xffff) || off > m->size || !len || off + len > m->size ? ERROR_INVALID_PARAMETER
                 : write && !m->write                                           ? ERROR_ACCESS_DENIED
                                                                                : 0;
    uint32_t span = (len + Z_PAGE - 1) & ~(uint64_t)(Z_PAGE - 1), block = e || len > 0x10000000 ? 0 : z_alloc(span + Z_PAGE);
    if (!e && !block)
        e = ERROR_NOT_ENOUGH_MEMORY;
    uint32_t at = (block + Z_PAGE - 1) & ~(Z_PAGE - 1);
    if (!e && mmap(Z_MEM(at), span, PROT_READ | (write ? PROT_WRITE : 0), MAP_SHARED | MAP_FIXED, m->fd, off) == MAP_FAILED)
        e = win_error(errno);
    z_drop(o);
    if (e) {
        z_free(block);
        z_set_error(e);
        return 0;
    }
    pthread_mutex_lock(&views_lock);
    int i = 0;
    while (i < 256 && views[i].at)
        i++;
    if (i == 256)
        z_stop("MapViewOfFile: more than 256 views");
    views[i] = (struct view){at, block, span};
    pthread_mutex_unlock(&views_lock);
    return at;
}

/* The heap's own memory goes back under the view before the block is freed. */
uint32_t shim_UnmapViewOfFile(uint32_t at) {
    pthread_mutex_lock(&views_lock);
    int i = 0;
    while (i < 256 && (!at || views[i].at != at))
        i++;
    struct view v = i < 256 ? views[i] : (struct view){0};
    if (i < 256)
        views[i].at = 0;
    pthread_mutex_unlock(&views_lock);
    if (!v.at) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (mmap(Z_MEM(v.at), v.span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1,
             0) == MAP_FAILED)
        z_stop("UnmapViewOfFile(0x%08x): the heap's memory didn't go back (errno %d)", v.at, errno);
    z_free(v.block);
    return 1;
}

/* ---- the storage manager: one store, DSK1:, whose partitions are the volumes ----
 *
 * Each folder at the root but Windows (the ROM) is a mounted volume (devices.c announces
 * them) and here a partition of DSK1: with that volume name. zconfig_serv saves zconfig.dat
 * only once it finds a partition whose volume is its config folder (FUN_418f29d4: the
 * known path without its leading backslash against PARTINFO's szVolumeName). STOREINFO
 * has szDeviceName at +4; PARTINFO szPartitionName at +4, szFileSys at +0x44 and
 * szVolumeName at +0x84. */

#define STOREINFO_SIZE 0xf0u
#define PARTINFO_SIZE  0x128u

struct stores { int partitions, at, n; char **names; };

static void stores_close(void *data) {
    struct stores *s = data;
    for (int i = 0; s->names && i < s->n; i++)   /* a store search has a count, no names */
        free(s->names[i]);
    free(s->names);
    free(s);
}

static void put_w(uint32_t at, const char *a, int max) {
    uint16_t *w = Z_MEM(at);
    int i = 0;
    for (; a[i] && i < max - 1; i++)
        w[i] = (uint8_t)a[i];
    w[i] = 0;
}

static uint32_t stores_handle(int partitions) {
    struct stores *s = calloc(1, sizeof *s);
    s->partitions = partitions;
    if (partitions) {
        char top[HOST_MAX];
        snprintf(top, sizeof top, "%s", root());
        DIR *d = opendir(top);
        for (struct dirent *e; d && (e = readdir(d));) {
            if (e->d_type != DT_DIR || e->d_name[0] == '.' || !strcasecmp(e->d_name, "Windows") || strlen(e->d_name) > 63)
                continue;
            s->names = realloc(s->names, (s->n + 1) * sizeof *s->names);
            s->names[s->n++] = strdup(e->d_name);
        }
        if (d)
            closedir(d);
        qsort(s->names, s->n, sizeof *s->names, by_name);
    } else
        s->n = 1;
    return z_handle(K_STORE, s, stores_close);
}

/* The search's next store or partition into info, or 0. */
static int stores_next(struct stores *s, uint32_t info) {
    if (s->at >= s->n)
        return 0;
    uint32_t size = U32(info)[0];
    if (size < (s->partitions ? PARTINFO_SIZE : STOREINFO_SIZE))
        return 0;
    memset(Z_MEM(info + 4), 0, size - 4);
    if (s->partitions) {
        char name[16];
        snprintf(name, sizeof name, "Part%02d", s->at);
        put_w(info + 4, name, 32);
        put_w(info + 0x44, "FATFS", 32);
        put_w(info + 0x84, s->names[s->at], 64);
    } else
        put_w(info + 4, "DSK1:", 8);
    s->at++;
    return 1;
}

static uint32_t stores_first(int partitions, uint32_t info) {
    if (!info) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    uint32_t h = stores_handle(partitions);
    struct obj *o = z_hold(h, K_STORE);
    int ok = o && stores_next(z_data(o), info);
    if (o)
        z_drop(o);
    if (!ok) {
        shim_CloseHandle(h);
        z_set_error(ERROR_NO_MORE_FILES);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static uint32_t stores_more(uint32_t search, uint32_t info) {
    struct obj *o = z_hold(search, K_STORE);
    if (!o)
        return 0;
    int ok = stores_next(z_data(o), info);
    z_drop(o);
    if (!ok)
        z_set_error(ERROR_NO_MORE_FILES);
    return ok;
}

uint32_t shim_FindFirstStore(uint32_t info) { return stores_first(0, info); }
uint32_t shim_FindNextStore(uint32_t search, uint32_t info) { return stores_more(search, info); }
uint32_t shim_FindCloseStore(uint32_t search) { return shim_CloseHandle(search); }

/* DSK1: only; the store handle is a search of its partitions not yet begun. */
uint32_t shim_OpenStore(uint32_t device) {
    static const uint16_t dsk1[] = {'D', 'S', 'K', '1', ':', 0};
    if (!device || memcmp(Z_MEM(device), dsk1, sizeof dsk1)) {
        z_set_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return z_handle(K_STORE, calloc(1, sizeof(struct stores)), stores_close);
}

uint32_t shim_FindFirstPartition(uint32_t store, uint32_t info) {
    struct obj *o = z_hold(store, K_STORE);
    if (!o)
        return INVALID_HANDLE_VALUE;
    z_drop(o);
    return stores_first(1, info);
}

uint32_t shim_FindNextPartition(uint32_t search, uint32_t info) { return stores_more(search, info); }
uint32_t shim_FindClosePartition(uint32_t search) { return shim_CloseHandle(search); }

/* Partitions aren't opened: gemstone's FUN_0008b900 and zhud_serv's twin open one only to
 * dismount, format and remount it (the reset, a dropped feature, docs/conflicts.md 13),
 * which here would erase a $ZFS folder. They fail, and the reset reports E_FAIL. */
uint32_t shim_OpenPartition(uint32_t store, uint32_t name) {
    z_set_error(ERROR_INVALID_HANDLE);
    return INVALID_HANDLE_VALUE;
}

uint32_t shim_MountPartition(uint32_t partition) {
    z_set_error(ERROR_INVALID_HANDLE);
    return 0;
}

uint32_t shim_DismountPartition(uint32_t partition) {
    z_set_error(ERROR_INVALID_HANDLE);
    return 0;
}

/* Returns an error code, not a BOOL. */
uint32_t shim_FormatVolumeEx(uint32_t volume, uint32_t params) { return ERROR_INVALID_HANDLE; }
