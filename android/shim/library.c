/* The library bridge's translator (PLAN.md step 5, "Library bridge"): the songs the host
 * found go into the firmware's own library database through the media service's database
 * commands (ZME0:, IOCTL 0x200; docs/zme-commands.md), the way the firmware's PC sync
 * (MtpSvc.dll) fills it.
 *
 * The host's list is $ZFS/library.tsv (the toy MediaStore scan writes it on the phone;
 * tools/zrun.py --library pushes one for a run): one song per line, UTF-8, tab-separated:
 *   title, artist, album, album artist, genre, track number, duration (ms), file path,
 * and an optional ninth field, "video" for a video (type 2 rather than 1, zmedia_serv
 * FUN_41a33aa8: a file's content type "audio" is 1, "video" 2, "image" 3; the video queue
 * is type 2, FUN_41a3388c), which gets its name and duration only, or "picture" for a
 * picture (below, "Pictures"), which gets its name, its folder (the album field) and its
 * file; and an optional tenth, for a picture its thumbnails' path without ending
 * (PATH.thumb.jpg and PATH.tiny.jpg), otherwise
 * the album's art: a host path without its ending, for PATH.jpg (the art), PATH.thumb.jpg
 * and PATH.tiny.jpg (its thumbnails), which the scan writes (below, "Album art").
 * When it is there, zunedb.dat is removed before the services start (z_library_prepare),
 * so the media service creates an empty database (zmedia_serv FUN_41a2105c) and the
 * library is rebuilt from the list at each start (the toy: no change detection).
 *
 * What MtpSvc.dll does, and so this file (decomp/MtpSvc.dll):
 *   - its request wrappers (FUN_416eedf8 and its neighbours) give the commands: 0x1b
 *     creates an object of a type and returns its id (zmedia_serv FUN_41a1e45c), 0x0f sets
 *     a text property, 0x0b a number, 0x1d a link to another object, 0x26 (FUN_416ee5c0)
 *     follows each creation with a second argument of 0 here as there;
 *   - FUN_416fd6f4 links an object to the artist (type 8), album (6) or genre (9) of a
 *     name, creating it with its name (0x20001) when there is none;
 *   - FUN_416f0444's property reads: an object's name is 0x20001; a song's artist, album
 *     and genre links are 0x100001, 0x100002 and 0x100003; an album's artist link is
 *     0x100001 (FUN_416f5400, FUN_416f883c);
 *   - the song type's (1) MTP property table (FUN_416f8b30): track number 0x10001
 *     (MTP 0xdc8b), duration 0x10003 (0xdc89, milliseconds).
 * The object's id has its type in the top byte; the service links types 1-5 to their
 * root (FUN_41a22e14). The file path stays here: the media service names a song's file
 * Content\%04x\%02x\%02x.ext from its id (FUN_41a27324), and the playback graph (dshow.c)
 * asks z_library_song for the host file behind that id.
 *
 * Album art, as the PC sync stores it (MtpSvc, after its 0x2000b file writes): the album's
 * text property 0x2000b names its art file (zmedia_serv FUN_41a222fc: kind 2,
 * Content\%04x\%02x\art\%02x_art.jpg from the id, FUN_41a27474), the sync writes the JPEG
 * there and sets number 0x10008 to 1, which ZME request 0x28 answers (FUN_41a1e3d0) and the
 * shell asks before it makes a thumbnail. The thumbnails are files too: 0x2001a (kind 3,
 * thumbs\%02x_thumb.bmp) and 0x2001b (kind 4, tiny\%02x_tiny.bmp), read with ZME request
 * 0x16 (FUN_41a27a80) for media://ID.thumb and .tinythumb; the sync and the shell make them
 * when missing (MtpSvc FUN_416ef0d0, gemstone FUN_00074a00) with the Imaging encoder,
 * 100x100 and 24x24, which the scan does instead, as JPEGs at the drawing scale (resolution
 * stage 3): gemstone's texture loader reads BMPs itself (FUN_0006c03c) and hands anything
 * else to Imaging (its 0x80300013, then FUN_0006c478), whatever the file's name says, and
 * the thumbnail's read buffer (40000 bytes) grows when a file is bigger (FUN_00026174 on
 * 0x8007007a). The picture is drawn at the tile's size, so a bigger one is sharper.
 * Content is emptied with the database at each start.
 *
 * Pictures: a picture is type 3 (MtpSvc FUN_416fb128: MTP format 0x3801, EXIF/JPEG) in a
 * picture folder, type 12: the shell's pictures by folder are list kinds 0x3f and 0x40 of
 * 0x0cffffff (seen asked), the type 12 objects whose link 0x100005 is that (FUN_41a2c140)
 * and the pictures indexed under it (index 0xf, FUN_41a2bf1c); a new type 12 object gets
 * 0x100005 = 0x0cffffff, the top (FUN_41a22e14). So each folder is a type 12 object at the
 * top and each picture links to its folder with 0x100005. (Type 7, 0xba05, is MTP's
 * abstract image album: a reference list, ZME requests 0x18, 0x19 and 0x1a, FUN_41a2096c,
 * that this screen doesn't read.) A picture's own file is its 0x2000a path (kind 1,
 * Content\%04x\%02x\%02x.jpg for type 3, FUN_41a27474), a symbolic link to the phone's
 * file here rather than a copy, and so are its thumbnails (0x2001a and 0x2001b, from the
 * scan): the shell's picture grid reads them (ZME request 0x16) and, without them, shows
 * nothing (seen: 0x80070003 and an empty folder). */
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "shim.h"

uint32_t shim_CreateFileW(uint32_t name, uint32_t access, uint32_t share, uint32_t sa, uint32_t disp, uint32_t flags,
                          uint32_t tmpl);
uint32_t shim_DeviceIoControl(uint32_t h, uint32_t code, uint32_t in, uint32_t nin, uint32_t out, uint32_t nout,
                              uint32_t nret, uint32_t overlapped);

#define ZME_DB 0x200u
#define T_SONG 1u
#define T_VIDEO 2u
#define T_PICTURE 3u
#define T_PICTURE_FOLDER 12u
#define T_SERIES 10u
#define T_ALBUM 6u
#define T_ARTIST 8u
#define T_GENRE 9u
#define P_NAME 0x20001u
#define P_TRACK 0x10001u
#define P_DURATION 0x10003u
#define P_HAS_ART 0x10008u
#define P_FILE 0x2000au
#define P_ART_FILE 0x2000bu
#define P_THUMB_FILE 0x2001au
#define P_TINY_FILE 0x2001bu
#define L_ARTIST 0x100001u
#define L_ALBUM 0x100002u
#define L_GENRE 0x100003u
#define L_SERIES 0x100006u
#define L_FOLDER 0x100005u

static char list[256];

static const char *list_path(void) {
    const char *r = getenv("ZFS");
    snprintf(list, sizeof list, "%s/library.tsv", r ? r : ".");
    return list;
}

static int remove_one(const char *p, const struct stat *st, int flag, struct FTW *f) {
    (void)st, (void)flag, (void)f;
    return remove(p);
}

void z_library_prepare(void) {
    char db[256];
    const char *r = getenv("ZFS");
    if (access(list_path(), R_OK))
        return;
    for (const char *v = "Flash2"; v; v = NULL) {
        snprintf(db, sizeof db, "%s/%s/zunedb.dat", r ? r : ".", v);
        unlink(db);
        snprintf(db, sizeof db, "%s/%s/Content", r ? r : ".", v);   /* the old ids' art */
        nftw(db, remove_one, 16, FTW_DEPTH | FTW_PHYS);
    }
}

static uint32_t zme, req;                    /* the channel, and a request buffer */
static int failures;

/* One request: the command at 0, the service's HRESULT back at 4, arguments from 12. */
static uint32_t ask(uint16_t cmd, uint32_t size, int out, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    memset(Z_MEM(req), 0, 0x40);
    ((uint16_t *)Z_MEM(req))[0] = cmd;
    U32(req)[3] = a, U32(req)[4] = b, U32(req)[5] = c, U32(req)[6] = d;
    uint32_t ok = out ? shim_DeviceIoControl(zme, ZME_DB, 0, 0, req, size, 0, 0)
                      : shim_DeviceIoControl(zme, ZME_DB, req, size, 0, 0, 0, 0);
    uint32_t hr = ok ? U32(req)[1] : 0x80004005u;
    if ((int32_t)hr < 0 && failures++ < 10)
        fprintf(stderr, "zrt: library: command 0x%x failed, hr 0x%08x\n", cmd, hr);
    return hr;
}

static uint32_t text(const char *s) {        /* UTF-8 to a firmware wide string */
    static uint32_t buf;
    if (!buf)
        buf = z_alloc(2 * 260);
    uint16_t *w = W16(buf);
    int n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p && n < 259;) {
        uint32_t c = *p++;
        if (c >= 0xc0) {
            int more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
            c &= 0x3f >> more;
            for (; more && (*p & 0xc0) == 0x80; more--)
                c = c << 6 | (*p++ & 0x3f);
        }
        if (c >= 0x10000 && n < 258) {
            c -= 0x10000;
            w[n++] = 0xd800 | c >> 10;
            c = 0xdc00 | (c & 0x3ff);
        }
        w[n++] = (uint16_t)c;
    }
    w[n] = 0;
    return buf;
}

/* An object's file path property as a host path (0x0e: id, property, a buffer and its size
 * in bytes, as MtpSvc FUN_416eeff0 sends it). 0 when there is none. */
static int file_of(uint32_t id, uint32_t prop, char *out, size_t size) {
    static uint32_t buf;
    if (!buf)
        buf = z_alloc(2 * 260);
    W16(buf)[0] = 0;
    if ((int32_t)ask(0x0e, 0x24, 1, id, prop, buf, 2 * 260) < 0 || !W16(buf)[0])
        return 0;
    const char *r = getenv("ZFS");
    size_t n = (size_t)snprintf(out, size, "%s", r ? r : ".");
    for (const uint16_t *w = W16(buf); *w && n + 2 < size; w++)
        out[n++] = *w == '\\' ? '/' : *w < 0x80 ? (char)*w : '_';
    out[n] = 0;
    return 1;
}

/* Makes the folders on the way to a file. */
static void folders_to(const char *path) {
    char dir[512];
    snprintf(dir, sizeof dir, "%s", path);
    for (char *p = dir + 1; *p; p++)
        if (*p == '/') {
            *p = 0;
            mkdir(dir, 0755);
            *p = '/';
        }
}

/* An object's thumbnails from the scan (BASE.thumb.jpg and BASE.tiny.jpg) at its 0x2001a and
 * 0x2001b paths, copied or (link) a symbolic link to the scan's file. */
static int copy(const char *from, const char *to);

static void thumbs(uint32_t id, const char *base, int link) {
    static const struct { uint32_t prop; const char *end; } t[] = {{P_THUMB_FILE, "thumb.jpg"},
                                                                 {P_TINY_FILE, "tiny.jpg"}};
    for (int i = 0; i < 2; i++) {
        char from[512], to[512];
        snprintf(from, sizeof from, "%s.%s", base, t[i].end);
        if (access(from, R_OK) || !file_of(id, t[i].prop, to, sizeof to))
            continue;
        if (!link)
            copy(from, to);
        else {
            folders_to(to);
            unlink(to);
            symlink(from, to);
        }
    }
}

/* Copies a file, making the folders on the way. */
static int copy(const char *from, const char *to) {
    FILE *f = fopen(from, "rb");
    if (!f)
        return 0;
    folders_to(to);
    FILE *t = fopen(to, "wb");
    char b[16384];
    size_t n;
    while (t && (n = fread(b, 1, sizeof b, f)) > 0)
        fwrite(b, 1, n, t);
    fclose(f);
    return t && !fclose(t);
}

/* An album's art from the scan, where the service looks for it (above, "Album art"). */
static int arts;

static void art(uint32_t album, const char *base) {
    char from[512], to[512];
    snprintf(from, sizeof from, "%s.jpg", base);
    if (access(from, R_OK) || !file_of(album, P_ART_FILE, to, sizeof to) || !copy(from, to))
        return;
    thumbs(album, base, 0);
    ask(0x0b, 0x18, 0, album, P_HAS_ART, 1, 0);
    if (!arts++)
        fprintf(stderr, "zrt: library: album 0x%08x's art at %s\n", album, to);
}

static uint32_t create(uint32_t type, const char *name) {
    if ((int32_t)ask(0x1b, 0x18, 1, type, 0, 1, 0) < 0)
        return 0;
    uint32_t id = U32(req)[4];
    uint32_t w = text(name);
    uint32_t n = 0;
    while (W16(w)[n])
        n++;
    ask(0x0f, 0x1c, 0, id, P_NAME, w, n + 1);
    ask(0x26, 0x14, 0, id, 0, 0, 0);
    return id;
}

/* The artists, albums and genres made so far, by name (an album by its name and artist). */
struct named { char *key; uint32_t id; };
static struct named *names;
static int nnames, cap;

static uint32_t named(uint32_t type, const char *name, uint32_t artist, const char *art_base) {
    char key[1100];
    snprintf(key, sizeof key, "%u\t%s\t%u", type, name, type == T_ALBUM ? artist : 0);
    for (int i = 0; i < nnames; i++)
        if (!strcmp(names[i].key, key))
            return names[i].id;
    uint32_t id = create(type, name);
    if (id && type == T_ALBUM && artist)
        ask(0x1d, 0x18, 0, id, L_ARTIST, artist, 0);
    if (id && art_base && *art_base)
        art(id, art_base);
    if (nnames == cap)
        names = realloc(names, (cap = cap ? 2 * cap : 64) * sizeof *names);
    names[nnames].key = strdup(key);
    names[nnames++].id = id;
    return id;
}

/* Each song's id, host file and duration (ms), for playback. */
struct song { uint32_t id, ms; char *path; };
static struct song *songs_by_id;
static int nsongs, songcap;

const char *z_library_song(uint32_t id, uint32_t *ms) {
    for (int i = 0; i < nsongs; i++)
        if (songs_by_id[i].id == id) {
            if (ms)
                *ms = songs_by_id[i].ms;
            return songs_by_id[i].path;
        }
    fprintf(stderr, "zrt: library: no song 0x%08x of %d (0x%08x to 0x%08x) in %s\n", id, nsongs,
            nsongs ? songs_by_id[0].id : 0, nsongs ? songs_by_id[nsongs - 1].id : 0, z_proc_name(z_proc));
    return 0;
}

/* A picture (above, "Pictures"): in its folder, made the first time, and its file linked
 * to the phone's. */
static int pictures;

static void picture(const char *title, const char *folder, const char *path, const char *thumbs_base) {
    static struct { char *name; uint32_t id; } *folders;
    static int nfolders;
    uint32_t in = 0;
    for (int i = 0; i < nfolders && !in; i++)
        if (!strcmp(folders[i].name, folder))
            in = folders[i].id;
    if (!in) {
        if (!(in = create(T_PICTURE_FOLDER, folder)))
            return;
        folders = realloc(folders, (nfolders + 1) * sizeof *folders);
        folders[nfolders++] = (typeof(*folders)){strdup(folder), in};
    }
    uint32_t id = create(T_PICTURE, title);
    char to[512];
    if (!id)
        return;
    ask(0x1d, 0x18, 0, id, L_FOLDER, in, 0);
    if (!file_of(id, P_FILE, to, sizeof to))
        return;
    folders_to(to);
    unlink(to);
    if (symlink(path, to))
        return;
    if (thumbs_base && *thumbs_base)
        thumbs(id, thumbs_base, 1);
    if (!pictures++)
        fprintf(stderr, "zrt: library: picture 0x%08x in folder 0x%08x at %s\n", id, in, to);
}

void z_library_fill(void) {
    FILE *f = fopen(list_path(), "r");
    if (!f)
        return;
    uint32_t name = z_alloc(16);
    memcpy(Z_MEM(name), u"ZME0:", 12);
    zme = shim_CreateFileW(name, 0xc0000000u, 3, 0, 3, 0, 0);
    req = z_alloc(0x40);
    if (zme == 0xffffffffu) {
        fprintf(stderr, "zrt: library: ZME0: doesn't open\n");
        fclose(f);
        return;
    }
    char line[2048];
    int songs = 0, videos = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *field[10] = {0};
        int n = 0;
        for (char *p = line; p && n < 10; n++) {
            field[n] = p;
            if ((p = strchr(p, '\t')))
                *p++ = 0;
        }
        if (n < 7 || line[0] == '#')
            continue;
        if (field[8] && !strcmp(field[8], "picture")) {
            picture(field[0], *field[2] ? field[2] : "Pictures", field[7] ? field[7] : "", field[9]);
            continue;
        }
        int video = field[8] && !strcmp(field[8], "video");
        const char *artist = *field[1] ? field[1] : "", *album_artist = *field[3] ? field[3] : artist;
        uint32_t a = *artist && !video ? named(T_ARTIST, artist, 0, 0) : 0;
        uint32_t aa = *album_artist && !video ? named(T_ARTIST, album_artist, 0, 0) : 0;
        uint32_t al = *field[2] && !video ? named(T_ALBUM, field[2], aa, field[9]) : 0;
        uint32_t g = *field[4] && !video ? named(T_GENRE, field[4], 0, 0) : 0;
        uint32_t s = create(video ? T_VIDEO : T_SONG, field[0]);
        if (!s)
            continue;
        if (!video)
            ask(0x0b, 0x18, 0, s, P_TRACK, (uint32_t)atoi(field[5]), 0);
        ask(0x0b, 0x18, 0, s, P_DURATION, (uint32_t)atoi(field[6]), 0);
        if (video) {
            uint32_t series = named(T_SERIES, *field[2] ? field[2] : field[0], 0, 0);
            if (series)
                ask(0x1d, 0x18, 0, s, L_SERIES, series, 0);
        }
        if (a)
            ask(0x1d, 0x18, 0, s, L_ARTIST, a, 0);
        if (al)
            ask(0x1d, 0x18, 0, s, L_ALBUM, al, 0);
        if (g)
            ask(0x1d, 0x18, 0, s, L_GENRE, g, 0);
        if (nsongs == songcap)
            songs_by_id = realloc(songs_by_id, (songcap = songcap ? 2 * songcap : 64) * sizeof *songs_by_id);
        songs_by_id[nsongs++] = (struct song){s, (uint32_t)atoi(field[6]), strdup(field[7] ? field[7] : "")};
        songs += !video;
        videos += video;
    }
    fclose(f);
    fprintf(stderr, "zrt: library: %d songs, %d videos, %d pictures, %d artists/albums/genres, %d with art, "
            "%d failed commands\n", songs, videos, pictures, nnames, arts, failures);
}
