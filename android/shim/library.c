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
 * is type 2, FUN_41a3388c), which gets its name and duration only, "podcast" for a podcast
 * episode (below, "Podcasts"), "audiobook" for a part of an audiobook (below,
 * "Audiobooks"), or "picture" for a
 * picture (below, "Pictures"), which gets its name, its folder (the album field) and its
 * file; and an optional tenth, for a picture or a video its thumbnails' path without ending
 * (PATH.thumb.jpg and PATH.tiny.jpg), otherwise
 * the album's art: a host path without its ending, for PATH.jpg (the art), PATH.thumb.jpg
 * and PATH.tiny.jpg (its thumbnails), which the scan writes (below, "Album art").
 * The videos screen's tiles ask for the thumbnails of each video and of its series (ZME
 * request 0x16 for 0x02... and 0x0a... ids, seen); the shell's own maker would make them
 * 100 and 24 square from art (gemstone FUN_00074a00), which videos don't have, so the scan
 * makes them that size from the video and a series shows its first episode's.
 * The database is kept between runs, with what the firmware adds to it (history, play
 * counts, pins), and only the list's differences are applied ("Kept between runs", below).
 * The first time, or when the last fill didn't finish, zunedb.dat is removed before the
 * services start (z_library_prepare), so the media service creates an empty database
 * (zmedia_serv FUN_41a2105c) and the library is built from the whole list.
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
 * Content is emptied whenever the database is.
 *
 * Kept between runs: $ZFS/library.ids records each object the fill made, by a key (a
 * song, video or picture by its whole list line, an artist, album, genre, series or
 * picture folder by its type and name), with its id. The next fill reuses the id of a key
 * it finds again, makes the new ones and deletes the ones gone with command 0x1c (the
 * object's id and 1 to delete its files too: zmedia_serv FUN_41a1e4dc removes the files of
 * kinds 1 to 5, FUN_41a27474, then the object, FUN_41a20560), the songs before the albums
 * they were in. A song whose tags changed is a new line, so a new song. $ZFS/library.busy
 * is there while a fill runs: one that was stopped half way leaves the record and the
 * database apart, and the next start begins again from empty.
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
 * nothing (seen: 0x80070003 and an empty folder).
 *
 * Pictures by date: an optional eleventh field is a picture's date (milliseconds since 1970,
 * UTC), set as its 0x30001 (a FILETIME, command 0x11). The shell's By Date list is query
 * 0x0b, the type 11 objects of index 0x0e by their 0x30001 (zmedia_serv FUN_41a2d9e4,
 * FUN_41a2c2dc), and a month's pictures those linked to it with 0x100004 (the picture
 * handler FUN_41a292ec keeps index 0x10 by both). MtpSvc makes them (FUN_416fe4f8): from the
 * picture's 0x30001, a type 11 object named "%04d_%02d" (year, month), given that date
 * when it is made, and the picture's link 0x100004 to it. So does picture() here.
 *
 * Podcasts (1037): the main menu shows Podcasts only when the database has a podcast,
 * gemstone's query 0xf (FUN_000762dc, FUN_0006105c), which is index 0x13 of the type 15
 * objects (zmedia_serv FUN_41a2d9e4): the podcasts themselves. MtpSvc makes one (type 15,
 * FUN_416f19f0) and links each episode to it with 0x100007 (FUN_416f1a50), which only an
 * episode of type 16 or a video may have (FUN_416f58c8); type 16 plays in a queue of its
 * own (zmedia_serv FUN_41a31000 takes only 0x10... ids). So a podcast line here is a type
 * 16 episode with its name and duration, linked to the podcast of its album's name (else
 * its artist's, else "Podcasts"), and no artist, album or genre: it isn't music.
 *
 * Audiobooks (1046): likewise the main menu shows Audiobooks only when the database has a
 * book, query 0xb4 (FUN_0006105c), which is index 0x13 of the type 17 objects (FUN_41a2d9e4;
 * type 17 has type 15's handler, a name and little else); the item opens that list
 * (FUN_00060634, scene 0x1c), and a book plays its parts, query 0xb6 for the book's id: index
 * 0x19, the type 18 objects ordered by their link 0x10000b, the book, then their track
 * number 0x10001 (FUN_41a29ad0 compares the record's words at 4 and 0x1c, which
 * FUN_41a29c8c gives those two), found by the book's id (FUN_41a2bf1c). Type 18 plays in a
 * queue of its own (FUN_41a310ec takes only 0x12... ids). MtpSvc makes neither type. So an
 * audiobook line here is a type 18 part with its name, track number and duration, linked
 * with 0x10000b to the type 17 book of its album's name (else its artist's, else
 * "Audiobooks"). Its artist is the author: text 0x20002 on the part, as MtpSvc stores MTP's
 * Artist for parts and episodes (FUN_416f56c8), and on the book, which gemstone asks too. */
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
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
#define T_PICTURE_MONTH 11u
#define T_SERIES 10u
#define T_PODCAST 15u
#define T_EPISODE 16u
#define T_BOOK 17u
#define T_PART 18u
#define T_ALBUM 6u
#define T_ARTIST 8u
#define T_GENRE 9u
#define P_NAME 0x20001u
#define P_ARTIST_TEXT 0x20002u   /* MTP's Artist on an episode or a part (MtpSvc FUN_416f56c8) */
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
#define L_PODCAST 0x100007u
#define L_BOOK 0x10000bu
#define L_FOLDER 0x100005u
#define L_MONTH 0x100004u
#define P_DATE 0x30001u

/* A file in $ZFS. */
static const char *root_file(const char *name) {
    static char path[4][256];
    static int next;
    const char *r = getenv("ZFS");
    char *p = path[next++ % 4];
    snprintf(p, sizeof path[0], "%s/%s", r ? r : ".", name);
    return p;
}

static const char *list_path(void) { return root_file("library.tsv"); }

static int remove_one(const char *p, const struct stat *st, int flag, struct FTW *f) {
    (void)st, (void)flag, (void)f;
    return remove(p);
}

/* Keeps the database when its record is whole (above, "Kept between runs"); otherwise
 * empties it and its files. */
void z_library_prepare(void) {
    if (access(list_path(), R_OK))
        return;
    const char *ids = root_file("library.ids"), *busy = root_file("library.busy");
    const char *db = root_file("Flash2/zunedb.dat");
    if (!access(db, R_OK) && !access(ids, R_OK) && access(busy, F_OK))
        return;
    if (!access(busy, F_OK))
        fprintf(stderr, "zrt: library: the last fill didn't finish; the library starts again from empty\n");
    unlink(db);
    unlink(ids);
    unlink(busy);
    nftw(root_file("Flash2/Content"), remove_one, 16, FTW_DEPTH | FTW_PHYS);   /* the old ids' files */
}

/* The record: each key's id, and whether this fill has used it (a hash table). */
struct kept { char *key; uint32_t id; int used; };
static struct kept *kept;
static unsigned nkept, keptcap;              /* keptcap: a power of 2, or 0 */
static int reused, made, removed;

static unsigned hash(const char *s) {
    unsigned h = 2166136261u;
    while (*s)
        h = (h ^ (unsigned char)*s++) * 16777619u;
    return h;
}

static struct kept *find(const char *key) {
    if (!keptcap)
        return 0;
    for (unsigned i = hash(key) & (keptcap - 1);; i = (i + 1) & (keptcap - 1))
        if (!kept[i].key || !strcmp(kept[i].key, key))
            return kept[i].key ? &kept[i] : 0;
}

static void keep(const char *key, uint32_t id, int used) {
    if (2 * (nkept + 1) > keptcap) {
        struct kept *was = kept;
        unsigned cap = keptcap;
        keptcap = cap ? 2 * cap : 1024;
        kept = calloc(keptcap, sizeof *kept);
        nkept = 0;
        for (unsigned i = 0; i < cap; i++)
            if (was[i].key) {
                unsigned j = hash(was[i].key) & (keptcap - 1);
                while (kept[j].key)
                    j = (j + 1) & (keptcap - 1);
                kept[j] = was[i];
                nkept++;
            }
        free(was);
    }
    unsigned j = hash(key) & (keptcap - 1);
    while (kept[j].key && strcmp(kept[j].key, key))
        j = (j + 1) & (keptcap - 1);
    if (!kept[j].key)
        nkept++;
    else
        free(kept[j].key);
    kept[j] = (struct kept){strdup(key), id, used};
}

/* The last fill's record (lines of ID, a tab, KEY). */
static void load_kept(void) {
    FILE *f = fopen(root_file("library.ids"), "r");
    if (!f)
        return;
    char line[2200];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        char *tab = strchr(line, '\t');
        if (tab)
            keep(tab + 1, (uint32_t)strtoul(line, 0, 16), 0);
    }
    fclose(f);
}

/* An id of the last fill for KEY, now used; 0 when there was none. */
static uint32_t reuse(const char *key) {
    struct kept *k = find(key);
    if (!k)
        return 0;
    if (!k->used)
        reused++;
    k->used = 1;
    return k->id;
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
    if (access(from, R_OK) || !file_of(album, P_ART_FILE, to, sizeof to) || !access(to, R_OK)
        || !copy(from, to))
        return;
    thumbs(album, base, 0);
    ask(0x0b, 0x18, 0, album, P_HAS_ART, 1, 0);
    if (!arts++)
        fprintf(stderr, "zrt: library: album 0x%08x's art at %s\n", album, to);
}

static void set_text(uint32_t id, uint32_t prop, const char *s) {
    uint32_t w = text(s);
    uint32_t n = 0;
    while (W16(w)[n])
        n++;
    ask(0x0f, 0x1c, 0, id, prop, w, n + 1);
}

static uint32_t create(uint32_t type, const char *name) {
    if ((int32_t)ask(0x1b, 0x18, 1, type, 0, 1, 0) < 0)
        return 0;
    uint32_t id = U32(req)[4];
    set_text(id, P_NAME, name);
    ask(0x26, 0x14, 0, id, 0, 0, 0);
    return id;
}

/* The artist, album, genre, series or picture folder of a name (an album by its name and
 * artist): the last fill's, or made the first time. */
static int nnames;

static uint32_t named(uint32_t type, const char *name, uint32_t artist, const char *art_base) {
    char key[1100];
    snprintf(key, sizeof key, "%u\t%s\t%u", type, name, type == T_ALBUM ? artist : 0);
    struct kept *k = find(key);
    if (k) {
        if (!k->used) {
            nnames++;
            if (art_base && *art_base)   /* art that came after the album did */
                art(k->id, art_base);
        }
        reuse(key);
        return k->id;
    }
    uint32_t id = create(type, name);
    if (id && type == T_ALBUM && artist)
        ask(0x1d, 0x18, 0, id, L_ARTIST, artist, 0);
    if (id && art_base && *art_base)
        art(id, art_base);
    if (id) {
        keep(key, id, 1);
        made++;
    }
    nnames++;
    return id;
}

/* Each song's id, host file and duration (ms), for playback, and its artist (the album
 * artist when it has none) and genre, for a Smart DJ mix (smartdj.c). */
struct song { uint32_t id, ms; char *path, *artist, *genre; };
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

/* Song i's id, artist and genre; 0 past the last. In services.exe, the fill's process. */
int z_library_tags(int i, uint32_t *id, const char **artist, const char **genre) {
    if (i < 0 || i >= nsongs)
        return 0;
    *id = songs_by_id[i].id;
    *artist = songs_by_id[i].artist;
    *genre = songs_by_id[i].genre;
    return 1;
}

/* A video's thumbnails from the scan, and its series' when it has none yet: the series'
 * tile shows its first episode's (above, the tenth field). */
static void video_thumbs(uint32_t video, uint32_t series, const char *base) {
    char to[512];
    thumbs(video, base, 1);
    if (series && file_of(series, P_THUMB_FILE, to, sizeof to) && access(to, R_OK))
        thumbs(series, base, 1);
}

/* Command 0x11 (Req20_VVP, zmedia_serv FUN_41a1d5a4): an object's FILETIME property, the
 * time inline at 0x14 with 1 at 0x1c for "given". */
static uint32_t set_date(uint32_t id, uint64_t filetime) {
    memset(Z_MEM(req), 0, 0x40);
    ((uint16_t *)Z_MEM(req))[0] = 0x11;
    U32(req)[3] = id, U32(req)[4] = P_DATE, U32(req)[5] = (uint32_t)filetime, U32(req)[6] = (uint32_t)(filetime >> 32);
    U32(req)[7] = 1;
    uint32_t ok = shim_DeviceIoControl(zme, ZME_DB, req, 0x20, 0, 0, 0, 0);
    uint32_t hr = ok ? U32(req)[1] : 0x80004005u;
    if ((int32_t)hr < 0 && failures++ < 10)
        fprintf(stderr, "zrt: library: command 0x11 failed, hr 0x%08x\n", hr);
    return hr;
}

/* A picture's month (above, "Pictures by date") from its date (ms since 1970): the last
 * fill's, or made with that date; 0 without a date. The date as a FILETIME in *ft. */
static uint32_t month_of(const char *ms_text, uint64_t *ft) {
    long long ms = ms_text ? atoll(ms_text) : 0;
    if (ms <= 0)
        return 0;
    *ft = (uint64_t)(ms + 11644473600000LL) * 10000u;   /* from 1601, in 100 ns */
    time_t t = (time_t)(ms / 1000);
    struct tm tm;
    gmtime_r(&t, &tm);
    char name[16], key[64];
    snprintf(name, sizeof name, "%04d_%02d", tm.tm_year + 1900, tm.tm_mon + 1);
    snprintf(key, sizeof key, "%u\t%s\t0", T_PICTURE_MONTH, name);
    int fresh = !find(key);
    uint32_t month = named(T_PICTURE_MONTH, name, 0, 0);
    if (month && fresh)
        set_date(month, *ft);
    return month;
}

/* A new picture's date and its link to its month. */
static void picture_date(uint32_t id, const char *ms_text) {
    uint64_t ft = 0;
    uint32_t month = month_of(ms_text, &ft);
    if (ft)
        set_date(id, ft);
    if (month)
        ask(0x1d, 0x18, 0, id, L_MONTH, month, 0);
}

/* A picture (above, "Pictures"): in its folder, made the first time, and its file linked
 * to the phone's. */
static int pictures;

static void picture(const char *key, const char *title, const char *folder, const char *path,
                    const char *thumbs_base, const char *date) {
    uint32_t in = named(T_PICTURE_FOLDER, folder, 0, 0);
    if (!in)
        return;
    if (reuse(key)) {   /* kept, with its month */
        uint64_t ft;
        month_of(date, &ft);
        pictures++;
        return;
    }
    uint32_t id = create(T_PICTURE, title);
    char to[512];
    if (!id)
        return;
    keep(key, id, 1);
    made++;
    ask(0x1d, 0x18, 0, id, L_FOLDER, in, 0);
    picture_date(id, date);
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

/* Saves the database: command 0x23 (zmedia_serv FUN_41a1eccc) writes zunedb.dat when it
 * changed (FUN_41a25904, FUN_41a25694 through zunedb.BAK); the service otherwise saves only
 * when it stops (FUN_41a22f24), which an Android app that is closed never reaches. */
static uint32_t save(void) { return ask(0x23, 0xc, 1, 0, 0, 0, 0); }   /* Reqc_NoArgs */

/* The history, play counts and pins the shell adds, saved every 15 seconds, and at once when
 * the app goes out of sight (egl.c z_screen_off: home, another app, the phone's screen off),
 * since Android may close it from there without a word: what was chosen in the last seconds
 * was lost with it (1061). */
int z_screen_off(void);                      /* egl.c */
static void *saver(void *arg) {
    (void)arg;
    int was_off = 0;
    for (int s = 1;; s++) {
        sleep(1);
        int off = z_screen_off();
        if (s % 15 == 0 || (off && !was_off)) {
            save();
            if (off && !was_off)
                fprintf(stderr, "zrt: library: out of sight: the history saved\n");
        }
        was_off = off;
    }
    return 0;
}

/* Deletes what the list no longer has (its songs, videos and pictures, then the albums,
 * genres, series and folders, then the artists), saves the database, writes the record
 * and ends the fill. */
static void forget_and_save(void) {
    for (int pass = 0; pass < 3; pass++)
        for (unsigned i = 0; i < keptcap; i++) {
            struct kept *k = &kept[i];
            int media = k->key && k->key[0] == 'm', artist = k->key && !strncmp(k->key, "8\t", 2);
            if (!k->key || k->used || pass != (media ? 0 : artist ? 2 : 1))
                continue;
            if ((int32_t)ask(0x1c, 0x14, 0, k->id, 1, 0, 0) >= 0)
                removed++;
        }
    if ((int32_t)save() < 0)
        return;
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.tmp", root_file("library.ids"));
    FILE *f = fopen(tmp, "w");
    if (!f)
        return;
    for (unsigned i = 0; i < keptcap; i++)
        if (kept[i].key && kept[i].used)
            fprintf(f, "%08x\t%s\n", kept[i].id, kept[i].key);
    if (fclose(f) || rename(tmp, root_file("library.ids")))
        return;
    unlink(root_file("library.busy"));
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
    load_kept();
    FILE *b = fopen(root_file("library.busy"), "w");
    if (b)
        fclose(b);
    char line[2048], key[2056];
    int songs = 0, videos = 0, episodes = 0, parts = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        snprintf(key, sizeof key, "m\t%s", line);
        char *field[11] = {0};
        int n = 0;
        for (char *p = line; p && n < 11; n++) {
            field[n] = p;
            if ((p = strchr(p, '\t')))
                *p++ = 0;
        }
        if (n < 7 || line[0] == '#')
            continue;
        if (field[8] && !strcmp(field[8], "picture")) {
            picture(key, field[0], *field[2] ? field[2] : "Pictures", field[7] ? field[7] : "", field[9], field[10]);
            continue;
        }
        int video = field[8] && !strcmp(field[8], "video"), podcast = field[8] && !strcmp(field[8], "podcast");
        int book = field[8] && !strcmp(field[8], "audiobook");
        const char *artist = *field[1] ? field[1] : "", *album_artist = *field[3] ? field[3] : artist;
        int music = !video && !podcast && !book;
        uint32_t a = *artist && music ? named(T_ARTIST, artist, 0, 0) : 0;
        uint32_t aa = *album_artist && music ? named(T_ARTIST, album_artist, 0, 0) : 0;
        uint32_t al = *field[2] && music ? named(T_ALBUM, field[2], aa, field[9]) : 0;
        uint32_t g = *field[4] && music ? named(T_GENRE, field[4], 0, 0) : 0;
        uint32_t series = video     ? named(T_SERIES, *field[2] ? field[2] : field[0], 0, 0)
                          : podcast ? named(T_PODCAST, *field[2] ? field[2] : *artist ? artist : "Podcasts", 0, 0)
                          : book    ? named(T_BOOK, *field[2] ? field[2] : *artist ? artist : "Audiobooks", 0, 0)
                                    : 0;
        uint32_t s = reuse(key);
        if (!s) {
            if (!(s = create(video ? T_VIDEO : podcast ? T_EPISODE : book ? T_PART : T_SONG, field[0])))
                continue;
            if (video && field[9] && *field[9])
                video_thumbs(s, series, field[9]);
            keep(key, s, 1);
            made++;
            if (music || book)
                ask(0x0b, 0x18, 0, s, P_TRACK, (uint32_t)atoi(field[5]), 0);
            ask(0x0b, 0x18, 0, s, P_DURATION, (uint32_t)atoi(field[6]), 0);
            if (series)
                ask(0x1d, 0x18, 0, s, video ? L_SERIES : podcast ? L_PODCAST : L_BOOK, series, 0);
            if (book && *artist) {   /* the author: the part's, and its book's when a page asks that */
                set_text(s, P_ARTIST_TEXT, artist);
                set_text(series, P_ARTIST_TEXT, artist);
            }
            if (a)
                ask(0x1d, 0x18, 0, s, L_ARTIST, a, 0);
            if (al)
                ask(0x1d, 0x18, 0, s, L_ALBUM, al, 0);
            if (g)
                ask(0x1d, 0x18, 0, s, L_GENRE, g, 0);
        }
        if (nsongs == songcap)
            songs_by_id = realloc(songs_by_id, (songcap = songcap ? 2 * songcap : 64) * sizeof *songs_by_id);
        songs_by_id[nsongs++] = (struct song){s, (uint32_t)atoi(field[6]), strdup(field[7] ? field[7] : ""),
                                              strdup(*artist ? artist : album_artist), strdup(field[4])};
        songs += music;
        videos += video;
        episodes += podcast;
        parts += book;
    }
    fclose(f);
    forget_and_save();
    uint64_t t;
    if (z_thread(saver, 0, &t))
        fprintf(stderr, "zrt: library: no saver thread; the history is not saved\n");
    fprintf(stderr, "zrt: library: %d songs, %d podcast episodes, %d audiobook parts, %d videos, %d pictures, "
            "%d artists/albums/genres, %d with art, %d failed commands; %d kept, %d new, %d removed\n", songs,
            episodes, parts, videos, pictures, nnames, arts, failures, reused, made, removed);
}
