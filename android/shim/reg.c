/* The registry: a tree in memory, loaded at first use from the firmware's ROM hive,
 * \Windows\default.fdf. Changes stay in memory for the run.
 *
 * default.fdf (as read from the Zune HD 4.5 image): a header {0x1d8374b2, file size},
 * then records, each {u16 size of the rest, u16 kind}. A key (kind 1) is {u16 root,
 * u16 name length in units with its 0, name}: the name is the whole path under the root
 * (0 HKEY_CLASSES_ROOT, 1 HKEY_CURRENT_USER, 2 HKEY_LOCAL_MACHINE, going by what's under
 * each). A value (kind 2) belongs to the key before it: {u16 type, u16 name length,
 * u16 data size in bytes, name, data}; the types are REG_*, with WinCE's REG_MUI_SZ (21).
 *
 * Key handles are kernel-object handles (K_KEY); the four predefined roots are
 * 0x80000000 + root. Names match without case (ASCII). A key is never freed, so a handle
 * to a deleted key stays safe: it just finds nothing. */
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "shim.h"

#define ROOT_LO 0x80000000u
#define ROOTS 4
#define REG_CREATED_NEW_KEY 1u
#define REG_OPENED_EXISTING_KEY 2u
#define ERROR_MORE_DATA 234u
#define ERROR_NO_MORE_ITEMS 259u
#define ERROR_KEY_DELETED 1018u
#define FDF_MAGIC 0x1d8374b2u

struct val { struct val *next; uint16_t *name; uint32_t type, size; uint8_t *data; };
struct key { struct key *parent, *child, *next; uint16_t *name; struct val *vals; int deleted; };

/* In shared memory: every WinCE process (zrun.c) sees one registry, as on WinCE. */
static struct registry {
    struct key roots[ROOTS];
    pthread_mutex_t lock;
    int loaded;
} *R;

__attribute__((constructor)) static void init(void) {
    R = z_shalloc(sizeof *R);
    z_shared_mutex(&R->lock);
}

static uint16_t *wdup(const uint16_t *s, size_t n) {
    uint16_t *d = z_shalloc(2 * (n + 1));
    memcpy(d, s, 2 * n);
    d[n] = 0;
    return d;
}

static size_t wlen(const uint16_t *s) {
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

static uint16_t fold(uint16_t c) { return c >= 'A' && c <= 'Z' ? c | 0x20 : c; }

/* name (n units, not 0-ended) against a stored name */
static int same(const uint16_t *name, size_t n, const uint16_t *stored) {
    for (size_t i = 0; i < n; i++)
        if (!stored[i] || fold(name[i]) != fold(stored[i]))
            return 0;
    return !stored[n];
}

/* The child named name (n units), made when make is set and it isn't there. */
static struct key *child(struct key *k, const uint16_t *name, size_t n, int make, int *made) {
    struct key **p = &k->child;
    for (; *p; p = &(*p)->next)
        if (same(name, n, (*p)->name))
            return *p;
    if (!make)
        return 0;
    struct key *c = z_shalloc(sizeof *c);
    c->parent = k;
    c->name = wdup(name, n);
    *p = c;                                  /* at the end: the hive's order is kept */
    if (made)
        *made = 1;
    return c;
}

/* Walk a backslash-separated path from k. */
static struct key *walk(struct key *k, const uint16_t *path, int make, int *made) {
    while (k && path && *path) {
        while (*path == '\\')
            path++;
        size_t n = 0;
        while (path[n] && path[n] != '\\')
            n++;
        if (n)
            k = child(k, path, n, make, made);
        path += n;
    }
    return k;
}

static struct val *find_val(struct key *k, const uint16_t *name) {
    static const uint16_t empty[1];
    if (!name)
        name = empty;
    for (struct val *v = k->vals; v; v = v->next)
        if (same(name, wlen(name), v->name))
            return v;
    return 0;
}

static void set_val(struct key *k, const uint16_t *name, size_t n, uint32_t type, const void *data, uint32_t size) {
    struct val **p = &k->vals;
    for (; *p; p = &(*p)->next)
        if (same(name, n, (*p)->name))
            break;
    struct val *v = *p;
    if (!v) {
        v = z_shalloc(sizeof *v);
        v->name = wdup(name, n);
        *p = v;
    }
    z_shfree(v->data);
    v->type = type;
    v->size = size;
    v->data = z_shalloc(size ? size : 1);
    memcpy(v->data, data, size);
}

/* ---- the ROM hive ---- */

/* HKLM\SOFTWARE\Microsoft\Zune\Layout's ViewTransform, sixteen numbers (REG_MULTI_SZ)
 * gemstone and zhud_serv read as xuidll's view matrix (FUN_0001d98c): the ROM's, 1 0 0 0
 * 0 1 0 0 0.136 0.24 1 0.001 0 0 0 1, is a camera 1000 away over the middle of the 272 by
 * 480 screen, so a part at depth z is drawn toward or away from 136,240 (an artist's
 * album pictures, z 40, behind the artist's name; its play button, z -30, in front: as a
 * list scrolls they move slower or faster than the names, 1056). On another screen the
 * camera is put over its middle and its distance grown with its height, so a part at the
 * top or bottom edge is shifted by as much as on the Zune. */
static void fit_view(struct key *roots) {
    int w = z_screen_w(), h = z_screen_h();
    if (w == 272 && h == 480)
        return;
    static const uint16_t path[] = u"SOFTWARE\\Microsoft\\Zune\\Layout", name[] = u"ViewTransform";
    static const char rom[] = "1|0|0|0|0|1|0|0|0.136|0.24|1|0.001|0|0|0|1|";
    struct key *k = walk(&roots[2], path, 0, 0);
    struct val *v = k ? find_val(k, name) : 0;
    char was[sizeof rom] = "";
    for (uint32_t i = 0; v && v->type == 7 && i < v->size / 2 && i + 1 < sizeof was; i++)
        was[i] = ((uint16_t *)v->data)[i] ? (char)((uint16_t *)v->data)[i] : '|';
    if (strcmp(was, rom))
        return;                              /* not the ROM's: left as it is */
    float d = 1000.0f * h / 480;
    char s[160];
    int n = snprintf(s, sizeof s, "1|0|0|0|0|1|0|0|%g|%g|1|%g|0|0|0|1||", w / 2.0f / d, h / 2.0f / d, 1 / d);
    uint16_t data[160];
    for (int i = 0; i < n; i++)
        data[i] = s[i] == '|' ? 0 : (uint16_t)s[i];
    set_val(k, name, wlen(name), 7, data, (uint32_t)n * 2);
    fprintf(stderr, "zrt: registry: the view's camera over %gx%g's middle, %g away\n", (double)w, (double)h, d);
}

static void load(void) {
    static const uint16_t path[] = {'\\', 'W', 'i', 'n', 'd', 'o', 'w', 's', '\\', 'd', 'e', 'f', 'a', 'u', 'l',
                                    't', '.', 'f', 'd', 'f', 0};
    char p[Z_PATH_MAX] = "";
    struct stat st;
    int fd = z_host_path(path, p) > 0 ? open(p, O_RDONLY | O_CLOEXEC) : -1;
    uint8_t *d = 0;
    if (fd >= 0 && !fstat(fd, &st) && st.st_size >= 8) {
        d = malloc(st.st_size);
        if (read(fd, d, st.st_size) != st.st_size) {
            free(d);
            d = 0;
        }
    }
    if (fd >= 0)
        close(fd);
    uint32_t magic = 0, size = 0, keys = 0, vals = 0, i = 8;
    if (d) {
        memcpy(&magic, d, 4);
        memcpy(&size, d + 4, 4);
    }
    if (!d || magic != FDF_MAGIC || size != st.st_size) {
        fprintf(stderr, "zrt: registry: no ROM hive at %s (or not the format known): it starts empty\n", p);
        free(d);
        return;
    }
    struct key *k = 0;
    while (i + 4 <= size) {
        uint16_t h[5] = {0};
        memcpy(h, d + i, i + 14 <= size ? 10 : 4);
        uint32_t end = i + 4 + h[0];
        if (end > size || (h[1] != 1 && h[1] != 2))
            break;
        if (h[1] == 1) {                     /* key: root, name length, name */
            uint32_t n = h[3];
            if (h[2] >= ROOTS || i + 8 + 2 * n > end)
                break;
            uint16_t *name = wdup((const uint16_t *)(d + i + 8), n);   /* aligned copy */
            k = walk(&R->roots[h[2]], name, 1, 0);
            z_shfree(name);
            keys++;
        } else if (k) {                      /* value: type, name length, size, name, data */
            uint32_t n = h[3], off = i + 10 + 2 * n;
            if (off + h[4] > end)
                break;
            uint16_t *name = wdup((const uint16_t *)(d + i + 10), n);
            set_val(k, name, wlen(name), h[2], d + off, h[4]);
            z_shfree(name);
            vals++;
        }
        i = end;
    }
    if (i != size)
        fprintf(stderr, "zrt: registry: the ROM hive stops making sense at byte 0x%x of 0x%x\n", i, size);
    fprintf(stderr, "zrt: registry: %u keys and %u values from the ROM hive\n", keys, vals);
    free(d);
    fit_view(R->roots);
}

/* ---- handles (rlock held) ---- */

static struct key *key_of(uint32_t h, struct obj **o) {
    *o = 0;
    if (!R->loaded) {
        R->loaded = 1;
        load();
    }
    if (h >= ROOT_LO && h < ROOT_LO + ROOTS)
        return &R->roots[h - ROOT_LO];
    *o = z_hold(h, K_KEY);
    return *o ? z_data(*o) : 0;
}

static void done(struct obj *o) {
    if (o)
        z_drop(o);
}

uint32_t shim_RegOpenKeyExW(uint32_t h, uint32_t sub, uint32_t options, uint32_t sam, uint32_t out) {
    struct obj *o;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o), *s = k && !k->deleted ? walk(k, sub ? W16(sub) : 0, 0, 0) : 0;
    pthread_mutex_unlock(&R->lock);
    done(o);
    if (!k)
        return ERROR_INVALID_HANDLE;
    if (!s || s->deleted)
        return ERROR_FILE_NOT_FOUND;
    U32(out)[0] = z_handle(K_KEY, s, 0);
    return ERROR_SUCCESS;
}

uint32_t shim_RegCreateKeyExW(uint32_t h, uint32_t sub, uint32_t reserved, uint32_t cls, uint32_t options,
                              uint32_t sam, uint32_t sa, uint32_t out, uint32_t disposition) {
    struct obj *o;
    int made = 0;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o), *s = k && !k->deleted ? walk(k, sub ? W16(sub) : 0, 1, &made) : 0;
    pthread_mutex_unlock(&R->lock);
    done(o);
    if (!k)
        return ERROR_INVALID_HANDLE;
    if (!s)
        return ERROR_KEY_DELETED;
    U32(out)[0] = z_handle(K_KEY, s, 0);
    if (disposition)
        U32(disposition)[0] = made ? REG_CREATED_NEW_KEY : REG_OPENED_EXISTING_KEY;
    return ERROR_SUCCESS;
}

uint32_t shim_RegCloseKey(uint32_t h) {
    if (h >= ROOT_LO && h < ROOT_LO + ROOTS)
        return ERROR_SUCCESS;
    struct obj *o = z_hold(h, K_KEY);
    if (!o)
        return ERROR_INVALID_HANDLE;
    z_drop(o);
    shim_CloseHandle(h);
    return ERROR_SUCCESS;
}

static void delete_tree(struct key *k) {
    k->deleted = 1;
    for (struct key *c = k->child; c; c = c->next)
        delete_tree(c);
}

/* WinCE's RegDeleteKey takes the subkeys too. */
uint32_t shim_RegDeleteKeyW(uint32_t h, uint32_t sub) {
    struct obj *o;
    uint32_t r = ERROR_SUCCESS;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o), *s = k ? walk(k, sub ? W16(sub) : 0, 0, 0) : 0;
    if (!k)
        r = ERROR_INVALID_HANDLE;
    else if (!s || s->deleted || s == k)
        r = s == k ? ERROR_INVALID_PARAMETER : ERROR_FILE_NOT_FOUND;
    else {
        struct key **p = &s->parent->child;
        while (*p != s)
            p = &(*p)->next;
        *p = s->next;                        /* out of the tree; the memory stays */
        delete_tree(s);
    }
    pthread_mutex_unlock(&R->lock);
    done(o);
    return r;
}

/* A name into a caller's buffer of *len units: *len becomes the units without the 0. */
static uint32_t put_name(const uint16_t *name, uint32_t buf, uint32_t len) {
    uint32_t n = wlen(name);
    if (!len)
        return ERROR_INVALID_PARAMETER;
    if (!buf || U32(len)[0] <= n) {
        U32(len)[0] = n + 1;
        return ERROR_MORE_DATA;
    }
    memcpy(Z_MEM(buf), name, 2 * (n + 1));
    U32(len)[0] = n;
    return ERROR_SUCCESS;
}

/* Data into a caller's buffer of *size bytes; no buffer asks for the size. */
static uint32_t put_data(const struct val *v, uint32_t type, uint32_t buf, uint32_t size) {
    uint32_t r = ERROR_SUCCESS;
    if (type)
        U32(type)[0] = v->type;
    if (buf && (!size || U32(size)[0] < v->size))
        r = ERROR_MORE_DATA;
    else if (buf)
        memcpy(Z_MEM(buf), v->data, v->size);
    if (size)
        U32(size)[0] = v->size;
    return r;
}

uint32_t shim_RegEnumKeyExW(uint32_t h, uint32_t index, uint32_t name, uint32_t len, uint32_t reserved, uint32_t cls,
                            uint32_t cls_len, uint32_t written) {
    struct obj *o;
    uint32_t r;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o), *c = k && !k->deleted ? k->child : 0;
    for (uint32_t i = 0; c && i < index; i++)
        c = c->next;
    r = !k ? ERROR_INVALID_HANDLE : !c ? ERROR_NO_MORE_ITEMS : put_name(c->name, name, len);
    if (c && cls_len)
        U32(cls_len)[0] = 0;
    if (c && written)
        memset(Z_MEM(written), 0, 8);
    pthread_mutex_unlock(&R->lock);
    done(o);
    return r;
}

uint32_t shim_RegEnumValueW(uint32_t h, uint32_t index, uint32_t name, uint32_t len, uint32_t reserved, uint32_t type,
                            uint32_t data, uint32_t size) {
    struct obj *o;
    uint32_t r;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o);
    struct val *v = k && !k->deleted ? k->vals : 0;
    for (uint32_t i = 0; v && i < index; i++)
        v = v->next;
    r = !k ? ERROR_INVALID_HANDLE : !v ? ERROR_NO_MORE_ITEMS : put_name(v->name, name, len);
    if (r == ERROR_SUCCESS)
        r = put_data(v, type, data, size);
    pthread_mutex_unlock(&R->lock);
    done(o);
    return r;
}

uint32_t shim_RegQueryValueExW(uint32_t h, uint32_t name, uint32_t reserved, uint32_t type, uint32_t data,
                               uint32_t size) {
    struct obj *o;
    uint32_t r;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o);
    struct val *v = k && !k->deleted ? find_val(k, name ? W16(name) : 0) : 0;
    r = !k ? ERROR_INVALID_HANDLE : !v ? ERROR_FILE_NOT_FOUND : put_data(v, type, data, size);
    pthread_mutex_unlock(&R->lock);
    done(o);
    return r;
}

uint32_t shim_RegSetValueExW(uint32_t h, uint32_t name, uint32_t reserved, uint32_t type, uint32_t data,
                             uint32_t size) {
    static const uint16_t empty[1];
    struct obj *o;
    uint32_t r = ERROR_SUCCESS;
    pthread_mutex_lock(&R->lock);
    struct key *k = key_of(h, &o);
    const uint16_t *n = name ? W16(name) : empty;
    if (!k)
        r = ERROR_INVALID_HANDLE;
    else if (k->deleted)
        r = ERROR_KEY_DELETED;
    else
        set_val(k, n, wlen(n), type, data ? Z_MEM(data) : "", data ? size : 0);
    pthread_mutex_unlock(&R->lock);
    done(o);
    return r;
}

/* ---- reads for the shim itself (devices.c): ASCII paths under HKEY_LOCAL_MACHINE ---- */

static struct key *host_key(const char *path) {
    uint16_t w[256];
    size_t n = 0;
    for (; path[n] && n < 255; n++)
        w[n] = (uint8_t)path[n];
    w[n] = 0;
    if (!R->loaded) {
        R->loaded = 1;
        load();
    }
    struct key *k = walk(&R->roots[2], w, 0, 0);
    return k && !k->deleted ? k : 0;
}

int z_reg_subkey(const char *path, unsigned i, char *name, size_t size) {
    pthread_mutex_lock(&R->lock);
    struct key *k = host_key(path), *c = k ? k->child : 0;
    for (; c && i; i--)
        c = c->next;
    if (c) {
        size_t j = 0;
        for (; c->name[j] && j + 1 < size; j++)
            name[j] = c->name[j] < 0x80 ? (char)c->name[j] : '?';
        name[j] = 0;
    }
    pthread_mutex_unlock(&R->lock);
    return c != 0;
}

/* A REG_DWORD (4 bytes) or a REG_SZ (as ASCII) value: 1 when it's there with that type. */
int z_reg_dword(const char *path, const char *value, uint32_t *out) {
    uint16_t w[64];
    size_t n = 0;
    for (; value[n] && n < 63; n++)
        w[n] = (uint8_t)value[n];
    w[n] = 0;
    pthread_mutex_lock(&R->lock);
    struct key *k = host_key(path);
    struct val *v = k ? find_val(k, w) : 0;
    int ok = v && v->type == 4 && v->size == 4;
    if (ok)
        memcpy(out, v->data, 4);
    pthread_mutex_unlock(&R->lock);
    return ok;
}

int z_reg_string(const char *path, const char *value, char *out, size_t size) {
    uint16_t w[64];
    size_t n = 0;
    for (; value[n] && n < 63; n++)
        w[n] = (uint8_t)value[n];
    w[n] = 0;
    pthread_mutex_lock(&R->lock);
    struct key *k = host_key(path);
    struct val *v = k ? find_val(k, w) : 0;
    int ok = v && (v->type == 1 || v->type == 2);
    if (ok) {
        size_t j = 0;
        for (; 2 * j + 1 < v->size && j + 1 < size; j++) {
            uint16_t c;
            memcpy(&c, v->data + 2 * j, 2);
            if (!c)
                break;
            out[j] = c < 0x80 ? (char)c : '?';
        }
        out[j] = 0;
    }
    pthread_mutex_unlock(&R->lock);
    return ok;
}
