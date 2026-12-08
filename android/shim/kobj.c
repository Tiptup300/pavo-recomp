/* Kernel objects: mutexes, events, semaphores, threads and message queues behind made-up
 * handles (Z_OBJ_LO + 4 * slot), and the waits on them. One lock and one condition
 * variable cover every object: any change wakes every waiter, which looks again. Simple,
 * and enough for bring-up. Named objects are shared by name, as on WinCE.
 *
 * All of it lives in shared memory (z_shalloc) with process-shared locks, so every WinCE
 * process (zrun.c) sees the same handles: one handle space for the system, where WinCE
 * has one per process, which only matters to a process that guesses another's handles. */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "shim.h"

struct msg { struct msg *next; uint32_t size, flags; uint8_t data[]; };

struct obj {
    int kind, refs;
    uint16_t *name;                          /* a shared copy; 0: unnamed */
    uint32_t owner, count;                   /* mutex: owner and nesting; semaphore: count */
    uint32_t max;                            /* semaphore: the most count can be */
    int manual, signaled;                    /* event; a thread is signaled when it ends */
    uint32_t pulses, waiters;                /* event: manual-reset pulses, threads waiting */
    uint32_t fn, arg, tid, code;             /* thread */
    uint32_t args[4]; int nargs;             /* a process's entry: 4 arguments */
    struct msg *head, *tail;                 /* queue */
    uint32_t nmsg, maxmsg, maxsize, flags, readers, writers;
    void *data;                              /* another file's object (z_handle) */
    void (*close)(void *);
};

#define SLOTS 4096u
struct slot { struct obj *o; int read; };
static struct kernel {
    struct slot slots[SLOTS];
    pthread_mutex_t lock;
    pthread_cond_t cond;
} *K;

__attribute__((constructor)) static void init(void) {
    K = z_shalloc(sizeof *K);
    z_shared_mutex(&K->lock);
    z_shared_cond(&K->cond);
}

void z_wake(void) {
    pthread_mutex_lock(&K->lock);
    pthread_cond_broadcast(&K->cond);
    pthread_mutex_unlock(&K->lock);
}

/* ---- handles (the lock held) ---- */

static uint32_t new_handle(struct obj *o, int read) {
    for (uint32_t i = 1; i < SLOTS; i++)
        if (!K->slots[i].o) {
            K->slots[i].o = o;
            K->slots[i].read = read;
            if (o->kind == K_QUEUE)
                read ? o->readers++ : o->writers++;
            return Z_OBJ_LO + 4 * i;
        }
    z_stop("kernel objects: all %u handles in use", SLOTS);
}

static struct slot *get(uint32_t h, int kind) {
    uint32_t i = (h - Z_OBJ_LO) / 4;
    if (h < Z_OBJ_LO || (h & 3) || i >= SLOTS || !K->slots[i].o || (kind && K->slots[i].o->kind != kind)) {
        z_set_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return &K->slots[i];
}

/* Drop a reference (lock held): 1 when it was the last, and the caller destroys the object
 * after unlocking, since a close callback can run firmware code that takes the lock (a
 * service's XXX_Close, devices.c). */
static int unref(struct obj *o) { return !--o->refs; }

static void destroy(struct obj *o) {
    for (struct msg *m = o->head, *next; m; m = next) {
        next = m->next;
        z_shfree(m);
    }
    if (o->close)
        o->close(o->data);
    z_shfree(o->name);
    z_shfree(o);
}

static int same_name(const uint16_t *a, const uint16_t *b) {
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

/* A new object, or another handle to the one already under that name. */
static uint32_t create(struct obj *init, uint32_t name, int read) {
    uint32_t h;
    pthread_mutex_lock(&K->lock);
    if (name)
        for (uint32_t i = 1; i < SLOTS; i++) {
            struct obj *o = K->slots[i].o;
            if (!o || !o->name || !same_name(o->name, W16(name)))
                continue;
            if (o->kind != init->kind) {
                pthread_mutex_unlock(&K->lock);
                z_set_error(ERROR_INVALID_HANDLE);
                return 0;
            }
            o->refs++;
            h = new_handle(o, read);
            pthread_mutex_unlock(&K->lock);
            z_set_error(ERROR_ALREADY_EXISTS);
            return h;
        }
    struct obj *o = z_shalloc(sizeof *o);
    *o = *init;
    o->refs = 1;
    if (name) {
        uint32_t n = z_wlen(name) + 1;
        o->name = z_shalloc(2 * n);
        memcpy(o->name, W16(name), 2 * n);
    }
    h = new_handle(o, read);
    pthread_mutex_unlock(&K->lock);
    z_set_error(ERROR_SUCCESS);
    return h;
}

uint32_t shim_CloseHandle(uint32_t h) {
    struct obj *dead = 0;
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, 0);
    if (s) {
        struct obj *o = s->o;
        if (o->kind == K_QUEUE)
            s->read ? o->readers-- : o->writers--;
        s->o = 0;
        if (unref(o))
            dead = o;
        pthread_cond_broadcast(&K->cond);
    }
    pthread_mutex_unlock(&K->lock);
    if (dead)
        destroy(dead);
    return s != 0;
}

/* ---- objects other shim files keep (shim.h) ---- */

uint32_t z_handle(int kind, void *data, void (*close)(void *)) {
    struct obj *o = z_shalloc(sizeof *o);
    o->kind = kind;
    o->refs = 1;
    o->data = data;
    o->close = close;
    pthread_mutex_lock(&K->lock);
    uint32_t h = new_handle(o, 1);
    pthread_mutex_unlock(&K->lock);
    return h;
}

struct obj *z_hold(uint32_t h, int kind) {
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, kind);
    struct obj *o = s ? s->o : 0;
    if (o)
        o->refs++;
    pthread_mutex_unlock(&K->lock);
    return o;
}

void *z_data(struct obj *o) { return o->data; }

void z_drop(struct obj *o) {
    pthread_mutex_lock(&K->lock);
    int dead = unref(o);
    pthread_mutex_unlock(&K->lock);
    if (dead)
        destroy(o);
}

/* ---- waits ---- */

static int ready(struct obj *o, int read, uint32_t me, uint32_t pulses) {
    switch (o->kind) {
    case K_MUTEX: return !o->owner || o->owner == me;
    case K_EVENT: return o->signaled || o->pulses != pulses;
    case K_SEMAPHORE: return o->count > 0;
    case K_THREAD: return o->signaled;
    case K_QUEUE: return read ? o->nmsg > 0 : !o->maxmsg || o->nmsg < o->maxmsg;
    }
    return 0;
}

static void take(struct obj *o, uint32_t me) {
    if (o->kind == K_MUTEX) {
        o->owner = me;
        o->count++;
    } else if (o->kind == K_EVENT && !o->manual)
        o->signaled = 0;
    else if (o->kind == K_SEMAPHORE)
        o->count--;
}

static void deadline(struct timespec *t, uint32_t ms) {
    clock_gettime(CLOCK_MONOTONIC, t);
    t->tv_sec += ms / 1000;
    t->tv_nsec += (long)(ms % 1000) * 1000000;
    if (t->tv_nsec >= 1000000000) {
        t->tv_sec++;
        t->tv_nsec -= 1000000000;
    }
}

uint32_t z_wait(uint32_t n, const uint32_t *h, uint32_t ms, int (*more)(void)) {
    struct obj *o[64];
    int read[64];
    uint32_t pulses[64], me = z_thread_id(), r = WAIT_FAILED, i;
    struct timespec until;
    if (n > 64) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return WAIT_FAILED;
    }
    if (ms != INFINITE)
        deadline(&until, ms);
    pthread_mutex_lock(&K->lock);
    for (i = 0; i < n; i++) {
        struct slot *s = get(h[i], 0);
        if (!s)
            break;
        o[i] = s->o;
        read[i] = s->read;
        pulses[i] = o[i]->pulses;
        o[i]->refs++;
        o[i]->waiters++;
    }
    if (i == n) {
        for (;;) {
            for (i = 0; i < n && !ready(o[i], read[i], me, pulses[i]); i++)
                ;
            if (i < n) {
                take(o[i], me);
                r = i;
                break;
            }
            if (more && more()) {
                r = n;
                break;
            }
            if (ms == 0 || (ms != INFINITE ? pthread_cond_timedwait(&K->cond, &K->lock, &until)
                                           : pthread_cond_wait(&K->cond, &K->lock)) == ETIMEDOUT) {
                r = WAIT_TIMEOUT;
                break;
            }
        }
    } else
        n = i;                               /* undo the ones counted before the bad handle */
    int dead[n ? n : 1];
    for (i = 0; i < n; i++) {
        o[i]->waiters--;
        dead[i] = unref(o[i]);
    }
    pthread_mutex_unlock(&K->lock);
    for (i = 0; i < n; i++)
        if (dead[i])
            destroy(o[i]);
    return r;
}

uint32_t shim_WaitForSingleObject(uint32_t h, uint32_t ms) { return z_wait(1, &h, ms, 0); }

/* WinCE has no wait-all. */
uint32_t shim_WaitForMultipleObjects(uint32_t n, uint32_t handles, uint32_t all, uint32_t ms) {
    if (all) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return WAIT_FAILED;
    }
    return z_wait(n, U32(handles), ms, 0);
}

/* ---- mutexes, events, semaphores ---- */

uint32_t shim_CreateMutexW(uint32_t sa, uint32_t owned, uint32_t name) {
    struct obj o = {.kind = K_MUTEX, .owner = owned ? z_thread_id() : 0, .count = owned != 0};
    return create(&o, name, 1);
}

uint32_t shim_ReleaseMutex(uint32_t h) {
    int ok = 0;
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, K_MUTEX);
    if (s && s->o->owner != z_thread_id())
        z_set_error(ERROR_NOT_OWNER);
    else if (s) {
        if (!--s->o->count)
            s->o->owner = 0;
        pthread_cond_broadcast(&K->cond);
        ok = 1;
    }
    pthread_mutex_unlock(&K->lock);
    return ok;
}

uint32_t shim_CreateEventW(uint32_t sa, uint32_t manual, uint32_t initial, uint32_t name) {
    struct obj o = {.kind = K_EVENT, .manual = manual != 0, .signaled = initial != 0};
    return create(&o, name, 1);
}

/* WinCE's SetEvent, ResetEvent and PulseEvent: EventModify with EVENT_PULSE 1,
 * EVENT_RESET 2 or EVENT_SET 3. A pulse frees the threads waiting now: all of them for a
 * manual-reset event, one for an auto-reset one. */
uint32_t shim_EventModify(uint32_t h, uint32_t fn) {
    int ok = 1;
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, K_EVENT);
    if (!s || fn < 1 || fn > 3)
        ok = 0;
    else if (fn == 3)
        s->o->signaled = 1;
    else if (fn == 2)
        s->o->signaled = 0;
    else if (s->o->waiters)
        s->o->manual ? (void)s->o->pulses++ : (void)(s->o->signaled = 1);
    if (ok)
        pthread_cond_broadcast(&K->cond);
    else if (s)
        z_set_error(ERROR_INVALID_PARAMETER);
    pthread_mutex_unlock(&K->lock);
    return ok;
}

uint32_t shim_CreateSemaphoreW(uint32_t sa, uint32_t initial, uint32_t max, uint32_t name) {
    if ((int32_t)max <= 0 || (int32_t)initial < 0 || initial > max) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    struct obj o = {.kind = K_SEMAPHORE, .count = initial, .max = max};
    return create(&o, name, 1);
}

/* No firmware module in the build imports it; the network stand-in releases gemstone's
 * semaphores with it (smartdj.c). prev: a firmware address for the count before, or 0. */
uint32_t shim_ReleaseSemaphore(uint32_t h, uint32_t n, uint32_t prev) {
    int ok = 0;
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, K_SEMAPHORE);
    if (s && ((int32_t)n <= 0 || n > s->o->max - s->o->count))
        z_set_error(ERROR_INVALID_PARAMETER);
    else if (s) {
        if (prev)
            U32(prev)[0] = s->o->count;
        s->o->count += n;
        pthread_cond_broadcast(&K->cond);
        ok = 1;
    }
    pthread_mutex_unlock(&K->lock);
    return ok;
}

/* ---- threads ---- */

#define CREATE_SUSPENDED 0x4u

static void *thread_main(void *p) {
    struct obj *o = p;
    pthread_mutex_lock(&K->lock);
    o->tid = z_thread_id();
    pthread_cond_broadcast(&K->cond);
    pthread_mutex_unlock(&K->lock);
    uint32_t code = o->nargs == 4 ? z_call(o->fn)(o->args[0], o->args[1], o->args[2], o->args[3])
                                  : z_call(o->fn)(o->arg);
    pthread_mutex_lock(&K->lock);
    o->code = code;
    o->signaled = 1;
    pthread_cond_broadcast(&K->cond);
    int dead = unref(o);
    pthread_mutex_unlock(&K->lock);
    if (dead)
        destroy(o);
    return 0;
}

static uint32_t spawn(struct obj *o, uint32_t tid);

uint32_t shim_CreateThread(uint32_t sa, uint32_t stack, uint32_t fn, uint32_t arg, uint32_t flags, uint32_t tid) {
    if (flags & CREATE_SUSPENDED)
        z_stop("CreateThread(0x%08x, flags 0x%x): suspended threads aren't shimmed", fn, flags);
    struct obj *o = z_shalloc(sizeof *o);
    o->fn = fn;
    o->arg = arg;
    return spawn(o, tid);
}

/* For CreateProcessW (process.c): fn(a[0], a[1], a[2], a[3]) on a new thread; the handle
 * is signaled when it returns. *second gets another handle to it (the process handle and
 * the thread handle of PROCESS_INFORMATION). */
uint32_t z_spawn(uint32_t fn, const uint32_t a[4], uint32_t *tid, uint32_t *second) {
    struct obj *o = z_shalloc(sizeof *o);
    o->fn = fn;
    memcpy(o->args, a, sizeof o->args);
    o->nargs = 4;
    uint32_t h = spawn(o, 0);
    pthread_mutex_lock(&K->lock);
    *tid = o->tid;
    o->refs++;
    *second = new_handle(o, 1);
    pthread_mutex_unlock(&K->lock);
    return h;
}

static uint32_t spawn(struct obj *o, uint32_t tid) {
    uint64_t t;
    o->kind = K_THREAD;
    o->refs = 2;                             /* the handle and the thread */
    pthread_mutex_lock(&K->lock);
    uint32_t h = new_handle(o, 1);
    pthread_mutex_unlock(&K->lock);
    int e = z_thread(thread_main, o, &t);
    if (e)
        z_stop("CreateThread(0x%08x): no thread (error %d)", o->fn, e);
    pthread_detach((pthread_t)t);
    pthread_mutex_lock(&K->lock);
    while (!o->tid)
        pthread_cond_wait(&K->cond, &K->lock);
    if (tid)
        U32(tid)[0] = o->tid;
    pthread_mutex_unlock(&K->lock);
    return h;
}

uint32_t shim_CeSetThreadPriority(uint32_t h, uint32_t priority) { return 1; }

/* ---- message queues: MSGQUEUEOPTIONS is {dwSize, dwFlags, dwMaxMessages (0: no
 * limit), cbMaxMessage, bReadAccess}; a queue has read handles and write handles ---- */

#define MSGQUEUE_ALLOW_BROKEN 0x2u

uint32_t shim_CreateMsgQueue(uint32_t name, uint32_t options) {
    const uint32_t *q = U32(options);
    if (!options || q[0] < 20 || !q[3]) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    struct obj o = {.kind = K_QUEUE, .flags = q[1], .maxmsg = q[2], .maxsize = q[3]};
    return create(&o, name, q[4] != 0);
}

uint32_t shim_OpenMsgQueue(uint32_t process, uint32_t queue, uint32_t options) {
    uint32_t h = 0;
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(queue, K_QUEUE);
    if (s && options) {
        s->o->refs++;
        h = new_handle(s->o, U32(options)[4] != 0);
    }
    pthread_mutex_unlock(&K->lock);
    return h;
}

/* MSGQUEUEINFO: {dwSize (28), dwFlags, dwMaxMessages, cbMaxMessage, dwCurrentMessages,
 * dwMaxQueueMessages, u16 wNumReaders, u16 wNumWriters}. zconfig_serv drops a
 * subscriber's queue when its reader count reaches 0. */
uint32_t shim_GetMsgQueueInfo(uint32_t h, uint32_t info) {
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, K_QUEUE);
    int ok = s && info && U32(info)[0] >= 28;
    if (ok) {
        struct obj *o = s->o;
        uint32_t *d = U32(info);
        d[1] = o->flags;
        d[2] = o->maxmsg;
        d[3] = o->maxsize;
        d[4] = o->nmsg;
        d[5] = o->nmsg;                      /* the most it has held: not kept */
        uint16_t rw[2] = {(uint16_t)o->readers, (uint16_t)o->writers};
        memcpy(d + 6, rw, 4);
    } else if (s)
        z_set_error(ERROR_INVALID_PARAMETER);
    pthread_mutex_unlock(&K->lock);
    return ok;
}

/* One handle space for every process: another handle to the same object, with
 * the same access (a queue's read or write end). */
uint32_t shim_DuplicateHandle(uint32_t from, uint32_t h, uint32_t to, uint32_t out, uint32_t access, uint32_t inherit,
                              uint32_t options) {
    uint32_t d = 0;
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, 0);
    if (s) {
        s->o->refs++;
        d = new_handle(s->o, s->read);
    }
    pthread_mutex_unlock(&K->lock);
    if (d && out)
        U32(out)[0] = d;
    if (d && (options & 1))                  /* DUPLICATE_CLOSE_SOURCE */
        shim_CloseHandle(h);
    return d != 0;
}

uint32_t shim_CloseMsgQueue(uint32_t h) {
    pthread_mutex_lock(&K->lock);
    int ok = get(h, K_QUEUE) != 0;
    pthread_mutex_unlock(&K->lock);
    return ok && shim_CloseHandle(h);
}

/* Wait for the queue to be ready for this handle, or broken (the other side all closed,
 * without MSGQUEUE_ALLOW_BROKEN). Returns the object, the lock held, or 0 with the error
 * set and the lock released. */
static struct obj *queue_wait(uint32_t h, int read, uint32_t ms) {
    struct timespec until;
    if (ms != INFINITE)
        deadline(&until, ms);
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, K_QUEUE);
    uint32_t e = !s ? ERROR_INVALID_HANDLE : s->read != read ? ERROR_INVALID_HANDLE : 0;
    while (!e && !ready(s->o, read, 0, 0)) {
        if (!(s->o->flags & MSGQUEUE_ALLOW_BROKEN) && !(read ? s->o->writers : s->o->readers))
            e = ERROR_PIPE_NOT_CONNECTED;
        else if (ms == 0 || (ms != INFINITE ? pthread_cond_timedwait(&K->cond, &K->lock, &until)
                                            : pthread_cond_wait(&K->cond, &K->lock)) == ETIMEDOUT)
            e = ERROR_TIMEOUT;
        else
            s = get(h, K_QUEUE);             /* closed while waiting? */
        if (!s)
            e = ERROR_INVALID_HANDLE;
    }
    if (e) {
        pthread_mutex_unlock(&K->lock);
        z_set_error(e);
        return 0;
    }
    return s->o;
}

uint32_t shim_WriteMsgQueue(uint32_t h, uint32_t buf, uint32_t size, uint32_t ms, uint32_t flags) {
    struct obj *o = queue_wait(h, 0, ms);
    if (!o)
        return 0;
    if (size > o->maxsize) {
        pthread_mutex_unlock(&K->lock);
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    struct msg *m = z_shalloc(sizeof *m + size);
    m->next = 0;
    m->size = size;
    m->flags = flags;
    memcpy(m->data, Z_MEM(buf), size);
    if (o->tail)
        o->tail->next = m;
    else
        o->head = m;
    o->tail = m;
    o->nmsg++;
    pthread_cond_broadcast(&K->cond);
    pthread_mutex_unlock(&K->lock);
    return 1;
}

uint32_t shim_ReadMsgQueue(uint32_t h, uint32_t buf, uint32_t size, uint32_t nread, uint32_t ms, uint32_t flags) {
    struct obj *o = queue_wait(h, 1, ms);
    if (!o)
        return 0;
    struct msg *m = o->head;
    if (m->size > size) {
        pthread_mutex_unlock(&K->lock);
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!(o->head = m->next))
        o->tail = 0;
    o->nmsg--;
    pthread_cond_broadcast(&K->cond);
    pthread_mutex_unlock(&K->lock);
    memcpy(Z_MEM(buf), m->data, m->size);
    if (nread)
        U32(nread)[0] = m->size;
    if (flags)
        U32(flags)[0] = m->flags;
    z_shfree(m);
    return 1;
}

/* For the shim itself (devices.c's notifications): put a message on a queue through any
 * handle to it, without waiting; 0 when it's full or the message too long. */
int z_post(uint32_t h, const void *data, uint32_t size) {
    pthread_mutex_lock(&K->lock);
    struct slot *s = get(h, K_QUEUE);
    struct obj *o = s ? s->o : 0;
    int ok = o && size <= o->maxsize && (!o->maxmsg || o->nmsg < o->maxmsg);
    if (ok) {
        struct msg *m = z_shalloc(sizeof *m + size);
        m->next = 0;
        m->size = size;
        m->flags = 0;
        memcpy(m->data, data, size);
        if (o->tail)
            o->tail->next = m;
        else
            o->head = m;
        o->tail = m;
        o->nmsg++;
        pthread_cond_broadcast(&K->cond);
    }
    pthread_mutex_unlock(&K->lock);
    return ok;
}
