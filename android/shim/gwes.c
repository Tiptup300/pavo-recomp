/* GWES: window classes, windows and each thread's message queue, with no screen of its
 * own. A window is a record: its class, its window proc (a firmware address, called
 * through z_call), its place and its extra bytes; nothing is drawn here (zd3d draws
 * through EGL). The screen is the Zune HD's 272 by 480, portrait, or bigger to fill a phone
 * (z_screen_w, z_screen_h).
 *
 * Windows, queues and timers live in shared memory, so every WinCE process (zrun.c) sees
 * every window, as on WinCE; classes belong to the process that registered them. A
 * window proc runs in its window's process: a message sent from another process runs
 * there on a thread of its own (WinCE would use the window's thread).
 *
 * One lock (glock) covers classes, windows and queues. z_wait calls more() with the kernel
 * objects' lock held, and more() takes glock, so nothing here calls into kobj.c while
 * holding glock. No window proc runs with glock held. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "shim.h"

/* The screen's size in the firmware's pixels: the Zune HD's 272 by 480, or wider to fit more
 * (ZWIDTH, the host app's; 1041) and taller to fill a phone's shape (ZHEIGHT; 1027). */
static int screen_size(const char *name, int least, int most) {
    const char *s = getenv(name);
    return s && atoi(s) >= least && atoi(s) <= most ? atoi(s) : least;
}

int z_screen_w(void) {
    static int w;
    if (!w)
        w = screen_size("ZWIDTH", 272, 544);
    return w;
}

int z_screen_h(void) {
    static int h;
    if (!h)
        h = screen_size("ZHEIGHT", 480, 1280);
    return h;
}
#define SCREEN_W z_screen_w()
#define SCREEN_H z_screen_h()

#define WM_CREATE  0x0001u
#define WM_DESTROY 0x0002u
#define WM_CLOSE   0x0010u
#define CW_USEDEFAULT 0x80000000u
#define PM_REMOVE 1u
#define WM_QUIT  0x0012u
#define WM_TIMER 0x0113u
#define SWP_NOSIZE 0x1u
#define SWP_NOMOVE 0x2u
#define GWL_WNDPROC  (-4)
#define GWL_ID       (-12)
#define GWL_STYLE    (-16)
#define GWL_EXSTYLE  (-20)
#define GWL_USERDATA (-21)
#define ERROR_INVALID_WINDOW_HANDLE 1400u
#define ERROR_INVALID_INDEX         1413u
#define ERROR_CLASS_ALREADY_EXISTS  1410u
#define ERROR_CANNOT_FIND_WND_CLASS 1407u

static pthread_mutex_t *glock;

/* ---- classes: WNDCLASSW is {style, lpfnWndProc, cbClsExtra, cbWndExtra, hInstance,
 * hIcon, hCursor, hbrBackground, lpszMenuName, lpszClassName} ---- */

#define CLASSES 64
#define ATOM_LO 0xc000u

static struct cls { uint16_t name[64]; uint32_t used, style, proc, wnd_extra, inst, brush; int owner; } *classes;

static int same_name(const uint16_t *a, const uint16_t *b) {
    for (;; a++, b++) {
        uint16_t x = *a >= 'A' && *a <= 'Z' ? *a | 0x20 : *a, y = *b >= 'A' && *b <= 'Z' ? *b | 0x20 : *b;
        if (x != y)
            return 0;
        if (!x)
            return 1;
    }
}

/* A class by atom or by name (glock held); -1 if there's none. */
static int find_class(uint32_t name) {
    if (name < 0x10000)
        return name >= ATOM_LO && name - ATOM_LO < CLASSES && classes[name - ATOM_LO].used
                       && classes[name - ATOM_LO].owner == z_proc ? (int)(name - ATOM_LO) : -1;
    for (int i = 0; i < CLASSES; i++)
        if (classes[i].used && classes[i].owner == z_proc && same_name(classes[i].name, W16(name)))
            return i;
    return -1;
}

uint32_t shim_RegisterClassW(uint32_t wc) {
    const uint32_t *c = U32(wc);
    uint32_t atom = 0, e = 0;
    if (c[9] < 0x10000 || z_wlen(c[9]) >= 64) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    pthread_mutex_lock(glock);
    int i = find_class(c[9]);
    if (i >= 0)
        e = ERROR_CLASS_ALREADY_EXISTS;
    else {
        for (i = 0; i < CLASSES && classes[i].used; i++)
            ;
        if (i == CLASSES)
            z_stop("RegisterClassW: more than %d classes", CLASSES);
        struct cls *k = &classes[i];
        memset(k, 0, sizeof *k);
        memcpy(k->name, W16(c[9]), 2 * (z_wlen(c[9]) + 1));
        k->used = 1;
        k->owner = z_proc;
        k->style = c[0];
        k->proc = c[1];
        k->wnd_extra = c[3];
        k->inst = c[4];
        k->brush = c[7];
        atom = ATOM_LO + i;
    }
    pthread_mutex_unlock(glock);
    if (e)
        z_set_error(e);
    return atom;
}

/* ---- windows ---- */

#define WINDOWS 256

static struct win {
    uint32_t used, cls, proc, style, exstyle, parent, id, tid, userdata, nextra;
    int32_t x, y, w, h;
    int owner;                               /* the process */
    uint8_t *extra;
    uint16_t text[64];                       /* the title (CreateWindowExW's name) */
} *wins;

static uint32_t hwnd_of(int i) { return Z_HWND_LO + 4 * i; }

/* The window behind h (glock held), or 0 with ERROR_INVALID_WINDOW_HANDLE. */
static struct win *win(uint32_t h) {
    uint32_t i = (h - Z_HWND_LO) / 4;
    if (h < Z_HWND_LO || (h & 3) || i >= WINDOWS || !wins[i].used) {
        z_set_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    return &wins[i];
}

struct sent { uint32_t proc, h, msg, wp, lp; };

static uint32_t send_here(void *a) {
    const struct sent *m = a;
    return z_call(m->proc)(m->h, m->msg, m->wp, m->lp);
}

static uint32_t send(uint32_t h, uint32_t msg, uint32_t wp, uint32_t lp) {
    pthread_mutex_lock(glock);
    struct win *w = win(h);
    uint32_t p = w ? w->proc : 0;
    int owner = w ? w->owner : z_proc;
    pthread_mutex_unlock(glock);
    if (!p)
        return 0;
    if (owner == z_proc)
        return z_call(p)(h, msg, wp, lp);
    struct sent *m = z_shalloc(sizeof *m);
    *m = (struct sent){p, h, msg, wp, lp};
    uint32_t r = z_call_in(owner, send_here, m);
    z_shfree(m);
    return r;
}

/* CREATESTRUCTW goes to WM_CREATE: {lpCreateParams, hInstance, hMenu, hwndParent, cy,
 * cx, y, x, style, lpszName, lpszClass, dwExStyle}. A window proc that answers -1 stops
 * the creation. */
uint32_t shim_CreateWindowExW(uint32_t ex, uint32_t cls, uint32_t name, uint32_t style, uint32_t x, uint32_t y,
                              uint32_t w, uint32_t h, uint32_t parent, uint32_t menu, uint32_t inst, uint32_t param) {
    pthread_mutex_lock(glock);
    int c = find_class(cls), i = 0;
    if (c < 0) {
        pthread_mutex_unlock(glock);
        z_set_error(ERROR_CANNOT_FIND_WND_CLASS);
        return 0;
    }
    if (parent && !win(parent)) {
        pthread_mutex_unlock(glock);
        return 0;
    }
    while (++i < WINDOWS && wins[i].used)
        ;
    if (i == WINDOWS)
        z_stop("CreateWindowExW: more than %d windows", WINDOWS - 1);
    struct win *o = &wins[i];
    memset(o, 0, sizeof *o);
    o->used = 1;
    o->cls = c;
    o->proc = classes[c].proc;
    o->style = style;
    o->exstyle = ex;
    o->parent = parent;
    o->id = menu;
    o->tid = z_thread_id();
    o->owner = z_proc;
    o->x = x == CW_USEDEFAULT ? 0 : (int32_t)x;
    o->y = x == CW_USEDEFAULT ? 0 : (int32_t)y;
    o->w = w == CW_USEDEFAULT ? SCREEN_W : (int32_t)w;
    o->h = w == CW_USEDEFAULT ? SCREEN_H : (int32_t)h;
    o->nextra = classes[c].wnd_extra;
    o->extra = z_shalloc(o->nextra + 4);
    for (int k = 0; name >= 0x10000 && k < 63 && (o->text[k] = W16(name)[k]); k++)
        ;
    uint32_t hwnd = hwnd_of(i), cs = z_calloc(48);
    char cname[64];
    for (int k = 0; k < 63 && (cname[k] = (char)classes[c].name[k]); k++)
        ;
    cname[63] = 0;
    pthread_mutex_unlock(glock);
    fprintf(stderr, "zrt: window 0x%x (class %s) in %s\n", hwnd, cname, z_proc_name(z_proc));
    uint32_t *s = U32(cs);
    s[0] = param, s[1] = inst, s[2] = menu, s[3] = parent, s[4] = h, s[5] = w, s[6] = y, s[7] = x, s[8] = style;
    s[9] = name, s[10] = cls, s[11] = ex;
    uint32_t r = send(hwnd, WM_CREATE, 0, cs);
    z_free(cs);
    if ((int32_t)r == -1) {
        pthread_mutex_lock(glock);
        z_shfree(o->extra);
        o->used = 0;
        pthread_mutex_unlock(glock);
        z_set_error(ERROR_SUCCESS);
        return 0;
    }
    return hwnd;
}

/* Children go first; each window gets WM_DESTROY before its record goes. */
uint32_t shim_DestroyWindow(uint32_t h) {
    pthread_mutex_lock(glock);
    int ok = win(h) != 0;
    pthread_mutex_unlock(glock);
    if (!ok)
        return 0;
    for (int i = 1; i < WINDOWS; i++) {
        pthread_mutex_lock(glock);
        int child = wins[i].used && wins[i].parent == h;
        pthread_mutex_unlock(glock);
        if (child)
            shim_DestroyWindow(hwnd_of(i));
    }
    send(h, WM_DESTROY, 0, 0);
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    if (o) {
        z_shfree(o->extra);
        o->used = 0;
    }
    pthread_mutex_unlock(glock);
    return 1;
}

/* Top-level windows of every process, in creation-slot order, until the callback answers
 * 0. zam_serv's FUN_418954b8 broadcasts power messages to the titled ones this way. */
uint32_t shim_EnumWindows(uint32_t proc, uint32_t lp) {
    for (int i = 1; i < WINDOWS; i++) {
        pthread_mutex_lock(glock);
        int top = wins[i].used && !wins[i].parent;
        pthread_mutex_unlock(glock);
        if (top && !z_call(proc)(hwnd_of(i), lp))
            break;
    }
    return 1;
}

/* GetWindowTextW in WinCE's direct form: the title, cut to n - 1 characters. */
uint32_t shim_GetWindowTextWDirect(uint32_t h, uint32_t buf, uint32_t n) {
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    uint32_t i = 0;
    if (o && n)
        for (; i < n - 1 && o->text[i]; i++)
            W16(buf)[i] = o->text[i];
    if (o && n)
        W16(buf)[i] = 0;
    pthread_mutex_unlock(glock);
    return i;
}

uint32_t shim_DefWindowProcW(uint32_t h, uint32_t msg, uint32_t wp, uint32_t lp) {
    if (msg == WM_CLOSE)
        shim_DestroyWindow(h);
    return 0;
}

/* A field by index: 0 and up are the class's extra bytes, below 0 the GWL_ fields. */
static uint32_t *field(struct win *o, int32_t i) {
    switch (i) {
    case GWL_WNDPROC: return &o->proc;
    case GWL_ID: return &o->id;
    case GWL_STYLE: return &o->style;
    case GWL_EXSTYLE: return &o->exstyle;
    case GWL_USERDATA: return &o->userdata;
    }
    if (i >= 0 && (uint32_t)i + 4 <= o->nextra)
        return (uint32_t *)(o->extra + i);   /* z_shalloc'd: aligned for any 4-byte field */
    z_set_error(ERROR_INVALID_INDEX);
    return 0;
}

uint32_t shim_GetWindowLongW(uint32_t h, uint32_t index) {
    uint32_t v = 0;
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    uint32_t *f = o ? field(o, (int32_t)index) : 0;
    if (f)
        memcpy(&v, f, 4);
    pthread_mutex_unlock(glock);
    return v;
}

uint32_t shim_SetWindowLongW(uint32_t h, uint32_t index, uint32_t value) {
    uint32_t old = 0;
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    uint32_t *f = o ? field(o, (int32_t)index) : 0;
    if (f) {
        memcpy(&old, f, 4);
        memcpy(f, &value, 4);
        z_set_error(ERROR_SUCCESS);
    }
    pthread_mutex_unlock(glock);
    return old;
}

/* Only the place changes: no messages, no z-order. */
uint32_t shim_SetWindowPos(uint32_t h, uint32_t after, uint32_t x, uint32_t y, uint32_t cx, uint32_t cy,
                           uint32_t flags) {
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    if (o && !(flags & SWP_NOMOVE))
        o->x = (int32_t)x, o->y = (int32_t)y;
    if (o && !(flags & SWP_NOSIZE))
        o->w = (int32_t)cx, o->h = (int32_t)cy;
    pthread_mutex_unlock(glock);
    return o != 0;
}

/* No borders or captions: the client area is the whole window. */
uint32_t shim_GetClientRect(uint32_t h, uint32_t rect) {
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    int32_t r[4] = {0, 0, o ? o->w : 0, o ? o->h : 0};
    pthread_mutex_unlock(glock);
    if (o)
        memcpy(Z_MEM(rect), r, sizeof r);
    return o != 0;
}

uint32_t shim_SetRect(uint32_t rect, uint32_t l, uint32_t t, uint32_t r, uint32_t b) {
    if (!rect)
        return 0;
    uint32_t v[4] = {l, t, r, b};
    memcpy(Z_MEM(rect), v, sizeof v);
    return 1;
}

int z_window_size(uint32_t h, int *w, int *ht) {
    pthread_mutex_lock(glock);
    struct win *o = win(h);
    if (o)
        *w = o->w, *ht = o->h;
    pthread_mutex_unlock(glock);
    return o != 0;
}

/* ---- messages: each thread's queue of posted messages. MSG is {hwnd, message, wParam,
 * lParam, time, pt.x, pt.y} ---- */

struct qmsg { struct qmsg *next; uint32_t hwnd, msg, wp, lp, time; };
struct queue { struct queue *next; uint32_t tid; struct qmsg *head, *tail; };

static struct queue **queues;                /* the list's head, shared */
static __thread struct queue *my_queue;

static struct queue *queue_of(uint32_t tid) {
    struct queue *q = *queues;
    while (q && q->tid != tid)
        q = q->next;
    if (!q) {
        q = z_shalloc(sizeof *q);
        q->tid = tid;
        q->next = *queues;
        *queues = q;
    }
    return q;
}

static void post(uint32_t tid, uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp) {
    struct qmsg *m = z_shalloc(sizeof *m);
    *m = (struct qmsg){0, hwnd, msg, wp, lp, shim_GetTickCount()};
    pthread_mutex_lock(glock);
    struct queue *q = queue_of(tid);
    if (q->tail)
        q->tail->next = m;
    else
        q->head = m;
    q->tail = m;
    pthread_mutex_unlock(glock);
    z_wake();
}

uint32_t shim_PostThreadMessageW(uint32_t tid, uint32_t msg, uint32_t wp, uint32_t lp) {
    post(tid, 0, msg, wp, lp);
    return 1;
}

uint32_t shim_PostMessageW(uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp) {
    pthread_mutex_lock(glock);
    struct win *w = win(hwnd);
    uint32_t tid = w ? w->tid : 0;
    pthread_mutex_unlock(glock);
    if (!tid)
        return 0;
    post(tid, hwnd, msg, wp, lp);
    return 1;
}

/* Sent messages run on the caller's thread, or in the window's process when that's another
 * (send): WinCE would switch to the window's thread and wait, which this doesn't do yet. */
uint32_t shim_SendMessageW(uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp) { return send(hwnd, msg, wp, lp); }

uint32_t shim_SendMessageTimeout(uint32_t hwnd, uint32_t msg, uint32_t wp, uint32_t lp, uint32_t flags, uint32_t ms,
                                 uint32_t result) {
    uint32_t r = send(hwnd, msg, wp, lp);
    if (result)
        U32(result)[0] = r;
    return 1;
}

/* No keyboard: nothing to translate into WM_CHAR. */
uint32_t shim_TranslateMessage(uint32_t msg) { return 0; }

/* ---- timers: WM_TIMER is made when the owner's queue has nothing else, as on Windows ---- */

#define TIMERS 64

static struct timer { int used; uint32_t hwnd, id, ms, proc, tid; uint32_t due; } *timers;
static uint32_t *next_timer;                 /* ids for thread timers, shared */

uint32_t shim_SetTimer(uint32_t hwnd, uint32_t id, uint32_t ms, uint32_t proc) {
    pthread_mutex_lock(glock);
    uint32_t tid = z_thread_id();
    if (hwnd) {
        struct win *w = win(hwnd);
        if (!w) {
            pthread_mutex_unlock(glock);
            return 0;
        }
        tid = w->tid;
    } else
        id = (*next_timer)++;
    struct timer *t = 0;
    for (int i = 0; i < TIMERS && !t; i++)
        if (timers[i].used && timers[i].hwnd == hwnd && timers[i].id == id && hwnd)
            t = &timers[i];
    for (int i = 0; i < TIMERS && !t; i++)
        if (!timers[i].used)
            t = &timers[i];
    if (t)
        *t = (struct timer){1, hwnd, id, ms ? ms : 1, proc, tid, shim_GetTickCount() + (ms ? ms : 1)};
    pthread_mutex_unlock(glock);
    if (!t)
        z_stop("SetTimer: all %d timers in use", TIMERS);
    z_wake();
    return id ? id : 1;
}

uint32_t shim_KillTimer(uint32_t hwnd, uint32_t id) {
    int found = 0;
    pthread_mutex_lock(glock);
    for (int i = 0; i < TIMERS; i++)
        if (timers[i].used && timers[i].hwnd == hwnd && timers[i].id == id) {
            timers[i].used = 0;
            found = 1;
        }
    pthread_mutex_unlock(glock);
    return found;
}

/* The thread's first due timer (glock held), or 0; *wait gets the milliseconds until its
 * next one (INFINITE when it has none). */
static struct timer *due_timer(uint32_t tid, uint32_t *wait) {
    uint32_t now = shim_GetTickCount();
    struct timer *t = 0;
    if (wait)
        *wait = INFINITE;
    for (int i = 0; i < TIMERS; i++) {
        struct timer *x = &timers[i];
        if (!x->used || x->tid != tid)
            continue;
        int32_t left = (int32_t)(x->due - now);
        if (left <= 0 && !t)
            t = x;
        if (wait && (uint32_t)(left > 0 ? left : 0) < *wait)
            *wait = left > 0 ? (uint32_t)left : 0;
    }
    return t;
}

/* hwnd 0: any message; -1: thread messages only. min and max both 0: any message. */
uint32_t shim_PeekMessageW(uint32_t out, uint32_t hwnd, uint32_t min, uint32_t max, uint32_t remove) {
    struct qmsg *m = 0, **p;
    int any = !min && !max;
    pthread_mutex_lock(glock);
    uint32_t tid = z_thread_id();
    struct queue *q = queue_of(tid);
    for (p = &q->head; *p; p = &(*p)->next) {
        struct qmsg *x = *p;
        if ((!hwnd || x->hwnd == (hwnd == 0xffffffffu ? 0 : hwnd)) && (any || (x->msg >= min && x->msg <= max))) {
            m = x;
            break;
        }
    }
    int got = m != 0;
    if (m) {
        uint32_t v[7] = {m->hwnd, m->msg, m->wp, m->lp, m->time, 0, 0};
        memcpy(Z_MEM(out), v, sizeof v);
        if (remove & PM_REMOVE) {
            *p = m->next;
            if (q->tail == m) {
                q->tail = 0;
                for (struct qmsg *t = q->head; t; t = t->next)
                    q->tail = t;
            }
            z_shfree(m);
        }
    } else if (any || (WM_TIMER >= min && WM_TIMER <= max)) {
        struct timer *t = due_timer(tid, 0);
        if (t && (!hwnd || hwnd == t->hwnd || (hwnd == 0xffffffffu && !t->hwnd))) {
            uint32_t now = shim_GetTickCount();
            uint32_t v[7] = {t->hwnd, WM_TIMER, t->id, t->proc, now, 0, 0};
            memcpy(Z_MEM(out), v, sizeof v);
            if (remove & PM_REMOVE)
                t->due = now + t->ms;
            got = 1;
        }
    }
    pthread_mutex_unlock(glock);
    return got;
}

/* WM_TIMER with a TIMERPROC (in lParam) calls it; anything else goes to its window. */
uint32_t shim_DispatchMessageW(uint32_t msg) {
    const uint32_t *m = U32(msg);
    if (m[1] == WM_TIMER && m[3])
        return z_call(m[3])(m[0], WM_TIMER, m[2], m[4]);
    return m[0] ? send(m[0], m[1], m[2], m[3]) : 0;
}

/* z_wait's more(): this thread has a message waiting, or a timer due. */
static int input(void) {
    pthread_mutex_lock(glock);
    int r = my_queue && (my_queue->head || due_timer(my_queue->tid, 0));
    pthread_mutex_unlock(glock);
    return r;
}

/* Wait for input or the handles, waking for the thread's next timer too. */
static uint32_t wait_input(uint32_t n, const uint32_t *handles, uint32_t ms) {
    uint32_t start = shim_GetTickCount();
    for (;;) {
        uint32_t next;
        pthread_mutex_lock(glock);
        my_queue = queue_of(z_thread_id());
        due_timer(my_queue->tid, &next);
        pthread_mutex_unlock(glock);
        uint32_t left = ms;
        if (ms != INFINITE) {
            uint32_t gone = shim_GetTickCount() - start;
            left = gone >= ms ? 0 : ms - gone;
        }
        int z_snap_owed(void);               /* egl.c: a tap script's step frame */
        void z_snap_poll(void);
        uint32_t wait = next < left ? next : left, cap = z_snap_owed() ? 50 : INFINITE;
        uint32_t r = z_wait(n, handles, wait < cap ? wait : cap, input);
        if (r == WAIT_TIMEOUT && cap < wait) {
            z_snap_poll();
            continue;
        }
        if (r != WAIT_TIMEOUT || next >= left)
            return r;
    }
}

/* Every posted message counts as input, whatever the wake mask and flags say. */
uint32_t shim_MsgWaitForMultipleObjectsEx(uint32_t n, uint32_t handles, uint32_t ms, uint32_t mask, uint32_t flags) {
    /* a process that drew and then stopped for 1.5 s: what ran since its last hits dump */
    extern uint32_t z_last_swap;
    void z_hits_dump(const char *label, int top);
    void z_xui_tree_dump(void), z_xui_tree_poll(void);   /* xuitree.c */
    void z_snap_poll(void);                    /* egl.c */
    void z_xui_fit(void);                      /* xuitree.c: a taller screen */
    z_xui_fit();
    z_xui_tree_poll();
    z_snap_poll();
    static uint32_t dumped;
    if (z_last_swap && z_last_swap != dumped && shim_GetTickCount() - z_last_swap > 1500) {
        dumped = z_last_swap;
        z_hits_dump("1.5 s after the last frame", 600);
        z_xui_tree_dump();
    }
    uint32_t r = wait_input(n, n ? U32(handles) : 0, ms);
    static int told;
    if (r == WAIT_FAILED && told++ < 3) {
        fprintf(stderr, "zrt: MsgWaitForMultipleObjectsEx failed (%u handles:", n);
        for (uint32_t i = 0; i < n; i++)
            fprintf(stderr, " 0x%x", U32(handles)[i]);
        fprintf(stderr, ")\n");
    }
    return r;
}

/* 0 for WM_QUIT, else 1. */
uint32_t shim_GetMessageW(uint32_t out, uint32_t hwnd, uint32_t min, uint32_t max) {
    while (!shim_PeekMessageW(out, hwnd, min, max, PM_REMOVE)) {
        if (input())                         /* waiting, but not for this filter */
            usleep(1000);
        else
            wait_input(0, 0, INFINITE);
    }
    return U32(out)[1] != WM_QUIT;
}

uint32_t shim_PostQuitMessage(uint32_t code) {
    post(z_thread_id(), 0, WM_QUIT, code, 0);
    return 0;
}

/* ---- the screen ---- */

uint32_t shim_GetSystemMetrics(uint32_t i) {
    switch (i) {
    case 0: case 78: return SCREEN_W;        /* SM_CXSCREEN, SM_CXVIRTUALSCREEN */
    case 1: case 79: return SCREEN_H;        /* SM_CYSCREEN, SM_CYVIRTUALSCREEN */
    case 76: case 77: return 0;              /* SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN */
    }
    fprintf(stderr, "zrt: GetSystemMetrics(%u): not shimmed, 0\n", i);
    return 0;
}

/* SPI_GETWORKAREA (0x30): the whole screen, there being no task bar (the media service sizes
 * the video picture from it, zmedia_serv FUN_41a47a38); the rest isn't shimmed. */
uint32_t shim_SystemParametersInfoW(uint32_t action, uint32_t param, uint32_t pv, uint32_t ini) {
    if (action == 0x30 && pv) {
        uint32_t *r = U32(pv);
        r[0] = 0, r[1] = 0, r[2] = SCREEN_W, r[3] = SCREEN_H;
        return 1;
    }
    fprintf(stderr, "zrt: SystemParametersInfoW(0x%x): not shimmed\n", action);
    return 0;
}

/* Stock objects are made-up handles: Z_GDI_LO + 4 * index. */
uint32_t shim_GetStockObject(uint32_t i) { return i < 32 ? Z_GDI_LO + 4 * i : 0; }

__attribute__((constructor)) static void init(void) {
    glock = z_shalloc(sizeof *glock);
    z_shared_mutex(glock);
    classes = z_shalloc(CLASSES * sizeof *classes);
    wins = z_shalloc(WINDOWS * sizeof *wins);
    queues = z_shalloc(sizeof *queues);
    timers = z_shalloc(TIMERS * sizeof *timers);
    next_timer = z_shalloc(sizeof *next_timer);
    *next_timer = 0x7f00;
}

/* ---- the compositor: zam_serv (the application manager) stacks the apps' windows with
 * these (WinCE's composition, imported from the platform). Nothing composites here yet:
 * each process draws into its own pbuffer (egl.c). The calls are logged; S_OK. ---- */

static uint32_t comp(const char *what, uint32_t h, int32_t arg) {
    fprintf(stderr, "zrt: compositor: %s(0x%x, %d)\n", what, h, arg);
    return 0;
}

uint32_t shim_CompWindow_Show(uint32_t h) { return comp("Show", h, 0); }
uint32_t shim_CompWindow_Hide(uint32_t h) { return comp("Hide", h, 0); }
uint32_t shim_CompWindow_Close(uint32_t h) { return comp("Close", h, 0); }
uint32_t shim_CompWindow_ChangeZOrder(uint32_t h, uint32_t z) { return comp("ChangeZOrder", h, (int32_t)z); }
uint32_t shim_CompWindow_AlphaBlend(uint32_t h, uint32_t on) { return comp("AlphaBlend", h, (int32_t)on); }
