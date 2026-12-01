/*
 * Minimal freestanding libc for the QSplintNX WebAssembly build: just what
 * src/core and the vendored Ed25519 reference call. Memory comes from the
 * wasm linear memory through a first-fit free list with coalescing; the
 * browser build is single-threaded, so there is no locking.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int errno;

/* ---- strings -------------------------------------------------------- */
void *memcpy(void *d, const void *s, size_t n)
{
    unsigned char *dp = d; const unsigned char *sp = s;
    while (n--) *dp++ = *sp++;
    return d;
}
void *memmove(void *d, const void *s, size_t n)
{
    unsigned char *dp = d; const unsigned char *sp = s;
    if (dp < sp) { while (n--) *dp++ = *sp++; }
    else { dp += n; sp += n; while (n--) *--dp = *--sp; }
    return d;
}
void *memset(void *d, int c, size_t n)
{
    unsigned char *dp = d;
    while (n--) *dp++ = (unsigned char)c;
    return d;
}
int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = a, *y = b;
    for (; n; n--, x++, y++) if (*x != *y) return *x - *y;
    return 0;
}
size_t strlen(const char *s) { const char *p = s; while (*p) p++; return (size_t)(p - s); }
int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n)
{
    for (; n; n--, a++, b++) {
        if (*a != *b || !*a) return (unsigned char)*a - (unsigned char)*b;
    }
    return 0;
}
char *strchr(const char *s, int c)
{
    for (;; s++) { if (*s == (char)c) return (char *)s; if (!*s) return NULL; }
}

/* ---- heap ------------------------------------------------------------ */
typedef struct blk { size_t size; struct blk *next; int free; int pad; } blk_t;  /* 16 bytes */
extern unsigned char __heap_base;
static blk_t *heap_head, *heap_tail;
static uintptr_t heap_end;

static uintptr_t mem_top(void) { return (uintptr_t)__builtin_wasm_memory_size(0) * 65536u; }

static int grow_to(uintptr_t want)
{
    while (mem_top() < want)
        if (__builtin_wasm_memory_grow(0, (want - mem_top() + 65535u) / 65536u) == (size_t)-1) return -1;
    return 0;
}

void *malloc(size_t n)
{
    if (n == 0) n = 1;
    n = (n + 15u) & ~(size_t)15u;
    if (!heap_end) heap_end = ((uintptr_t)&__heap_base + 15u) & ~(uintptr_t)15u;
    for (blk_t *b = heap_head; b; b = b->next) {
        if (b->free && b->size >= n) {
            if (b->size >= n + sizeof(blk_t) + 64u) {          /* split */
                blk_t *r = (blk_t *)((unsigned char *)(b + 1) + n);
                r->size = b->size - n - sizeof(blk_t); r->free = 1; r->next = b->next;
                if (heap_tail == b) heap_tail = r;
                b->next = r; b->size = n;
            }
            b->free = 0;
            return b + 1;
        }
    }
    uintptr_t at = heap_end;
    if (grow_to(at + sizeof(blk_t) + n) != 0) { errno = ENOMEM; return NULL; }
    blk_t *b = (blk_t *)at;
    b->size = n; b->free = 0; b->next = NULL;
    if (heap_tail) heap_tail->next = b; else heap_head = b;
    heap_tail = b;
    heap_end = at + sizeof(blk_t) + n;
    return b + 1;
}

void free(void *p)
{
    if (!p) return;
    blk_t *b = (blk_t *)p - 1;
    b->free = 1;
    for (blk_t *x = heap_head; x; ) {                        /* coalesce neighbours */
        if (x->free && x->next && x->next->free &&
            (unsigned char *)(x + 1) + x->size == (unsigned char *)x->next) {
            if (heap_tail == x->next) heap_tail = x;
            x->size += sizeof(blk_t) + x->next->size;
            x->next = x->next->next;
        } else {
            x = x->next;
        }
    }
}

void *calloc(size_t n, size_t size)
{
    if (size && n > (size_t)-1 / size) { errno = ENOMEM; return NULL; }
    void *p = malloc(n * size);
    if (p) memset(p, 0, n * size);
    return p;
}

void *realloc(void *p, size_t n)
{
    if (!p) return malloc(n);
    blk_t *b = (blk_t *)p - 1;
    if (b->size >= n) return p;
    void *q = malloc(n);
    if (q) { memcpy(q, p, b->size); free(p); }
    return q;
}

void abort(void) { __builtin_trap(); }

/* ---- threads: single-threaded stand-ins ------------------------------ */
int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a) { (void)a; m->locked = 0; return 0; }
int pthread_mutex_destroy(pthread_mutex_t *m) { (void)m; return 0; }
int pthread_mutex_lock(pthread_mutex_t *m) { m->locked = 1; return 0; }
int pthread_mutex_unlock(pthread_mutex_t *m) { m->locked = 0; return 0; }
int sched_yield(void) { return 0; }

/* ---- printf subset: %s %c %d %i %u %x %X %p %% with l/ll/z, width, '0', '-' */
typedef struct { char *buf; size_t cap, n; } out_t;
static void put(out_t *o, char c) { if (o->n + 1 < o->cap) o->buf[o->n] = c; o->n++; }

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap)
{
    out_t o = { buf, cap, 0 };
    for (const char *f = fmt; *f; f++) {
        if (*f != '%') { put(&o, *f); continue; }
        f++;
        int left = 0, zero = 0, width = 0, prec = -1, lng = 0;
        for (;; f++) { if (*f == '-') left = 1; else if (*f == '0') zero = 1; else break; }
        while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
        if (*f == '.') { prec = 0; f++; while (*f >= '0' && *f <= '9') prec = prec * 10 + (*f++ - '0'); }
        while (*f == 'l' || *f == 'z' || *f == 'h') { if (*f == 'l') lng++; else if (*f == 'z') lng = 1; f++; }
        char tmp[24]; const char *s = tmp; size_t len = 0; int neg = 0;
        switch (*f) {
        case 's': s = va_arg(ap, const char *); if (!s) s = "(null)";
                  len = strlen(s); if (prec >= 0 && (size_t)prec < len) len = (size_t)prec; break;
        case 'c': tmp[0] = (char)va_arg(ap, int); len = 1; break;
        case '%': tmp[0] = '%'; len = 1; break;
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'p': {
            unsigned long long v; unsigned base = (*f == 'x' || *f == 'X' || *f == 'p') ? 16u : 10u;
            if (*f == 'p') v = (uintptr_t)va_arg(ap, void *);
            else if (*f == 'd' || *f == 'i') {
                long long sv = lng >= 2 ? va_arg(ap, long long) : lng ? va_arg(ap, long) : va_arg(ap, int);
                if (sv < 0) { neg = 1; v = (unsigned long long)(-(sv + 1)) + 1u; } else v = (unsigned long long)sv;
            } else v = lng >= 2 ? va_arg(ap, unsigned long long) : lng ? va_arg(ap, unsigned long) : va_arg(ap, unsigned);
            const char *dig = *f == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
            char *e = tmp + sizeof tmp, *q = e;
            do { *--q = dig[v % base]; v /= base; } while (v);
            if (neg) *--q = '-';
            s = q; len = (size_t)(e - q); break;
        }
        default: put(&o, '%'); if (*f) put(&o, *f); else f--; continue;
        }
        size_t padn = (width > 0 && (size_t)width > len) ? (size_t)width - len : 0;
        if (!left) while (padn--) put(&o, zero && *f != 's' ? '0' : ' ');
        for (size_t i = 0; i < len; i++) put(&o, s[i]);
        if (left) while (padn--) put(&o, ' ');
    }
    if (cap) buf[o.n < cap ? o.n : cap - 1] = '\0';
    return (int)o.n;
}

int snprintf(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    int r = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}
