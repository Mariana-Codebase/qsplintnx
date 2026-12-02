/* SPDX-License-Identifier: Apache-2.0 */
/*
 * QSplintNX - backend.c
 *
 * Everything that talks to the real driver (the BACKEND). Each client open
 * owns one backend fd, stored in the OCB; these functions are the only place
 * splintd issues POSIX I/O or QNX devctl() against it. In relocated mode the
 * backend lives on a hidden path; in shadow mode splintd opens the public
 * path and relies on its own io_open returning ENOENT to its pid so the open
 * falls through to the driver behind it.
 *
 * STATUS: cross-compiled with qcc for QNX 8.0 (gcc_ntox86_64) and validated on a QEMU/KVM target; see docs/qemu-validation.md.
 *
 * API references verified against the SDP 8.0 documentation:
 *   devctlv() .../d/devctlv.html  (separate send and receive vectors)
 *   devctl()  .../d/devctl.html  (returns EOK or an errno, NOT -1/errno;
 *             dev_info_ptr receives the driver's return value)
 *   MsgInfo() / _msg_info  .../m/msginfo.html, .../m/_msg_info.html
 *             (_NTO_MI_UNBLOCK_REQ: the client has an unblock pending)
 */

#define IOFUNC_OCB_T   struct splintd_ocb
#define IOFUNC_ATTR_T  struct splintd_mapping
#include "splintd.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/uio.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <sys/neutrino.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

static inline void count_forward_error(void)
{
    __atomic_add_fetch(&g_splintd.forward_errors, 1, __ATOMIC_RELAXED);
}

/* Path of the real driver for this OCB's mapping. */
static const char *backend_path_of(const splintd_ocb_t *ocb)
{
    return (ocb->map->mode == SPLINTD_BACKEND_RELOCATED)
         ? ocb->map->backend_path      /* hidden path */
         : ocb->map->public_path;      /* shadow: same path, ENOENT fall-through */
}

int splintd_backend_open(splintd_ocb_t *ocb, int oflag)
{
    const char *path = backend_path_of(ocb);
    int fd;
    do {
        fd = open(path, oflag | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        count_forward_error();
        return errno ? errno : EIO;
    }
    ocb->backend_fd = fd;
    /* A terminal backend is where read() blocks waiting for data; only there
     * is the interruptible wait worth its extra poll() message. */
    ocb->wait_mode = isatty(fd);
    return 0;
}

void splintd_backend_close(splintd_ocb_t *ocb)
{
    if (ocb->backend_fd < 0)
        return;
    int fd = ocb->backend_fd;
    ocb->backend_fd = -1;              /* clear first so this is idempotent */
    int r;
    do {
        r = close(fd);
    } while (r < 0 && errno == EINTR);
}

/* Position the backend fd to *off (best effort), then read. A character
 * backend may reject the seek (ESPIPE/EINVAL); that is not an error, we just
 * read at the fd's current position. */
ssize_t splintd_backend_read(splintd_ocb_t *ocb, void *buf, size_t n, off_t *off_inout)
{
    if (ocb->backend_fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (off_inout != NULL && *off_inout > 0)
        (void)lseek(ocb->backend_fd, *off_inout, SEEK_SET);

    ssize_t r;
    do {
        r = read(ocb->backend_fd, buf, n);
    } while (r < 0 && errno == EINTR && !splintd_inflight_kicked());

    if (r < 0) {
        count_forward_error();
        return -1;
    }
    if (off_inout != NULL && *off_inout >= 0)
        *off_inout += r;
    return r;
}

/* ------------------------------------------------------------------ */
/* Calls in flight to the driver, and the watcher that unblocks them.  */
/* ------------------------------------------------------------------ */

#define INFLIGHT_SLOTS 64            /* more than the thread pool maximum */
#define WATCH_PERIOD_MS 200

typedef struct {
    pthread_t             tid;
    int                   rcvid;
    int                   used;
    volatile sig_atomic_t kicked;
} inflight_t;

static inflight_t       g_inflight[INFLIGHT_SLOTS];
static pthread_mutex_t  g_inflight_mx = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int tls_slot = -1;

static void kick_handler(int sig) { (void)sig; }   /* only interrupts the call */

static int client_wants_out(int rcvid);

static void *inflight_watch(void *arg)
{
    (void)arg;
    struct timespec ts = { 0, WATCH_PERIOD_MS * 1000000L };
    for (;;) {
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&g_inflight_mx);
        for (int i = 0; i < INFLIGHT_SLOTS; i++) {
            inflight_t *f = &g_inflight[i];
            if (f->used && !f->kicked && client_wants_out(f->rcvid)) {
                f->kicked = 1;
                pthread_kill(f->tid, SPLINTD_KICK_SIGNAL);
            }
        }
        pthread_mutex_unlock(&g_inflight_mx);
    }
    return NULL;
}

int splintd_inflight_start(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kick_handler;        /* no SA_RESTART: the call returns EINTR */
    sigemptyset(&sa.sa_mask);
    if (sigaction(SPLINTD_KICK_SIGNAL, &sa, NULL) != 0)
        return -1;
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    int r = pthread_create(&t, &a, inflight_watch, NULL);
    pthread_attr_destroy(&a);
    return r == 0 ? 0 : -1;
}

void splintd_inflight_begin(int rcvid)
{
    pthread_mutex_lock(&g_inflight_mx);
    for (int i = 0; i < INFLIGHT_SLOTS; i++) {
        if (!g_inflight[i].used) {
            g_inflight[i].tid = pthread_self();
            g_inflight[i].rcvid = rcvid;
            g_inflight[i].kicked = 0;
            g_inflight[i].used = 1;
            tls_slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_inflight_mx);   /* no free slot: the call is just not tracked */
}

void splintd_inflight_end(void)
{
    if (tls_slot < 0)
        return;
    pthread_mutex_lock(&g_inflight_mx);     /* after this the watcher cannot kick us */
    g_inflight[tls_slot].used = 0;
    pthread_mutex_unlock(&g_inflight_mx);
    tls_slot = -1;
}

int splintd_inflight_kicked(void)
{
    return tls_slot >= 0 && g_inflight[tls_slot].kicked;
}

/* How long one wait slice lasts before splintd checks on the client again. */
#define SPLINTD_WAIT_SLICE_MS 200

static int client_wants_out(int rcvid)
{
    struct _msg_info info;
    if (MsgInfo(rcvid, &info) == -1)
        return 1;                              /* rcvid gone: the client died */
    return (info.flags & _NTO_MI_UNBLOCK_REQ) != 0;
}

ssize_t splintd_backend_read_wait(splintd_ocb_t *ocb, int rcvid, void *buf, size_t n,
                                  off_t *off_inout)
{
    if (ocb->backend_fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (!ocb->wait_mode || ocb->no_poll)
        return splintd_backend_read(ocb, buf, n, off_inout);

    struct pollfd p = { .fd = ocb->backend_fd, .events = POLLIN | POLLRDNORM };
    int pr = poll(&p, 1, 0);
    if (pr < 0 || (pr > 0 && (p.revents & POLLNVAL))) {
        ocb->no_poll = 1;                      /* driver has no notify support */
        return splintd_backend_read(ocb, buf, n, off_inout);
    }
    if (pr > 0)                                /* data (or EOF/error) is there now */
        return splintd_backend_read(ocb, buf, n, off_inout);

    /* Nothing ready. A non-blocking backend fd answers EAGAIN by itself. */
    int fl = fcntl(ocb->backend_fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK))
        return splintd_backend_read(ocb, buf, n, off_inout);

    for (;;) {
        pr = poll(&p, 1, SPLINTD_WAIT_SLICE_MS);
        if (pr > 0)
            return splintd_backend_read(ocb, buf, n, off_inout);
        if (pr < 0 && errno != EINTR)
            return splintd_backend_read(ocb, buf, n, off_inout);
        if (splintd_inflight_kicked() || client_wants_out(rcvid)) {
            errno = EINTR;
            return -1;
        }
    }
}

ssize_t splintd_backend_write(splintd_ocb_t *ocb, const void *buf, size_t n)
{
    if (ocb->backend_fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (ocb->hdr.offset > 0)
        (void)lseek(ocb->backend_fd, (off_t)ocb->hdr.offset, SEEK_SET);

    const uint8_t *p = buf;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(ocb->backend_fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR && !splintd_inflight_kicked())
                continue;
            if (errno == EINTR)                /* the client gave up */
                return done > 0 ? (ssize_t)done : -1;
            count_forward_error();
            return done > 0 ? (ssize_t)done : -1;
        }
        if (w == 0)
            break;
        done += (size_t)w;
    }
    return (ssize_t)done;
}

off_t splintd_backend_lseek(splintd_ocb_t *ocb, off_t off, int whence)
{
    if (ocb->backend_fd < 0) {
        errno = EBADF;
        return (off_t)-1;
    }
    off_t r = lseek(ocb->backend_fd, off, whence);
    if (r == (off_t)-1)
        count_forward_error();
    return r;
}

/*
 * Forward a devctl to the backend. The driver must receive exactly what the
 * engine inspected: the client's in_len bytes, no more. devctl() uses one size
 * for the data it sends and the space it receives into, so an earlier version
 * sized the transfer at max(in_len, reply space, the size field in the
 * command) and padded with zeros. That kept old bytes out, but a client could
 * still send 16 bytes under a command whose size field said 2048, pass a rule
 * on `len`, and have the driver receive 2048. devctlv() sends and receives
 * through separate vectors, so the driver now gets in_len bytes and may answer
 * up to out_cap. The reply area is zeroed first, so whatever the driver does
 * not write is not left over from a previous request.
 * devctlv() returns EOK or an errno (not -1/errno), EINTR included.
 * https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctlv.html
 */
int splintd_backend_devctl(splintd_ocb_t *ocb, int dcmd, void *buf,
                           size_t in_len, size_t out_cap, int *ret_val)
{
    if (ocb->backend_fd < 0)
        return EBADF;

    /* Send exactly the in_len bytes the engine inspected, and give the driver
     * out_cap bytes to answer into. devctl() cannot separate the two: it sends
     * and receives one size, so a command whose size field or reply space was
     * larger than the client's payload used to reach the driver with more
     * bytes (zeros) than the rules saw. devctlv() takes them apart. */
    if (out_cap > in_len)
        memset((unsigned char *)buf + in_len, 0, out_cap - in_len);
    iov_t sv, rv;
    SETIOV(&sv, buf, in_len);
    SETIOV(&rv, buf, out_cap);

    int info = 0;
    int r;
    do {
        r = devctlv(ocb->backend_fd, dcmd, 1, 1, &sv, &rv, &info);
    } while (r == EINTR && !splintd_inflight_kicked());

    if (ret_val != NULL)
        *ret_val = info;
    if (r != EOK)
        count_forward_error();
    return r;
}
