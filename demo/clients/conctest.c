/* SPDX-License-Identifier: Apache-2.0 */
/*
 * conctest - concurrency checks for splintd on the QNX target.
 *
 *   conctest same <path> [iterations]
 *       One open() of <path> (the vendor CAN driver through splintd), shared by
 *       four threads that hammer it at the same time: two send SEND_FRAME, one
 *       reads loopback frames, one polls GET_STATUS and seeks. splintd keeps
 *       the backend fd and the file offset in the per-open OCB, so this is the
 *       case where two of its threads could touch one OCB at once. Every call
 *       must succeed, and the driver's tx counter must grow by exactly the
 *       number of frames sent.
 *
 *   conctest hol <path>
 *       Head-of-line check on a serial path (/dev/ser2 through splintd). One
 *       child opens the path and blocks in read() with no data arriving. While
 *       it waits, a second, independent open() of the same path must still get
 *       tcgetattr() and write() answered. Then the blocked child is killed and
 *       the path must keep working (a stuck worker would show up here).
 *
 *   conctest unblock <path>
 *       Needs vendor_can -H. A child sends TEST_HOLD, which the driver answers
 *       only when the caller gives up, and gets SIGALRM one second later: the
 *       devctl must come back with EINTR soon after, which means the unblock
 *       went through splintd to the driver. Then a child holding the request
 *       is killed outright, and a new hold must not get EBUSY, which means the
 *       driver let go of the first one and splintd's worker is free again.
 *
 * Exit 0 on PASS, 1 on FAIL. Every step prints what it saw.
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>

#include "vendor_can_api.h"

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

/* ------------------------------------------------------------------ same */
static int g_fd;
static unsigned g_iter;
static unsigned g_err[4];
static unsigned g_sent[2];

static void *t_send(void *arg)
{
    int k = (int)(intptr_t)arg;
    vcan_frame_t f;
    memset(&f, 0, sizeof f);
    f.id = 0x100u + (unsigned)k;
    f.dlc = 8;
    for (unsigned i = 0; i < g_iter; i++) {
        f.data[0] = (uint8_t)i;
        int r = devctl(g_fd, VCAN_DCMD_SEND_FRAME, &f, sizeof f, NULL);
        if (r != EOK) g_err[k]++; else g_sent[k]++;
    }
    return NULL;
}

static void *t_read(void *arg)
{
    (void)arg;
    uint8_t buf[256];
    for (unsigned i = 0; i < g_iter; i++)
        if (read(g_fd, buf, sizeof buf) < 0) g_err[2]++;
    return NULL;
}

static void *t_status(void *arg)
{
    (void)arg;
    vcan_status_t st;
    for (unsigned i = 0; i < g_iter; i++) {
        if (devctl(g_fd, VCAN_DCMD_GET_STATUS, &st, sizeof st, NULL) != EOK) g_err[3]++;
        if (lseek(g_fd, 0, SEEK_SET) < 0) g_err[3]++;
    }
    return NULL;
}

static int same(const char *path, unsigned iter)
{
    vcan_status_t before, after;
    g_iter = iter;
    g_fd = open(path, O_RDWR);
    if (g_fd < 0) { printf("conctest: open %s: %s\n", path, strerror(errno)); return 1; }
    if (devctl(g_fd, VCAN_DCMD_GET_STATUS, &before, sizeof before, NULL) != EOK) {
        printf("conctest: GET_STATUS failed\n"); return 1;
    }
    printf("conctest same: 4 threads, one open of %s, %u iterations each\n", path, iter);
    pthread_t th[4];
    double t0 = now_ms();
    pthread_create(&th[0], NULL, t_send, (void *)(intptr_t)0);
    pthread_create(&th[1], NULL, t_send, (void *)(intptr_t)1);
    pthread_create(&th[2], NULL, t_read, NULL);
    pthread_create(&th[3], NULL, t_status, NULL);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    double dt = now_ms() - t0;
    if (devctl(g_fd, VCAN_DCMD_GET_STATUS, &after, sizeof after, NULL) != EOK) {
        printf("conctest: GET_STATUS after failed\n"); return 1;
    }
    close(g_fd);
    unsigned sent = g_sent[0] + g_sent[1];
    unsigned grew = after.frames_tx - before.frames_tx;
    unsigned errs = g_err[0] + g_err[1] + g_err[2] + g_err[3];
    printf("  %u calls in %.0f ms; errors send=%u/%u read=%u status+seek=%u\n",
           iter * 5, dt, g_err[0], g_err[1], g_err[2], g_err[3]);
    printf("  frames sent %u, driver tx counter grew by %u\n", sent, grew);
    int ok = errs == 0 && sent == 2 * iter && grew == sent;
    printf("conctest same: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

/* ------------------------------------------------------------------- hol */
static void on_alarm(int sig) { (void)sig; }

static int hol(const char *path)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;          /* no SA_RESTART: a stuck call returns EINTR */
    sigaction(SIGALRM, &sa, NULL);

    pid_t child = fork();
    if (child == 0) {
        int fd = open(path, O_RDWR | O_NOCTTY);
        if (fd < 0) _exit(2);
        char c;
        printf("  child %d: blocking in read() on %s\n", (int)getpid(), path);
        fflush(stdout);
        (void)read(fd, &c, 1);         /* nothing arrives on this line */
        _exit(0);
    }
    usleep(500 * 1000);

    int fd2 = open(path, O_RDWR | O_NOCTTY);
    if (fd2 < 0) { printf("conctest hol: second open: %s\n", strerror(errno)); kill(child, SIGKILL); return 1; }
    struct termios t;
    alarm(3);
    double t0 = now_ms();
    int r1 = tcgetattr(fd2, &t);
    double d1 = now_ms() - t0;
    int e1 = errno;
    const char msg[] = "SPLINT_HOL_PROBE\r\n";
    t0 = now_ms();
    ssize_t r2 = write(fd2, msg, sizeof msg - 1);
    double d2 = now_ms() - t0;
    int e2 = errno;
    alarm(0);
    printf("  second open: tcgetattr %s in %.1f ms, write %s in %.1f ms\n",
           r1 == 0 ? "answered" : strerror(e1), d1,
           r2 == (ssize_t)(sizeof msg - 1) ? "answered" : strerror(e2), d2);
    int ok_concurrent = r1 == 0 && r2 == (ssize_t)(sizeof msg - 1) && d1 < 1000 && d2 < 1000;
    close(fd2);

    /* Kill the blocked reader; the path must keep answering afterwards. */
    kill(child, SIGKILL);
    alarm(5);
    int st = 0;
    pid_t w = waitpid(child, &st, 0);
    alarm(0);
    printf("  blocked child %s\n", w == child ? "reaped after SIGKILL" : "did NOT exit within 5 s");

    int ok_after = 0;
    int fd3 = open(path, O_RDWR | O_NOCTTY);
    if (fd3 >= 0) {
        alarm(3);
        t0 = now_ms();
        int r3 = tcgetattr(fd3, &t);
        alarm(0);
        printf("  after the kill: tcgetattr %s in %.1f ms\n", r3 == 0 ? "answered" : strerror(errno), now_ms() - t0);
        ok_after = r3 == 0 && w == child;
        close(fd3);
    }
    printf("conctest hol: %s (independent open %s, path after kill %s)\n",
           ok_concurrent && ok_after ? "PASS" : "FAIL",
           ok_concurrent ? "not blocked" : "BLOCKED", ok_after ? "ok" : "BROKEN");
    return ok_concurrent && ok_after ? 0 : 1;
}

/* --------------------------------------------------------------- unblock */
/* Child: hold, and return how the devctl ended. alarm_s 0 = wait to be killed. */
static void hold_child(const char *path, unsigned alarm_s)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;          /* no SA_RESTART */
    sigaction(SIGALRM, &sa, NULL);
    int fd = open(path, O_RDWR);
    if (fd < 0) { printf("  child: open %s: %s\n", path, strerror(errno)); _exit(3); }
    uint32_t v = 0;
    if (alarm_s) alarm(alarm_s);
    double t0 = now_ms();
    int r = devctl(fd, VCAN_DCMD_TEST_HOLD, &v, sizeof v, NULL);
    double dt = now_ms() - t0;
    printf("  child: TEST_HOLD returned %s after %.0f ms\n", r == EOK ? "EOK" : strerror(r), dt);
    if (r == EINTR && dt < 1600) _exit(0);
    _exit(r == EBUSY ? 4 : 1);
}

/* Wait for a child, giving up after limit_s seconds. */
static int reap(pid_t pid, unsigned limit_s, int *status)
{
    for (unsigned i = 0; i < limit_s * 10; i++) {
        pid_t w = waitpid(pid, status, WNOHANG);
        if (w == pid) return 0;
        usleep(100 * 1000);
    }
    return -1;
}

static int unblock(const char *path)
{
    int st = 0, ok1 = 0, ok2 = 0;
    printf("conctest unblock: %s\n", path);

    printf("  1. a held request, the caller interrupted by SIGALRM after 1 s\n");
    pid_t c = fork();
    if (c == 0) hold_child(path, 1);
    if (reap(c, 5, &st) != 0) { printf("  child still blocked after 5 s\n"); kill(c, SIGKILL); reap(c, 2, &st); }
    else ok1 = WIFEXITED(st) && WEXITSTATUS(st) == 0;

    printf("  2. a held request whose caller is killed\n");
    c = fork();
    if (c == 0) hold_child(path, 0);
    usleep(500 * 1000);
    kill(c, SIGKILL);
    int gone = reap(c, 5, &st) == 0;
    printf("  killed child %s\n", gone ? "reaped" : "did NOT exit within 5 s");
    usleep(600 * 1000);
    printf("  3. the next hold is accepted (not EBUSY) and interrupted again\n");
    c = fork();
    if (c == 0) hold_child(path, 1);
    if (reap(c, 5, &st) != 0) { printf("  child still blocked after 5 s\n"); kill(c, SIGKILL); reap(c, 2, &st); }
    else ok2 = gone && WIFEXITED(st) && WEXITSTATUS(st) == 0;

    int ok = ok1 && ok2;
    printf("conctest unblock: %s (signal %s, kill %s)\n", ok ? "PASS" : "FAIL",
           ok1 ? "passed through" : "LOST", ok2 ? "released the driver" : "LEFT IT HELD");
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 3 && strcmp(argv[1], "same") == 0)
        return same(argv[2], argc > 3 ? (unsigned)atoi(argv[3]) : 2000u);
    if (argc >= 3 && strcmp(argv[1], "hol") == 0)
        return hol(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "unblock") == 0)
        return unblock(argv[2]);
    fprintf(stderr, "usage: conctest same <path> [iterations] | hol <path> | unblock <path>\n");
    return 2;
}
