/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sertest - exercise a STOCK QNX serial driver (devc-ser8250) through its
 * public path, with or without splintd shadowing it.
 *
 * The point is to show QSplintNX working against a resource manager we did
 * not write: the driver is the one shipped in the QNX 8.0 boot image, started
 * by the image's own startup script, never modified and never restarted.
 *
 * Steps, all on the same fd:
 *   1. tcgetattr()                    -> must succeed (driver answers)
 *   2. write() a marker line          -> must succeed (data path untouched)
 *   3. tcsetattr(TCSANOW, new speed)  -> allowed baseline / blocked when patched
 *   4. tcgetattr() again              -> speed changed only if step 3 passed
 *   5. devctl(DCMD_CHR_SERCTL, DTR)   -> allowed baseline / blocked when patched
 *
 *   -e   expect the line-setting and modem-control calls to be BLOCKED (EPERM)
 *   -a   expect them to be ALLOWED (no splintd, or no patch loaded)
 *
 * In -a mode the original termios is restored before exit so runs are
 * repeatable. Exit 0 when every step matched the expectation, 1 otherwise.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/dcmd_chr.h>

static int fails;

static void check(int ok, const char *what)
{
    printf("  [%s] %s\n", ok ? "ok" : "FAIL", what);
    if (!ok) fails++;
}

static const char *speed_name(speed_t s)
{
    switch (s) {
    case B9600:   return "9600";
    case B19200:  return "19200";
    case B38400:  return "38400";
    case B57600:  return "57600";
    case B115200: return "115200";
    default:      return "other";
    }
}

int main(int argc, char **argv)
{
    const char *path = "/dev/ser2";
    int expect_block = -1;
    int c;
    while ((c = getopt(argc, argv, "p:ea")) != -1) {
        switch (c) {
        case 'p': path = optarg; break;
        case 'e': expect_block = 1; break;
        case 'a': expect_block = 0; break;
        default:  expect_block = -1; break;
        }
    }
    if (expect_block < 0) {
        fprintf(stderr, "usage: %s (-e | -a) [-p path]\n", argv[0]);
        return 2;
    }

    printf("sertest: %s, expecting line changes %s\n", path,
           expect_block ? "BLOCKED" : "ALLOWED");
    printf("  dcmd TCGETATTR=0x%08x TCSETATTR=0x%08x SERCTL=0x%08x\n",
           (unsigned)DCMD_CHR_TCGETATTR, (unsigned)DCMD_CHR_TCSETATTR,
           (unsigned)DCMD_CHR_SERCTL);

    int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        printf("  [FAIL] open %s: %s\n", path, strerror(errno));
        return 1;
    }

    /* 1. read the current line settings */
    struct termios orig;
    int rc = tcgetattr(fd, &orig);
    check(rc == 0, "tcgetattr reaches the driver");
    if (rc != 0) {
        printf("        errno=%d (%s)\n", errno, strerror(errno));
        close(fd);
        return 1;
    }
    speed_t before = cfgetospeed(&orig);
    printf("        line speed before: %s\n", speed_name(before));

    /* 2. data path: one marker line, visible on the host side of the UART */
    char line[96];
    int n = snprintf(line, sizeof line, "SPLINT_SER2_DATA %s pid=%d\r\n",
                     expect_block ? "patched" : "baseline", (int)getpid());
    ssize_t w = write(fd, line, (size_t)n);
    check(w == n, "write passes through to the UART");
    tcdrain(fd);

    /* 3. try to change the line speed */
    struct termios want = orig;
    speed_t target = (before == B9600) ? B19200 : B9600;
    cfsetispeed(&want, target);
    cfsetospeed(&want, target);
    errno = 0;
    rc = tcsetattr(fd, TCSANOW, &want);
    int set_errno = errno;
    if (expect_block)
        check(rc == -1 && set_errno == EPERM, "tcsetattr refused with EPERM");
    else
        check(rc == 0, "tcsetattr accepted by the driver");
    printf("        tcsetattr rc=%d errno=%d (%s)\n", rc, set_errno,
           set_errno ? strerror(set_errno) : "none");

    /* 4. what does the driver report now? */
    struct termios now;
    rc = tcgetattr(fd, &now);
    speed_t after = (rc == 0) ? cfgetospeed(&now) : (speed_t)-1;
    printf("        line speed after:  %s\n", speed_name(after));
    if (expect_block)
        check(rc == 0 && after == before, "driver state unchanged");
    else
        check(rc == 0 && after == target, "driver applied the new speed");

    /* 5. modem control: raise DTR */
    int ctl = _SERCTL_DTR | _SERCTL_DTR_CHG;
    int err = devctl(fd, DCMD_CHR_SERCTL, &ctl, sizeof ctl, NULL);
    if (expect_block)
        check(err == EPERM, "SERCTL (DTR) refused with EPERM");
    else
        check(err == EOK, "SERCTL (DTR) accepted by the driver");
    printf("        devctl SERCTL -> %d (%s)\n", err, err ? strerror(err) : "EOK");

    /* restore the original settings when they were allowed to change */
    if (!expect_block)
        (void)tcsetattr(fd, TCSANOW, &orig);

    close(fd);
    printf("sertest: %s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
