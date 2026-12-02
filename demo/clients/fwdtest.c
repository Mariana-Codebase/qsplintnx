/* SPDX-License-Identifier: Apache-2.0 */
/*
 * fwdtest - on-target check that the driver receives exactly the bytes splintd
 * inspected. Run it THROUGH splintd on the public path.
 *
 * vendor_can copies a SET_FILTER payload into its 64-byte table and records how
 * many 8-byte filters it received (GET_STATUS.filters = bytes received / 8), so
 * the driver itself reports the length that reached it.
 *
 *   1. SET_FILTER with  8 bytes of 0xBB -> the driver must report 1 filter.
 *      SET_FILTER is declared with a 64-byte type, so its command carries a
 *      size field of 64; a splintd that sized the forward by that field sent
 *      64 bytes (8 filters) although only 8 were inspected.
 *   2. SET_FILTER with 40 bytes of 0xAA -> 5 filters.
 *   3. The size-field trick: the same command code with a size field of 2048
 *      and a 16-byte payload of 0xCC. Rules see len=16, so a patch that blocks
 *      len > 64 lets it through; the driver must also get 16 bytes (2 filters).
 *      If it got 2048 it would copy them into its 64-byte table and crash,
 *      which is CVE-DEMO-0042 reached around its own patch.
 *   4. The driver is still alive and its table starts with the 16 bytes of 0xCC.
 *
 * Exit 0 on pass, 1 on fail, 2 on setup errors.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <devctl.h>

#include "vendor_can_api.h"

/* SET_FILTER's code with a size field of 2048 instead of 64. */
#define BIG_SIZE_SET_FILTER ((int)(DEVDIR_TO | (2048u << 16) | VCAN_SHORT_SET_FILTER))

static int filters(int fd, uint32_t *out)
{
    vcan_status_t st;
    int r = devctl(fd, VCAN_DCMD_GET_STATUS, &st, sizeof st, NULL);
    if (r == EOK) *out = st.filters;
    return r;
}

int main(int argc, char **argv)
{
    const char *path = VCAN_PUBLIC_PATH;
    int c, fails = 0;
    while ((c = getopt(argc, argv, "p:")) != -1) {
        if (c == 'p') path = optarg;
        else { fprintf(stderr, "usage: %s [-p path]\n", argv[0]); return 2; }
    }
    int fd = open(path, O_RDWR);
    if (fd < 0) { fprintf(stderr, "fwdtest: open %s: %s\n", path, strerror(errno)); return 2; }

    uint8_t buf[2048];
    uint32_t n = 0;
    struct { const char *what; int dcmd; size_t len; uint8_t fill; uint32_t expect; } step[] = {
        { "SET_FILTER,  8 bytes          ", VCAN_DCMD_SET_FILTER,  8, 0xBB, 1 },
        { "SET_FILTER, 40 bytes          ", VCAN_DCMD_SET_FILTER, 40, 0xAA, 5 },
        { "size field 2048, 16 bytes sent", BIG_SIZE_SET_FILTER,  16, 0xCC, 2 },
    };
    for (unsigned i = 0; i < sizeof step / sizeof step[0]; i++) {
        memset(buf, step[i].fill, sizeof buf);
        int r = devctl(fd, step[i].dcmd, buf, step[i].len, NULL);
        int s = filters(fd, &n);
        if (r != EOK || s != EOK) {
            printf("fwdtest: %s -> %s; driver status %s\n", step[i].what,
                   r == EOK ? "EOK" : strerror(r), s == EOK ? "ok" : strerror(s));
            printf("RESULT: FAIL (the driver did not survive the request)\n");
            return 1;
        }
        int ok = n == step[i].expect;
        printf("fwdtest: %s -> driver received %u bytes (expected %u)  %s\n", step[i].what,
               n * 8, step[i].expect * 8, ok ? "ok" : "WRONG");
        fails += !ok;
    }

    memset(buf, 0x11, VCAN_FILTER_TABLE_BYTES);
    if (devctl(fd, VCAN_DCMD_GET_FILTER, buf, VCAN_FILTER_TABLE_BYTES, NULL) != EOK) {
        printf("RESULT: FAIL (GET_FILTER failed)\n"); return 1;
    }
    close(fd);
    int head_ok = 1;
    for (int i = 0; i < 16; i++) head_ok &= buf[i] == 0xCC;
    printf("fwdtest: table[0..16) %s, driver alive\n", head_ok ? "= 0xCC" : "WRONG");
    fails += !head_ok;

    if (fails) {
        printf("RESULT: FAIL (the driver did not receive exactly the inspected bytes)\n");
        return 1;
    }
    printf("RESULT: PASS (forwarded message matches the inspected input)\n");
    return 0;
}
