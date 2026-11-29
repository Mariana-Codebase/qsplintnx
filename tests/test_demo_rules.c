/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Tests over the rulesets shipped in demo/rules/. Run from the repo root
 * (make test does). Two things are checked:
 *
 *   1. every demo ruleset parses, so a stale demo file fails the build
 *      instead of failing on the target;
 *   2. stock-ser2.rules, the ruleset used in front of the stock QNX serial
 *      driver, decides exactly as intended: line-setting and modem-control
 *      devctls on /dev/ser2 are blocked, the data path and tcgetattr are not,
 *      and nothing on /dev/ser1 (the console) is touched.
 *
 * dcmd values are built the way <devctl.h> builds them in SDP 8.0:
 *   (size << 16) + (class << 8) + cmd + direction. The engine matches on the
 * full value or on dcmd & 0xFFFF, so the struct size used here does not
 * matter; 44 is an arbitrary plausible termios size.
 */
#include "splint/engine.h"
#include "splint/rules.h"
#include "test_util.h"

#include <dirent.h>
#include <errno.h>
#include <stdint.h>

#define DIR_TO    0x80000000u
#define DIR_FROM  0x40000000u
#define DIOT(cls, cmd, sz) ((uint32_t)((sz) << 16) + ((cls) << 8) + (cmd) + DIR_TO)
#define DIOF(cls, cmd, sz) ((uint32_t)((sz) << 16) + ((cls) << 8) + (cmd) + DIR_FROM)

#define TTY  0x74u   /* _CMD_IOCTL_TTY 't' */
#define CHR  0x03u   /* _DCMD_CHR          */
#define TERMIOS_SZ 44u

static char *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    char *buf = malloc(SPLINT_RULES_FILE_MAX + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    *len = fread(buf, 1, SPLINT_RULES_FILE_MAX + 1, f);
    fclose(f);
    return buf;
}

static splint_ruleset_t *load(const char *path)
{
    size_t len = 0;
    char *text = slurp(path, &len);
    if (!text) {
        fprintf(stderr, "cannot read %s: %s\n", path, strerror(errno));
        return NULL;
    }
    splint_ruleset_t *rs = NULL;
    splint_parse_error_t err;
    memset(&err, 0, sizeof err);
    if (splint_rules_parse(text, len, &rs, &err) != 0)
        fprintf(stderr, "%s: %s\n", path, err.msg);
    free(text);
    return rs;
}

static void test_all_demo_rules_parse(void)
{
    DIR *d = opendir("demo/rules");
    CHECK(d != NULL);
    if (!d)
        return;
    struct dirent *de;
    int seen = 0;
    while ((de = readdir(d)) != NULL) {
        size_t n = strlen(de->d_name);
        if (n < 7 || strcmp(de->d_name + n - 6, ".rules") != 0)
            continue;
        char path[512];
        snprintf(path, sizeof path, "demo/rules/%s", de->d_name);
        splint_ruleset_t *rs = load(path);
        CHECK(rs != NULL);
        splint_rules_free(rs);
        seen++;
    }
    closedir(d);
    CHECK(seen >= 1);
}

static splint_verdict_t decide(splint_engine_t *e, const char *path,
                               splint_op_t op, uint32_t dcmd)
{
    static const splint_client_t cli = { .pid = 4242, .uid = 0, .gid = 0,
                                         .name = "sertest" };
    static const uint8_t payload[TERMIOS_SZ];
    splint_msg_t m;
    memset(&m, 0, sizeof m);
    m.op = op;
    m.dcmd = dcmd;
    m.path = path;
    m.client = &cli;
    m.len = (op == SPLINT_OP_DEVCTL || op == SPLINT_OP_WRITE) ? TERMIOS_SZ : 0;
    m.declared = m.len;
    m.data = payload;
    m.data_len = m.len;
    m.now_ns = 1;
    splint_verdict_t v;
    splint_engine_decide(e, &m, &v);
    return v;
}

static void test_stock_ser2(void)
{
    splint_ruleset_t *rs = load("demo/rules/stock-ser2.rules");
    CHECK(rs != NULL);
    if (!rs)
        return;
    CHECK_EQ_U(rs->npatch, 4);

    splint_engine_t *e = splint_engine_new();
    CHECK(e != NULL);
    CHECK(splint_engine_set_rules(e, rs) == 0);

    const uint32_t blocked[] = {
        DIOT(TTY, 20, TERMIOS_SZ),   /* TCSETATTR  (TCSANOW)   */
        DIOT(TTY, 21, TERMIOS_SZ),   /* TCSETATTRD (TCSADRAIN) */
        DIOT(TTY, 22, TERMIOS_SZ),   /* TCSETATTRF (TCSAFLUSH) */
        DIOT(CHR, 20, 4u),           /* SERCTL                 */
    };
    for (size_t i = 0; i < sizeof blocked / sizeof blocked[0]; i++) {
        splint_verdict_t v = decide(e, "/dev/ser2", SPLINT_OP_DEVCTL, blocked[i]);
        CHECK(v.action == SPLINT_BLOCK);
        CHECK(v.reason == SPLINT_R_PATCH);
        CHECK(v.err == EPERM);
        CHECK(v.log);
        /* the console port is outside the patch's path: untouched */
        v = decide(e, "/dev/ser1", SPLINT_OP_DEVCTL, blocked[i]);
        CHECK(v.action == SPLINT_ALLOW);
    }

    /* data path and read-only queries stay open on /dev/ser2 */
    splint_verdict_t v;
    v = decide(e, "/dev/ser2", SPLINT_OP_DEVCTL, DIOF(TTY, 19, TERMIOS_SZ)); /* TCGETATTR */
    CHECK(v.action == SPLINT_ALLOW);
    v = decide(e, "/dev/ser2", SPLINT_OP_OPEN, 0);
    CHECK(v.action == SPLINT_ALLOW);
    v = decide(e, "/dev/ser2", SPLINT_OP_WRITE, 0);
    CHECK(v.action == SPLINT_ALLOW);
    v = decide(e, "/dev/ser2", SPLINT_OP_READ, 0);
    CHECK(v.action == SPLINT_ALLOW);

    splint_engine_free(e);
}

int main(void)
{
    test_all_demo_rules_parse();
    test_stock_ser2();
    TEST_MAIN_END();
}
