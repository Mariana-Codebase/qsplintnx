/*
 * QSplintNX playground: the portable core (rule parser, decision engine,
 * Ed25519 ruleset verification) exported to JavaScript. The same sources
 * are compiled into splintd on QNX; this file only adapts the API to flat
 * arguments a browser can pass. Built by wasm/build.sh, and natively by
 * wasm/check.sh to compare decisions against the WebAssembly build.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "splint/engine.h"
#include "splint/msg.h"
#include "splint/rules.h"
#include "splint/keyring.h"
#include "splint/splint_pubkey.h"
#include "splint/splint_sig.h"

#ifdef __wasm__
#define EXPORT(name) __attribute__((export_name(#name)))
#else
#define EXPORT(name)
#endif

static splint_engine_t     *g_engine;
static splint_ruleset_t    *g_info;      /* copy of the facts we report about the active ruleset */
static splint_parse_error_t g_err;
static splint_verdict_t     g_v;
static char                 g_rule_id[SPLINT_ID_MAX];
static splint_client_t      g_client;

EXPORT(pg_alloc) void *pg_alloc(uint32_t n) { return malloc(n ? n : 1); }
EXPORT(pg_free)  void  pg_free(void *p)     { free(p); }

/* Parse rule text and make it the active ruleset. 0 on success, -1 on a
 * parse error (see pg_err_*); the previous ruleset stays active on error. */
EXPORT(pg_load) int pg_load(const char *text, uint32_t len)
{
    splint_ruleset_t *rs = NULL;
    memset(&g_err, 0, sizeof g_err);
    if (!g_engine && !(g_engine = splint_engine_new())) return -2;
    if (splint_rules_parse(text, len, &rs, &g_err) != 0) return -1;
    if (!g_info && !(g_info = malloc(sizeof *g_info))) { splint_rules_free(rs); return -2; }
    g_info->mode = rs->mode; g_info->version = rs->version;
    g_info->npatch = rs->npatch; g_info->nprofile = rs->nprofile;
    if (splint_engine_set_rules(g_engine, rs) != 0) return -2;
    return 0;
}

/* Parse rule text without activating it (syntax check while editing).
 * 0 on success with pg_chk_* filled, -1 on a parse error (see pg_err_*). */
static uint64_t g_chk_version;
static uint32_t g_chk_npatch, g_chk_nprofile;
EXPORT(pg_check) int pg_check(const char *text, uint32_t len)
{
    splint_ruleset_t *rs = NULL;
    memset(&g_err, 0, sizeof g_err);
    if (splint_rules_parse(text, len, &rs, &g_err) != 0) return -1;
    g_chk_version = rs->version; g_chk_npatch = rs->npatch; g_chk_nprofile = rs->nprofile;
    splint_rules_free(rs);
    return 0;
}
EXPORT(pg_chk_version)  double   pg_chk_version(void)  { return (double)g_chk_version; }
EXPORT(pg_chk_npatch)   uint32_t pg_chk_npatch(void)   { return g_chk_npatch; }
EXPORT(pg_chk_nprofile) uint32_t pg_chk_nprofile(void) { return g_chk_nprofile; }

EXPORT(pg_err_line)   uint32_t    pg_err_line(void)   { return g_err.line; }
EXPORT(pg_err_col)    uint32_t    pg_err_col(void)    { return g_err.col; }
EXPORT(pg_err_msg)    const char *pg_err_msg(void)    { return g_err.msg; }
EXPORT(pg_version)    double      pg_version(void)    { return g_info ? (double)g_info->version : 0; }
EXPORT(pg_npatch)     uint32_t    pg_npatch(void)     { return g_info ? g_info->npatch : 0; }
EXPORT(pg_nprofile)   uint32_t    pg_nprofile(void)   { return g_info ? g_info->nprofile : 0; }
EXPORT(pg_learn)      int         pg_learn(void)      { return g_info && g_info->mode == SPLINT_MODE_LEARN; }

/* Check a .sig file's bytes (one or more 64-byte signatures) over the exact
 * rule bytes against the keyring compiled into splintd, as splintd does.
 * 0 = enough trusted signers, -1 = refused. */
EXPORT(pg_verify) int pg_verify(const unsigned char *text, uint32_t len,
                                const unsigned char *sig, uint32_t siglen)
{
    int n = splint_keyring_count(text, len, sig, siglen, SPLINT_TRUSTED_KEYS,
                                 SPLINT_TRUSTED_NKEYS, NULL);
    return n >= (int)SPLINT_MIN_SIGNERS ? 0 : -1;
}

static void build(splint_msg_t *m, uint32_t op, uint32_t dcmd, uint32_t declared, uint32_t len,
                  const uint8_t *data, uint32_t data_len, const char *path,
                  const char *client, uint32_t uid, uint32_t gid, double now_ms)
{
    memset(m, 0, sizeof *m);
    memset(&g_client, 0, sizeof g_client);
    g_client.pid = 4242; g_client.uid = uid; g_client.gid = gid;
    size_t cl = strlen(client);
    if (cl >= SPLINT_NAME_MAX) cl = SPLINT_NAME_MAX - 1;
    memcpy(g_client.name, client, cl);
    m->op = op < SPLINT_OP_COUNT_ ? (splint_op_t)op : SPLINT_OP_OTHER;
    m->dcmd = dcmd;
    m->declared = declared;
    m->len = len;
    m->data = data;
    m->data_len = data_len < SPLINT_INSPECT_MAX ? data_len : SPLINT_INSPECT_MAX;
    m->path = path;
    m->client = &g_client;
    m->now_ns = (uint64_t)(now_ms * 1e6);
}

/* Decide one message. Returns 1 for block, 0 for allow; details via pg_v_*. */
EXPORT(pg_decide) int pg_decide(uint32_t op, uint32_t dcmd, uint32_t declared, uint32_t len,
                                const uint8_t *data, uint32_t data_len, const char *path,
                                const char *client, uint32_t uid, uint32_t gid, double now_ms)
{
    splint_msg_t m;
    if (!g_engine && !(g_engine = splint_engine_new())) return -1;
    build(&m, op, dcmd, declared, len, data, data_len, path, client, uid, gid, now_ms);
    splint_engine_decide(g_engine, &m, &g_v);
    memset(g_rule_id, 0, sizeof g_rule_id);
    if (g_v.rule_id) {
        size_t n = strlen(g_v.rule_id);
        memcpy(g_rule_id, g_v.rule_id, n < sizeof g_rule_id - 1 ? n : sizeof g_rule_id - 1);
    }
    return g_v.action == SPLINT_BLOCK;
}

/* Decide the same message n times; the caller times it. Rate-limit state
 * would skew a benchmark, so the clock stays fixed across iterations. */
EXPORT(pg_bench) int pg_bench(uint32_t n, uint32_t op, uint32_t dcmd, uint32_t declared, uint32_t len,
                              const uint8_t *data, uint32_t data_len, const char *path,
                              const char *client, uint32_t uid, uint32_t gid, double now_ms)
{
    splint_msg_t m;
    splint_verdict_t v;
    int blocked = 0;
    if (!g_engine && !(g_engine = splint_engine_new())) return -1;
    build(&m, op, dcmd, declared, len, data, data_len, path, client, uid, gid, now_ms);
    for (uint32_t i = 0; i < n; i++) {
        splint_engine_decide(g_engine, &m, &v);
        blocked += v.action == SPLINT_BLOCK;
    }
    return blocked;
}

static const char *errno_name(int e)
{
    switch (e) {
    case 0: return "";
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case EINVAL: return "EINVAL";
    case ENOTSUP: return "ENOTSUP";
    case EIO: return "EIO";
    default: return "E?";
    }
}

EXPORT(pg_v_reason)      const char *pg_v_reason(void)      { return splint_reason_name(g_v.reason); }
EXPORT(pg_v_err)         const char *pg_v_err(void)         { return errno_name(g_v.action == SPLINT_BLOCK ? g_v.err : 0); }
EXPORT(pg_v_rule)        const char *pg_v_rule(void)        { return g_rule_id; }
EXPORT(pg_v_line)        uint32_t    pg_v_line(void)        { return g_v.rule_line; }
EXPORT(pg_v_log)         int         pg_v_log(void)         { return g_v.log; }
EXPORT(pg_v_would_block) int         pg_v_would_block(void) { return g_v.would_block; }

EXPORT(pg_stats) const uint32_t *pg_stats(void)
{
    static uint32_t s[6];
    splint_engine_stats_t st = { 0 };
    if (g_engine) splint_engine_stats(g_engine, &st);
    s[0] = (uint32_t)st.decided; s[1] = (uint32_t)st.allowed; s[2] = (uint32_t)st.blocked;
    s[3] = (uint32_t)st.logged; s[4] = (uint32_t)st.rate_limited; s[5] = (uint32_t)st.would_block;
    return s;
}
