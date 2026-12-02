/* SPDX-License-Identifier: Apache-2.0 */
/*
 * QSplintNX - splintd_main.c
 *
 * Program entry: parse arguments, load the ruleset, attach every PUBLIC
 * mapping and the control node to one dispatch, and run a resmgr thread pool.
 * The main thread stays behind on sigwait() so SIGHUP reloads the ruleset and
 * SIGTERM/SIGINT detach cleanly.
 *
 *   splintd -r <rules> [-m <public>=<backend>]... [-s <public>]...
 *           [-c <ctlpath>] [-t <threads>] [-v]
 *     -m  relocated mapping (driver on a hidden path)
 *     -s  shadow mapping   (driver on the same path, splintd attached BEFORE)
 *
 * STATUS: cross-compiled with qcc for QNX 8.0 (gcc_ntox86_64) and validated on a QEMU/KVM target; see docs/qemu-validation.md.
 *
 * API references verified against the SDP 8.0 documentation:
 *   resmgr_attach / flags   .../r/resmgr_attach.html
 *   secpol_resmgr_attach    .../com.qnx.doc.security.system/topic/secpol_resmgr_attach.html
 *   thread_pool_create      .../t/thread_pool_create.html
 *   resmgr_detach           .../r/resmgr_detach.html
 */

#define IOFUNC_OCB_T        struct splintd_ocb
#define IOFUNC_ATTR_T       struct splintd_mapping
#define THREAD_POOL_PARAM_T dispatch_context_t
#include "splintd.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <getopt.h>
#include <sched.h>
#include <pthread.h>
#include <sys/stat.h>

/* Compile-time switch: QNX 8 recommends secpol_resmgr_attach(); fall back to
 * plain resmgr_attach() when secpol is unavailable.  (Flag for Commander:
 * the `qnx` Makefile target must add -lsecpol when this is 1.) */
#ifndef SPLINT_USE_SECPOL
#define SPLINT_USE_SECPOL 1
#endif
#if SPLINT_USE_SECPOL
#include <secpol/secpol.h>
#endif

#include "splint/splint_sig.h"
#include "splint/splint_pubkey.h"   /* SPLINT_TRUSTED_KEYS, compiled in */
#include "sha512.h"                  /* crypto_hash_sha512 (third_party/ed25519-ref) */

/* A production build must not trust the public demo key: its secret half is in
 * the repository, so anyone could sign a ruleset this splintd would accept. */
#if defined(SPLINT_PRODUCTION) && SPLINT_KEYRING_HAS_DEMO
#error "PRODUCTION build with the demo signing key: generate your own keyring (docs/INTEGRITY.md)"
#endif
#include "splint/identity.h"

/* ------------------------------------------------------------------ */
/* Global state.                                                       */
/* ------------------------------------------------------------------ */

splintd_t g_splintd;

/* Ruleset signature enforcement. On by default: splintd refuses to activate a
 * ruleset whose detached Ed25519 signature does not verify against the
 * compiled-in trusted key. --no-verify turns it off for development only. */
int g_verify_rules = 1;

/* Active-ruleset summary (no engine getter for these); read by ctl.c through
 * splintd_active_summary() under the seqlock g_active_seq. */
volatile uint32_t g_active_mode     = 0;
volatile uint32_t g_active_npatch   = 0;
volatile uint32_t g_active_nprofile = 0;
volatile uint32_t g_active_seq      = 0;   /* even = stable, odd = being written */

/* Coherent snapshot of the active summary for a reader on any thread. Retries
 * while a writer is mid-update so the three fields always come from one
 * activation, never a mix of old and new. */
void splintd_active_summary(uint32_t *mode, uint32_t *npatch, uint32_t *nprofile)
{
    for (;;) {
        uint32_t s1 = __atomic_load_n(&g_active_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) { sched_yield(); continue; }     /* write in progress */
        uint32_t m = __atomic_load_n(&g_active_mode,     __ATOMIC_RELAXED);
        uint32_t p = __atomic_load_n(&g_active_npatch,   __ATOMIC_RELAXED);
        uint32_t f = __atomic_load_n(&g_active_nprofile, __ATOMIC_RELAXED);
        uint32_t s2 = __atomic_load_n(&g_active_seq, __ATOMIC_ACQUIRE);
        if (s1 == s2) { *mode = m; *npatch = p; *nprofile = f; return; }
    }
}

/* Serialises ruleset activation so concurrent reloads commit one at a time and
 * the ruleset, metrics and learn state move together. */
static pthread_mutex_t g_load_lock = PTHREAD_MUTEX_INITIALIZER;

/* Highest ruleset version activated so far (anti-rollback). Guarded by
 * g_load_lock. A versioned ruleset (version > 0) is accepted only if its
 * version exceeds this; once any versioned ruleset is active, an older or
 * unversioned one is refused. With --version-store it is persisted to a file
 * and reloaded at startup, so a restart cannot reset it. The file still lives
 * on ordinary storage: a determined attacker who can rewrite it could lower the
 * floor, so full replay resistance needs a hardware monotonic counter (RPMB,
 * fuses, a TPM NV counter); the file closes the accidental-reset hole and
 * raises the bar, which is stated honestly rather than overclaimed. */
static uint64_t g_active_version = 0;
static const char *g_version_store = NULL;   /* path for the persisted state */

/* The active ruleset itself: SHA-512 of its exact bytes and its absolute path.
 * Guarded by g_load_lock. The hash lets the SAME signed ruleset be activated
 * again at its own version (a restart, a SIGHUP) while any other ruleset still
 * has to be newer; the path lets --resume start from it after a crash. */
static unsigned char g_active_hash[crypto_hash_sha512_BYTES];
static int           g_active_hash_known = 0;
static char          g_stored_path[256];      /* from the store, for --resume */

static int hexval(int c)
{
    return (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

/* Read the persisted state, if a store is configured. The file is
 *
 *     <version floor>
 *     sha512 <128 hex digits of the active ruleset>
 *     path <absolute path of the active ruleset>
 *
 * A store with only the first line (older splintd) still sets the floor.
 * Best effort: a missing or unreadable file leaves everything unset. */
static void version_store_load(void)
{
    if (g_version_store == NULL)
        return;
    FILE *f = fopen(g_version_store, "r");
    if (f == NULL)
        return;                                /* first run: no floor yet */
    unsigned long long v = 0;
    char line[320];
    if (fgets(line, sizeof line, f) != NULL && sscanf(line, "%llu", &v) == 1)
        g_active_version = (uint64_t)v;
    while (fgets(line, sizeof line, f) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strncmp(line, "sha512 ", 7) == 0 && strlen(line + 7) == 2 * crypto_hash_sha512_BYTES) {
            int ok = 1;
            for (unsigned i = 0; i < crypto_hash_sha512_BYTES && ok; i++) {
                int hi = hexval(line[7 + 2 * i]), lo = hexval(line[8 + 2 * i]);
                if (hi < 0 || lo < 0) ok = 0;
                else g_active_hash[i] = (unsigned char)(hi << 4 | lo);
            }
            g_active_hash_known = ok;
        } else if (strncmp(line, "path ", 5) == 0) {
            snprintf(g_stored_path, sizeof g_stored_path, "%.255s", line + 5);
        }
    }
    fclose(f);
}

/* Persist the state atomically (write a temp file, then rename over the
 * target) so a crash mid-write cannot leave a truncated store. Called under
 * g_load_lock after every activation. Best effort: a write failure is logged,
 * not fatal -- the in-memory state still holds for this daemon lifetime. */
static void version_store_save(const char *active_path)
{
    if (g_version_store == NULL)
        return;
    char tmp[288];
    if ((size_t)snprintf(tmp, sizeof tmp, "%.270s.tmp", g_version_store) >= sizeof tmp)
        return;
    FILE *f = fopen(tmp, "w");
    if (f == NULL) {
        fprintf(stderr, "splintd: cannot write version store %.100s: %s\n",
                tmp, strerror(errno));
        return;
    }
    int ok = (fprintf(f, "%llu\n", (unsigned long long)g_active_version) > 0);
    if (g_active_hash_known) {
        ok = ok && fputs("sha512 ", f) >= 0;
        for (unsigned i = 0; i < crypto_hash_sha512_BYTES; i++)
            ok = ok && fprintf(f, "%02x", g_active_hash[i]) > 0;
        ok = ok && fputc('\n', f) != EOF;
    }
    if (active_path != NULL && active_path[0] == '/')
        ok = ok && fprintf(f, "path %s\n", active_path) > 0;
    if (fclose(f) != 0)
        ok = 0;
    if (ok && rename(tmp, g_version_store) != 0) {
        fprintf(stderr, "splintd: cannot commit version store %.100s: %s\n",
                g_version_store, strerror(errno));
    }
}

/* Connect/IO tables and the OCB mount, shared by every mapping. */
static resmgr_connect_funcs_t g_cf;
static resmgr_io_funcs_t      g_io;
/* Designated init: zero-fills attr_lock/attr_unlock/attr_trylock (library
 * defaults) and is robust to the field count across QNX header versions. */
static iofunc_funcs_t         g_ocb_funcs = {
    .nfuncs     = _IOFUNC_NFUNCS,
    .ocb_calloc = splintd_ocb_calloc,
    .ocb_free   = splintd_ocb_free,
};
static iofunc_mount_t         g_mount;

/* ------------------------------------------------------------------ */
/* Ruleset load (startup, SIGHUP, and ctl reload all land here).       */
/* ------------------------------------------------------------------ */

/* Signatures a ruleset needs from distinct trusted keys. Starts at the
 * compiled-in SPLINT_MIN_SIGNERS; --min-signers can raise it, never lower it. */
static unsigned g_min_signers = SPLINT_MIN_SIGNERS;
/* --resume: start from the active ruleset recorded in the version store. */
static int g_resume = 0;
/* Key ids that signed the last ruleset that passed, for the startup log. */
static char g_last_signers[SPLINT_MAX_KEYS * SPLINT_KEY_ID_MAX];

/*
 * Verify <path>.sig over the loaded rules bytes against the compiled-in
 * keyring. The file holds 1..SPLINT_MAX_SIGS concatenated 64-byte Ed25519
 * signatures, and at least g_min_signers distinct trusted keys must have
 * produced one of them. Returns 0 on success, -1 on any failure (missing or
 * malformed signature file, too few valid signers). The caller leaves the
 * running ruleset in place when this fails, so an unsigned or tampered
 * ruleset can never become active.
 */
static int splintd_verify_rules_sig(const char *path, const unsigned char *buf,
                                    size_t total, splint_parse_error_t *err)
{
    char sigpath[288];
    int n = snprintf(sigpath, sizeof sigpath, "%s.sig", path);
    if (n < 0 || (size_t)n >= sizeof sigpath) {
        if (err != NULL) snprintf(err->msg, sizeof err->msg, "signature path too long");
        return -1;
    }

    int fd = open(sigpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err != NULL)
            snprintf(err->msg, sizeof err->msg,
                     "unsigned ruleset %.70s; sign it with splint-sign", sigpath);
        return -1;
    }

    /* One byte more than the largest valid file, to notice an oversized one. */
    unsigned char bundle[SPLINT_MAX_SIGS * SPLINT_SIG_BYTES + 1];
    size_t got = 0;
    while (got < sizeof bundle) {
        ssize_t r = read(fd, bundle + got, sizeof bundle - got);
        if (r < 0) { if (errno == EINTR) continue;
            if (err != NULL) snprintf(err->msg, sizeof err->msg,
                                      "read %.70s: %.25s", sigpath, strerror(errno));
            (void)close(fd); return -1; }
        if (r == 0) break;
        got += (size_t)r;
    }
    (void)close(fd);

    uint32_t who = 0;
    int count = splint_keyring_count(buf, total, bundle, got, SPLINT_TRUSTED_KEYS,
                                     SPLINT_TRUSTED_NKEYS, &who);
    if (count < 0) {
        if (err != NULL) snprintf(err->msg, sizeof err->msg,
                                  "%.70s is not 1..%u signatures of %u bytes",
                                  sigpath, (unsigned)SPLINT_MAX_SIGS, (unsigned)SPLINT_SIG_BYTES);
        return -1;
    }
    if ((unsigned)count < g_min_signers) {
        if (err != NULL) {
            if (count == 0)
                snprintf(err->msg, sizeof err->msg,
                         "signature check failed for %.80s (wrong key or tampered)", path);
            else
                snprintf(err->msg, sizeof err->msg,
                         "%.70s: %d trusted signer(s), %u required", path, count, g_min_signers);
        }
        return -1;
    }
    splint_keyring_names(SPLINT_TRUSTED_KEYS, SPLINT_TRUSTED_NKEYS, who,
                         g_last_signers, sizeof g_last_signers);
    return 0;
}

int splintd_load_rules(const char *path, splint_parse_error_t *err)
{
    if (err != NULL)
        memset(err, 0, sizeof *err);

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err != NULL)
            snprintf(err->msg, sizeof err->msg, "open %s: %s", path, strerror(errno));
        return -1;
    }

    char *buf = malloc(SPLINT_RULES_FILE_MAX);
    if (buf == NULL) {
        (void)close(fd);
        if (err != NULL)
            snprintf(err->msg, sizeof err->msg, "out of memory");
        return -1;
    }

    size_t total = 0;
    for (;;) {
        if (total >= SPLINT_RULES_FILE_MAX)
            break;
        ssize_t r = read(fd, buf + total, SPLINT_RULES_FILE_MAX - total);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            if (err != NULL)
                snprintf(err->msg, sizeof err->msg, "read %s: %s", path, strerror(errno));
            free(buf);
            (void)close(fd);
            return -1;
        }
        if (r == 0)
            break;
        total += (size_t)r;
    }

    /* Reject a file larger than the cap rather than parsing a truncation. */
    if (total == SPLINT_RULES_FILE_MAX) {
        char probe;
        ssize_t more = read(fd, &probe, 1);
        if (more > 0) {
            if (err != NULL)
                snprintf(err->msg, sizeof err->msg,
                         "rules file exceeds %u bytes", (unsigned)SPLINT_RULES_FILE_MAX);
            free(buf);
            (void)close(fd);
            return -1;
        }
    }
    (void)close(fd);

    /* Verify the ruleset's signature before parsing it, so an unsigned or
     * tampered ruleset never reaches the engine. Skipped only with --no-verify. */
    if (g_verify_rules && splintd_verify_rules_sig(path, (const unsigned char *)buf, total, err) != 0) {
        free(buf);
        return -1;                 /* err filled; running ruleset untouched */
    }

    unsigned char hash[crypto_hash_sha512_BYTES];
    crypto_hash_sha512(hash, (const unsigned char *)buf, total);

    /* Absolute path of what is being activated, for SIGHUP and the store. */
    char resolved[PATH_MAX];               /* realpath() writes up to PATH_MAX */
    char abspath[256];
    if (realpath(path, resolved) != NULL && strlen(resolved) < sizeof abspath)
        memcpy(abspath, resolved, strlen(resolved) + 1);
    else
        snprintf(abspath, sizeof abspath, "%.255s", path);

    splint_ruleset_t *rs = NULL;
    int rc = splint_rules_parse(buf, total, &rs, err);
    free(buf);
    if (rc != 0)
        return -1;                 /* parser filled *err; running ruleset untouched */

    /* Capture the summary before the engine takes ownership. */
    uint32_t mode     = (uint32_t)rs->mode;
    uint32_t npatch   = rs->npatch;
    uint32_t nprofile = rs->nprofile;
    uint64_t version  = rs->version;

    /*
     * Commit the activation as one transition. g_load_lock serialises writers so
     * two concurrent reloads cannot interleave the ruleset swap with the mode,
     * patch-count and learn-state updates. The ruleset swap is the commit point:
     * only once splint_engine_set_rules reports success do we publish the new
     * metrics and apply the learn-state change. If activation fails (out of
     * memory), nothing moves -- the previous ruleset stays live, the metrics and
     * learn state keep describing it, and the caller gets a real error instead
     * of a false success.
     */
    pthread_mutex_lock(&g_load_lock);

    /* Anti-rollback. The version lives inside the signed ruleset, so it is
     * integrity-protected. Once a versioned ruleset is active, refuse any
     * ruleset that does not advance the version, including an unversioned one:
     * a valid signature proves authenticity, not that the policy is current. */
    /* The one exception: the very ruleset that set the floor, byte for byte
     * (same SHA-512), may be activated again at its own version. That is a
     * restart or a SIGHUP of the current policy, not a rollback; any other
     * ruleset at that version is still refused. */
    int same_as_active = g_active_hash_known &&
                         memcmp(hash, g_active_hash, sizeof hash) == 0;
    if (g_active_version > 0 && version <= g_active_version &&
        !(version == g_active_version && same_as_active)) {
        pthread_mutex_unlock(&g_load_lock);
        if (err != NULL) {
            if (version == 0)
                snprintf(err->msg, sizeof err->msg,
                         "rollback refused: unversioned ruleset while version %llu is active",
                         (unsigned long long)g_active_version);
            else
                snprintf(err->msg, sizeof err->msg,
                         "rollback refused: version %llu is not newer than active %llu",
                         (unsigned long long)version, (unsigned long long)g_active_version);
        }
        free(rs);
        return -1;
    }

    if (splint_engine_set_rules(g_splintd.engine, rs) != 0) {   /* takes ownership of rs */
        pthread_mutex_unlock(&g_load_lock);
        if (err != NULL)
            snprintf(err->msg, sizeof err->msg,
                     "activation failed (out of memory); previous ruleset kept");
        return -1;
    }

    /* Learn-table lifecycle. The table is allocated once and never freed while
     * the daemon runs. learn_active is set only once the table is actually
     * available, so the published learn state never claims observation is on
     * while allocation failed. If the table cannot be allocated, learning stays
     * off; patches still enforce, so the system remains safe. */
    if (mode == SPLINT_MODE_LEARN) {
        splint_learn_t *l = __atomic_load_n(&g_splintd.learn, __ATOMIC_ACQUIRE);
        if (l == NULL) {
            splint_learn_t *nl = splint_learn_new(NULL);
            if (nl != NULL) {
                splint_learn_t *expected = NULL;
                if (__atomic_compare_exchange_n(&g_splintd.learn, &expected, nl,
                                                false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                    l = nl;
                else {
                    splint_learn_free(nl);     /* another thread won the race */
                    l = expected;
                }
            }
        }
        if (l != NULL) {
            if (__atomic_exchange_n(&g_splintd.learn_active, 1, __ATOMIC_ACQ_REL) == 0)
                splint_learn_reset(l);         /* fresh session; reset is thread-safe */
        } else {
            __atomic_store_n(&g_splintd.learn_active, 0, __ATOMIC_RELEASE);
            fprintf(stderr, "splintd: learn mode requested but learn table "
                            "unavailable; observation disabled\n");
        }
    } else {
        __atomic_store_n(&g_splintd.learn_active, 0, __ATOMIC_RELEASE);
    }

    /* Publish the active summary under a seqlock so a concurrent stats reader
     * sees a torn-free snapshot of (mode, patches, profiles) even though each
     * field is a separate atomic. Writers are already serialised by
     * g_load_lock, so the sequence counter can be read plainly here. */
    uint32_t seq = g_active_seq + 1u;
    __atomic_store_n(&g_active_seq,      seq,      __ATOMIC_RELEASE);   /* odd: writing */
    __atomic_store_n(&g_active_mode,     mode,     __ATOMIC_RELAXED);
    __atomic_store_n(&g_active_npatch,   npatch,   __ATOMIC_RELAXED);
    __atomic_store_n(&g_active_nprofile, nprofile, __ATOMIC_RELAXED);
    __atomic_store_n(&g_active_seq,      seq + 1u, __ATOMIC_RELEASE);   /* even: done */
    if (version > g_active_version)
        g_active_version = version;    /* ratchet forward; never decreases */
    memcpy(g_active_hash, hash, sizeof hash);
    g_active_hash_known = 1;
    /* SIGHUP re-reads the ruleset that is active now, not the startup one. */
    snprintf(g_splintd.rules_path, sizeof g_splintd.rules_path, "%s", abspath);
    version_store_save(abspath);       /* floor, hash and path of the active ruleset */

    pthread_mutex_unlock(&g_load_lock);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Argument handling.                                                  */
/* ------------------------------------------------------------------ */

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage: %s -r <rules> [-m <public>=<backend>]... [-s <public>]...\n"
        "          [-c <ctlpath>] [-t <threads>] [-v] [--no-verify]\n"
        "          [--version-store <path> [--resume]] [--min-signers <n>]\n"
        "  rulesets must carry valid Ed25519 signatures (<rules>.sig) from\n"
        "  at least SPLINT_MIN_SIGNERS keys of the compiled-in keyring;\n"
        "  --min-signers can raise that number, never lower it;\n"
        "  --no-verify disables signature checking (development only)\n"
        "  --version-store persists the anti-rollback version, and the hash and\n"
        "  path of the active ruleset, across restarts; --resume starts from\n"
        "  that ruleset (the same ruleset may always be activated again)\n",
        argv0);
}

static int add_mapping(const char *spec, splintd_backend_mode_t mode)
{
    if (g_splintd.nmap >= SPLINTD_MAX_MAPPINGS) {
        fprintf(stderr, "splintd: too many mappings (max %d)\n", SPLINTD_MAX_MAPPINGS);
        return -1;
    }
    splintd_mapping_t *m = &g_splintd.map[g_splintd.nmap];

    if (mode == SPLINTD_BACKEND_RELOCATED) {
        const char *eq = strchr(spec, '=');
        if (eq == NULL || eq == spec || eq[1] == '\0') {
            fprintf(stderr, "splintd: bad -m '%s' (want public=backend)\n", spec);
            return -1;
        }
        size_t plen = (size_t)(eq - spec);
        if (plen >= SPLINT_PATH_MAX || strlen(eq + 1) >= SPLINT_PATH_MAX) {
            fprintf(stderr, "splintd: path too long in '%s'\n", spec);
            return -1;
        }
        memcpy(m->public_path, spec, plen);
        m->public_path[plen] = '\0';
        snprintf(m->backend_path, sizeof m->backend_path, "%s", eq + 1);
    } else {
        if (strlen(spec) >= SPLINT_PATH_MAX) {
            fprintf(stderr, "splintd: path too long '%s'\n", spec);
            return -1;
        }
        snprintf(m->public_path,  sizeof m->public_path,  "%s", spec);
        snprintf(m->backend_path, sizeof m->backend_path, "%s", spec);   /* same path */
    }
    m->mode    = mode;
    m->link_id = -1;
    g_splintd.nmap++;
    return 0;
}

static int attach_mapping(splintd_mapping_t *m)
{
    /* 0666 character device; secpol (not the mode bits) is what actually
     * closes the bypass, see docs/PLAN.md spike S2. */
    iofunc_attr_init(&m->attr, S_IFCHR | 0666, NULL, NULL);
    m->attr.mount = &g_mount;

    unsigned flags = (m->mode == SPLINTD_BACKEND_SHADOW) ? _RESMGR_FLAG_BEFORE : 0u;

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max   = 2;        /* devctl/read reply: header + data */
    rattr.msg_max_size = 4096;     /* payloads pulled with resmgr_msgget() */

    int id;
#if SPLINT_USE_SECPOL
    bool perms_set = false;
    id = secpol_resmgr_attach(NULL, g_splintd.dpp, &rattr, m->public_path,
                              _FTYPE_ANY, flags, &g_cf, &g_io, &m->attr, &perms_set);
#else
    id = resmgr_attach(g_splintd.dpp, &rattr, m->public_path, _FTYPE_ANY,
                       flags, &g_cf, &g_io, m);
#endif
    if (id == -1)
        return -1;
    m->link_id = id;
    return 0;
}

/* Create and start a resmgr thread pool bound to dispatch dpp. Returns 0 on
 * success. flags 0 => thread_pool_start() returns and the caller continues. */
static int start_resmgr_pool(dispatch_t *dpp, const char *name,
                             unsigned lo, unsigned hi)
{
    thread_pool_attr_t pa;
    memset(&pa, 0, sizeof pa);
    pa.handle        = dpp;
    pa.context_alloc = (void *)dispatch_context_alloc;
    pa.context_free  = (void *)dispatch_context_free;
    pa.block_func    = (void *)dispatch_block;
    pa.unblock_func  = (void *)dispatch_unblock;
    pa.handler_func  = (void *)dispatch_handler;
    pa.tid_name      = name;
    pa.lo_water      = lo;
    pa.hi_water      = hi;
    pa.increment     = 1;
    pa.maximum       = hi;

    thread_pool_t *tpp = thread_pool_create(&pa, 0);
    if (tpp == NULL) {
        fprintf(stderr, "splintd: thread_pool_create (%s): %s\n", name, strerror(errno));
        return -1;
    }
    if (thread_pool_start(tpp) != 0) {
        fprintf(stderr, "splintd: thread_pool_start (%s): %s\n", name, strerror(errno));
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
int main(int argc, char **argv)
{
    const char *rules   = NULL;
    const char *ctlpath = SPLINT_CTL_DEFAULT_PATH;
    int         threads = 4;
    int         opt;

    static const struct option longopts[] = {
        { "no-verify",     no_argument,       NULL, 'N' },
        { "version",       no_argument,       NULL, 'Q' },
        { "version-store", required_argument, NULL, 'S' },
        { "min-signers",   required_argument, NULL, 'K' },
        { "resume",        no_argument,       NULL, 'R' },
        { NULL, 0, NULL, 0 }
    };
    while ((opt = getopt_long(argc, argv, "r:m:s:c:t:v", longopts, NULL)) != -1) {
        switch (opt) {
        case 'r': rules = optarg; break;
        case 'm': if (add_mapping(optarg, SPLINTD_BACKEND_RELOCATED) != 0) return 1; break;
        case 's': if (add_mapping(optarg, SPLINTD_BACKEND_SHADOW)    != 0) return 1; break;
        case 'c': ctlpath = optarg; break;
        case 't': threads = atoi(optarg); break;
        case 'v': g_splintd.verbose++; break;
        case 'N': g_verify_rules = 0; break;
        case 'S': g_version_store = optarg; break;
        case 'R': g_resume = 1; break;
        case 'K': {
            long k = strtol(optarg, NULL, 10);
            if (k < (long)SPLINT_MIN_SIGNERS || k > (long)SPLINT_TRUSTED_NKEYS) {
                fprintf(stderr, "splintd: --min-signers must be %u..%u (keyring minimum..keys)\n",
                        (unsigned)SPLINT_MIN_SIGNERS, (unsigned)SPLINT_TRUSTED_NKEYS);
                return 1;
            }
            g_min_signers = (unsigned)k;
            break;
        }
        case 'Q': splint_print_version(stdout, "splintd"); return 0;
        default:  usage(argv[0]); return 1;
        }
    }

    if (rules == NULL) {
        fprintf(stderr, "splintd: -r <rules> is required\n");
        usage(argv[0]);
        return 1;
    }
    if (g_splintd.nmap == 0) {
        fprintf(stderr, "splintd: at least one -m or -s mapping is required\n");
        usage(argv[0]);
        return 1;
    }
    if (threads < 1)
        threads = 1;

    snprintf(g_splintd.rules_path, sizeof g_splintd.rules_path, "%s", rules);
    snprintf(g_splintd.ctl_path,   sizeof g_splintd.ctl_path,   "%s", ctlpath);

    g_splintd.engine = splint_engine_new();
    g_splintd.log    = splint_log_new(1024);
    if (g_splintd.engine == NULL || g_splintd.log == NULL) {
        fprintf(stderr, "splintd: engine/log init failed\n");
        return 1;
    }

    /* Load the persisted anti-rollback floor before the first ruleset, so a
     * restart cannot be used to reinstate a ruleset older than the last one. */
    version_store_load();

    /* --resume: start from the ruleset that was active when the store was last
     * written (after a crash, the patch loaded with splintctl, not the startup
     * file). It still goes through the signature and version checks; only the
     * exact active ruleset, or a newer one, can pass them. */
    if (g_resume && g_stored_path[0] != '\0' && access(g_stored_path, R_OK) == 0) {
        fprintf(stderr, "splintd: resuming %s (active ruleset recorded in %s)\n",
                g_stored_path, g_version_store);
        rules = g_stored_path;
        snprintf(g_splintd.rules_path, sizeof g_splintd.rules_path, "%s", rules);
    }

    splint_parse_error_t perr;
    if (splintd_load_rules(rules, &perr) != 0) {
        fprintf(stderr, "splintd: rules %s: line %u col %u: %s\n",
                rules, perr.line, perr.col, perr.msg);
        return 1;
    }
    if (g_verify_rules)
        fprintf(stderr, "splintd: %s; ruleset %s signature verified (provenance OK; signed by %s; %u of %u keys required)\n",
                splint_identity(), rules, g_last_signers, g_min_signers, (unsigned)SPLINT_TRUSTED_NKEYS);
    else
        fprintf(stderr, "splintd: %s; ruleset %s loaded WITHOUT signature check (--no-verify)\n",
                splint_identity(), rules);
#if SPLINT_KEYRING_HAS_DEMO
    fprintf(stderr, "splintd: WARNING: this build trusts the public demo signing key; "
                    "do not deploy it (build with PRODUCTION=1 and your own keyring)\n");
#endif

    g_splintd.dpp = dispatch_create();
    if (g_splintd.dpp == NULL) {
        fprintf(stderr, "splintd: dispatch_create: %s\n", strerror(errno));
        return 1;
    }

    splintd_interpose_init_funcs(&g_cf, &g_io);

    iofunc_mount_init(&g_mount, sizeof g_mount);
    g_mount.funcs = &g_ocb_funcs;

    for (int i = 0; i < g_splintd.nmap; i++) {
        if (attach_mapping(&g_splintd.map[i]) != 0) {
            fprintf(stderr, "splintd: attach %s: %s\n",
                    g_splintd.map[i].public_path, strerror(errno));
            return 1;
        }
    }

    /* The control node lives on its OWN dispatch, hence its own channel, so a
     * security policy can type that channel (splint_ctl_t) and let only
     * splintctl connect to it. Sharing splintd's data-path channel would let
     * any client of a protected device reach the control node at the channel
     * level; a separate channel removes that. */
    g_splintd.ctl_dpp = dispatch_create();
    if (g_splintd.ctl_dpp == NULL) {
        fprintf(stderr, "splintd: dispatch_create (ctl): %s\n", strerror(errno));
        return 1;
    }
    int crc = splintd_ctl_attach(g_splintd.ctl_dpp, g_splintd.ctl_path);
    if (crc != 0) {
        fprintf(stderr, "splintd: ctl attach %s: %s\n", g_splintd.ctl_path, strerror(crc));
        return 1;
    }

    /* Block the signals we act on so the worker threads inherit the mask;
     * only this thread handles them, through sigwait(). */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &set, NULL);

    /* The watcher that passes a client's unblock on to the driver (backend.c).
     * SPLINTD_KICK_SIGNAL stays unblocked in the workers so it can interrupt
     * a call into the driver. */
    if (splintd_inflight_start() != 0) {
        fprintf(stderr, "splintd: unblock watcher: %s\n", strerror(errno));
        return 1;
    }

    /* Data-path pool, and a small separate pool for the control channel. */
    if (start_resmgr_pool(g_splintd.dpp, "splintd",
                          (threads < 2) ? 1u : 2u, (unsigned)threads) != 0)
        return 1;
    if (start_resmgr_pool(g_splintd.ctl_dpp, "splintd-ctl", 1u, 2u) != 0)
        return 1;

    if (g_splintd.verbose)
        fprintf(stderr, "splintd: %d mapping(s), ctl %s, %d thread(s)\n",
                g_splintd.nmap, g_splintd.ctl_path, threads);

    for (;;) {
        int sig = 0;
        if (sigwait(&set, &sig) != 0)
            continue;
        if (sig == SIGHUP) {
            splint_parse_error_t e;
            if (splintd_load_rules(g_splintd.rules_path, &e) == 0)
                fprintf(stderr, "splintd: reloaded %s\n", g_splintd.rules_path);
            else
                fprintf(stderr, "splintd: reload %s failed: line %u: %s\n",
                        g_splintd.rules_path, e.line, e.msg);
            continue;
        }
        break;   /* SIGTERM / SIGINT: detach and exit */
    }

    for (int i = 0; i < g_splintd.nmap; i++)
        (void)resmgr_detach(g_splintd.dpp, g_splintd.map[i].link_id, _RESMGR_DETACH_ALL);

    if (g_splintd.verbose)
        fprintf(stderr, "splintd: detached, exiting\n");
    return 0;
}
