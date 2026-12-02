/* SPDX-License-Identifier: Apache-2.0 */
/*
 * splint-sign - offline key management and ruleset signing for QSplintNX.
 *
 *   splint-sign keygen <prefix>
 *       -> <prefix>.key (64 B secret, keep offline), <prefix>.pub (32 B)
 *   splint-sign header [--min-signers N] [--demo ID]... ID=PUBFILE...
 *       -> keyring header (include/splint/splint_pubkey.h) on stdout
 *   splint-sign sign [--append] <keyfile> <rules>
 *       -> <rules>.sig; --append adds a co-signature to an existing .sig
 *   splint-sign verify [--min-signers N] <rules> ID=PUBFILE...
 *       -> reports which keys signed <rules>, exit 0 if at least N did
 *
 * Older forms still work: `header <pubfile>` and `verify <pubfile> <rules>`.
 * splintd never runs this; it only verifies, against the keys compiled in.
 * Keep every .key offline. The demo key under demo/keys is public on purpose and
 * protects nothing; a build made with PRODUCTION=1 refuses to compile with it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "splint/keyring.h"
#include "splint/splint_sig.h"

#define RULES_MAX (1u << 20)

static int read_all(const char *path, unsigned char *buf, size_t cap, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "open %s failed\n", path); return -1; }
    size_t n = fread(buf, 1, cap, f);
    unsigned char extra;
    size_t more = fread(&extra, 1, 1, f);   /* one past cap: is the file too big? */
    fclose(f);
    if (more != 0) { fprintf(stderr, "%s larger than %zu bytes\n", path, cap); return -1; }
    *out_len = n;
    return 0;
}

static int write_all(const char *path, const unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "create %s failed\n", path); return -1; }
    size_t n = fwrite(buf, 1, len, f);
    fclose(f);
    if (n != len) { fprintf(stderr, "short write %s\n", path); return -1; }
    return 0;
}

static int cmd_keygen(const char *prefix)
{
    unsigned char seed[SPLINT_SEED_BYTES];
    FILE *rng = fopen("/dev/urandom", "rb");
    if (!rng || fread(seed, 1, sizeof seed, rng) != sizeof seed) {
        fprintf(stderr, "cannot read /dev/urandom\n");
        if (rng) fclose(rng);
        return 1;
    }
    fclose(rng);

    unsigned char pub[SPLINT_PUBKEY_BYTES], sk[SPLINT_SECKEY_BYTES];
    if (splint_sig_keypair_from_seed(pub, sk, seed) != 0) {
        fprintf(stderr, "keypair derivation failed\n");
        return 1;
    }

    char path[512];
    snprintf(path, sizeof path, "%s.key", prefix);
    if (write_all(path, sk, sizeof sk) != 0) return 1;
    snprintf(path, sizeof path, "%s.pub", prefix);
    if (write_all(path, pub, sizeof pub) != 0) return 1;
    fprintf(stderr, "wrote %s.key (keep offline) and %s.pub\n", prefix, prefix);
    return 0;
}

/* Parse "ID=PUBFILE" into a trusted key. */
static int parse_keyarg(const char *arg, splint_trusted_key_t *k)
{
    const char *eq = strchr(arg, '=');
    memset(k, 0, sizeof *k);
    if (eq == NULL || eq == arg || (size_t)(eq - arg) >= SPLINT_KEY_ID_MAX) {
        fprintf(stderr, "expected ID=PUBFILE (ID 1..%u chars), got %s\n", SPLINT_KEY_ID_MAX - 1, arg);
        return -1;
    }
    for (const char *c = arg; c < eq; c++) {
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') ||
              *c == '-' || *c == '_' || *c == '.')) {
            fprintf(stderr, "key id may only use letters, digits, - _ . : %s\n", arg);
            return -1;
        }
    }
    memcpy(k->id, arg, (size_t)(eq - arg));
    size_t n = 0;
    if (read_all(eq + 1, k->pub, sizeof k->pub, &n) != 0) return -1;
    if (n != SPLINT_PUBKEY_BYTES) { fprintf(stderr, "%s: pubkey must be 32 bytes\n", eq + 1); return -1; }
    return 0;
}

/* Key id for the old one-argument form: the file name without directory and .pub. */
static void id_from_path(const char *path, char *out, size_t cap)
{
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    size_t n = strlen(b);
    if (n > 4 && strcmp(b + n - 4, ".pub") == 0) n -= 4;
    if (n >= cap) n = cap - 1;
    memcpy(out, b, n);
    out[n] = '\0';
}

static int cmd_header(int argc, char **argv)
{
    splint_trusted_key_t keys[SPLINT_MAX_KEYS];
    const char *demo_ids[SPLINT_MAX_KEYS];
    size_t nkeys = 0, ndemo = 0;
    long min_signers = 1;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--min-signers") == 0 && i + 1 < argc) {
            min_signers = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--demo") == 0 && i + 1 < argc) {
            if (ndemo < SPLINT_MAX_KEYS) demo_ids[ndemo++] = argv[++i];
        } else {
            if (nkeys == SPLINT_MAX_KEYS) { fprintf(stderr, "at most %u keys\n", SPLINT_MAX_KEYS); return 1; }
            if (strchr(argv[i], '=') == NULL) {              /* old form: header <pubfile> */
                char arg[600], id[SPLINT_KEY_ID_MAX];
                id_from_path(argv[i], id, sizeof id);
                snprintf(arg, sizeof arg, "%s=%s", id, argv[i]);
                if (parse_keyarg(arg, &keys[nkeys]) != 0) return 1;
            } else if (parse_keyarg(argv[i], &keys[nkeys]) != 0) {
                return 1;
            }
            for (size_t j = 0; j < nkeys; j++)
                if (strcmp(keys[j].id, keys[nkeys].id) == 0 ||
                    memcmp(keys[j].pub, keys[nkeys].pub, SPLINT_PUBKEY_BYTES) == 0) {
                    fprintf(stderr, "duplicate key id or public key: %s\n", keys[nkeys].id);
                    return 1;
                }
            nkeys++;
        }
    }
    if (nkeys == 0) { fprintf(stderr, "header: no keys given\n"); return 2; }
    if (min_signers < 1 || (size_t)min_signers > nkeys) {
        fprintf(stderr, "--min-signers must be between 1 and the number of keys (%zu)\n", nkeys);
        return 1;
    }
    int has_demo = 0;
    for (size_t d = 0; d < ndemo; d++) {
        int found = 0;
        for (size_t k = 0; k < nkeys; k++)
            if (strcmp(keys[k].id, demo_ids[d]) == 0) { keys[k].demo = 1; found = has_demo = 1; }
        if (!found) { fprintf(stderr, "--demo %s: no such key id\n", demo_ids[d]); return 1; }
    }

    printf("/* Generated by splint-sign header: the keyring splintd trusts for ruleset\n"
           " * signatures, compiled in so that nothing written at run time can change it.\n"
           " * Regenerate it to rotate or revoke keys (docs/INTEGRITY.md).\n"
           " * SPDX-License-Identifier: Apache-2.0 */\n");
    printf("#ifndef SPLINT_PUBKEY_H\n#define SPLINT_PUBKEY_H\n\n#include \"splint/keyring.h\"\n\n");
    printf("#define SPLINT_MIN_SIGNERS %ld       /* signatures from distinct keys a ruleset needs */\n", min_signers);
    printf("#define SPLINT_KEYRING_HAS_DEMO %d  /* 1: trusts a public demo key; PRODUCTION=1 refuses */\n\n", has_demo);
    printf("static const splint_trusted_key_t SPLINT_TRUSTED_KEYS[] = {\n");
    for (size_t k = 0; k < nkeys; k++) {
        printf("    { \"%s\", {\n        ", keys[k].id);
        for (unsigned i = 0; i < SPLINT_PUBKEY_BYTES; i++)
            printf("0x%02x%s", keys[k].pub[i], i == SPLINT_PUBKEY_BYTES - 1 ? "\n" :
                   (i % 8 == 7 ? ",\n        " : ", "));
        printf("      }, %d },\n", keys[k].demo);
    }
    printf("};\n#define SPLINT_TRUSTED_NKEYS (sizeof SPLINT_TRUSTED_KEYS / sizeof SPLINT_TRUSTED_KEYS[0])\n\n");
    printf("#endif /* SPLINT_PUBKEY_H */\n");
    return 0;
}

#define SIG_FILE_MAX (SPLINT_MAX_SIGS * SPLINT_SIG_BYTES)

static int cmd_sign(const char *keyfile, const char *rules, int append)
{
    unsigned char sk[SPLINT_SECKEY_BYTES];
    size_t n = 0;
    if (read_all(keyfile, sk, sizeof sk, &n) != 0) return 1;
    if (n != SPLINT_SECKEY_BYTES) { fprintf(stderr, "key must be 64 bytes\n"); return 1; }

    unsigned char *buf = malloc(RULES_MAX);
    if (!buf) return 1;
    size_t len = 0;
    if (read_all(rules, buf, RULES_MAX, &len) != 0) { free(buf); return 1; }

    char sigpath[512];
    snprintf(sigpath, sizeof sigpath, "%s.sig", rules);
    unsigned char bundle[SIG_FILE_MAX];
    size_t have = 0;
    if (append) {
        if (read_all(sigpath, bundle, sizeof bundle, &have) != 0 || have % SPLINT_SIG_BYTES != 0) {
            fprintf(stderr, "--append: %s missing or not a signature file\n", sigpath); free(buf); return 1;
        }
        if (have == sizeof bundle) { fprintf(stderr, "%s already holds %u signatures\n", sigpath, SPLINT_MAX_SIGS); free(buf); return 1; }
        /* the same key twice would add nothing; refuse instead of hiding it */
        for (size_t o = 0; o < have; o += SPLINT_SIG_BYTES)
            if (splint_sig_verify(buf, len, bundle + o, sk + SPLINT_SEED_BYTES) == 0) {
                fprintf(stderr, "%s is already signed by this key\n", sigpath); free(buf); return 1;
            }
        /* A co-signature over different bytes would be useless; `verify` with
         * the other signers' public keys shows whether the existing ones match. */
    }
    int r = splint_sig_sign(bundle + have, buf, len, sk);
    free(buf);
    if (r != 0) { fprintf(stderr, "signing failed\n"); return 1; }
    if (write_all(sigpath, bundle, have + SPLINT_SIG_BYTES) != 0) return 1;
    fprintf(stderr, "wrote %s (%zu signature%s)\n", sigpath, have / SPLINT_SIG_BYTES + 1,
            have ? "s" : "");
    return 0;
}

static int cmd_verify(int argc, char **argv)
{
    splint_trusted_key_t keys[SPLINT_MAX_KEYS];
    size_t nkeys = 0;
    long min_signers = 1;
    const char *rules = NULL;

    /* old form: verify <pubfile> <rules> */
    if (argc == 2 && strchr(argv[0], '=') == NULL && strchr(argv[1], '=') == NULL) {
        char arg[600], id[SPLINT_KEY_ID_MAX];
        id_from_path(argv[0], id, sizeof id);
        snprintf(arg, sizeof arg, "%s=%s", id, argv[0]);
        if (parse_keyarg(arg, &keys[0]) != 0) return 2;
        nkeys = 1;
        rules = argv[1];
    } else {
        for (int i = 0; i < argc; i++) {
            if (strcmp(argv[i], "--min-signers") == 0 && i + 1 < argc) min_signers = strtol(argv[++i], NULL, 10);
            else if (strchr(argv[i], '=') != NULL) {
                if (nkeys == SPLINT_MAX_KEYS || parse_keyarg(argv[i], &keys[nkeys]) != 0) return 2;
                nkeys++;
            } else rules = argv[i];
        }
    }
    if (rules == NULL || nkeys == 0) { fprintf(stderr, "verify: need <rules> and at least one ID=PUBFILE\n"); return 2; }

    unsigned char *buf = malloc(RULES_MAX);
    if (!buf) return 2;
    size_t len = 0;
    if (read_all(rules, buf, RULES_MAX, &len) != 0) { free(buf); return 2; }

    char sigpath[512];
    snprintf(sigpath, sizeof sigpath, "%s.sig", rules);
    unsigned char bundle[SIG_FILE_MAX];
    size_t blen = 0;
    if (read_all(sigpath, bundle, sizeof bundle, &blen) != 0) {
        fprintf(stderr, "bad or missing %s\n", sigpath); free(buf); return 1;
    }
    uint32_t who = 0;
    int count = splint_keyring_count(buf, len, bundle, blen, keys, nkeys, &who);
    free(buf);
    if (count < 0) { printf("%s: FAIL (%s is not 1..%u signatures)\n", rules, sigpath, SPLINT_MAX_SIGS); return 1; }
    char names[SPLINT_MAX_KEYS * SPLINT_KEY_ID_MAX];
    splint_keyring_names(keys, nkeys, who, names, sizeof names);
    int ok = count >= min_signers;
    printf("%s: %s (%d of %ld required signer%s%s%s)\n", rules,
           ok ? "OK (signature valid)" : count ? "FAIL (not enough trusted signers)" : "FAIL (signature invalid)", count, min_signers,
           min_signers == 1 ? "" : "s", count ? ": " : "", names);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "keygen") == 0)
        return cmd_keygen(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "header") == 0)
        return cmd_header(argc - 2, argv + 2);
    if (argc >= 4 && strcmp(argv[1], "sign") == 0) {
        int append = strcmp(argv[2], "--append") == 0;
        if (append && argc >= 5) return cmd_sign(argv[3], argv[4], 1);
        if (!append) return cmd_sign(argv[2], argv[3], 0);
    }
    if (argc >= 4 && strcmp(argv[1], "verify") == 0)
        return cmd_verify(argc - 2, argv + 2);

    fprintf(stderr,
        "usage:\n"
        "  splint-sign keygen <prefix>\n"
        "  splint-sign header [--min-signers N] [--demo ID]... ID=PUBFILE...\n"
        "  splint-sign sign [--append] <keyfile> <rulesfile>\n"
        "  splint-sign verify [--min-signers N] <rulesfile> ID=PUBFILE...\n");
    return 2;
}
