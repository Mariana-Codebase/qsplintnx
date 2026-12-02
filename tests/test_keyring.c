/*
 * Tests for the ruleset keyring: several trusted keys, signature bundles,
 * distinct-signer counting (rotation and two-person signing), malformed
 * bundles, and the compiled-in demo keyring.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "test_util.h"
#include "splint/keyring.h"
#include "splint/splint_pubkey.h"

static unsigned char sk[3][64];
static splint_trusted_key_t ring[3];
static const unsigned char MSG[] = "patch X {\n  path /dev/a\n  match devctl 0x0505\n  action block\n}\n";
#define MLEN (sizeof MSG - 1)

static void make_keys(void)
{
    const char *ids[3] = { "ops-2026", "ops-2027", "safety" };
    for (int k = 0; k < 3; k++) {
        unsigned char seed[32];
        for (int i = 0; i < 32; i++) seed[i] = (unsigned char)(k * 40 + i);
        memset(&ring[k], 0, sizeof ring[k]);
        strcpy(ring[k].id, ids[k]);
        CHECK(splint_sig_keypair_from_seed(ring[k].pub, sk[k], seed) == 0);
    }
}

static void sign(int k, unsigned char *out) { CHECK(splint_sig_sign(out, MSG, MLEN, sk[k]) == 0); }

static void test_single_and_rotation(void)
{
    unsigned char b[64];
    uint32_t who;
    sign(0, b);
    CHECK(splint_keyring_count(MSG, MLEN, b, 64, ring, 3, &who) == 1);
    CHECK_EQ_U(who, 1u);
    /* rotation: a keyring holding only the new key no longer accepts the old one */
    CHECK(splint_keyring_count(MSG, MLEN, b, 64, ring + 1, 1, &who) == 0);
    CHECK_EQ_U(who, 0u);
    /* signed with the new key, accepted by a keyring that holds old and new */
    sign(1, b);
    CHECK(splint_keyring_count(MSG, MLEN, b, 64, ring, 2, &who) == 1);
    CHECK_EQ_U(who, 2u);
}

static void test_cosign(void)
{
    unsigned char b[3 * 64];
    uint32_t who;
    char names[128];
    sign(0, b); sign(2, b + 64);
    CHECK(splint_keyring_count(MSG, MLEN, b, 128, ring, 3, &who) == 2);
    CHECK_EQ_U(who, 5u);
    CHECK_STR(splint_keyring_names(ring, 3, who, names, sizeof names), "ops-2026,safety");
    /* the same key twice counts once: two signatures are not two people */
    sign(0, b + 64);
    CHECK(splint_keyring_count(MSG, MLEN, b, 128, ring, 3, &who) == 1);
    /* a signature from an unknown key adds nothing */
    unsigned char seed[32] = { 9 }, opub[32], osk[64];
    CHECK(splint_sig_keypair_from_seed(opub, osk, seed) == 0);
    CHECK(splint_sig_sign(b + 64, MSG, MLEN, osk) == 0);
    CHECK(splint_keyring_count(MSG, MLEN, b, 128, ring, 3, &who) == 1);
    /* garbage in one slot does not spoil a valid signature in another */
    memset(b + 64, 0xa5, 64);
    sign(1, b + 128);
    CHECK(splint_keyring_count(MSG, MLEN, b, 192, ring, 3, &who) == 2);
    CHECK_EQ_U(who, 3u);
}

static void test_tamper_and_malformed(void)
{
    unsigned char b[9 * 64];
    uint32_t who = 7;
    sign(0, b); sign(1, b + 64);
    unsigned char t[sizeof MSG];
    memcpy(t, MSG, sizeof MSG);
    t[20] ^= 1;
    CHECK(splint_keyring_count(t, MLEN, b, 128, ring, 3, &who) == 0);
    CHECK_EQ_U(who, 0u);
    CHECK(splint_keyring_count(MSG, MLEN, b, 0, ring, 3, &who) == -1);
    CHECK(splint_keyring_count(MSG, MLEN, b, 63, ring, 3, &who) == -1);
    CHECK(splint_keyring_count(MSG, MLEN, b, 65, ring, 3, &who) == -1);
    CHECK(splint_keyring_count(MSG, MLEN, b, 9 * 64, ring, 3, &who) == -1);   /* > SPLINT_MAX_SIGS */
    CHECK(splint_keyring_count(MSG, MLEN, NULL, 64, ring, 3, &who) == -1);
    CHECK(splint_keyring_count(MSG, MLEN, b, 64, ring, SPLINT_MAX_KEYS + 1, &who) == -1);
}

static void test_compiled_keyring(void)
{
    /* The committed keyring is the demo one: one key, flagged as demo, so a
     * PRODUCTION=1 build of splintd refuses to compile against it. */
    CHECK_EQ_U(SPLINT_TRUSTED_NKEYS, 1u);
    CHECK_EQ_U(SPLINT_MIN_SIGNERS, 1u);
    CHECK_EQ_U(SPLINT_KEYRING_HAS_DEMO, 1u);
    CHECK(SPLINT_TRUSTED_KEYS[0].demo == 1);
    CHECK_STR(SPLINT_TRUSTED_KEYS[0].id, "demo");
}

int main(void)
{
    make_keys();
    test_single_and_rotation();
    test_cosign();
    test_tamper_and_malformed();
    test_compiled_keyring();
    TEST_MAIN_END();
}
