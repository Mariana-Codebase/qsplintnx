/*
 * QSplintNX - trusted signing keys for rulesets. See include/splint/keyring.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "splint/keyring.h"

int splint_keyring_count(const unsigned char *msg, size_t len,
                         const unsigned char *bundle, size_t blen,
                         const splint_trusted_key_t *keys, size_t nkeys,
                         uint32_t *signers)
{
    uint32_t seen = 0;
    int count = 0;

    if (signers != NULL)
        *signers = 0;
    if (bundle == NULL || blen == 0 || blen % SPLINT_SIG_BYTES != 0 ||
        blen / SPLINT_SIG_BYTES > SPLINT_MAX_SIGS || nkeys > SPLINT_MAX_KEYS ||
        (keys == NULL && nkeys != 0))
        return -1;

    for (size_t s = 0; s < blen / SPLINT_SIG_BYTES; s++) {
        const unsigned char *sig = bundle + s * SPLINT_SIG_BYTES;
        for (size_t k = 0; k < nkeys; k++) {
            if (seen & (1u << k))
                continue;                      /* that key already counted */
            if (splint_sig_verify(msg, len, sig, keys[k].pub) == 0) {
                seen |= 1u << k;
                count++;
                break;                         /* one signature, one key */
            }
        }
    }
    if (signers != NULL)
        *signers = seen;
    return count;
}

const char *splint_keyring_names(const splint_trusted_key_t *keys, size_t nkeys,
                                 uint32_t signers, char *buf, size_t cap)
{
    size_t n = 0;
    if (buf == NULL || cap == 0)
        return buf;
    buf[0] = '\0';
    for (size_t k = 0; k < nkeys && k < 32; k++) {
        if (!(signers & (1u << k)))
            continue;
        size_t il = strlen(keys[k].id);
        if (n + il + (n ? 1 : 0) + 1 > cap)
            break;
        if (n)
            buf[n++] = ',';
        memcpy(buf + n, keys[k].id, il);
        n += il;
        buf[n] = '\0';
    }
    return buf;
}
