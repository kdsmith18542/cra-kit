// SPDX-License-Identifier: Apache-2.0
/*
 * Ed25519 wrapper — delegates RFC 8032 keygen/sign/verify to the
 * vendored Monocypher implementation (vendor/monocypher, dual-licensed
 * BSD-2-Clause OR CC0-1.0). Monocypher's Ed25519 has been publicly
 * audited upstream; cra-kit does not maintain its own field/group
 * arithmetic.
 *
 * Strictness added on top of crypto_ed25519_check():
 *   - R and A encodings must be canonical (y < p)
 *   - S < L is enforced by Monocypher (crypto_eddsa_check_equation)
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ed25519.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"

/* Canonical little-endian encoding: y (top bit cleared) must be < p = 2^255 - 19 */
static int y_is_canonical(const uint8_t enc[32]) {
    static const uint8_t P[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    int i;
    for (i = 31; i >= 0; i--) {
        uint8_t b = enc[i];
        if (i == 31) b &= 0x7f;
        if (b < P[i]) return 1;
        if (b > P[i]) return 0;
    }
    return 0;
}

void cra_ed25519_pubkey(const uint8_t seed[32], uint8_t pk[32]) {
    uint8_t local_seed[32], sk[64];
    memcpy(local_seed, seed, 32);
    crypto_ed25519_key_pair(sk, pk, local_seed); /* wipes local_seed */
    crypto_wipe(sk, sizeof sk);
}

void cra_ed25519_keypair(const uint8_t seed[32], uint8_t pk[32], uint8_t sk[64]) {
    uint8_t local_seed[32];
    memcpy(local_seed, seed, 32);
    crypto_ed25519_key_pair(sk, pk, local_seed); /* wipes local_seed; sk = seed||pk */
}

void cra_ed25519_sign(const uint8_t *msg, size_t n, const uint8_t sk[64], uint8_t sig[64]) {
    crypto_ed25519_sign(sig, sk, msg, n);
}

int cra_ed25519_verify(const uint8_t *msg, size_t n, const uint8_t pk[32], const uint8_t sig[64]) {
    if (!y_is_canonical(pk)) return -1;
    if (!y_is_canonical(sig)) return -1;
    return crypto_ed25519_check(sig, pk, msg, n);
}
