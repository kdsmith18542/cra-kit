// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_ED25519_H
#define CRA_ED25519_H
#include <stddef.h>
#include <stdint.h>

/* RFC 8032 Ed25519. seed: 32 bytes; sk = seed || pk (64 bytes).
 * verify returns 0 on success, -1 on any malformed/invalid input.
 * Strict checks: S < L, canonical y encodings for R and A. */
void cra_ed25519_keypair(const uint8_t seed[32], uint8_t pk[32], uint8_t sk[64]);
void cra_ed25519_sign(const uint8_t *msg, size_t n, const uint8_t sk[64], uint8_t sig[64]);
int cra_ed25519_verify(const uint8_t *msg, size_t n, const uint8_t pk[32], const uint8_t sig[64]);

/* Derive pk from a 32-byte seed. */
void cra_ed25519_pubkey(const uint8_t seed[32], uint8_t pk[32]);

#endif
