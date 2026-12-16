// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_CRYPTO_H
#define CRA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/*
 * Hashing for M2. Signing remains deliberately unimplemented in this
 * milestone: the crypto-agility contract (Ed25519 in v1.0, ML-DSA-65
 * dual-signature in v1.1, see docs/05-PQC-ASSESSMENT.md) is preserved,
 * and no code here hardcodes a signature length or algorithm choice.
 *
 * SHA-256 / SHA-512 are implemented from FIPS 180-4 in crypto.c so the
 * tool keeps its zero-runtime-dependency property (docs/04 §4.2).
 */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    unsigned char block[64];
    size_t block_len;
} cra_sha256_t;

typedef struct {
    uint64_t state[8];
    uint64_t bitlen_lo;
    uint64_t bitlen_hi;
    unsigned char block[128];
    size_t block_len;
} cra_sha512_t;

void cra_sha256_init(cra_sha256_t *ctx);
void cra_sha256_update(cra_sha256_t *ctx, const void *data, size_t len);
void cra_sha256_final(cra_sha256_t *ctx, unsigned char out[32]);

void cra_sha512_init(cra_sha512_t *ctx);
void cra_sha512_update(cra_sha512_t *ctx, const void *data, size_t len);
void cra_sha512_final(cra_sha512_t *ctx, unsigned char out[64]);

/* One-shot helpers. out_hex must hold 65 / 129 bytes respectively. */
void cra_sha256_hex(const void *data, size_t len, char out_hex[65]);
void cra_sha512_hex(const void *data, size_t len, char out_hex[129]);

/*
 * Hash a regular file by streaming it (bounded memory, size-capped).
 * Either output may be NULL. Returns 0 on success, -1 on any I/O error,
 * non-regular file, or file over the 1 GiB cap. Fail-closed: on error
 * the outputs are zeroed, never partially filled.
 */
int cra_hash_file(const char *path, char sha256_hex[65], char sha512_hex[129]);

/* Legacy skeleton entry point; returns -1 (not implemented). */
int crypto_verify_skeleton(const char *payload, const char *sig);

#endif
