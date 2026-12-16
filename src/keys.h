// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_KEYS_H
#define CRA_KEYS_H
#include <stddef.h>
#include <stdint.h>

/* Random bytes from /dev/urandom. Returns 0 on success, -1 on error. */
int cra_random_bytes(void *buf, size_t n);

/* Base64 (standard alphabet, padding). Returns written length (excl. NUL)
 * or -1 on overflow/invalid input. Decode ignores ASCII whitespace. */
int cra_b64_encode(const unsigned char *in, size_t n, char *out, size_t out_sz);
int cra_b64_decode(const char *in, size_t n, unsigned char *out, size_t out_sz);

/* Ed25519 keys as PEM: private = PKCS#8 (seed, 0600), public = SPKI. */
int cra_key_save_private(const char *path, const uint8_t seed[32]);
int cra_key_save_public(const char *path, const uint8_t pk[32]);
int cra_key_load_private(const char *path, uint8_t seed[32]);
int cra_key_load_public(const char *path, uint8_t pk[32]);

/* keyid = hex of first 8 bytes of SHA-256(public key). out[17]. */
void cra_keyid_hex(const uint8_t pk[32], char out[17]);

/* Detached signature file: 64-byte Ed25519 signature.
 * save writes 128 hex chars + newline. load accepts hex or base64. */
int cra_sig_save(const char *path, const uint8_t sig[64]);
int cra_sig_load(const char *path, uint8_t sig[64]);

#endif
