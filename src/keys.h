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

/* DSSE PAE: "DSSEv1 <len(type)> <type> <len(payload)> <payload>".
 * Returns malloc'd buffer (caller frees), NULL on error. */
unsigned char *cra_dsse_pae(const char *payload_type, const unsigned char *payload,
                            size_t payload_len, size_t *out_len);

/* Write a DSSE envelope JSON signing `payload` (Ed25519). Returns 0 ok. */
int cra_dsse_write(const char *path, const char *payload_type,
                   const unsigned char *payload, size_t payload_len,
                   const uint8_t pk[32], const uint8_t sk[64]);

/* Sign FILE with one or more Ed25519 private key PEMs (1..8). Writes
 * FILE.sig (detached, first key) and FILE.dsse.json (one signature per
 * key over the same PAE). Returns 0 on success; keyid_out receives the
 * first key's id. */
int cra_sign_file(const char *filepath, const char *payload_type,
                  const char *const *keypaths, int nkeys,
                  char *keyid_out, size_t keyid_sz);

/* Verify `data` against a signature file: detached (hex or base64,
 * 64-byte Ed25519) or DSSE envelope JSON (detected by leading '{').
 * For DSSE, payloadType/payload must match `data` byte-for-byte.
 * `pubpath` may be a PEM public key file or a directory of PEM keys
 * (key rotation) that may contain a `revoked.txt` (one keyid hex per
 * line, '#' comments). Revoked keys are skipped.
 * Returns 0 on success, -2 if the signature matches only a revoked key,
 * -1 on any other failure. keyid_out (optional) gets the 16-hex key id
 * of the public key that verified. */
int cra_sig_verify_bytes(const char *sigpath, const char *pubpath,
                         const unsigned char *data, size_t len,
                         char *keyid_out, size_t keyid_sz);

#endif
