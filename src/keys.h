// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_KEYS_H
#define CRA_KEYS_H
#include <stddef.h>
#include <stdint.h>
#include "mldsa.h"
#include "stateful.h"

/* Random bytes from /dev/urandom. Returns 0 on success, -1 on error. */
int cra_random_bytes(void *buf, size_t n);

/* Private/public key material may alternatively be addressed as
 * "pkcs11:LABEL" and stored in a PKCS#11 token (CKO_DATA object) selected
 * by CRA_KIT_PKCS11_MODULE / CRA_KIT_PKCS11_TOKEN / CRA_KIT_PKCS11_PIN(_FILE).
 * cra_key_path_exists returns 1 if present, 0 if absent, -1 on error. */
int cra_key_path_is_pkcs11(const char *path);
int cra_key_path_is_pkcs11_key(const char *path);
int cra_key_path_exists(const char *path);

/* Generate a token-resident, non-extractable Ed25519 key pair in a PKCS#11
 * token (path "pkcs11key:LABEL") and return its 32-byte public key. */
int cra_key_generate_pkcs11_ed25519(const char *path, uint8_t pk[32]);

/* Base64 (standard alphabet, padding). Returns written length (excl. NUL)
 * or -1 on overflow/invalid input. Decode ignores ASCII whitespace. */
int cra_b64_encode(const unsigned char *in, size_t n, char *out, size_t out_sz);
int cra_b64_decode(const char *in, size_t n, unsigned char *out, size_t out_sz);

/* Ed25519 keys as PEM: private = PKCS#8 (seed, 0600), public = SPKI.
 * Private keys may optionally be passphrase-encrypted (Argon2id +
 * XChaCha20-Poly1305); loading an encrypted key reads the passphrase
 * from CRA_KIT_PASSPHRASE or CRA_KIT_PASSPHRASE_FILE. */
int cra_key_save_private(const char *path, const uint8_t seed[32]);
int cra_key_save_private_enc(const char *path, const uint8_t seed[32], const char *passphrase);
int cra_key_save_public(const char *path, const uint8_t pk[32]);
int cra_key_load_private(const char *path, uint8_t seed[32]);
int cra_key_load_public(const char *path, uint8_t pk[32]);

/* keyid = hex of first 8 bytes of SHA-256(public key). out[17]. */
void cra_keyid_bytes(const uint8_t *data, size_t len, char out[17]);
void cra_keyid_hex(const uint8_t pk[32], char out[17]);

/* ML-DSA-65 key files (custom PEM labels, raw key bytes).
 * Private file stores secret key || public key. Encrypted variant uses
 * the same passphrase mechanism as Ed25519 keys. */
int cra_mldsa_save_private(const char *path, const uint8_t sk[CRA_MLDSA_SK_BYTES],
                           const uint8_t pk[CRA_MLDSA_PK_BYTES]);
int cra_mldsa_save_private_enc(const char *path, const uint8_t sk[CRA_MLDSA_SK_BYTES],
                               const uint8_t pk[CRA_MLDSA_PK_BYTES], const char *passphrase);
int cra_mldsa_save_public(const char *path, const uint8_t pk[CRA_MLDSA_PK_BYTES]);
int cra_mldsa_load_private(const char *path, uint8_t sk[CRA_MLDSA_SK_BYTES],
                           uint8_t pk[CRA_MLDSA_PK_BYTES]);
int cra_mldsa_load_public(const char *path, uint8_t pk[CRA_MLDSA_PK_BYTES]);
/* Generate a non-extractable ML-DSA-65 key pair inside a PKCS#11 token
 * ("pkcs11key:LABEL", PKCS#11 3.2 CKM_ML_DSA_KEY_PAIR_GEN). 0 ok, -1 error. */
int cra_mldsa_generate_pkcs11(const char *path, uint8_t pk[CRA_MLDSA_PK_BYTES]);

/* Stateful hash-based key files (HSS/LMS and XMSS), CRA-KIT PEM labels
 * wrapping raw key blobs. Private saves are 0600, public 0644; the
 * encrypted private variants use the same CKEP1 passphrase scheme.
 * Loaders validate structure and reject truncated/corrupt blobs. */
int cra_lms_save_private(const char *path, const uint8_t *priv, size_t priv_len);
int cra_lms_save_private_enc(const char *path, const uint8_t *priv, size_t priv_len,
                             const char *passphrase);
int cra_lms_save_public(const char *path, const uint8_t *pub, size_t pub_len);
int cra_lms_load_private(const char *path, uint8_t *priv, size_t priv_cap,
                         size_t *priv_len);
int cra_lms_load_public(const char *path, uint8_t *pub, size_t pub_cap,
                        size_t *pub_len);
int cra_xmss_save_private(const char *path, const uint8_t *priv, size_t priv_len);
int cra_xmss_save_private_enc(const char *path, const uint8_t *priv, size_t priv_len,
                              const char *passphrase);
int cra_xmss_save_public(const char *path, const uint8_t *pub, size_t pub_len);
int cra_xmss_load_private(const char *path, uint8_t *priv, size_t priv_cap,
                          size_t *priv_len);
int cra_xmss_load_public(const char *path, uint8_t *pub, size_t pub_cap,
                         size_t *pub_len);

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

/* Write a single-signature Ed25519 DSSE envelope from an externally
 * produced 64-byte signature over the DSSE PAE (for HSM/PKCS#11 signing
 * workflows). keyid must be 16 hex characters; payload_type must be
 * printable ASCII without quotes/backslashes. Returns 0 ok. */
int cra_dsse_write_external(const char *path, const char *payload_type,
                            const unsigned char *payload, size_t payload_len,
                            const char *keyid, const uint8_t sig[64]);

/* Sign FILE with one or more Ed25519 private key PEMs (1..8) and an
 * optional ML-DSA-65 private key. Writes FILE.sig (detached Ed25519 from
 * the first key) and FILE.dsse.json (one signature per key, with an
 * "alg" field: ed25519 or ml-dsa-65). Returns 0 on success; keyid_out
 * receives the first Ed25519 key's id. */
int cra_sign_file_ex(const char *filepath, const char *payload_type,
                     const char *const *keypaths, int nkeys,
                     const char *pqkeypath,
                     char *keyid_out, size_t keyid_sz);
int cra_sign_file_ext(const char *filepath, const char *payload_type,
                      const char *const *keypaths, int nkeys,
                      const char *pqkeypath,
                      const char *lmskeypath,
                      const char *xmsskeypath,
                      char *keyid_out, size_t keyid_sz);
int cra_sign_file(const char *filepath, const char *payload_type,
                  const char *const *keypaths, int nkeys,
                  char *keyid_out, size_t keyid_sz);

/* Verify `data` against a signature file: detached (hex or base64,
 * 64-byte Ed25519) or DSSE envelope JSON (detected by leading '{').
 * For DSSE, payloadType/payload must match `data` byte-for-byte.
 *
 * Trusted keys:
 *  - pubpath: PEM Ed25519 public key file or directory of PEM keys.
 *    A keyring directory may contain:
 *      revoked.txt              legacy plain list of keyids
 *      revoked.json.dsse.json   signed revocation list (DSSE, payloadType
 *      revocation.pub.pem       application/vnd.cra-kit.revocation+json,
 *                               payload {"version":N,"expires":"YYYY-MM-DD",
 *                               "revoked":["<keyid>",...]}), verified with
 *                               this Ed25519 public key; if present but
 *                               invalid, expired or older than the minimum
 *                               version, verification fails closed.
 *    An unreadable or malformed revoked.txt also fails closed.
 *  - pqpubpath (optional): ML-DSA-65 public key file; enables
 *    verification of DSSE signatures with alg "ml-dsa-65".
 *
 * min_sigs: minimum number of distinct signing keys with a valid
 * non-revoked signature required (1 for normal verification; N for threshold policies; a
 * detached signature can only ever count as 1).
 * Returns 0 on success, -2 if the only matching signatures were made by
 * revoked keys, -1 otherwise. keyid_out (optional) gets the keyid of the
 * first valid signature; valid_count_out gets the number of valid
 * signatures counted. */
/* Minimum accepted "version" for signed revocation lists (0 = any
 * positive version). Process-wide; set from --min-revocation-version. */
void cra_set_min_revocation_version(long v);
int cra_sig_verify_bytes_ex(const char *sigpath, const char *pubpath,
                            const char *pqpubpath,
                            const unsigned char *data, size_t len,
                            int min_sigs,
                            char *keyid_out, size_t keyid_sz,
                            int *valid_count_out);
int cra_sig_verify_bytes_ex2(const char *sigpath, const char *pubpath,
                             const char *pqpubpath,
                             const char *lmspubpath,
                             const char *xmsspubpath,
                             const unsigned char *data, size_t len,
                             int min_sigs,
                             char *keyid_out, size_t keyid_sz,
                             int *valid_count_out,
                             int *valid_ed25519_out,
                             int *valid_pq_out,
                             int *valid_lms_out,
                             int *valid_xmss_out);
int cra_sig_verify_bytes(const char *sigpath, const char *pubpath,
                         const unsigned char *data, size_t len,
                         char *keyid_out, size_t keyid_sz);

#endif
