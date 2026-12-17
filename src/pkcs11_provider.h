// SPDX-License-Identifier: Apache-2.0
/*
 * In-process PKCS#11 key storage provider.
 *
 * Private/public key material addressed as "pkcs11:LABEL" is stored in a
 * PKCS#11 token as a CKO_DATA object (CKA_LABEL = LABEL, CKA_PRIVATE = true,
 * CKA_TOKEN = true, CKA_VALUE = serialized key/PEM bytes). The PKCS#11
 * module is loaded at runtime with dlopen() from CRA_KIT_PKCS11_MODULE;
 * CRA_KIT_PKCS11_TOKEN selects a token label (default: first initialized
 * token); CRA_KIT_PKCS11_PIN or CRA_KIT_PKCS11_PIN_FILE supplies the user
 * PIN. Cryptographic operations still run in-process after loading the key
 * or state blob; the token protects storage and access.
 */
#ifndef CRA_PKCS11_PROVIDER_H
#define CRA_PKCS11_PROVIDER_H
#include <stddef.h>
#include <stdint.h>

#define CRA_PKCS11_PREFIX "pkcs11:"
#define CRA_PKCS11_KEY_PREFIX "pkcs11key:"

/* 1 when path starts with "pkcs11:", else 0. */
int cra_pkcs11_is_path(const char *path);
/* Label part after "pkcs11:" or NULL if not a pkcs11 path. */
const char *cra_pkcs11_label(const char *path);
/* 1 if object exists, 0 if absent, -1 on provider/token error. */
int cra_pkcs11_exists(const char *path);
/* Load object bytes as a NUL-terminated malloc'd buffer. 0 ok, -1 error. */
int cra_pkcs11_load(const char *path, char **out, size_t *out_len);
/* Create or replace object bytes (replace destroys the old object first;
 * under the caller's lock; fail-closed if creation fails). 0 ok, -1 error. */
int cra_pkcs11_store(const char *path, const char *data, size_t len);

/* Token-resident Ed25519 key objects addressed as "pkcs11key:LABEL".
 * These are generated inside the token (CKM_EC_EDWARDS_KEY_PAIR_GEN) and
 * signed with CKM_EDDSA; the private key is non-extractable. */
int cra_pkcs11_is_key_path(const char *path);
int cra_pkcs11_key_exists(const char *path);
int cra_pkcs11_key_generate(const char *path, uint8_t pk[32]);
int cra_pkcs11_key_public(const char *path, uint8_t pk[32]);
int cra_pkcs11_key_sign(const char *path, const uint8_t *msg, size_t len,
                        uint8_t sig[64]);

/* Token-resident ML-DSA-65 key objects, also addressed as "pkcs11key:LABEL".
 * Generated inside the token with CKM_ML_DSA_KEY_PAIR_GEN (CKA_PARAMETER_SET
 * = CKP_ML_DSA_65) and signed with CKM_ML_DSA (pure ML-DSA, empty context),
 * as defined in PKCS#11 3.2. The private key is non-extractable. The
 * functions check CKA_KEY_TYPE so an Ed25519 label cannot be used here and
 * vice versa. pk is CRA_MLDSA_PK_BYTES (1952), sig CRA_MLDSA_SIG_BYTES (3309). */
int cra_pkcs11_mldsa_generate(const char *path, uint8_t *pk);
int cra_pkcs11_mldsa_public(const char *path, uint8_t *pk);
int cra_pkcs11_mldsa_sign(const char *path, const uint8_t *msg, size_t len,
                          uint8_t *sig);

#endif
