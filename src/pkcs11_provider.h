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

#define CRA_PKCS11_PREFIX "pkcs11:"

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

#endif
