// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_MLDSA_H
#define CRA_MLDSA_H
#include <stddef.h>
#include <stdint.h>

#define CRA_MLDSA_PK_BYTES 1952
#define CRA_MLDSA_SK_BYTES 4032
#define CRA_MLDSA_SIG_BYTES 3309

/* FIPS 204 ML-DSA-65 via vendored PQClean clean implementation. */
int cra_mldsa_keygen(uint8_t *pk, uint8_t *sk);
int cra_mldsa_sign(const uint8_t *msg, size_t len, const uint8_t *sk,
                   uint8_t sig[CRA_MLDSA_SIG_BYTES]);
int cra_mldsa_verify(const uint8_t *sig, size_t siglen,
                     const uint8_t *msg, size_t len, const uint8_t *pk);

#endif
