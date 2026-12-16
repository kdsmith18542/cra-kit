// SPDX-License-Identifier: Apache-2.0
/*
 * ML-DSA-65 (FIPS 204) wrapper over vendored PQClean clean sources.
 * Signing is hedged (PQClean draws fresh randomness for the rnd field).
 */
#include <string.h>
#include "mldsa.h"
#include "sign.h"

int cra_mldsa_keygen(uint8_t *pk, uint8_t *sk) {
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk, sk) == 0 ? 0 : -1;
}

int cra_mldsa_sign(const uint8_t *msg, size_t len, const uint8_t *sk,
                   uint8_t sig[CRA_MLDSA_SIG_BYTES]) {
    size_t siglen = 0;
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig, &siglen, msg, len, sk) != 0)
        return -1;
    if (siglen != CRA_MLDSA_SIG_BYTES) return -1;
    return 0;
}

int cra_mldsa_verify(const uint8_t *sig, size_t siglen,
                     const uint8_t *msg, size_t len, const uint8_t *pk) {
    if (siglen != CRA_MLDSA_SIG_BYTES) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig, siglen, msg, len, pk) == 0 ? 0 : -1;
}
