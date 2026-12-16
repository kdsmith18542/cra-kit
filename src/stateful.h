// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_STATEFUL_H
#define CRA_STATEFUL_H
#include <stddef.h>
#include <stdint.h>

/*
 * Stateful hash-based signatures (LMS/HSS and XMSS) over vendored
 * reference implementations (Cisco hash-sigs and XMSS reference).
 *
 * Fixed parameter sets:
 *  - HSS/LMS: 2 levels, both LMS_SHA256_N32_H5 / LMOTS_SHA256_N32_W8.
 *    Public key 60 bytes, signature 2644 bytes, private blob 536 bytes
 *    (includes public key + aux data), capacity 1024 signatures.
 *  - XMSS: XMSS-SHA2_10_256 (OID 0x00000001).
 *    Public key 68 bytes (OID || root || pub_seed).
 *    Private key 136 bytes (OID || idx || sk_seed || sk_prf || root ||
 *    pub_seed). Signature 2500 bytes. Usable capacity is 1023 signatures:
 *    the vendored reference reserves the final tree index (1023) as the
 *    exhausted marker, so cra_xmss_sign refuses to sign when idx >= 1023.
 *
 * Private keys are stateful: every successful sign updates the index in
 * the private buffer in place. Callers MUST persist the updated private
 * key before releasing the signature. On failure the buffer is unchanged.
 */

#define CRA_LMS_PUB_BYTES 60u
#define CRA_LMS_PRIV_BYTES 536u
#define CRA_LMS_SIG_BYTES 2644u
#define CRA_LMS_MAX_SIGNATURES 1024u

#define CRA_XMSS_PUB_BYTES 68u
#define CRA_XMSS_PRIV_BYTES 136u
#define CRA_XMSS_SIG_BYTES 2500u
#define CRA_XMSS_MAX_SIGNATURES 1023u
#define CRA_XMSS_OID 0x00000001u

/* Allocate *pub and *priv with malloc (caller frees). Random keygen. */
int cra_lms_keygen(uint8_t **pub, size_t *pub_len,
                   uint8_t **priv, size_t *priv_len);
int cra_xmss_keygen(uint8_t **pub, size_t *pub_len,
                    uint8_t **priv, size_t *priv_len);

/* Deterministic XMSS keygen from a 96-byte seed (3*n). For tests/KATs. */
int cra_xmss_keygen_seed(uint8_t **pub, size_t *pub_len,
                         uint8_t **priv, size_t *priv_len,
                         const uint8_t seed[96]);

/* Sign msg with priv, updating the state index inside priv in place on
 * success. Returns 0 and sets *sig_len (optional) on success, -1 on any
 * error (bad/truncated private blob, exhausted capacity, small buffer). */
int cra_lms_sign(uint8_t *priv, size_t priv_len,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig, size_t sig_cap, size_t *sig_len);
int cra_xmss_sign(uint8_t *priv, size_t priv_len,
                  const uint8_t *msg, size_t msg_len,
                  uint8_t *sig, size_t sig_cap, size_t *sig_len);

/* Verify exact-length public key/signature. Returns 0 on success, -1 on
 * any mismatch, malformed key, wrong length or tampered signature/message. */
int cra_lms_verify(const uint8_t *pub, size_t pub_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len);
int cra_xmss_verify(const uint8_t *pub, size_t pub_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len);

/* Validation helpers used by key-file loaders (fail-closed). */
int cra_lms_public_valid(const uint8_t *pub, size_t pub_len);
int cra_xmss_public_valid(const uint8_t *pub, size_t pub_len);
int cra_lms_private_valid(const uint8_t *priv, size_t priv_len);
int cra_xmss_private_valid(const uint8_t *priv, size_t priv_len);

/* Extract the public key embedded in / derived from a validated private
 * blob. Returns 0 on success and sets *pub_len; -1 on invalid blob or
 * insufficient pub_cap. */
int cra_lms_private_public(const uint8_t *priv, size_t priv_len,
                           uint8_t *pub, size_t pub_cap, size_t *pub_len);
int cra_xmss_private_public(const uint8_t *priv, size_t priv_len,
                            uint8_t *pub, size_t pub_cap, size_t *pub_len);

#endif
