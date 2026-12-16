// SPDX-License-Identifier: Apache-2.0
/*
 * Stateful hash-based signature wrapper (LMS/HSS + XMSS).
 *
 * Vendored implementations:
 *  - vendor/hash-sigs (Cisco hash-sigs, BSD-3-Clause) for HSS/LMS.
 *  - vendor/xmss (XMSS reference, CC0) for XMSS; SHA-2 branches use the
 *    in-tree cra-kit SHA-256/SHA-512 from crypto.c (no OpenSSL).
 *
 * All parameter choices are fixed and documented in stateful.h. Private
 * blob validation fails closed: length/format checks, SHA-256 checksum
 * (LMS) and parameter/expiry checks are performed before use.
 */
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "stateful.h"
#include "crypto.h"
#include "hss.h"
#include "params.h"
#include "xmss_core.h"

/* ---- HSS/LMS fixed parameters ---- */
#define CRA_LMS_LEVELS 2u
#define CRA_LMS_MEMORY_TARGET (16u * 1024u * 1024u)
#define CRA_LMS_HSS_PRIV_BYTES 64u
#define CRA_LMS_AUX_BYTES 356u
#define CRA_LMS_MAGIC "CRALMSP1"
#define CRA_LMS_HEADER_LEN 24u

static void put_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_u32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}


static void wipe_bytes(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static const uint8_t *empty_msg(const uint8_t *msg) {
    static const uint8_t empty[1] = {0};
    return msg ? msg : empty;
}

/* ---- LMS/HSS public/private validation ---- */

int cra_lms_public_valid(const uint8_t *pub, size_t pub_len) {
    if (!pub || pub_len != CRA_LMS_PUB_BYTES) return 0;
    if (get_u32be(pub) != CRA_LMS_LEVELS) return 0;
    if (get_u32be(pub + 4) != LMS_SHA256_N32_H5) return 0;
    if (get_u32be(pub + 8) != LMOTS_SHA256_N32_W8) return 0;
    return 1;
}

static const uint8_t *lms_priv_pub(const uint8_t *priv) {
    return priv + CRA_LMS_HEADER_LEN;
}

static const uint8_t *lms_priv_hss(const uint8_t *priv) {
    return priv + CRA_LMS_HEADER_LEN + CRA_LMS_PUB_BYTES;
}

static const uint8_t *lms_priv_aux(const uint8_t *priv) {
    return priv + CRA_LMS_HEADER_LEN + CRA_LMS_PUB_BYTES +
           CRA_LMS_HSS_PRIV_BYTES;
}

static int lms_priv_validate(const uint8_t *priv, size_t priv_len) {
    static const param_set_t lm[2] = {LMS_SHA256_N32_H5, LMS_SHA256_N32_H5};
    static const param_set_t ots[2] = {LMOTS_SHA256_N32_W8,
                                       LMOTS_SHA256_N32_W8};
    uint8_t digest[32];
    const uint8_t *pub, *hp, *aux;
    (void)aux;
    unsigned levels = 0;
    param_set_t plm[MAX_HSS_LEVELS], pots[MAX_HSS_LEVELS];

    if (!priv || priv_len != CRA_LMS_PRIV_BYTES) return 0;
    if (memcmp(priv, CRA_LMS_MAGIC, 8) != 0) return 0;
    if (get_u32be(priv + 8) != CRA_LMS_LEVELS) return 0;
    if (get_u32be(priv + 12) != CRA_LMS_PUB_BYTES) return 0;
    if (get_u32be(priv + 16) != CRA_LMS_HSS_PRIV_BYTES) return 0;
    if (get_u32be(priv + 20) != CRA_LMS_AUX_BYTES) return 0;
    pub = lms_priv_pub(priv);
    hp = lms_priv_hss(priv);
    aux = lms_priv_aux(priv);
    if (!cra_lms_public_valid(pub, CRA_LMS_PUB_BYTES)) return 0;
    if ((size_t)(aux - priv) + CRA_LMS_AUX_BYTES + 32 != priv_len) return 0;
    cra_sha256_t ctx;
    cra_sha256_init(&ctx);
    cra_sha256_update(&ctx, priv, priv_len - 32);
    cra_sha256_final(&ctx, digest);
    if (memcmp(digest, priv + priv_len - 32, 32) != 0) return 0;

    /* Validate the HSS private summary (param set, index in range/not
     * expired). hss_get_parameter_set reads the short summary in place. */
    if (!hss_get_parameter_set(&levels, plm, pots, NULL, (void *)hp))
        return 0;
    if (levels != CRA_LMS_LEVELS) return 0;
    for (unsigned i = 0; i < CRA_LMS_LEVELS; i++) {
        if (plm[i] != lm[i] || pots[i] != ots[i]) return 0;
    }
    (void)aux;
    return 1;
}

int cra_lms_private_valid(const uint8_t *priv, size_t priv_len) {
    return lms_priv_validate(priv, priv_len);
}

int cra_lms_private_public(const uint8_t *priv, size_t priv_len,
                           uint8_t *pub, size_t pub_cap, size_t *pub_len) {
    if (!lms_priv_validate(priv, priv_len)) return -1;
    if (!pub || pub_cap < CRA_LMS_PUB_BYTES) return -1;
    memcpy(pub, lms_priv_pub(priv), CRA_LMS_PUB_BYTES);
    if (pub_len) *pub_len = CRA_LMS_PUB_BYTES;
    return 0;
}

/* ---- LMS/HSS keygen/sign/verify ---- */

static bool lms_rand_cb(void *output, size_t length) {
    return cra_random_bytes(output, length) == 0;
}

int cra_lms_keygen(uint8_t **pub, size_t *pub_len,
                   uint8_t **priv, size_t *priv_len) {
    static const param_set_t lm[2] = {LMS_SHA256_N32_H5, LMS_SHA256_N32_H5};
    static const param_set_t ots[2] = {LMOTS_SHA256_N32_W8,
                                       LMOTS_SHA256_N32_W8};
    size_t plen, hplen, alen;
    uint8_t *pk = NULL, *sk = NULL;
    uint8_t hpriv[HSS_MAX_PRIVATE_KEY_LEN];
    uint8_t aux[CRA_LMS_AUX_BYTES];
    struct hss_extra_info info;

    if (!pub || !pub_len || !priv || !priv_len) return -1;
    *pub = NULL; *pub_len = 0; *priv = NULL; *priv_len = 0;
    plen = hss_get_public_key_len(CRA_LMS_LEVELS, lm, ots);
    hplen = hss_get_private_key_len(CRA_LMS_LEVELS, lm, ots);
    alen = hss_get_aux_data_len(CRA_LMS_MEMORY_TARGET, CRA_LMS_LEVELS, lm, ots);
    if (plen != CRA_LMS_PUB_BYTES || hplen != CRA_LMS_HSS_PRIV_BYTES ||
        alen != CRA_LMS_AUX_BYTES)
        return -1;
    pk = calloc(1, CRA_LMS_PUB_BYTES);
    sk = calloc(1, CRA_LMS_PRIV_BYTES);
    if (!pk || !sk) { free(pk); free(sk); return -1; }
    memset(hpriv, 0, sizeof hpriv);
    memset(aux, 0, sizeof aux);
    hss_init_extra_info(&info);
    if (!hss_generate_private_key(lms_rand_cb, CRA_LMS_LEVELS, lm, ots,
                                  NULL, hpriv, pk, plen,
                                  aux, alen, &info)) {
        wipe_bytes(hpriv, sizeof hpriv);
        wipe_bytes(aux, sizeof aux);
        free(pk); free(sk);
        return -1;
    }
    memcpy(sk, CRA_LMS_MAGIC, 8);
    put_u32be(sk + 8, CRA_LMS_LEVELS);
    put_u32be(sk + 12, (uint32_t)CRA_LMS_PUB_BYTES);
    put_u32be(sk + 16, (uint32_t)CRA_LMS_HSS_PRIV_BYTES);
    put_u32be(sk + 20, (uint32_t)CRA_LMS_AUX_BYTES);
    memcpy(sk + CRA_LMS_HEADER_LEN, pk, CRA_LMS_PUB_BYTES);
    memcpy(sk + CRA_LMS_HEADER_LEN + CRA_LMS_PUB_BYTES,
           hpriv, CRA_LMS_HSS_PRIV_BYTES);
    memcpy(sk + CRA_LMS_HEADER_LEN + CRA_LMS_PUB_BYTES +
               CRA_LMS_HSS_PRIV_BYTES, aux, CRA_LMS_AUX_BYTES);
    {
        /* sha256 over all but trailing digest; CRA_LMS_PRIV_BYTES is fixed */
        cra_sha256_t ctx;
        uint8_t digest[32];
        cra_sha256_init(&ctx);
        cra_sha256_update(&ctx, sk, CRA_LMS_PRIV_BYTES - 32);
        cra_sha256_final(&ctx, digest);
        memcpy(sk + CRA_LMS_PRIV_BYTES - 32, digest, 32);
    }
    wipe_bytes(hpriv, sizeof hpriv);
    wipe_bytes(aux, sizeof aux);
    *pub = pk; *pub_len = CRA_LMS_PUB_BYTES;
    *priv = sk; *priv_len = CRA_LMS_PRIV_BYTES;
    return 0;
}

static bool lms_update_key_cb(unsigned char *private_key,
                              size_t len_private_key, void *context) {
    /* hash-sigs calls this with len=8 (index update) or full length on
     * the final signature (expired marker). */
    if (!private_key || !context ||
        len_private_key > CRA_LMS_HSS_PRIV_BYTES)
        return false;
    memcpy(context, private_key, len_private_key);
    return true;
}

int cra_lms_sign(uint8_t *priv, size_t priv_len,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig, size_t sig_cap, size_t *sig_len) {
    struct hss_working_key *w = NULL;
    struct hss_extra_info info;
    uint8_t hp[CRA_LMS_HSS_PRIV_BYTES];
    uint8_t sigbuf[CRA_LMS_SIG_BYTES];
    uint8_t out[CRA_LMS_PRIV_BYTES];
    const uint8_t *m;
    int rc = -1;

    if (sig_len) *sig_len = 0;
    if (!priv || priv_len != CRA_LMS_PRIV_BYTES || !sig ||
        sig_cap < CRA_LMS_SIG_BYTES || (!msg && msg_len))
        return -1;
    if (!lms_priv_validate(priv, priv_len)) return -1;
    m = empty_msg(msg);
    memcpy(hp, lms_priv_hss(priv), CRA_LMS_HSS_PRIV_BYTES);
    hss_init_extra_info(&info);
    w = hss_load_private_key(NULL, hp, CRA_LMS_MEMORY_TARGET,
                             lms_priv_aux(priv), CRA_LMS_AUX_BYTES, &info);
    if (!w) goto cleanup;
    if (!hss_generate_signature(w, lms_update_key_cb, hp,
                                m, msg_len, sigbuf, CRA_LMS_SIG_BYTES,
                                &info))
        goto cleanup;
    /* Fail closed before releasing state if the private blob/public key
     * are inconsistent (self-verify the freshly generated signature). */
    {
        struct hss_extra_info vinfo;
        hss_init_extra_info(&vinfo);
        if (!hss_validate_signature(lms_priv_pub(priv), m, msg_len,
                                    sigbuf, CRA_LMS_SIG_BYTES, &vinfo))
            goto cleanup;
    }

    /* Rebuild private blob with updated summary + fresh checksum. */
    memcpy(out, priv, CRA_LMS_PRIV_BYTES);
    memcpy(out + CRA_LMS_HEADER_LEN + CRA_LMS_PUB_BYTES,
           hp, CRA_LMS_HSS_PRIV_BYTES);
    {
        cra_sha256_t ctx;
        uint8_t digest[32];
        cra_sha256_init(&ctx);
        cra_sha256_update(&ctx, out, CRA_LMS_PRIV_BYTES - 32);
        cra_sha256_final(&ctx, digest);
        memcpy(out + CRA_LMS_PRIV_BYTES - 32, digest, 32);
    }
    memcpy(sig, sigbuf, CRA_LMS_SIG_BYTES);
    memcpy(priv, out, CRA_LMS_PRIV_BYTES);
    if (sig_len) *sig_len = CRA_LMS_SIG_BYTES;
    rc = 0;

cleanup:
    if (w) hss_free_working_key(w);
    wipe_bytes(hp, sizeof hp);
    wipe_bytes(out, sizeof out);
    wipe_bytes(sigbuf, sizeof sigbuf);
    return rc;
}

int cra_lms_verify(const uint8_t *pub, size_t pub_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len) {
    struct hss_extra_info info;
    const void *m;
    if (!pub || !sig || pub_len != CRA_LMS_PUB_BYTES ||
        sig_len != CRA_LMS_SIG_BYTES || (!msg && msg_len))
        return -1;
    if (!cra_lms_public_valid(pub, pub_len)) return -1;
    m = empty_msg(msg);
    hss_init_extra_info(&info);
    if (!hss_validate_signature(pub, m, msg_len, sig, sig_len, &info))
        return -1;
    return 0;
}

/* ---- XMSS ---- */

int cra_xmss_public_valid(const uint8_t *pub, size_t pub_len) {
    if (!pub || pub_len != CRA_XMSS_PUB_BYTES) return 0;
    if (get_u32be(pub) != CRA_XMSS_OID) return 0;
    return 1;
}

static uint32_t xmss_priv_index(const uint8_t *priv) {
    return get_u32be(priv + 4);
}

static int xmss_priv_struct_valid(const uint8_t *priv, size_t priv_len) {
    if (!priv || priv_len != CRA_XMSS_PRIV_BYTES) return 0;
    if (get_u32be(priv) != CRA_XMSS_OID) return 0;
    /* Indices 0..(2^10 - 1) are representable; 1023 is the exhausted
     * marker in our wrapper (max usable signature index is 1022). */
    if (xmss_priv_index(priv) > 1023u) return 0;
    return 1;
}

int cra_xmss_private_valid(const uint8_t *priv, size_t priv_len) {
    return xmss_priv_struct_valid(priv, priv_len);
}

int cra_xmss_private_public(const uint8_t *priv, size_t priv_len,
                            uint8_t *pub, size_t pub_cap, size_t *pub_len) {
    if (!xmss_priv_struct_valid(priv, priv_len)) return -1;
    if (!pub || pub_cap < CRA_XMSS_PUB_BYTES) return -1;
    /* priv layout: OID(4) idx(4) sk_seed(32) sk_prf(32) root(32)
     * pub_seed(32); pub = OID || root || pub_seed. */
    memcpy(pub, priv, 4);
    memcpy(pub + 4, priv + 4 + 4 + 64, 32);
    memcpy(pub + 4 + 32, priv + 4 + 4 + 96, 32);
    if (pub_len) *pub_len = CRA_XMSS_PUB_BYTES;
    return 0;
}

int cra_xmss_keygen_seed(uint8_t **pub, size_t *pub_len,
                         uint8_t **priv, size_t *priv_len,
                         const uint8_t seed[96]) {
    xmss_params params;
    uint8_t *pk = NULL, *sk = NULL;
    uint8_t seed_copy[96];

    if (!pub || !pub_len || !priv || !priv_len || !seed) return -1;
    *pub = NULL; *pub_len = 0; *priv = NULL; *priv_len = 0;
    if (xmss_parse_oid(&params, CRA_XMSS_OID) != 0) return -1;
    if (params.pk_bytes != CRA_XMSS_PUB_BYTES - 4 ||
        params.sk_bytes != CRA_XMSS_PRIV_BYTES - 4 ||
        params.sig_bytes != CRA_XMSS_SIG_BYTES ||
        params.n != 32 || params.index_bytes != 4)
        return -1;
    pk = calloc(1, CRA_XMSS_PUB_BYTES);
    sk = calloc(1, CRA_XMSS_PRIV_BYTES);
    if (!pk || !sk) { free(pk); free(sk); return -1; }
    put_u32be(pk, CRA_XMSS_OID);
    put_u32be(sk, CRA_XMSS_OID);
    memcpy(seed_copy, seed, sizeof seed_copy);
    if (xmssmt_core_seed_keypair(&params, pk + 4, sk + 4, seed_copy) != 0) {
        wipe_bytes(seed_copy, sizeof seed_copy);
        free(pk); free(sk);
        return -1;
    }
    wipe_bytes(seed_copy, sizeof seed_copy);
    *pub = pk; *pub_len = CRA_XMSS_PUB_BYTES;
    *priv = sk; *priv_len = CRA_XMSS_PRIV_BYTES;
    return 0;
}

int cra_xmss_keygen(uint8_t **pub, size_t *pub_len,
                    uint8_t **priv, size_t *priv_len) {
    uint8_t seed[96];
    int rc;
    if (!pub || !pub_len || !priv || !priv_len) return -1;
    if (cra_random_bytes(seed, sizeof seed) != 0) return -1;
    rc = cra_xmss_keygen_seed(pub, pub_len, priv, priv_len, seed);
    wipe_bytes(seed, sizeof seed);
    return rc;
}

int cra_xmss_sign(uint8_t *priv, size_t priv_len,
                  const uint8_t *msg, size_t msg_len,
                  uint8_t *sig, size_t sig_cap, size_t *sig_len) {
    xmss_params params;
    uint8_t sk_copy[CRA_XMSS_PRIV_BYTES];
    uint8_t pub_core[CRA_XMSS_PUB_BYTES - 4];
    uint8_t *sm = NULL, *mout = NULL;
    unsigned long long smlen = 0, vmlen = 0;
    const uint8_t *m;
    size_t total;
    int rc = -1;

    if (sig_len) *sig_len = 0;
    if (!priv || priv_len != CRA_XMSS_PRIV_BYTES || !sig ||
        sig_cap < CRA_XMSS_SIG_BYTES || (!msg && msg_len))
        return -1;
    if (!xmss_priv_struct_valid(priv, priv_len)) return -1;
    if (xmss_priv_index(priv) >= CRA_XMSS_MAX_SIGNATURES) return -1;
    if (msg_len > (size_t)-1 - CRA_XMSS_SIG_BYTES) return -1;
    if (xmss_parse_oid(&params, CRA_XMSS_OID) != 0) return -1;
    if (params.sig_bytes != CRA_XMSS_SIG_BYTES ||
        params.sk_bytes != CRA_XMSS_PRIV_BYTES - 4)
        return -1;
    total = CRA_XMSS_SIG_BYTES + msg_len;
    sm = malloc(total ? total : 1);
    if (!sm) return -1;
    memcpy(sk_copy, priv, CRA_XMSS_PRIV_BYTES);
    m = empty_msg(msg);
    if (xmss_core_sign(&params, sk_copy + 4, sm, &smlen,
                       m, (unsigned long long)msg_len) != 0 ||
        smlen != (unsigned long long)total)
        goto cleanup;
    /* Self-verify the fresh signature against the public root/seeds stored
     * in the private blob (catches corrupted secret material fail-closed). */
    memcpy(pub_core, sk_copy + 72, 32);      /* root */
    memcpy(pub_core + 32, sk_copy + 104, 32); /* pub_seed */
    mout = malloc(total ? total : 1);
    if (!mout) goto cleanup;
    if (xmss_core_sign_open(&params, mout, &vmlen, sm, smlen,
                            pub_core) != 0 ||
        vmlen != (unsigned long long)msg_len ||
        (msg_len && memcmp(mout, m, msg_len) != 0))
        goto cleanup;
    memcpy(sig, sm, CRA_XMSS_SIG_BYTES);
    memcpy(priv, sk_copy, CRA_XMSS_PRIV_BYTES);
    if (sig_len) *sig_len = CRA_XMSS_SIG_BYTES;
    rc = 0;

cleanup:
    wipe_bytes(sk_copy, sizeof sk_copy);
    wipe_bytes(pub_core, sizeof pub_core);
    if (sm) wipe_bytes(sm, total);
    if (mout) wipe_bytes(mout, total);
    free(sm);
    free(mout);
    return rc;
}

int cra_xmss_verify(const uint8_t *pub, size_t pub_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len) {
    xmss_params params;
    uint8_t *sm = NULL, *m = NULL;
    unsigned long long mlen = 0;
    size_t total;
    uint32_t idx;
    int rc = -1;

    if (!pub || !sig || pub_len != CRA_XMSS_PUB_BYTES ||
        sig_len != CRA_XMSS_SIG_BYTES || (!msg && msg_len))
        return -1;
    if (!cra_xmss_public_valid(pub, pub_len)) return -1;
    idx = get_u32be(sig);
    if (idx >= (1u << 10)) return -1;
    if (msg_len > (size_t)-1 - CRA_XMSS_SIG_BYTES) return -1;
    if (xmss_parse_oid(&params, CRA_XMSS_OID) != 0) return -1;
    if (params.sig_bytes != CRA_XMSS_SIG_BYTES ||
        params.pk_bytes != CRA_XMSS_PUB_BYTES - 4)
        return -1;
    total = CRA_XMSS_SIG_BYTES + msg_len;
    sm = malloc(total ? total : 1);
    m = malloc(total ? total : 1);
    if (!sm || !m) goto cleanup;
    memcpy(sm, sig, CRA_XMSS_SIG_BYTES);
    if (msg_len) memcpy(sm + CRA_XMSS_SIG_BYTES, msg, msg_len);
    if (xmss_core_sign_open(&params, m, &mlen, sm,
                            (unsigned long long)total, pub + 4) != 0)
        goto cleanup;
    if (mlen != (unsigned long long)msg_len) goto cleanup;
    if (msg_len && memcmp(m, msg, msg_len) != 0) goto cleanup;
    rc = 0;

cleanup:
    if (sm) { wipe_bytes(sm, total); free(sm); }
    if (m) { wipe_bytes(m, total); free(m); }
    return rc;
}
