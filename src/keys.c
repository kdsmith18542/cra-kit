// SPDX-License-Identifier: Apache-2.0
/*
 * Key & signature serialization for cra-kit.
 *  - Ed25519 keys: PKCS#8 / SPKI PEM (OpenSSL interoperable).
 *  - ML-DSA-65 and stateful HSS/LMS + XMSS keys: CRA-KIT PEM labels
 *    wrapping raw key bytes.
 *  - Optional private key encryption: Argon2id + XChaCha20-Poly1305
 *    (Monocypher). Passphrase comes from CRA_KIT_PASSPHRASE or
 *    CRA_KIT_PASSPHRASE_FILE when loading.
 *  - Signatures: detached Ed25519 hex/base64 and DSSE envelopes with an
 *    "alg" field per signature (ed25519 / ml-dsa-65 / hss-lms / xmss),
 *    threshold counting of distinct valid signatures, keyring revocation
 *    (legacy revoked.txt and DSSE-signed revoked.json.dsse.json).
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <limits.h>
#include "keys.h"
#include "crypto.h"
#include "ed25519.h"
#include "util.h"
#include "monocypher.h"
#include "pkcs11_provider.h"

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int cra_b64_encode(const unsigned char *in, size_t n, char *out, size_t out_sz) {
    size_t i, o = 0;
    for (i = 0; i < n; i += 3) {
        unsigned int v = (unsigned int)in[i] << 16;
        int have1 = i + 1 < n, have2 = i + 2 < n;
        if (have1) v |= (unsigned int)in[i + 1] << 8;
        if (have2) v |= (unsigned int)in[i + 2];
        if (o + 5 > out_sz) return -1;
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = have1 ? B64[(v >> 6) & 63] : '=';
        out[o++] = have2 ? B64[v & 63] : '=';
    }
    if (o >= out_sz) return -1;
    out[o] = '\0';
    return (int)o;
}

static int b64val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int cra_b64_decode(const char *in, size_t n, unsigned char *out, size_t out_sz) {
    size_t i, o = 0;
    unsigned int acc = 0;
    int bits = 0, pad = 0;
    for (i = 0; i < n; i++) {
        int c = (unsigned char)in[i];
        int v;
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        if (c == '=') { pad++; continue; }
        if (pad) return -1;
        v = b64val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= out_sz) return -1;
            out[o++] = (unsigned char)((acc >> bits) & 0xff);
        }
        if (bits == 0) acc = 0;
        else acc &= (1u << bits) - 1u;
    }
    if (bits >= 6) return -1;
    if (pad > 2) return -1;
    return (int)o;
}

/* PKCS#8 PrivateKeyInfo for Ed25519 (RFC 8410):
 * 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 || seed[32] */
static const unsigned char PKCS8_PREFIX[16] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
/* SubjectPublicKeyInfo for Ed25519: 30 2a 30 05 06 03 2b 65 70 03 21 00 || pk[32] */
static const unsigned char SPKI_PREFIX[12] = {
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
    0x70, 0x03, 0x21, 0x00};

#define LABEL_ED_PRIV "PRIVATE KEY"
#define LABEL_ED_PRIV_ENC "CRA-KIT ENCRYPTED PRIVATE KEY"
#define LABEL_ED_PUB "PUBLIC KEY"
#define LABEL_PQ_PRIV "CRA-KIT ML-DSA-65 PRIVATE KEY"
#define LABEL_PQ_PRIV_ENC "CRA-KIT ML-DSA-65 ENCRYPTED PRIVATE KEY"
#define LABEL_PQ_PUB "CRA-KIT ML-DSA-65 PUBLIC KEY"
#define PQ_PRIV_PLAIN (CRA_MLDSA_SK_BYTES + CRA_MLDSA_PK_BYTES)

static int write_file_mode(const char *path, const char *data, mode_t mode) {
    size_t len = strlen(data), off = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return -1;
    if (fchmod(fd, mode) != 0) { close(fd); return -1; }
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

/* Key material storage backend: files by default, or a PKCS#11 token when
 * the path has the form pkcs11:LABEL. */
int cra_key_path_is_pkcs11(const char *path) {
    return cra_pkcs11_is_path(path);
}

int cra_key_path_is_pkcs11_key(const char *path) {
    return cra_pkcs11_is_key_path(path);
}

int cra_key_path_exists(const char *path) {
    if (!path || !*path) return 0;
    if (cra_pkcs11_is_path(path)) return cra_pkcs11_exists(path);
    if (cra_pkcs11_is_key_path(path)) return cra_pkcs11_key_exists(path);
    return access(path, F_OK) == 0 ? 1 : 0;
}

int cra_key_generate_pkcs11_ed25519(const char *path, uint8_t pk[32]) {
    if (!pk || !cra_pkcs11_is_key_path(path)) return -1;
    return cra_pkcs11_key_generate(path, pk);
}

static int key_read_text(const char *path, size_t cap, char **out, size_t *len) {
    if (len) *len = 0;
    if (out) *out = NULL;
    if (!path || !out) return -1;
    if (cra_pkcs11_is_key_path(path)) return -1;
    if (cra_pkcs11_is_path(path)) {
        char *buf = NULL;
        size_t blen = 0;
        if (cra_pkcs11_load(path, &buf, &blen) != 0) return -1;
        if (blen > cap) {
            crypto_wipe(buf, blen);
            free(buf);
            return -1;
        }
        *out = buf;
        if (len) *len = blen;
        return 0;
    }
    *out = cra_read_file(path, cap, len);
    return *out ? 0 : -1;
}

static int key_write_pem(const char *path, const char *pem, size_t len,
                         mode_t mode) {
    if (cra_pkcs11_is_key_path(path)) return -1;
    if (cra_pkcs11_is_path(path))
        return cra_pkcs11_store(path, pem, len);
    return write_file_mode(path, pem, mode);
}

static int pem_serialize(const char *label, const unsigned char *der,
                         size_t der_len, char **out, size_t *out_len) {
    size_t b64cap = ((der_len + 2) / 3) * 4 + 1;
    size_t pemcap;
    char *b64 = malloc(b64cap);
    char *pem;
    int w;
    if (!b64) return -1;
    if (cra_b64_encode(der, der_len, b64, b64cap) < 0) { free(b64); return -1; }
    pemcap = strlen(label) * 2 + strlen(b64) + 64;
    pem = malloc(pemcap);
    if (!pem) { free(b64); return -1; }
    w = snprintf(pem, pemcap, "-----BEGIN %s-----\n%s\n-----END %s-----\n",
                 label, b64, label);
    free(b64);
    if (w < 0 || (size_t)w >= pemcap) { free(pem); return -1; }
    *out = pem;
    if (out_len) *out_len = (size_t)w;
    return 0;
}

static int pem_write(const char *path, const char *label,
                     const unsigned char *der, size_t der_len, mode_t mode) {
    char *pem = NULL;
    size_t plen = 0;
    int rc;
    if (pem_serialize(label, der, der_len, &pem, &plen) != 0) return -1;
    rc = key_write_pem(path, pem, plen, mode);
    crypto_wipe(pem, plen);
    free(pem);
    return rc;
}

static int pem_body_span(const char *text, const char *label,
                         const char **start, size_t *len) {
    char begin[96], end[96];
    const char *b, *e;
    if (snprintf(begin, sizeof begin, "-----BEGIN %s-----", label) >= (int)sizeof begin)
        return -1;
    if (snprintf(end, sizeof end, "-----END %s-----", label) >= (int)sizeof end)
        return -1;
    b = strstr(text, begin);
    if (!b) return -1;
    b += strlen(begin);
    e = strstr(b, end);
    if (!e) return -1;
    *start = b;
    *len = (size_t)(e - b);
    return 0;
}

/* ---- optional private-key encryption (Argon2id + XChaCha20-Poly1305) ---- */

#define ENC_OVERHEAD 61u /* "CKEP1" (5) + salt (16) + nonce (24) + mac (16) */
#define ARGON2_BLOCKS 16384u
#define ARGON2_PASSES 3u

static int get_passphrase(char *out, size_t out_sz) {
    const char *p = getenv("CRA_KIT_PASSPHRASE");
    if (p && *p) {
        if (strlen(p) + 1 > out_sz) return -1;
        memcpy(out, p, strlen(p) + 1);
        return 0;
    }
    const char *f = getenv("CRA_KIT_PASSPHRASE_FILE");
    if (f && *f) {
        size_t len = 0;
        char *t = cra_read_file(f, 4096, &len);
        int rc = -1;
        if (!t) return -1;
        while (len && (t[len - 1] == '\n' || t[len - 1] == '\r')) t[--len] = '\0';
        if (len && len + 1 <= out_sz) { memcpy(out, t, len + 1); rc = 0; }
        crypto_wipe(t, len);
        free(t);
        return rc;
    }
    return -1;
}

static int derive_key(const char *pass, const uint8_t salt[16], uint8_t key[32]) {
    size_t work_size = (size_t)ARGON2_BLOCKS * 1024u;
    void *work = malloc(work_size);
    crypto_argon2_config cfg;
    crypto_argon2_inputs in;
    if (!work) return -1;
    cfg.algorithm = CRYPTO_ARGON2_ID;
    cfg.nb_blocks = ARGON2_BLOCKS;
    cfg.nb_passes = ARGON2_PASSES;
    cfg.nb_lanes = 1;
    in.pass = (const uint8_t *)pass;
    in.salt = salt;
    in.pass_size = (uint32_t)strlen(pass);
    in.salt_size = 16;
    crypto_argon2(key, 32, work, cfg, in, crypto_argon2_no_extras);
    crypto_wipe(work, work_size);
    free(work);
    return 0;
}

static int serialize_encrypted_pem(const char *label, const uint8_t *plain,
                                   size_t plen, const char *pass,
                                   char **out, size_t *out_len) {
    size_t total = ENC_OVERHEAD + plen;
    uint8_t *blob = malloc(total);
    uint8_t key[32];
    int rc;
    if (!blob) return -1;
    memcpy(blob, "CKEP1", 5);
    if (cra_random_bytes(blob + 5, 16) != 0 ||
        cra_random_bytes(blob + 21, 24) != 0 ||
        derive_key(pass, blob + 5, key) != 0) {
        free(blob);
        return -1;
    }
    crypto_aead_lock(blob + 45, blob + 45 + plen, key, blob + 21,
                     NULL, 0, plain, plen);
    crypto_wipe(key, sizeof key);
    rc = pem_serialize(label, blob, total, out, out_len);
    crypto_wipe(blob, total);
    free(blob);
    return rc;
}

static int write_encrypted_pem(const char *path, const char *label,
                               const uint8_t *plain, size_t plen, const char *pass) {
    char *pem = NULL;
    size_t plen_pem = 0;
    int rc;
    if (serialize_encrypted_pem(label, plain, plen, pass, &pem, &plen_pem) != 0)
        return -1;
    rc = key_write_pem(path, pem, plen_pem, 0600);
    crypto_wipe(pem, plen_pem);
    free(pem);
    return rc;
}

static int decrypt_encrypted_pem_with_pass(const char *text, const char *label,
                                           uint8_t *plain, size_t plain_sz,
                                           size_t *out_len, const char *pass) {
    const char *body;
    size_t blen, cap, plen;
    unsigned char *blob;
    int n;
    uint8_t key[32];
    int rc;

    if (pem_body_span(text, label, &body, &blen) != 0) return -1;
    cap = (blen / 4 + 1) * 3;
    blob = malloc(cap ? cap : 1);
    if (!blob) return -1;
    n = cra_b64_decode(body, blen, blob, cap);
    if (n < 0 || (size_t)n < ENC_OVERHEAD + 1 || memcmp(blob, "CKEP1", 5) != 0) {
        free(blob);
        return -1;
    }
    plen = (size_t)n - ENC_OVERHEAD;
    if (plen > plain_sz) { crypto_wipe(blob, (size_t)n); free(blob); return -1; }
    if (derive_key(pass, blob + 5, key) != 0) {
        crypto_wipe(blob, (size_t)n);
        free(blob);
        return -1;
    }
    rc = crypto_aead_unlock(plain, blob + 45 + plen, key, blob + 21,
                            NULL, 0, blob + 45, plen);
    crypto_wipe(key, sizeof key);
    if (rc != 0) {
        fprintf(stderr, "key: cannot decrypt private key (wrong passphrase or corrupted key)\n");
        crypto_wipe(plain, plain_sz);
        crypto_wipe(blob, (size_t)n);
        free(blob);
        return -1;
    }
    if (out_len) *out_len = plen;
    crypto_wipe(blob, (size_t)n);
    free(blob);
    return 0;
}

static int read_encrypted_pem(const char *text, const char *label,
                              uint8_t *plain, size_t plain_sz, size_t *out_len) {
    char pass[256];
    int rc;
    if (get_passphrase(pass, sizeof pass) != 0) {
        fprintf(stderr, "key: encrypted private key requires CRA_KIT_PASSPHRASE "
                        "or CRA_KIT_PASSPHRASE_FILE\n");
        return -1;
    }
    rc = decrypt_encrypted_pem_with_pass(text, label, plain, plain_sz,
                                         out_len, pass);
    crypto_wipe(pass, sizeof pass);
    return rc;
}

/* ---- Ed25519 key files ---- */

int cra_key_save_private(const char *path, const uint8_t seed[32]) {
    unsigned char der[48];
    memcpy(der, PKCS8_PREFIX, sizeof(PKCS8_PREFIX));
    memcpy(der + sizeof(PKCS8_PREFIX), seed, 32);
    return pem_write(path, LABEL_ED_PRIV, der, sizeof(der), 0600);
}

int cra_key_save_private_enc(const char *path, const uint8_t seed[32], const char *passphrase) {
    if (!passphrase || !*passphrase) return -1;
    return write_encrypted_pem(path, LABEL_ED_PRIV_ENC, seed, 32, passphrase);
}

int cra_key_save_public(const char *path, const uint8_t pk[32]) {
    unsigned char der[44];
    memcpy(der, SPKI_PREFIX, sizeof(SPKI_PREFIX));
    memcpy(der + sizeof(SPKI_PREFIX), pk, 32);
    return pem_write(path, LABEL_ED_PUB, der, sizeof(der), 0644);
}

int cra_key_load_private(const char *path, uint8_t seed[32]) {
    size_t len = 0;
    char *text = NULL;
    if (key_read_text(path, 64 * 1024, &text, &len) != 0) return -1;
    const char *body;
    size_t blen;
    int rc = -1;
    if (!text) return -1;
    if (pem_body_span(text, LABEL_ED_PRIV, &body, &blen) == 0) {
        unsigned char der[128];
        int n = cra_b64_decode(body, blen, der, sizeof der);
        if (n == 48 && memcmp(der, PKCS8_PREFIX, sizeof(PKCS8_PREFIX)) == 0) {
            memcpy(seed, der + sizeof(PKCS8_PREFIX), 32);
            rc = 0;
        }
        memset(der, 0, sizeof der);
    } else if (pem_body_span(text, LABEL_ED_PRIV_ENC, &body, &blen) == 0) {
        size_t outlen = 0;
        if (read_encrypted_pem(text, LABEL_ED_PRIV_ENC, seed, 32, &outlen) == 0 &&
            outlen == 32)
            rc = 0;
    }
    free(text);
    return rc;
}

int cra_key_load_public(const char *path, uint8_t pk[32]) {
    size_t len = 0;
    char *text = NULL;
    if (cra_pkcs11_is_key_path(path))
        return cra_pkcs11_key_public(path, pk);
    if (key_read_text(path, 64 * 1024, &text, &len) != 0) return -1;
    const char *body;
    size_t blen;
    unsigned char der[128];
    int rc = -1;
    if (!text) return -1;
    if (pem_body_span(text, LABEL_ED_PUB, &body, &blen) == 0) {
        int n = cra_b64_decode(body, blen, der, sizeof der);
        if (n == 44 && memcmp(der, SPKI_PREFIX, sizeof(SPKI_PREFIX)) == 0) {
            memcpy(pk, der + sizeof(SPKI_PREFIX), 32);
            rc = 0;
        }
    }
    free(text);
    return rc;
}

/* ---- ML-DSA-65 key files ---- */

int cra_mldsa_save_private(const char *path, const uint8_t sk[CRA_MLDSA_SK_BYTES],
                           const uint8_t pk[CRA_MLDSA_PK_BYTES]) {
    unsigned char blob[PQ_PRIV_PLAIN];
    memcpy(blob, sk, CRA_MLDSA_SK_BYTES);
    memcpy(blob + CRA_MLDSA_SK_BYTES, pk, CRA_MLDSA_PK_BYTES);
    return pem_write(path, LABEL_PQ_PRIV, blob, sizeof(blob), 0600);
}

int cra_mldsa_save_private_enc(const char *path, const uint8_t sk[CRA_MLDSA_SK_BYTES],
                               const uint8_t pk[CRA_MLDSA_PK_BYTES], const char *passphrase) {
    unsigned char blob[PQ_PRIV_PLAIN];
    if (!passphrase || !*passphrase) return -1;
    memcpy(blob, sk, CRA_MLDSA_SK_BYTES);
    memcpy(blob + CRA_MLDSA_SK_BYTES, pk, CRA_MLDSA_PK_BYTES);
    return write_encrypted_pem(path, LABEL_PQ_PRIV_ENC, blob, sizeof(blob), passphrase);
}

int cra_mldsa_save_public(const char *path, const uint8_t pk[CRA_MLDSA_PK_BYTES]) {
    return pem_write(path, LABEL_PQ_PUB, pk, CRA_MLDSA_PK_BYTES, 0644);
}

int cra_mldsa_load_private(const char *path, uint8_t sk[CRA_MLDSA_SK_BYTES],
                           uint8_t pk[CRA_MLDSA_PK_BYTES]) {
    size_t len = 0;
    char *text = NULL;
    const char *body;
    size_t blen, outlen = 0;
    if (key_read_text(path, 128 * 1024, &text, &len) != 0) return -1;
    unsigned char blob[PQ_PRIV_PLAIN];
    int rc = -1;
    if (!text) return -1;
    if (pem_body_span(text, LABEL_PQ_PRIV, &body, &blen) == 0) {
        int n = cra_b64_decode(body, blen, blob, sizeof blob);
        if (n == (int)sizeof blob) rc = 0;
    } else if (pem_body_span(text, LABEL_PQ_PRIV_ENC, &body, &blen) == 0) {
        if (read_encrypted_pem(text, LABEL_PQ_PRIV_ENC, blob, sizeof blob, &outlen) == 0 &&
            outlen == sizeof blob)
            rc = 0;
    }
    if (rc == 0) {
        memcpy(sk, blob, CRA_MLDSA_SK_BYTES);
        memcpy(pk, blob + CRA_MLDSA_SK_BYTES, CRA_MLDSA_PK_BYTES);
    }
    crypto_wipe(blob, sizeof blob);
    free(text);
    return rc;
}

int cra_mldsa_load_public(const char *path, uint8_t pk[CRA_MLDSA_PK_BYTES]) {
    size_t len = 0;
    char *text = NULL;
    if (key_read_text(path, 64 * 1024, &text, &len) != 0) return -1;
    const char *body;
    size_t blen;
    int rc = -1;
    if (!text) return -1;
    if (pem_body_span(text, LABEL_PQ_PUB, &body, &blen) == 0) {
        int n = cra_b64_decode(body, blen, pk, CRA_MLDSA_PK_BYTES);
        if (n == CRA_MLDSA_PK_BYTES) rc = 0;
    }
    free(text);
    return rc;
}

/* ---- HSS/LMS and XMSS key files ---- */

#define LABEL_LMS_PRIV "CRA-KIT HSS-LMS PRIVATE KEY"
#define LABEL_LMS_PRIV_ENC "CRA-KIT HSS-LMS ENCRYPTED PRIVATE KEY"
#define LABEL_LMS_PUB "CRA-KIT HSS-LMS PUBLIC KEY"
#define LABEL_XMSS_PRIV "CRA-KIT XMSS PRIVATE KEY"
#define LABEL_XMSS_PRIV_ENC "CRA-KIT XMSS ENCRYPTED PRIVATE KEY"
#define LABEL_XMSS_PUB "CRA-KIT XMSS PUBLIC KEY"

typedef int (*blob_valid_fn)(const uint8_t *, size_t);

static int stateful_load_private_file(const char *path,
                                      const char *label_plain,
                                      const char *label_enc,
                                      uint8_t *out, size_t out_cap,
                                      size_t exact_len, size_t *out_len,
                                      blob_valid_fn valid,
                                      int *encrypted,
                                      char *pass_out, size_t pass_out_sz) {
    size_t len = 0;
    char *text;
    const char *body;
    size_t blen;
    uint8_t tmp[1024];
    int rc = -1;

    if (!path || !*path || !out || out_cap < exact_len ||
        exact_len > sizeof tmp)
        return -1;
    if (out_len) *out_len = 0;
    if (encrypted) *encrypted = 0;
    if (pass_out && pass_out_sz) pass_out[0] = '\0';
    if (key_read_text(path, 64 * 1024, &text, &len) != 0) return -1;
    if (pem_body_span(text, label_plain, &body, &blen) == 0) {
        int n = cra_b64_decode(body, blen, tmp, sizeof tmp);
        if (n == (int)exact_len && (!valid || valid(tmp, exact_len))) {
            memcpy(out, tmp, exact_len);
            if (out_len) *out_len = exact_len;
            rc = 0;
        }
    } else if (pem_body_span(text, label_enc, &body, &blen) == 0) {
        char local_pass[256];
        const char *pass = local_pass;
        size_t plen = 0;
        if (pass_out && pass_out_sz) {
            if (get_passphrase(pass_out, pass_out_sz) != 0) {
                fprintf(stderr, "key: encrypted private key requires "
                                "CRA_KIT_PASSPHRASE or CRA_KIT_PASSPHRASE_FILE\n");
                crypto_wipe(tmp, sizeof tmp);
                free(text);
                return -1;
            }
            pass = pass_out;
        } else if (get_passphrase(local_pass, sizeof local_pass) != 0) {
            fprintf(stderr, "key: encrypted private key requires "
                            "CRA_KIT_PASSPHRASE or CRA_KIT_PASSPHRASE_FILE\n");
            crypto_wipe(tmp, sizeof tmp);
            free(text);
            return -1;
        }
        if (decrypt_encrypted_pem_with_pass(text, label_enc, tmp, sizeof tmp,
                                            &plen, pass) == 0 &&
            plen == exact_len && (!valid || valid(tmp, exact_len))) {
            memcpy(out, tmp, exact_len);
            if (out_len) *out_len = exact_len;
            if (encrypted) *encrypted = 1;
            rc = 0;
        }
        if (!(pass_out && pass_out_sz))
            crypto_wipe(local_pass, sizeof local_pass);
    }
    crypto_wipe(tmp, sizeof tmp);
    free(text);
    return rc;
}

static int stateful_load_public_file(const char *path, const char *label,
                                     uint8_t *out, size_t out_cap,
                                     size_t exact_len, size_t *out_len,
                                     blob_valid_fn valid) {
    size_t len = 0;
    char *text;
    const char *body;
    size_t blen;
    uint8_t tmp[1024];
    int rc = -1;

    if (!path || !*path || !out || out_cap < exact_len ||
        exact_len > sizeof tmp)
        return -1;
    if (out_len) *out_len = 0;
    if (key_read_text(path, 64 * 1024, &text, &len) != 0) return -1;
    if (pem_body_span(text, label, &body, &blen) == 0) {
        int n = cra_b64_decode(body, blen, tmp, sizeof tmp);
        if (n == (int)exact_len && (!valid || valid(tmp, exact_len))) {
            memcpy(out, tmp, exact_len);
            if (out_len) *out_len = exact_len;
            rc = 0;
        }
    }
    crypto_wipe(tmp, sizeof tmp);
    free(text);
    return rc;
}

static int stateful_save_private(const char *path, const char *label_plain,
                                 const char *label_enc,
                                 const uint8_t *priv, size_t priv_len,
                                 size_t exact_len, const char *passphrase) {
    if (!path || !*path || !priv || priv_len != exact_len) return -1;
    if (passphrase) {
        if (!*passphrase) return -1;
        return write_encrypted_pem(path, label_enc, priv, priv_len, passphrase);
    }
    return pem_write(path, label_plain, priv, priv_len, 0600);
}

static int stateful_save_public(const char *path, const char *label,
                                const uint8_t *pub, size_t pub_len,
                                size_t exact_len) {
    if (!path || !*path || !pub || pub_len != exact_len) return -1;
    return pem_write(path, label, pub, pub_len, 0644);
}

int cra_lms_save_private(const char *path, const uint8_t *priv, size_t priv_len) {
    return stateful_save_private(path, LABEL_LMS_PRIV, LABEL_LMS_PRIV_ENC,
                                 priv, priv_len, CRA_LMS_PRIV_BYTES, NULL);
}
int cra_lms_save_private_enc(const char *path, const uint8_t *priv,
                             size_t priv_len, const char *passphrase) {
    return stateful_save_private(path, LABEL_LMS_PRIV, LABEL_LMS_PRIV_ENC,
                                 priv, priv_len, CRA_LMS_PRIV_BYTES, passphrase);
}
int cra_lms_save_public(const char *path, const uint8_t *pub, size_t pub_len) {
    return stateful_save_public(path, LABEL_LMS_PUB, pub, pub_len,
                                CRA_LMS_PUB_BYTES);
}
int cra_lms_load_private(const char *path, uint8_t *priv, size_t priv_cap,
                         size_t *priv_len) {
    return stateful_load_private_file(path, LABEL_LMS_PRIV, LABEL_LMS_PRIV_ENC,
                                      priv, priv_cap, CRA_LMS_PRIV_BYTES,
                                      priv_len, cra_lms_private_valid,
                                      NULL, NULL, 0);
}
int cra_lms_load_public(const char *path, uint8_t *pub, size_t pub_cap,
                        size_t *pub_len) {
    return stateful_load_public_file(path, LABEL_LMS_PUB, pub, pub_cap,
                                     CRA_LMS_PUB_BYTES, pub_len,
                                     cra_lms_public_valid);
}
int cra_xmss_save_private(const char *path, const uint8_t *priv, size_t priv_len) {
    return stateful_save_private(path, LABEL_XMSS_PRIV, LABEL_XMSS_PRIV_ENC,
                                 priv, priv_len, CRA_XMSS_PRIV_BYTES, NULL);
}
int cra_xmss_save_private_enc(const char *path, const uint8_t *priv,
                              size_t priv_len, const char *passphrase) {
    return stateful_save_private(path, LABEL_XMSS_PRIV, LABEL_XMSS_PRIV_ENC,
                                 priv, priv_len, CRA_XMSS_PRIV_BYTES, passphrase);
}
int cra_xmss_save_public(const char *path, const uint8_t *pub, size_t pub_len) {
    return stateful_save_public(path, LABEL_XMSS_PUB, pub, pub_len,
                                CRA_XMSS_PUB_BYTES);
}
int cra_xmss_load_private(const char *path, uint8_t *priv, size_t priv_cap,
                          size_t *priv_len) {
    return stateful_load_private_file(path, LABEL_XMSS_PRIV,
                                      LABEL_XMSS_PRIV_ENC,
                                      priv, priv_cap, CRA_XMSS_PRIV_BYTES,
                                      priv_len, cra_xmss_private_valid,
                                      NULL, NULL, 0);
}
int cra_xmss_load_public(const char *path, uint8_t *pub, size_t pub_cap,
                         size_t *pub_len) {
    return stateful_load_public_file(path, LABEL_XMSS_PUB, pub, pub_cap,
                                     CRA_XMSS_PUB_BYTES, pub_len,
                                     cra_xmss_public_valid);
}

/* ---- keyid + detached signatures ---- */

void cra_keyid_bytes(const uint8_t *data, size_t len, char out[17]) {
    char hex[65];
    cra_sha256_hex(data, len, hex);
    memcpy(out, hex, 16);
    out[16] = '\0';
}

void cra_keyid_hex(const uint8_t pk[32], char out[17]) {
    cra_keyid_bytes(pk, 32, out);
}

int cra_sig_save(const char *path, const uint8_t sig[64]) {
    static const char HEXD[] = "0123456789abcdef";
    char buf[130];
    for (int i = 0; i < 64; i++) {
        buf[2 * i] = HEXD[sig[i] >> 4];
        buf[2 * i + 1] = HEXD[sig[i] & 15];
    }
    buf[128] = '\n';
    buf[129] = '\0';
    return write_file_mode(path, buf, 0644);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int cra_sig_load(const char *path, uint8_t sig[64]) {
    size_t len = 0;
    char *text = cra_read_file(path, 4096, &len);
    char clean[1024];
    size_t n = 0;
    int rc = -1;
    if (!text) return -1;
    for (size_t i = 0; i < len && n + 1 < sizeof(clean); i++) {
        char c = text[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        clean[n++] = c;
    }
    clean[n] = '\0';
    free(text);
    if (n == 128) {
        int ok = 1;
        for (int i = 0; i < 64; i++) {
            int hi = hexval((unsigned char)clean[2 * i]);
            int lo = hexval((unsigned char)clean[2 * i + 1]);
            if (hi < 0 || lo < 0) { ok = 0; break; }
            sig[i] = (uint8_t)((hi << 4) | lo);
        }
        if (ok) rc = 0;
    }
    if (rc != 0) {
        unsigned char bin[96];
        int m = cra_b64_decode(clean, n, bin, sizeof bin);
        if (m == 64) {
            memcpy(sig, bin, 64);
            rc = 0;
        }
    }
    return rc;
}

/* ---- DSSE ---- */

unsigned char *cra_dsse_pae(const char *payload_type, const unsigned char *payload,
                            size_t payload_len, size_t *out_len) {
    char prefix[600];
    int pn;
    size_t total;
    unsigned char *buf;
    if (!payload_type || !*payload_type) return NULL;
    pn = snprintf(prefix, sizeof(prefix), "DSSEv1 %zu %s %zu ",
                  strlen(payload_type), payload_type, payload_len);
    if (pn < 0 || (size_t)pn >= sizeof(prefix)) return NULL;
    total = (size_t)pn + payload_len;
    buf = malloc(total ? total : 1);
    if (!buf) return NULL;
    memcpy(buf, prefix, (size_t)pn);
    if (payload_len) memcpy(buf + pn, payload, payload_len);
    if (out_len) *out_len = total;
    return buf;
}

static int json_raw_string(const char *text, const char *key,
                           const char **start, size_t *len) {
    char pat[64];
    const char *p, *e;
    if (snprintf(pat, sizeof pat, "\"%s\"", key) >= (int)sizeof pat) return -1;
    p = strstr(text, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return -1;
    p++;
    e = strchr(p, '"');
    if (!e) return -1;
    *start = p;
    *len = (size_t)(e - p);
    return 0;
}

static int json_raw_string_between(const char *start, const char *end, const char *key,
                                   const char **val, size_t *vlen) {
    char pat[64];
    const char *p = start;
    if (snprintf(pat, sizeof pat, "\"%s\"", key) >= (int)sizeof pat) return -1;
    while (p < end) {
        const char *f = strstr(p, pat);
        const char *q;
        if (!f || f >= end) return -1;
        q = f + strlen(pat);
        if (q >= end) return -1;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')) q++;
            if (q < end && *q == '"') {
                const char *v = ++q;
                while (q < end && *q != '"') q++;
                if (q >= end) return -1;
                *val = v;
                *vlen = (size_t)(q - v);
                return 0;
            }
        }
        p = f + strlen(pat);
    }
    return -1;
}

typedef struct {
    char keyid[17];
    const char *alg;
    const uint8_t *sig;
    size_t siglen;
} dsse_entry_t;

static int dsse_write_entries(const char *path, const char *payload_type,
                              const unsigned char *payload, size_t payload_len,
                              const dsse_entry_t *entries, int nentries) {
    size_t b64_cap;
    char *p64;
    FILE *f;
    int ok = 1, first = 1;
    if (nentries < 0 || (nentries > 0 && !entries)) return -1;
    if (!payload && payload_len) return -1;
    if (payload_len > SIZE_MAX - 2 ||
        ((payload_len + 2) / 3) > (SIZE_MAX - 8) / 4)
        return -1;
    b64_cap = ((payload_len + 2) / 3) * 4 + 8;
    p64 = malloc(b64_cap);
    if (!p64) return -1;
    if (cra_b64_encode(payload, payload_len, p64, b64_cap) < 0) {
        free(p64);
        return -1;
    }
    f = fopen(path, "w");
    if (!f) { free(p64); return -1; }
    if (fprintf(f, "{\n  \"payloadType\": \"%s\",\n  \"payload\": \"%s\",\n"
                   "  \"signatures\": [", payload_type, p64) < 0) ok = 0;
    for (int i = 0; i < nentries && ok; i++) {
        const dsse_entry_t *e = &entries[i];
        size_t scap;
        char *s64;
        if (e->siglen > SIZE_MAX - 2 ||
            ((e->siglen + 2) / 3) > (SIZE_MAX - 1) / 4) { ok = 0; break; }
        scap = ((e->siglen + 2) / 3) * 4 + 1;
        s64 = malloc(scap);
        if (!s64) { ok = 0; break; }
        if (cra_b64_encode(e->sig, e->siglen, s64, scap) < 0) {
            free(s64);
            ok = 0;
            break;
        }
        if (fprintf(f, "%s\n    {\"keyid\": \"%s\", \"alg\": \"%s\", \"sig\": \"%s\"}",
                    first ? "" : ",", e->keyid, e->alg, s64) < 0)
            ok = 0;
        free(s64);
        first = 0;
    }
    if (ok && fprintf(f, "\n  ]\n}\n") < 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    free(p64);
    return ok ? 0 : -1;
}

int cra_dsse_write(const char *path, const char *payload_type,
                   const unsigned char *payload, size_t payload_len,
                   const uint8_t pk[32], const uint8_t sk[64]) {
    size_t pae_len = 0;
    unsigned char *pae;
    uint8_t sig[64];
    dsse_entry_t e;
    if (!pk || !sk) return -1;
    pae = cra_dsse_pae(payload_type, payload, payload_len, &pae_len);
    if (!pae) return -1;
    cra_ed25519_sign(pae, pae_len, sk, sig);
    crypto_wipe(pae, pae_len);
    free(pae);
    cra_keyid_hex(pk, e.keyid);
    e.alg = "ed25519";
    e.sig = sig;
    e.siglen = sizeof sig;
    return dsse_write_entries(path, payload_type, payload, payload_len, &e, 1);
}

int cra_dsse_write_external(const char *path, const char *payload_type,
                            const unsigned char *payload, size_t payload_len,
                            const char *keyid, const uint8_t sig[64]) {
    dsse_entry_t e;
    if (!path || !*path || !payload_type || !*payload_type || !keyid || !sig)
        return -1;
    if (strlen(keyid) != 16) return -1;
    for (int i = 0; i < 16; i++)
        if (hexval((unsigned char)keyid[i]) < 0) return -1;
    for (const char *p = payload_type; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\') return -1;
    }
    memcpy(e.keyid, keyid, 17);
    e.alg = "ed25519";
    e.sig = sig;
    e.siglen = 64;
    return dsse_write_entries(path, payload_type, payload, payload_len, &e, 1);
}

/* Ed25519-only DSSE verification (used for signed revocation lists). */
static int verify_dsse(const char *text, const uint8_t pk[32],
                       const unsigned char *data, size_t len) {
    char ptype[160] = "";
    const char *p64 = NULL;
    size_t p64len = 0, dec_cap, pae_len = 0;
    unsigned char *dec, *pae;
    int dn, rc = -1;

    if (!cra_json_get_string(text, "payloadType", ptype, sizeof ptype) || !ptype[0])
        return -1;
    if (json_raw_string(text, "payload", &p64, &p64len) != 0) return -1;
    dec_cap = (p64len / 4 + 1) * 3;
    dec = malloc(dec_cap ? dec_cap : 1);
    if (!dec) return -1;
    dn = cra_b64_decode(p64, p64len, dec, dec_cap);
    if (dn >= 0 && (size_t)dn == len && (len == 0 || memcmp(dec, data, len) == 0)) {
        pae = cra_dsse_pae(ptype, data, len, &pae_len);
        if (pae) {
            const char *cursor = text;
            for (;;) {
                const char *s64 = NULL;
                size_t s64len = 0;
                unsigned char sig[96];
                int sn;
                if (json_raw_string(cursor, "sig", &s64, &s64len) != 0) break;
                sn = cra_b64_decode(s64, s64len, sig, sizeof sig);
                if (sn == 64 && cra_ed25519_verify(pae, pae_len, pk, sig) == 0) {
                    rc = 0;
                    break;
                }
                cursor = s64 + s64len;
                if (!*cursor) break;
            }
            crypto_wipe(pae, pae_len);
            free(pae);
        }
    }
    free(dec);
    return rc;
}

static int load_pubkeys(const char *pubpath, uint8_t keys[][32], int cap) {
    struct stat st;
    int n = 0;
    if (cra_pkcs11_is_path(pubpath) || cra_pkcs11_is_key_path(pubpath)) {
        if (cap < 1 || cra_key_load_public(pubpath, keys[0]) != 0) return -1;
        return 1;
    }
    if (stat(pubpath, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(pubpath);
        struct dirent *e;
        if (!d) return -1;
        while ((e = readdir(d)) != NULL && n < cap) {
            char path[1024];
            if (e->d_name[0] == '.') continue;
            if (snprintf(path, sizeof path, "%s/%s", pubpath, e->d_name) >= (int)sizeof path)
                continue;
            if (cra_key_load_public(path, keys[n]) == 0) n++;
        }
        closedir(d);
        return n > 0 ? n : -1;
    }
    if (cra_key_load_public(pubpath, keys[0]) == 0) return 1;
    return -1;
}

static void dir_of_path(const char *path, char *out, size_t out_sz) {
    const char *slash = strrchr(path, '/');
    if (!slash) { snprintf(out, out_sz, "."); return; }
    size_t n = (size_t)(slash - path);
    if (n == 0) n = 1;
    if (n >= out_sz) n = out_sz - 1;
    memcpy(out, path, n);
    out[n] = '\0';
}

/* ---- stateful key locking + atomic state persistence ---- */

typedef struct {
    char *path;
    int fd;
} key_lock_t;

static int key_lock_acquire(const char *path, key_lock_t *lk) {
    size_t n = strlen(path) + 6;
    lk->path = NULL;
    lk->fd = -1;
    if (n < 6 || cra_pkcs11_is_key_path(path)) return -1;
    if (cra_pkcs11_is_path(path)) {
        const char *dir = getenv("XDG_RUNTIME_DIR");
        char hex[65];
        if (!dir || !*dir) dir = "/tmp";
        cra_sha256_hex(path, strlen(path), hex);
        lk->path = malloc(512);
        if (!lk->path) return -1;
        if (snprintf(lk->path, 512, "%s/cra-kit-pkcs11-%lu-%.16s.lock",
                     dir, (unsigned long)geteuid(), hex) >= 512) {
            free(lk->path);
            lk->path = NULL;
            return -1;
        }
        lk->fd = open(lk->path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    } else {
        lk->path = malloc(n);
        if (!lk->path) return -1;
        if (snprintf(lk->path, n, "%s.lock", path) >= (int)n) {
            free(lk->path);
            lk->path = NULL;
            return -1;
        }
        lk->fd = open(lk->path, O_RDWR | O_CREAT, 0600);
    }
    if (lk->fd < 0) {
        free(lk->path);
        lk->path = NULL;
        return -1;
    }
    while (flock(lk->fd, LOCK_EX) != 0) {
        if (errno == EINTR) continue;
        close(lk->fd);
        lk->fd = -1;
        free(lk->path);
        lk->path = NULL;
        return -1;
    }
    return 0;
}

static void key_lock_release(key_lock_t *lk) {
    if (lk->fd >= 0) {
        flock(lk->fd, LOCK_UN);
        close(lk->fd);
        lk->fd = -1;
    }
    free(lk->path);
    lk->path = NULL;
}

static int write_file_atomic_mode(const char *path, const char *data,
                                  size_t len, mode_t mode) {
    size_t plen = strlen(path);
    char *tmp;
    int fd;
    int ok = 1;
    size_t off = 0;
    char dir[1024];
    int dfd;

    if (plen == 0 || plen > SIZE_MAX - 16) return -1;
    tmp = malloc(plen + 16);
    if (!tmp) return -1;
    if (snprintf(tmp, plen + 16, "%s.tmp.XXXXXX", path) >= (int)(plen + 16)) {
        free(tmp);
        return -1;
    }
    fd = mkstemp(tmp);
    if (fd < 0) { free(tmp); return -1; }
    if (fchmod(fd, mode) != 0) ok = 0;
    while (ok && off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = 0;
            break;
        }
        if (w == 0) { ok = 0; break; }
        off += (size_t)w;
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    if (ok && rename(tmp, path) != 0) ok = 0;
    if (!ok) {
        unlink(tmp);
        free(tmp);
        return -1;
    }
    dir_of_path(path, dir, sizeof dir);
    dfd = open(dir, O_RDONLY);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    free(tmp);
    return 0;
}

typedef enum { SF_LMS = 0, SF_XMSS = 1 } sf_kind_t;

static int serialize_stateful_private_pem(sf_kind_t kind, const uint8_t *priv,
                                          size_t len, int encrypted,
                                          const char *pass,
                                          char **out, size_t *out_len) {
    if (kind == SF_LMS) {
        if (len != CRA_LMS_PRIV_BYTES) return -1;
        if (encrypted) {
            if (!pass || !*pass) return -1;
            return serialize_encrypted_pem(LABEL_LMS_PRIV_ENC, priv, len,
                                           pass, out, out_len);
        }
        return pem_serialize(LABEL_LMS_PRIV, priv, len, out, out_len);
    }
    if (len != CRA_XMSS_PRIV_BYTES) return -1;
    if (encrypted) {
        if (!pass || !*pass) return -1;
        return serialize_encrypted_pem(LABEL_XMSS_PRIV_ENC, priv, len,
                                       pass, out, out_len);
    }
    return pem_serialize(LABEL_XMSS_PRIV, priv, len, out, out_len);
}

static int persist_stateful_private(const char *path, sf_kind_t kind,
                                    const uint8_t *priv, size_t len,
                                    int encrypted, const char *pass) {
    char *pem = NULL;
    size_t plen = 0;
    int rc;
    if (serialize_stateful_private_pem(kind, priv, len, encrypted, pass,
                                       &pem, &plen) != 0)
        return -1;
    if (cra_pkcs11_is_path(path))
        rc = cra_pkcs11_store(path, pem, plen);
    else
        rc = write_file_atomic_mode(path, pem, plen, 0600);
    crypto_wipe(pem, plen);
    free(pem);
    return rc;
}

static int load_stateful_private_for_sign(const char *path, sf_kind_t kind,
                                          uint8_t *priv, size_t *priv_len,
                                          int *encrypted, char pass[256]) {
    if (kind == SF_LMS)
        return stateful_load_private_file(path, LABEL_LMS_PRIV,
                                          LABEL_LMS_PRIV_ENC,
                                          priv, CRA_LMS_PRIV_BYTES,
                                          CRA_LMS_PRIV_BYTES, priv_len,
                                          cra_lms_private_valid,
                                          encrypted, pass, 256);
    return stateful_load_private_file(path, LABEL_XMSS_PRIV,
                                      LABEL_XMSS_PRIV_ENC,
                                      priv, CRA_XMSS_PRIV_BYTES,
                                      CRA_XMSS_PRIV_BYTES, priv_len,
                                      cra_xmss_private_valid,
                                      encrypted, pass, 256);
}

/* Load + sign + atomically persist updated private state while holding an
 * exclusive flock on <keypath>.lock. Any failure discards the signature and
 * never leaves a partial key file. */
static int sign_stateful_file(const char *keypath, sf_kind_t kind,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t *sig, size_t sig_cap, size_t *sig_len,
                              uint8_t *pub_out, size_t *pub_len_out) {
    key_lock_t lk;
    uint8_t priv[CRA_LMS_PRIV_BYTES];
    uint8_t pub[CRA_XMSS_PUB_BYTES];
    char pass[256];
    size_t priv_len = 0, publen = 0;
    size_t expected_sig = kind == SF_LMS ? CRA_LMS_SIG_BYTES : CRA_XMSS_SIG_BYTES;
    int encrypted = 0, rc = -1;

    if (sig_len) *sig_len = 0;
    if (!keypath || !*keypath || !sig || sig_cap < expected_sig ||
        !pub_out || !pub_len_out)
        return -1;
    memset(priv, 0, sizeof priv);
    memset(pub, 0, sizeof pub);
    pass[0] = '\0';
    if (key_lock_acquire(keypath, &lk) != 0) return -1;
    if (load_stateful_private_for_sign(keypath, kind, priv, &priv_len,
                                       &encrypted, pass) != 0)
        goto out;
    if (kind == SF_LMS) {
        if (cra_lms_private_public(priv, priv_len, pub, sizeof pub,
                                   &publen) != 0)
            goto out;
        if (cra_lms_sign(priv, priv_len, msg, msg_len,
                         sig, sig_cap, sig_len) != 0)
            goto out;
    } else {
        if (cra_xmss_private_public(priv, priv_len, pub, sizeof pub,
                                    &publen) != 0)
            goto out;
        if (cra_xmss_sign(priv, priv_len, msg, msg_len,
                          sig, sig_cap, sig_len) != 0)
            goto out;
    }
    if (persist_stateful_private(keypath, kind, priv, priv_len,
                                 encrypted, pass) != 0) {
        crypto_wipe(sig, expected_sig);
        if (sig_len) *sig_len = 0;
        goto out;
    }
    memcpy(pub_out, pub, publen);
    *pub_len_out = publen;
    rc = 0;

out:
    crypto_wipe(priv, sizeof priv);
    crypto_wipe(pub, sizeof pub);
    crypto_wipe(pass, sizeof pass);
    key_lock_release(&lk);
    return rc;
}

/* ---- revocation lists ---- */

/* Upper bound on revoked keyids held in memory. Lists larger than this fail
 * closed instead of silently dropping entries. */
#define CRA_REVLIST_MAX 100000
#define CRA_REVOCATION_PAYLOAD_TYPE "application/vnd.cra-kit.revocation+json"

typedef struct {
    char (*ids)[17];
    int n;
    int cap;
} revlist_t;

static long g_min_revocation_version = 0;

void cra_set_min_revocation_version(long v) {
    g_min_revocation_version = v > 0 ? v : 0;
}

static void revlist_free(revlist_t *rl) {
    free(rl->ids);
    rl->ids = NULL;
    rl->n = 0;
    rl->cap = 0;
}

static int is_hex_char(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* Adds the first 16 hex characters of id. Returns -1 (fail closed) for an
 * entry that is not a keyid or when the list cannot hold it. */
static int revlist_add(revlist_t *rl, const char *id, size_t len) {
    char kid[17];
    if (len < 16) return -1;
    for (int i = 0; i < 16; i++) {
        char c = id[i];
        if (!is_hex_char(c)) return -1;
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        kid[i] = c;
    }
    for (size_t i = 16; i < len; i++)
        if (!is_hex_char(id[i])) return -1;
    kid[16] = '\0';
    for (int i = 0; i < rl->n; i++)
        if (strcmp(rl->ids[i], kid) == 0) return 0;
    if (rl->n >= rl->cap) {
        int ncap = rl->cap ? rl->cap * 2 : 64;
        char (*nids)[17];
        if (rl->cap >= CRA_REVLIST_MAX) return -1;
        if (ncap > CRA_REVLIST_MAX) ncap = CRA_REVLIST_MAX;
        nids = realloc(rl->ids, (size_t)ncap * sizeof *nids);
        if (!nids) return -1;
        rl->ids = nids;
        rl->cap = ncap;
    }
    memcpy(rl->ids[rl->n], kid, 17);
    rl->n++;
    return 0;
}

/* Reads a non-negative integer member "key" from a JSON object. */
static int json_get_uint(const char *json, const char *key, long *out) {
    char pat[64];
    const char *p;
    long v = 0;
    int digits = 0;
    if (snprintf(pat, sizeof pat, "\"%s\"", key) >= (int)sizeof pat) return -1;
    p = strstr(json, pat);
    if (!p || strstr(p + 1, pat)) return -1; /* missing or duplicated */
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    while (*p >= '0' && *p <= '9') {
        if (v > (LONG_MAX - 9) / 10) return -1;
        v = v * 10 + (*p - '0');
        p++;
        digits++;
    }
    if (!digits) return -1;
    if (*p != ',' && *p != '}' && *p != ' ' && *p != '\t' &&
        *p != '\n' && *p != '\r')
        return -1;
    *out = v;
    return 0;
}

static int valid_ymd(const char *s) {
    if (strlen(s) != 10 || s[4] != '-' || s[7] != '-') return 0;
    for (int i = 0; i < 10; i++) {
        if (i == 4 || i == 7) continue;
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    int m = (s[5] - '0') * 10 + (s[6] - '0');
    int d = (s[8] - '0') * 10 + (s[9] - '0');
    return m >= 1 && m <= 12 && d >= 1 && d <= 31;
}

/* Signed revocation list: <dir>/revoked.json.dsse.json signed by the
 * Ed25519 key in <dir>/revocation.pub.pem, payloadType
 * application/vnd.cra-kit.revocation+json. Payload is JSON
 * {"version":N,"expires":"YYYY-MM-DD","revoked":["<keyid>",...]}.
 * version must be a positive integer (and at least the value set with
 * cra_set_min_revocation_version); a list past its expires date is
 * rejected so an old list cannot be replayed indefinitely.
 * Returns 0 if absent or valid, -1 if present but invalid (fail closed). */
static int revlist_load_signed(const char *dir, revlist_t *rl) {
    char jp[1200], pkp[1200];
    char ptype[160] = "", expires[32] = "", today[11];
    uint8_t revpk[32];
    size_t len = 0;
    char *env, *dec;
    const char *p64 = NULL, *rp, *q;
    size_t p64len = 0, cap;
    long version = 0;
    int dn, ok = 0;

    if (snprintf(jp, sizeof jp, "%s/revoked.json.dsse.json", dir) >= (int)sizeof jp)
        return -1;
    if (access(jp, F_OK) != 0) return 0;
    if (snprintf(pkp, sizeof pkp, "%s/revocation.pub.pem", dir) >= (int)sizeof pkp)
        return -1;
    if (cra_key_load_public(pkp, revpk) != 0) return -1;
    env = cra_read_file(jp, 1024 * 1024, &len);
    if (!env) return -1;
    if (!cra_json_get_string(env, "payloadType", ptype, sizeof ptype) ||
        strcmp(ptype, CRA_REVOCATION_PAYLOAD_TYPE) != 0) {
        fprintf(stderr, "revocation: %s must have payloadType %s\n", jp,
                CRA_REVOCATION_PAYLOAD_TYPE);
        free(env);
        return -1;
    }
    if (json_raw_string(env, "payload", &p64, &p64len) != 0) { free(env); return -1; }
    cap = (p64len / 4 + 1) * 3;
    dec = malloc(cap + 1);
    if (!dec) { free(env); return -1; }
    dn = cra_b64_decode(p64, p64len, (unsigned char *)dec, cap);
    if (dn < 0) { free(dec); free(env); return -1; }
    dec[dn] = '\0';
    if (memchr(dec, '\0', (size_t)dn) ||
        verify_dsse(env, revpk, (const unsigned char *)dec, (size_t)dn) != 0) {
        free(dec); free(env); return -1;
    }
    if (json_get_uint(dec, "version", &version) != 0 || version < 1) {
        fprintf(stderr, "revocation: %s payload needs a positive integer "
                        "\"version\"\n", jp);
        goto done;
    }
    if (version < g_min_revocation_version) {
        fprintf(stderr, "revocation: %s has version %ld, older than the "
                        "required minimum %ld\n", jp, version,
                g_min_revocation_version);
        goto done;
    }
    if (!cra_json_get_string(dec, "expires", expires, sizeof expires) ||
        !valid_ymd(expires)) {
        fprintf(stderr, "revocation: %s payload needs \"expires\" as "
                        "YYYY-MM-DD\n", jp);
        goto done;
    }
    cra_today(today);
    if (strcmp(today, expires) > 0) {
        fprintf(stderr, "revocation: %s expired on %s; re-sign a current "
                        "list\n", jp, expires);
        goto done;
    }
    rp = strstr(dec, "\"revoked\"");
    if (rp && !strstr(rp + 1, "\"revoked\"")) {
        q = strchr(rp, '[');
        if (q) {
            q++;
            for (;;) {
                while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r' || *q == ',') q++;
                if (*q == ']') { ok = 1; break; }
                if (*q != '"') break;
                q++;
                const char *s = q;
                while (*q && *q != '"') q++;
                if (*q != '"') break;
                if (revlist_add(rl, s, (size_t)(q - s)) != 0) {
                    fprintf(stderr, "revocation: %s has an invalid keyid "
                                    "entry or too many entries\n", jp);
                    break;
                }
                q++;
            }
        }
    }
done:
    free(dec);
    free(env);
    return ok ? 0 : -1;
}

/* Legacy revoked.txt: one keyid per line, '#' comments. Returns 0 if absent
 * or valid, -1 if present but unreadable or malformed (fail closed). */
static int revlist_load_txt(const char *dir, revlist_t *rl) {
    char path[1200];
    size_t len = 0, i = 0;
    char *text;
    if (snprintf(path, sizeof path, "%s/revoked.txt", dir) >= (int)sizeof path) return -1;
    if (access(path, F_OK) != 0) return 0;
    text = cra_read_file(path, 4u * 1024u * 1024u, &len);
    if (!text) {
        fprintf(stderr, "revocation: cannot read %s\n", path);
        return -1;
    }
    while (i < len) {
        size_t start;
        while (i < len && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' ||
                           text[i] == '\n' || text[i] == ',')) i++;
        if (i >= len) break;
        if (text[i] == '#') { while (i < len && text[i] != '\n') i++; continue; }
        start = i;
        while (i < len && text[i] != ' ' && text[i] != '\t' && text[i] != '\r' &&
               text[i] != '\n' && text[i] != ',' && text[i] != '#') i++;
        if (revlist_add(rl, text + start, i - start) != 0) {
            fprintf(stderr, "revocation: %s has an invalid keyid entry or "
                            "too many entries\n", path);
            free(text);
            return -1;
        }
    }
    free(text);
    return 0;
}

static int revlist_load(const char *dir, revlist_t *rl) {
    rl->ids = NULL;
    rl->n = 0;
    rl->cap = 0;
    if (revlist_load_signed(dir, rl) != 0) return -1;
    if (revlist_load_txt(dir, rl) != 0) return -1;
    return 0;
}

static int revlist_has(const revlist_t *rl, const char *kid) {
    for (int i = 0; i < rl->n; i++)
        if (strcmp(rl->ids[i], kid) == 0) return 1;
    return 0;
}

/* Thresholds count distinct signing keys, not distinct signature values:
 * ML-DSA-65 is hedged and HSS/LMS and XMSS advance state per signature, so
 * one key can produce many different valid signatures over the same PAE. */
static int signer_seen(char seen[][65], int nseen, const char *signer) {
    for (int i = 0; i < nseen; i++)
        if (strcmp(seen[i], signer) == 0) return 1;
    return 0;
}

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
                             int *valid_xmss_out) {
    uint8_t keys[64][32];
    uint8_t pqpk[CRA_MLDSA_PK_BYTES];
    uint8_t lmspk[CRA_LMS_PUB_BYTES];
    uint8_t xmsspk[CRA_XMSS_PUB_BYTES];
    size_t lmspk_len = 0, xmsspk_len = 0;
    char pqkid[17] = "", lmskid[17] = "", xmsskid[17] = "";
    char revdir[1024] = ".";
    int revdir_set = 0;
    revlist_t rl = {NULL, 0, 0};
    char *text = NULL;
    unsigned char *dec = NULL;
    unsigned char *pae = NULL;
    size_t textlen = 0;
    int nkeys = 0, pq_loaded = 0, lms_loaded = 0, xmss_loaded = 0;
    int min_req = min_sigs < 1 ? 1 : min_sigs;
    int valid_count = 0, revoked_match = 0, rc = -1;
    int cnt_ed = 0, cnt_pq = 0, cnt_lms = 0, cnt_xmss = 0;
    char first_kid[17] = "";
    const char *t;

    if (!sigpath || !*sigpath) goto cleanup;
    if (pubpath && *pubpath) {
        struct stat pst;
        if (cra_pkcs11_is_path(pubpath) || cra_pkcs11_is_key_path(pubpath)) {
            nkeys = load_pubkeys(pubpath, keys, 64);
            if (nkeys < 0) nkeys = 0;
            revdir_set = 1;
        } else {
            if (stat(pubpath, &pst) != 0) goto cleanup;
            nkeys = load_pubkeys(pubpath, keys, 64);
            if (nkeys < 0) nkeys = 0;
            if (S_ISDIR(pst.st_mode)) {
                if (snprintf(revdir, sizeof revdir, "%s", pubpath) >= (int)sizeof revdir)
                    goto cleanup;
            } else {
                dir_of_path(pubpath, revdir, sizeof revdir);
            }
            revdir_set = 1;
        }
    }
    if (pqpubpath && *pqpubpath) {
        if (cra_mldsa_load_public(pqpubpath, pqpk) != 0) goto cleanup;
        pq_loaded = 1;
        cra_keyid_bytes(pqpk, CRA_MLDSA_PK_BYTES, pqkid);
        if (!revdir_set) {
            dir_of_path(pqpubpath, revdir, sizeof revdir);
            revdir_set = 1;
        }
    }
    if (lmspubpath && *lmspubpath) {
        if (cra_lms_load_public(lmspubpath, lmspk, sizeof lmspk,
                                &lmspk_len) != 0 ||
            lmspk_len != CRA_LMS_PUB_BYTES)
            goto cleanup;
        lms_loaded = 1;
        cra_keyid_bytes(lmspk, lmspk_len, lmskid);
        if (!revdir_set) {
            dir_of_path(lmspubpath, revdir, sizeof revdir);
            revdir_set = 1;
        }
    }
    if (xmsspubpath && *xmsspubpath) {
        if (cra_xmss_load_public(xmsspubpath, xmsspk, sizeof xmsspk,
                                 &xmsspk_len) != 0 ||
            xmsspk_len != CRA_XMSS_PUB_BYTES)
            goto cleanup;
        xmss_loaded = 1;
        cra_keyid_bytes(xmsspk, xmsspk_len, xmsskid);
        if (!revdir_set) {
            dir_of_path(xmsspubpath, revdir, sizeof revdir);
            revdir_set = 1;
        }
    }
    if (nkeys == 0 && !pq_loaded && !lms_loaded && !xmss_loaded) goto cleanup;
    if (revlist_load(revdir, &rl) != 0) goto cleanup;

    text = cra_read_file(sigpath, 300u * 1024u * 1024u, &textlen);
    if (!text) goto cleanup;
    t = text;
    while (*t == ' ' || *t == '\t' || *t == '\n' || *t == '\r') t++;

    if (*t == '{') {
        char ptype[160] = "";
        const char *p64 = NULL;
        size_t p64len = 0, dec_cap, pae_len = 0;
        int dn;
        char seen[64][65];
        int nseen = 0;
        const char *cursor = t;

        if (!cra_json_get_string(t, "payloadType", ptype, sizeof ptype) || !ptype[0])
            goto cleanup;
        if (json_raw_string(t, "payload", &p64, &p64len) != 0) goto cleanup;
        if (p64len > 300u * 1024u * 1024u) goto cleanup;
        dec_cap = (p64len / 4 + 1) * 3;
        dec = malloc(dec_cap ? dec_cap : 1);
        if (!dec) goto cleanup;
        dn = cra_b64_decode(p64, p64len, dec, dec_cap);
        if (dn < 0 || (size_t)dn != len ||
            (len && (!data || memcmp(dec, data, len) != 0)))
            goto cleanup;
        pae = cra_dsse_pae(ptype, data, len, &pae_len);
        if (!pae) goto cleanup;

        for (;;) {
            const char *sigkey = strstr(cursor, "\"sig\"");
            const char *entry_start, *entry_end;
            const char *alg = NULL, *s64 = NULL;
            size_t alen = 0, s64len = 0, bcap;
            int algcode = 1, sn = -1, matched = 0, matched_alg = 0;
            char signer[65] = "";
            unsigned char *sigbuf;

            if (!sigkey) break;
            entry_start = sigkey;
            while (entry_start > cursor && entry_start[-1] != '{')
                entry_start--;
            if (entry_start > cursor) entry_start--;
            entry_end = strchr(sigkey, '}');
            if (!entry_end) entry_end = t + strlen(t);
            if (json_raw_string_between(entry_start, entry_end, "alg",
                                        &alg, &alen) == 0) {
                if (alen == 7 && memcmp(alg, "ed25519", 7) == 0) algcode = 1;
                else if (alen == 9 && memcmp(alg, "ml-dsa-65", 9) == 0) algcode = 2;
                else if (alen == 7 && memcmp(alg, "hss-lms", 7) == 0) algcode = 3;
                else if (alen == 4 && memcmp(alg, "xmss", 4) == 0) algcode = 4;
                else algcode = 0;
            }
            if (json_raw_string(sigkey, "sig", &s64, &s64len) != 0) break;
            cursor = s64 + s64len;
            if (algcode == 0) continue;
            if (s64len > 300u * 1024u * 1024u) continue;
            bcap = (s64len / 4 + 2) * 3;
            sigbuf = malloc(bcap ? bcap : 1);
            if (!sigbuf) continue;
            sn = cra_b64_decode(s64, s64len, sigbuf, bcap);
            if (sn >= 0 && algcode == 1 && sn == 64) {
                for (int k = 0; k < nkeys; k++) {
                    char kid[17];
                    if (cra_ed25519_verify((const uint8_t *)pae, pae_len,
                                           keys[k], sigbuf) != 0)
                        continue;
                    cra_keyid_hex(keys[k], kid);
                    if (revlist_has(&rl, kid)) { revoked_match = 1; continue; }
                    matched = 1;
                    matched_alg = 1;
                    cra_sha256_hex(keys[k], 32, signer);
                    if (!first_kid[0]) memcpy(first_kid, kid, 17);
                    break;
                }
            } else if (sn >= 0 && algcode == 2 && pq_loaded &&
                       sn == CRA_MLDSA_SIG_BYTES) {
                if (cra_mldsa_verify(sigbuf, (size_t)sn, pae, pae_len,
                                     pqpk) == 0) {
                    if (revlist_has(&rl, pqkid)) {
                        revoked_match = 1;
                    } else {
                        matched = 1;
                        matched_alg = 2;
                        cra_sha256_hex(pqpk, CRA_MLDSA_PK_BYTES, signer);
                        if (!first_kid[0]) memcpy(first_kid, pqkid, 17);
                    }
                }
            } else if (sn >= 0 && algcode == 3 && lms_loaded &&
                       sn == (int)CRA_LMS_SIG_BYTES) {
                if (cra_lms_verify(lmspk, lmspk_len, pae, pae_len,
                                   sigbuf, (size_t)sn) == 0) {
                    if (revlist_has(&rl, lmskid)) {
                        revoked_match = 1;
                    } else {
                        matched = 1;
                        matched_alg = 3;
                        cra_sha256_hex(lmspk, lmspk_len, signer);
                        if (!first_kid[0]) memcpy(first_kid, lmskid, 17);
                    }
                }
            } else if (sn >= 0 && algcode == 4 && xmss_loaded &&
                       sn == (int)CRA_XMSS_SIG_BYTES) {
                if (cra_xmss_verify(xmsspk, xmsspk_len, pae, pae_len,
                                    sigbuf, (size_t)sn) == 0) {
                    if (revlist_has(&rl, xmsskid)) {
                        revoked_match = 1;
                    } else {
                        matched = 1;
                        matched_alg = 4;
                        cra_sha256_hex(xmsspk, xmsspk_len, signer);
                        if (!first_kid[0]) memcpy(first_kid, xmsskid, 17);
                    }
                }
            }
            if (matched && sn > 0 && signer[0] && nseen < 64 &&
                !signer_seen(seen, nseen, signer)) {
                memcpy(seen[nseen], signer, 65);
                nseen++;
                valid_count++;
                if (matched_alg == 1) cnt_ed++;
                else if (matched_alg == 2) cnt_pq++;
                else if (matched_alg == 3) cnt_lms++;
                else if (matched_alg == 4) cnt_xmss++;
            }
            free(sigbuf);
        }
    } else {
        uint8_t sig[64];
        const unsigned char *vdata = data ? data : (const unsigned char *)"";
        if (cra_sig_load(sigpath, sig) == 0) {
            for (int k = 0; k < nkeys; k++) {
                char kid[17];
                if (cra_ed25519_verify(vdata, len, keys[k], sig) != 0)
                    continue;
                cra_keyid_hex(keys[k], kid);
                if (revlist_has(&rl, kid)) { revoked_match = 1; continue; }
                valid_count = 1;
                cnt_ed = 1;
                memcpy(first_kid, kid, 17);
                break;
            }
        }
    }

    if (valid_count >= min_req) {
        rc = 0;
        if (keyid_out && keyid_sz >= 17) memcpy(keyid_out, first_kid, 17);
    } else if (valid_count == 0 && revoked_match) {
        rc = -2;
    } else {
        rc = -1;
    }

cleanup:
    if (valid_count_out) *valid_count_out = valid_count;
    if (valid_ed25519_out) *valid_ed25519_out = cnt_ed;
    if (valid_pq_out) *valid_pq_out = cnt_pq;
    if (valid_lms_out) *valid_lms_out = cnt_lms;
    if (valid_xmss_out) *valid_xmss_out = cnt_xmss;
    free(pae);
    free(dec);
    free(text);
    revlist_free(&rl);
    crypto_wipe(keys, sizeof keys);
    return rc;
}

int cra_sig_verify_bytes_ex(const char *sigpath, const char *pubpath,
                            const char *pqpubpath,
                            const unsigned char *data, size_t len,
                            int min_sigs,
                            char *keyid_out, size_t keyid_sz,
                            int *valid_count_out) {
    return cra_sig_verify_bytes_ex2(sigpath, pubpath, pqpubpath, NULL, NULL,
                                    data, len, min_sigs, keyid_out, keyid_sz,
                                    valid_count_out, NULL, NULL, NULL, NULL);
}

int cra_sig_verify_bytes(const char *sigpath, const char *pubpath,
                         const unsigned char *data, size_t len,
                         char *keyid_out, size_t keyid_sz) {
    return cra_sig_verify_bytes_ex(sigpath, pubpath, NULL, data, len, 1,
                                   keyid_out, keyid_sz, NULL);
}

int cra_sign_file_ext(const char *filepath, const char *payload_type,
                      const char *const *keypaths, int nkeys,
                      const char *pqkeypath,
                      const char *lmskeypath,
                      const char *xmsskeypath,
                      char *keyid_out, size_t keyid_sz) {
    size_t len = 0;
    char *bytes = NULL;
    unsigned char *pae = NULL;
    size_t pae_len = 0;
    uint8_t pks[8][32], sks[8][64];
    uint8_t edsigs[8][64];
    char edkids[8][17];
    int key_is_token[8] = {0};
    uint8_t pqsk[CRA_MLDSA_SK_BYTES], pqpk[CRA_MLDSA_PK_BYTES];
    uint8_t pqsig[CRA_MLDSA_SIG_BYTES];
    char pqkid[17] = "";
    uint8_t lmssig[CRA_LMS_SIG_BYTES], lmspk[CRA_LMS_PUB_BYTES];
    size_t lmspk_len = 0, lmssig_len = 0;
    char lmskid[17] = "";
    uint8_t xmsssig[CRA_XMSS_SIG_BYTES], xmsspk[CRA_XMSS_PUB_BYTES];
    size_t xmsspk_len = 0, xmsssig_len = 0;
    char xmsskid[17] = "";
    dsse_entry_t entries[11];
    int nentries = 0;
    char sigpath[1024], dssepath[1024];
    int have_pq = pqkeypath && *pqkeypath;
    int have_lms = lmskeypath && *lmskeypath;
    int have_xmss = xmsskeypath && *xmsskeypath;
    int pq_loaded = 0, lms_signed = 0, xmss_signed = 0;
    int ok = 1;

    if (!filepath || !*filepath || !payload_type ||
        nkeys < 0 || nkeys > 8 || (nkeys > 0 && !keypaths))
        return -1;
    if (nkeys == 0 && !have_pq && !have_lms && !have_xmss) return -1;
    for (int i = 0; i < nkeys; i++) {
        if (!keypaths[i] || !*keypaths[i]) return -1;
    }
    if (snprintf(sigpath, sizeof sigpath, "%s.sig", filepath) >= (int)sizeof sigpath ||
        snprintf(dssepath, sizeof dssepath, "%s.dsse.json", filepath) >= (int)sizeof dssepath)
        return -1;
    bytes = cra_read_file(filepath, 256u * 1024u * 1024u, &len);
    if (!bytes) return -1;
    pae = cra_dsse_pae(payload_type, (const unsigned char *)bytes, len, &pae_len);
    if (!pae) { free(bytes); return -1; }

    for (int i = 0; i < nkeys && ok; i++) {
        if (cra_pkcs11_is_key_path(keypaths[i])) {
            if (cra_pkcs11_key_public(keypaths[i], pks[i]) != 0) {
                ok = 0;
                break;
            }
            key_is_token[i] = 1;
            cra_keyid_hex(pks[i], edkids[i]);
            continue;
        }
        uint8_t seed[32];
        if (cra_key_load_private(keypaths[i], seed) != 0) { ok = 0; break; }
        cra_ed25519_keypair(seed, pks[i], sks[i]);
        crypto_wipe(seed, sizeof seed);
        cra_keyid_hex(pks[i], edkids[i]);
    }
    if (ok && have_pq) {
        if (cra_mldsa_load_private(pqkeypath, pqsk, pqpk) != 0) {
            ok = 0;
        } else {
            pq_loaded = 1;
            cra_keyid_bytes(pqpk, CRA_MLDSA_PK_BYTES, pqkid);
        }
    }
    for (int i = 0; i < nkeys && ok; i++) {
        if (key_is_token[i]) {
            if (cra_pkcs11_key_sign(keypaths[i], pae, pae_len,
                                    edsigs[i]) != 0)
                ok = 0;
        } else {
            cra_ed25519_sign(pae, pae_len, sks[i], edsigs[i]);
        }
    }
    if (ok && pq_loaded) {
        if (cra_mldsa_sign(pae, pae_len, pqsk, pqsig) != 0) ok = 0;
    }
    if (ok && have_lms) {
        if (sign_stateful_file(lmskeypath, SF_LMS, pae, pae_len,
                               lmssig, sizeof lmssig, &lmssig_len,
                               lmspk, &lmspk_len) != 0) {
            ok = 0;
        } else {
            lms_signed = 1;
            cra_keyid_bytes(lmspk, lmspk_len, lmskid);
        }
    }
    if (ok && have_xmss) {
        if (sign_stateful_file(xmsskeypath, SF_XMSS, pae, pae_len,
                               xmsssig, sizeof xmsssig, &xmsssig_len,
                               xmsspk, &xmsspk_len) != 0) {
            ok = 0;
        } else {
            xmss_signed = 1;
            cra_keyid_bytes(xmsspk, xmsspk_len, xmsskid);
        }
    }

    if (ok) {
        for (int i = 0; i < nkeys; i++) {
            dsse_entry_t *e = &entries[nentries++];
            memcpy(e->keyid, edkids[i], 17);
            e->alg = "ed25519";
            e->sig = edsigs[i];
            e->siglen = 64;
        }
        if (pq_loaded) {
            dsse_entry_t *e = &entries[nentries++];
            memcpy(e->keyid, pqkid, 17);
            e->alg = "ml-dsa-65";
            e->sig = pqsig;
            e->siglen = CRA_MLDSA_SIG_BYTES;
        }
        if (lms_signed) {
            dsse_entry_t *e = &entries[nentries++];
            memcpy(e->keyid, lmskid, 17);
            e->alg = "hss-lms";
            e->sig = lmssig;
            e->siglen = lmssig_len;
        }
        if (xmss_signed) {
            dsse_entry_t *e = &entries[nentries++];
            memcpy(e->keyid, xmsskid, 17);
            e->alg = "xmss";
            e->sig = xmsssig;
            e->siglen = xmsssig_len;
        }
        if (nkeys > 0) {
            uint8_t dsig[64];
            if (key_is_token[0]) {
                if (cra_pkcs11_key_sign(keypaths[0],
                                        (const uint8_t *)bytes, len,
                                        dsig) != 0)
                    ok = 0;
            } else {
                cra_ed25519_sign((const uint8_t *)bytes, len, sks[0], dsig);
            }
            if (ok && cra_sig_save(sigpath, dsig) != 0) ok = 0;
        }
        if (ok && dsse_write_entries(dssepath, payload_type,
                                     (const unsigned char *)bytes, len,
                                     entries, nentries) != 0)
            ok = 0;
        if (ok && keyid_out && keyid_sz >= 17) {
            const char *kid = nkeys > 0 ? edkids[0] :
                              pq_loaded ? pqkid :
                              lms_signed ? lmskid : xmsskid;
            memcpy(keyid_out, kid, 17);
        }
    }

    crypto_wipe(pae, pae_len);
    free(pae);
    crypto_wipe(sks, sizeof sks);
    crypto_wipe(pqsk, sizeof pqsk);
    crypto_wipe(lmssig, sizeof lmssig);
    crypto_wipe(xmsssig, sizeof xmsssig);
    free(bytes);
    return ok ? 0 : -1;
}

int cra_sign_file_ex(const char *filepath, const char *payload_type,
                     const char *const *keypaths, int nkeys,
                     const char *pqkeypath,
                     char *keyid_out, size_t keyid_sz) {
    return cra_sign_file_ext(filepath, payload_type, keypaths, nkeys,
                             pqkeypath, NULL, NULL, keyid_out, keyid_sz);
}

int cra_sign_file(const char *filepath, const char *payload_type,
                  const char *const *keypaths, int nkeys,
                  char *keyid_out, size_t keyid_sz) {
    return cra_sign_file_ex(filepath, payload_type, keypaths, nkeys, NULL,
                            keyid_out, keyid_sz);
}
