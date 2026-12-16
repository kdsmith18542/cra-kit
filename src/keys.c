// SPDX-License-Identifier: Apache-2.0
/*
 * Key & signature serialization for cra-kit.
 *  - Ed25519 keys: PKCS#8 / SPKI PEM (OpenSSL interoperable).
 *  - ML-DSA-65 keys: CRA-KIT PEM labels wrapping raw key bytes.
 *  - Optional private key encryption: Argon2id + XChaCha20-Poly1305
 *    (Monocypher). Passphrase comes from CRA_KIT_PASSPHRASE or
 *    CRA_KIT_PASSPHRASE_FILE when loading.
 *  - Signatures: detached Ed25519 hex/base64 and DSSE envelopes with an
 *    "alg" field per signature (ed25519 / ml-dsa-65), threshold counting
 *    of distinct valid signatures, keyring revocation (legacy
 *    revoked.txt and DSSE-signed revoked.json.dsse.json).
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include "keys.h"
#include "crypto.h"
#include "ed25519.h"
#include "util.h"
#include "monocypher.h"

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

int cra_random_bytes(void *buf, size_t n) {
    unsigned char *p = buf;
    size_t got = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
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

static int pem_write(const char *path, const char *label,
                     const unsigned char *der, size_t der_len, mode_t mode) {
    size_t b64cap = ((der_len + 2) / 3) * 4 + 1;
    size_t pemcap;
    char *b64 = malloc(b64cap);
    char *pem;
    int w, rc;
    if (!b64) return -1;
    if (cra_b64_encode(der, der_len, b64, b64cap) < 0) { free(b64); return -1; }
    pemcap = strlen(label) * 2 + strlen(b64) + 64;
    pem = malloc(pemcap);
    if (!pem) { free(b64); return -1; }
    w = snprintf(pem, pemcap, "-----BEGIN %s-----\n%s\n-----END %s-----\n",
                 label, b64, label);
    free(b64);
    if (w < 0 || (size_t)w >= pemcap) { free(pem); return -1; }
    rc = write_file_mode(path, pem, mode);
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

static int write_encrypted_pem(const char *path, const char *label,
                               const uint8_t *plain, size_t plen, const char *pass) {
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
    rc = pem_write(path, label, blob, total, 0600);
    crypto_wipe(blob, total);
    free(blob);
    return rc;
}

static int read_encrypted_pem(const char *text, const char *label,
                              uint8_t *plain, size_t plain_sz, size_t *out_len) {
    const char *body;
    size_t blen, cap, plen;
    unsigned char *blob;
    int n;
    char pass[256];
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
    if (get_passphrase(pass, sizeof pass) != 0) {
        fprintf(stderr, "key: encrypted private key requires CRA_KIT_PASSPHRASE "
                        "or CRA_KIT_PASSPHRASE_FILE\n");
        crypto_wipe(blob, (size_t)n);
        free(blob);
        return -1;
    }
    if (derive_key(pass, blob + 5, key) != 0) {
        crypto_wipe(pass, sizeof pass);
        crypto_wipe(blob, (size_t)n);
        free(blob);
        return -1;
    }
    crypto_wipe(pass, sizeof pass);
    rc = crypto_aead_unlock(plain, blob + 45 + plen, key, blob + 21,
                            NULL, 0, blob + 45, plen);
    crypto_wipe(key, sizeof key);
    if (rc != 0) {
        fprintf(stderr, "key: cannot decrypt private key (wrong passphrase or corrupted key)\n");
        crypto_wipe(blob, (size_t)n);
        free(blob);
        return -1;
    }
    if (out_len) *out_len = plen;
    crypto_wipe(blob, (size_t)n);
    free(blob);
    return 0;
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
    char *text = cra_read_file(path, 64 * 1024, &len);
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
    char *text = cra_read_file(path, 64 * 1024, &len);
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
    char *text = cra_read_file(path, 128 * 1024, &len);
    const char *body;
    size_t blen, outlen = 0;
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
    char *text = cra_read_file(path, 64 * 1024, &len);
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

static int dsse_write_ex(const char *path, const char *payload_type,
                         const unsigned char *payload, size_t payload_len,
                         const uint8_t (*pks)[32], const uint8_t (*sks)[64], int nkeys,
                         const uint8_t *pqpk, const uint8_t *pqsk) {
    size_t pae_len = 0, b64_cap;
    unsigned char *pae;
    char *p64;
    FILE *f;
    int ok = 1, first = 1;
    if (nkeys < 0 || nkeys > 8 || (pqsk && !pqpk)) return -1;
    pae = cra_dsse_pae(payload_type, payload, payload_len, &pae_len);
    if (!pae) return -1;
    b64_cap = ((payload_len + 2) / 3) * 4 + 8;
    p64 = malloc(b64_cap);
    if (!p64) { crypto_wipe(pae, pae_len); free(pae); return -1; }
    if (cra_b64_encode(payload, payload_len, p64, b64_cap) < 0) {
        crypto_wipe(pae, pae_len); free(pae); free(p64); return -1;
    }
    f = fopen(path, "w");
    if (!f) { crypto_wipe(pae, pae_len); free(pae); free(p64); return -1; }
    if (fprintf(f, "{\n  \"payloadType\": \"%s\",\n  \"payload\": \"%s\",\n"
                   "  \"signatures\": [", payload_type, p64) < 0) ok = 0;
    for (int i = 0; i < nkeys && ok; i++) {
        uint8_t sig[64];
        char s64[128], kid[17];
        cra_ed25519_sign(pae, pae_len, sks[i], sig);
        if (cra_b64_encode(sig, 64, s64, sizeof s64) < 0) { ok = 0; break; }
        cra_keyid_hex(pks[i], kid);
        if (fprintf(f, "%s\n    {\"keyid\": \"%s\", \"alg\": \"ed25519\", \"sig\": \"%s\"}",
                    first ? "" : ",", kid, s64) < 0) ok = 0;
        first = 0;
    }
    if (ok && pqsk) {
        uint8_t *pqsig = malloc(CRA_MLDSA_SIG_BYTES);
        char pqb64[4480], pqkid[17];
        if (!pqsig) ok = 0;
        else {
            if (cra_mldsa_sign(pae, pae_len, pqsk, pqsig) != 0 ||
                cra_b64_encode(pqsig, CRA_MLDSA_SIG_BYTES, pqb64, sizeof pqb64) < 0)
                ok = 0;
            crypto_wipe(pqsig, CRA_MLDSA_SIG_BYTES);
            free(pqsig);
            if (ok) {
                cra_keyid_bytes(pqpk, CRA_MLDSA_PK_BYTES, pqkid);
                if (fprintf(f, "%s\n    {\"keyid\": \"%s\", \"alg\": \"ml-dsa-65\", \"sig\": \"%s\"}",
                            first ? "" : ",", pqkid, pqb64) < 0) ok = 0;
                first = 0;
            }
        }
    }
    if (ok && fprintf(f, "\n  ]\n}\n") < 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    crypto_wipe(pae, pae_len);
    free(pae);
    free(p64);
    return ok ? 0 : -1;
}

static int dsse_write_n(const char *path, const char *payload_type,
                        const unsigned char *payload, size_t payload_len,
                        const uint8_t (*pks)[32], const uint8_t (*sks)[64], int nkeys) {
    return dsse_write_ex(path, payload_type, payload, payload_len, pks, sks, nkeys,
                         NULL, NULL);
}

int cra_dsse_write(const char *path, const char *payload_type,
                   const unsigned char *payload, size_t payload_len,
                   const uint8_t pk[32], const uint8_t sk[64]) {
    uint8_t pks[1][32], sks[1][64];
    memcpy(pks[0], pk, 32);
    memcpy(sks[0], sk, 64);
    return dsse_write_n(path, payload_type, payload, payload_len,
                        (const uint8_t (*)[32])pks, (const uint8_t (*)[64])sks, 1);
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

/* ---- revocation lists ---- */

typedef struct {
    char ids[64][17];
    int n;
} revlist_t;

static void revlist_add(revlist_t *rl, const char *id, size_t len) {
    char kid[17];
    if (len < 16 || rl->n >= 64) return;
    for (int i = 0; i < 16; i++) {
        char c = id[i];
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        kid[i] = c;
    }
    kid[16] = '\0';
    for (int i = 0; i < rl->n; i++)
        if (strcmp(rl->ids[i], kid) == 0) return;
    memcpy(rl->ids[rl->n], kid, 17);
    rl->n++;
}

/* Signed revocation list: <dir>/revoked.json.dsse.json signed by the
 * Ed25519 key in <dir>/revocation.pub.pem. Payload is JSON
 * {"revoked":["<keyid>",...]}. Returns 0 if absent or valid, -1 if
 * present but invalid (fail closed). */
static int revlist_load_signed(const char *dir, revlist_t *rl) {
    char jp[1200], pkp[1200];
    uint8_t revpk[32];
    size_t len = 0;
    char *env, *dec;
    const char *p64 = NULL, *rp, *q;
    size_t p64len = 0, cap;
    int dn, ok = 0;

    if (snprintf(jp, sizeof jp, "%s/revoked.json.dsse.json", dir) >= (int)sizeof jp)
        return -1;
    if (access(jp, R_OK) != 0) return 0;
    if (snprintf(pkp, sizeof pkp, "%s/revocation.pub.pem", dir) >= (int)sizeof pkp)
        return -1;
    if (cra_key_load_public(pkp, revpk) != 0) return -1;
    env = cra_read_file(jp, 1024 * 1024, &len);
    if (!env) return -1;
    if (json_raw_string(env, "payload", &p64, &p64len) != 0) { free(env); return -1; }
    cap = (p64len / 4 + 1) * 3;
    dec = malloc(cap ? cap : 1);
    if (!dec) { free(env); return -1; }
    dn = cra_b64_decode(p64, p64len, (unsigned char *)dec, cap);
    if (dn < 0) { free(dec); free(env); return -1; }
    if (verify_dsse(env, revpk, (const unsigned char *)dec, (size_t)dn) != 0) {
        free(dec); free(env); return -1;
    }
    rp = strstr(dec, "\"revoked\"");
    if (rp) {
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
                revlist_add(rl, s, (size_t)(q - s));
                q++;
            }
        }
    }
    free(dec);
    free(env);
    return ok ? 0 : -1;
}

static void revlist_load_txt(const char *dir, revlist_t *rl) {
    char path[1200];
    size_t len = 0, i = 0;
    char *text;
    if (snprintf(path, sizeof path, "%s/revoked.txt", dir) >= (int)sizeof path) return;
    text = cra_read_file(path, 64 * 1024, &len);
    if (!text) return;
    while (i < len) {
        size_t start;
        while (i < len && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' ||
                           text[i] == '\n' || text[i] == ',')) i++;
        if (i >= len) break;
        if (text[i] == '#') { while (i < len && text[i] != '\n') i++; continue; }
        start = i;
        while (i < len && text[i] != ' ' && text[i] != '\t' && text[i] != '\r' &&
               text[i] != '\n' && text[i] != ',' && text[i] != '#') i++;
        revlist_add(rl, text + start, i - start);
    }
    free(text);
}

static int revlist_load(const char *dir, revlist_t *rl) {
    rl->n = 0;
    if (revlist_load_signed(dir, rl) != 0) return -1;
    revlist_load_txt(dir, rl);
    return 0;
}

static int revlist_has(const revlist_t *rl, const char *kid) {
    for (int i = 0; i < rl->n; i++)
        if (strcmp(rl->ids[i], kid) == 0) return 1;
    return 0;
}

static int sig_seen(char seen[][65], int nseen, const uint8_t *sig, size_t siglen) {
    char hex[65];
    cra_sha256_hex(sig, siglen, hex);
    for (int i = 0; i < nseen; i++)
        if (strcmp(seen[i], hex) == 0) return 1;
    return 0;
}

int cra_sig_verify_bytes_ex(const char *sigpath, const char *pubpath,
                            const char *pqpubpath,
                            const unsigned char *data, size_t len,
                            int min_sigs,
                            char *keyid_out, size_t keyid_sz,
                            int *valid_count_out) {
    uint8_t keys[64][32];
    uint8_t pqpk[CRA_MLDSA_PK_BYTES];
    char pqkid[17] = "";
    char revdir[1024] = ".";
    revlist_t rl;
    char *text = NULL, *dec = NULL;
    unsigned char *pae = NULL;
    size_t textlen = 0;
    int nkeys = 0, pq_loaded = 0, min_req = min_sigs < 1 ? 1 : min_sigs;
    int valid_count = 0, revoked_match = 0, rc = -1;
    char first_kid[17] = "";
    const char *t;

    if (pubpath && *pubpath) {
        struct stat pst;
        if (stat(pubpath, &pst) != 0) return -1;
        nkeys = load_pubkeys(pubpath, keys, 64);
        if (nkeys < 0) nkeys = 0;
        if (S_ISDIR(pst.st_mode)) {
            if (snprintf(revdir, sizeof revdir, "%s", pubpath) >= (int)sizeof revdir)
                return -1;
        } else {
            dir_of_path(pubpath, revdir, sizeof revdir);
        }
    }
    if (pqpubpath && *pqpubpath) {
        if (cra_mldsa_load_public(pqpubpath, pqpk) != 0) return -1;
        pq_loaded = 1;
        cra_keyid_bytes(pqpk, CRA_MLDSA_PK_BYTES, pqkid);
        if (nkeys == 0) dir_of_path(pqpubpath, revdir, sizeof revdir);
    }
    if (nkeys == 0 && !pq_loaded) return -1;
    if (revlist_load(revdir, &rl) != 0) return -1;

    text = cra_read_file(sigpath, 300u * 1024u * 1024u, &textlen);
    if (!text) return -1;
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
        dec_cap = (p64len / 4 + 1) * 3;
        dec = malloc(dec_cap ? dec_cap : 1);
        if (!dec) goto cleanup;
        dn = cra_b64_decode(p64, p64len, (unsigned char *)dec, dec_cap);
        if (dn < 0 || (size_t)dn != len || (len && memcmp(dec, data, len) != 0))
            goto cleanup;
        pae = cra_dsse_pae(ptype, data, len, &pae_len);
        if (!pae) goto cleanup;

        for (;;) {
            const char *sigkey = strstr(cursor, "\"sig\"");
            const char *alg = NULL, *s64 = NULL;
            size_t alen = 0, s64len = 0, bcap;
            int algcode = 1, sn, matched = 0;
            unsigned char *sigbuf;

            if (!sigkey) break;
            if (json_raw_string_between(cursor, sigkey, "alg", &alg, &alen) == 0) {
                if (alen == 7 && memcmp(alg, "ed25519", 7) == 0) algcode = 1;
                else if (alen == 9 && memcmp(alg, "ml-dsa-65", 9) == 0) algcode = 2;
                else algcode = 0;
            }
            if (json_raw_string(sigkey, "sig", &s64, &s64len) != 0) break;
            cursor = s64 + s64len;
            if (algcode == 0) continue;
            bcap = (s64len / 4 + 2) * 3;
            sigbuf = malloc(bcap ? bcap : 1);
            if (!sigbuf) continue;
            sn = cra_b64_decode(s64, s64len, sigbuf, bcap);
            if (sn >= 0 && algcode == 1 && sn == 64) {
                for (int k = 0; k < nkeys; k++) {
                    char kid[17];
                    if (cra_ed25519_verify((const uint8_t *)pae, pae_len, keys[k], sigbuf) != 0)
                        continue;
                    cra_keyid_hex(keys[k], kid);
                    if (revlist_has(&rl, kid)) { revoked_match = 1; continue; }
                    matched = 1;
                    if (!first_kid[0]) memcpy(first_kid, kid, 17);
                    break;
                }
            } else if (sn >= 0 && algcode == 2 && pq_loaded && sn == CRA_MLDSA_SIG_BYTES) {
                if (cra_mldsa_verify(sigbuf, (size_t)sn, (const uint8_t *)pae, pae_len, pqpk) == 0) {
                    if (revlist_has(&rl, pqkid)) {
                        revoked_match = 1;
                    } else {
                        matched = 1;
                        if (!first_kid[0]) memcpy(first_kid, pqkid, 17);
                    }
                }
            }
            if (matched && sn > 0 && nseen < 64 && !sig_seen(seen, nseen, sigbuf, (size_t)sn)) {
                cra_sha256_hex(sigbuf, (size_t)sn, seen[nseen]);
                nseen++;
                valid_count++;
            }
            free(sigbuf);
        }
    } else {
        uint8_t sig[64];
        if (cra_sig_load(sigpath, sig) == 0) {
            for (int k = 0; k < nkeys; k++) {
                char kid[17];
                if (cra_ed25519_verify(data, len, keys[k], sig) != 0) continue;
                cra_keyid_hex(keys[k], kid);
                if (revlist_has(&rl, kid)) { revoked_match = 1; continue; }
                valid_count = 1;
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
    free(pae);
    free(dec);
    free(text);
    crypto_wipe(keys, sizeof keys);
    return rc;
}

int cra_sig_verify_bytes(const char *sigpath, const char *pubpath,
                         const unsigned char *data, size_t len,
                         char *keyid_out, size_t keyid_sz) {
    return cra_sig_verify_bytes_ex(sigpath, pubpath, NULL, data, len, 1,
                                   keyid_out, keyid_sz, NULL);
}

int cra_sign_file_ex(const char *filepath, const char *payload_type,
                     const char *const *keypaths, int nkeys,
                     const char *pqkeypath,
                     char *keyid_out, size_t keyid_sz) {
    size_t len = 0;
    char *bytes;
    uint8_t pks[8][32], sks[8][64];
    uint8_t pqsk[CRA_MLDSA_SK_BYTES], pqpk[CRA_MLDSA_PK_BYTES];
    char sigpath[1024], dssepath[1024];
    int pq_loaded = 0, ok = 1;

    if (!filepath || !payload_type || nkeys < 1 || nkeys > 8) return -1;
    bytes = cra_read_file(filepath, 256u * 1024u * 1024u, &len);
    if (!bytes) return -1;

    for (int i = 0; i < nkeys && ok; i++) {
        uint8_t seed[32];
        if (cra_key_load_private(keypaths[i], seed) != 0) { ok = 0; break; }
        cra_ed25519_keypair(seed, pks[i], sks[i]);
        crypto_wipe(seed, sizeof seed);
    }
    if (ok && pqkeypath && *pqkeypath) {
        if (cra_mldsa_load_private(pqkeypath, pqsk, pqpk) != 0) ok = 0;
        else pq_loaded = 1;
    }
    if (ok &&
        (snprintf(sigpath, sizeof sigpath, "%s.sig", filepath) >= (int)sizeof sigpath ||
         snprintf(dssepath, sizeof dssepath, "%s.dsse.json", filepath) >= (int)sizeof dssepath))
        ok = 0;
    if (ok) {
        uint8_t sig[64];
        cra_ed25519_sign((const uint8_t *)bytes, len, sks[0], sig);
        if (cra_sig_save(sigpath, sig) != 0) ok = 0;
    }
    if (ok) {
        if (dsse_write_ex(dssepath, payload_type, (const uint8_t *)bytes, len,
                          (const uint8_t (*)[32])pks, (const uint8_t (*)[64])sks, nkeys,
                          pq_loaded ? pqpk : NULL, pq_loaded ? pqsk : NULL) != 0)
            ok = 0;
    }
    if (ok && keyid_out && keyid_sz >= 17) {
        char kid[17];
        cra_keyid_hex(pks[0], kid);
        memcpy(keyid_out, kid, 17);
    }
    crypto_wipe(sks, sizeof sks);
    crypto_wipe(pqsk, sizeof pqsk);
    free(bytes);
    return ok ? 0 : -1;
}

int cra_sign_file(const char *filepath, const char *payload_type,
                  const char *const *keypaths, int nkeys,
                  char *keyid_out, size_t keyid_sz) {
    return cra_sign_file_ex(filepath, payload_type, keypaths, nkeys, NULL,
                            keyid_out, keyid_sz);
}
