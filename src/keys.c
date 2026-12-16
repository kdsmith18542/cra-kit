// SPDX-License-Identifier: Apache-2.0
/*
 * Key & signature serialization for cra-kit.
 * PEM wrappers are standard PKCS#8 (Ed25519 private seed) and SPKI
 * (public key) so `openssl pkey` can read them; raw keys stay 32 bytes.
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
        if (pad) return -1; /* data after padding */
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
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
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
    char b64[256], pem[512];
    int n = cra_b64_encode(der, der_len, b64, sizeof(b64));
    if (n < 0) return -1;
    int w = snprintf(pem, sizeof(pem),
                     "-----BEGIN %s-----\n%s\n-----END %s-----\n", label, b64, label);
    if (w < 0 || (size_t)w >= sizeof(pem)) return -1;
    return write_file_mode(path, pem, mode);
}

int cra_key_save_private(const char *path, const uint8_t seed[32]) {
    unsigned char der[48];
    memcpy(der, PKCS8_PREFIX, sizeof(PKCS8_PREFIX));
    memcpy(der + sizeof(PKCS8_PREFIX), seed, 32);
    return pem_write(path, "PRIVATE KEY", der, sizeof(der), 0600);
}

int cra_key_save_public(const char *path, const uint8_t pk[32]) {
    unsigned char der[44];
    memcpy(der, SPKI_PREFIX, sizeof(SPKI_PREFIX));
    memcpy(der + sizeof(SPKI_PREFIX), pk, 32);
    return pem_write(path, "PUBLIC KEY", der, sizeof(der), 0644);
}

static int pem_body(const char *text, const char *label, char *out, size_t out_sz) {
    char begin[64], end[64];
    snprintf(begin, sizeof(begin), "-----BEGIN %s-----", label);
    snprintf(end, sizeof(end), "-----END %s-----", label);
    const char *b = strstr(text, begin);
    if (!b) return -1;
    b += strlen(begin);
    const char *e = strstr(b, end);
    if (!e) return -1;
    size_t n = (size_t)(e - b);
    if (n >= out_sz) return -1;
    memcpy(out, b, n);
    out[n] = '\0';
    return 0;
}

int cra_key_load_private(const char *path, uint8_t seed[32]) {
    size_t len = 0;
    char *text = cra_read_file(path, 64 * 1024, &len);
    if (!text) return -1;
    char body[512];
    unsigned char der[128];
    int rc = -1;
    if (pem_body(text, "PRIVATE KEY", body, sizeof(body)) == 0) {
        int n = cra_b64_decode(body, strlen(body), der, sizeof(der));
        if (n == 48 && memcmp(der, PKCS8_PREFIX, sizeof(PKCS8_PREFIX)) == 0) {
            memcpy(seed, der + sizeof(PKCS8_PREFIX), 32);
            rc = 0;
        }
    }
    memset(der, 0, sizeof(der));
    free(text);
    return rc;
}

int cra_key_load_public(const char *path, uint8_t pk[32]) {
    size_t len = 0;
    char *text = cra_read_file(path, 64 * 1024, &len);
    if (!text) return -1;
    char body[512];
    unsigned char der[128];
    int rc = -1;
    if (pem_body(text, "PUBLIC KEY", body, sizeof(body)) == 0) {
        int n = cra_b64_decode(body, strlen(body), der, sizeof(der));
        if (n == 44 && memcmp(der, SPKI_PREFIX, sizeof(SPKI_PREFIX)) == 0) {
            memcpy(pk, der + sizeof(SPKI_PREFIX), 32);
            rc = 0;
        }
    }
    free(text);
    return rc;
}

void cra_keyid_hex(const uint8_t pk[32], char out[17]) {
    char hex[65];
    cra_sha256_hex(pk, 32, hex);
    memcpy(out, hex, 16);
    out[16] = '\0';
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
    if (!text) return -1;
    char clean[1024];
    size_t n = 0;
    for (size_t i = 0; i < len && n + 1 < sizeof(clean); i++) {
        char c = text[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        clean[n++] = c;
    }
    clean[n] = '\0';
    free(text);
    int rc = -1;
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
        int m = cra_b64_decode(clean, n, bin, sizeof(bin));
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
    if (!payload_type || !*payload_type) return NULL;
    char prefix[600];
    int pn = snprintf(prefix, sizeof(prefix), "DSSEv1 %zu %s %zu ",
                      strlen(payload_type), payload_type, payload_len);
    if (pn < 0 || (size_t)pn >= sizeof(prefix)) return NULL;
    size_t total = (size_t)pn + payload_len;
    unsigned char *buf = malloc(total ? total : 1);
    if (!buf) return NULL;
    memcpy(buf, prefix, (size_t)pn);
    if (payload_len) memcpy(buf + pn, payload, payload_len);
    if (out_len) *out_len = total;
    return buf;
}

/* Locate a JSON string value's raw range (no unescaping; our fields are
 * base64 / token-safe). Returns 0 on success. */
static int json_raw_string(const char *text, const char *key,
                           const char **start, size_t *len) {
    char pat[64];
    if (snprintf(pat, sizeof pat, "\"%s\"", key) >= (int)sizeof pat) return -1;
    const char *p = strstr(text, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return -1;
    p++;
    const char *e = strchr(p, '"');
    if (!e) return -1;
    *start = p;
    *len = (size_t)(e - p);
    return 0;
}

static int dsse_write_n(const char *path, const char *payload_type,
                        const unsigned char *payload, size_t payload_len,
                        const uint8_t (*pks)[32], const uint8_t (*sks)[64], int nkeys) {
    size_t pae_len = 0;
    unsigned char *pae;
    size_t b64_cap;
    char *p64;
    FILE *f;
    int ok = 1;
    if (nkeys < 1 || nkeys > 8) return -1;
    pae = cra_dsse_pae(payload_type, payload, payload_len, &pae_len);
    if (!pae) return -1;

    b64_cap = ((payload_len + 2) / 3) * 4 + 8;
    p64 = malloc(b64_cap);
    if (!p64) { memset(pae, 0, pae_len); free(pae); return -1; }
    if (cra_b64_encode(payload, payload_len, p64, b64_cap) < 0) {
        memset(pae, 0, pae_len); free(pae); free(p64); return -1;
    }

    f = fopen(path, "w");
    if (!f) { memset(pae, 0, pae_len); free(pae); free(p64); return -1; }
    if (fprintf(f, "{\n  \"payloadType\": \"%s\",\n  \"payload\": \"%s\",\n"
                   "  \"signatures\": [\n", payload_type, p64) < 0) ok = 0;
    for (int i = 0; i < nkeys && ok; i++) {
        uint8_t sig[64];
        char s64[128], kid[17];
        cra_ed25519_sign(pae, pae_len, sks[i], sig);
        if (cra_b64_encode(sig, 64, s64, sizeof s64) < 0) { ok = 0; break; }
        cra_keyid_hex(pks[i], kid);
        if (fprintf(f, "    {\"keyid\": \"%s\", \"sig\": \"%s\"}%s\n",
                    kid, s64, i + 1 < nkeys ? "," : "") < 0) ok = 0;
    }
    if (ok && fprintf(f, "  ]\n}\n") < 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    memset(pae, 0, pae_len);
    free(pae);
    free(p64);
    return ok ? 0 : -1;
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

static int verify_dsse(const char *text, const uint8_t pk[32],
                       const unsigned char *data, size_t len) {
    char ptype[160] = "";
    if (!cra_json_get_string(text, "payloadType", ptype, sizeof ptype) || !ptype[0])
        return -1;
    const char *p64 = NULL;
    size_t p64len = 0;
    if (json_raw_string(text, "payload", &p64, &p64len) != 0) return -1;
    /* base64 decode payload (bounded by text we already read) */
    size_t dec_cap = (p64len / 4 + 1) * 3;
    unsigned char *dec = malloc(dec_cap ? dec_cap : 1);
    if (!dec) return -1;
    int dn = cra_b64_decode(p64, p64len, dec, dec_cap);
    int rc = -1;
    if (dn >= 0 && (size_t)dn == len && (len == 0 || memcmp(dec, data, len) == 0)) {
        /* Try every signature in the DSSE signatures array. */
        size_t pae_len = 0;
        unsigned char *pae = cra_dsse_pae(ptype, data, len, &pae_len);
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
            memset(pae, 0, pae_len);
            free(pae);
        }
    }
    free(dec);
    return rc;
}

/* Load public keys from a PEM file or from all PEM files in a directory
 * (key rotation). Returns count, or -1 if nothing could be loaded. */
static int load_pubkeys(const char *pubpath, uint8_t keys[][32], int cap) {
    struct stat st;
    if (stat(pubpath, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(pubpath);
        int n = 0;
        if (!d) return -1;
        struct dirent *e;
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

/* True if kid appears as a token in <dir>/revoked.txt (lines or tokens
 * separated by whitespace; '#' starts a comment; case-insensitive). */
static int is_revoked(const char *dir, const char *kid) {
    char path[1200];
    if (snprintf(path, sizeof path, "%s/revoked.txt", dir) >= (int)sizeof path) return 0;
    size_t len = 0;
    char *text = cra_read_file(path, 64 * 1024, &len);
    if (!text) return 0;
    int revoked = 0;
    size_t klen = strlen(kid);
    for (size_t i = 0; i + klen <= len; ) {
        /* skip to first non-space */
        while (i < len && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' ||
                           text[i] == '\n' || text[i] == ',')) i++;
        if (i >= len) break;
        if (text[i] == '#') { while (i < len && text[i] != '\n') i++; continue; }
        size_t start = i;
        while (i < len && text[i] != ' ' && text[i] != '\t' && text[i] != '\r' &&
               text[i] != '\n' && text[i] != ',' && text[i] != '#') i++;
        size_t tlen = i - start;
        if (tlen == klen) {
            size_t j = 0;
            for (; j < klen; j++) {
                char a = text[start + j], b = kid[j];
                if (a >= 'A' && a <= 'F') a = (char)(a - 'A' + 'a');
                if (b >= 'A' && b <= 'F') b = (char)(b - 'A' + 'a');
                if (a != b) break;
            }
            if (j == klen) { revoked = 1; break; }
        }
    }
    free(text);
    return revoked;
}

int cra_sig_verify_bytes(const char *sigpath, const char *pubpath,
                         const unsigned char *data, size_t len,
                         char *keyid_out, size_t keyid_sz) {
    uint8_t keys[64][32];
    struct stat pst;
    if (stat(pubpath, &pst) != 0) return -1;
    int nkeys = load_pubkeys(pubpath, keys, 64);
    if (nkeys < 1) return -1;
    /* keyring dir: pubpath itself if dir, else the file's directory */
    char revdir[1024];
    if (S_ISDIR(pst.st_mode)) {
        if (snprintf(revdir, sizeof revdir, "%s", pubpath) >= (int)sizeof revdir) return -1;
    } else {
        const char *slash = strrchr(pubpath, '/');
        if (slash) {
            size_t n = (size_t)(slash - pubpath);
            if (n == 0) n = 1;
            if (n >= sizeof revdir) return -1;
            memcpy(revdir, pubpath, n);
            revdir[n] = '\0';
        } else {
            snprintf(revdir, sizeof revdir, ".");
        }
    }
    size_t slen = 0;
    char *text = cra_read_file(sigpath, 300u * 1024u * 1024u, &slen);
    if (!text) return -1;
    const char *t = text;
    while (*t == ' ' || *t == '\t' || *t == '\n' || *t == '\r') t++;
    int matched = -1, revoked_match = 0;
    if (*t == '{') {
        for (int k = 0; k < nkeys; k++) {
            if (verify_dsse(t, keys[k], data, len) != 0) continue;
            char kid[17];
            cra_keyid_hex(keys[k], kid);
            if (is_revoked(revdir, kid)) { revoked_match = 1; continue; }
            matched = k;
            break;
        }
    } else {
        uint8_t sig[64];
        if (cra_sig_load(sigpath, sig) == 0) {
            for (int k = 0; k < nkeys; k++) {
                if (cra_ed25519_verify(data, len, keys[k], sig) != 0) continue;
                char kid[17];
                cra_keyid_hex(keys[k], kid);
                if (is_revoked(revdir, kid)) { revoked_match = 1; continue; }
                matched = k;
                break;
            }
        }
    }
    free(text);
    if (matched < 0) return revoked_match ? -2 : -1;
    if (keyid_out && keyid_sz >= 17) {
        char kid[17];
        cra_keyid_hex(keys[matched], kid);
        memcpy(keyid_out, kid, 17);
    }
    return 0;
}

int cra_sign_file(const char *filepath, const char *payload_type,
                  const char *const *keypaths, int nkeys,
                  char *keyid_out, size_t keyid_sz) {
    size_t len = 0;
    char *bytes;
    uint8_t pks[8][32], sks[8][64];
    char sigpath[1024], dssepath[1024];
    int ok = 1;

    if (!filepath || !payload_type || nkeys < 1 || nkeys > 8) return -1;
    bytes = cra_read_file(filepath, 256u * 1024u * 1024u, &len);
    if (!bytes) return -1;

    for (int i = 0; i < nkeys && ok; i++) {
        uint8_t seed[32];
        if (cra_key_load_private(keypaths[i], seed) != 0) { ok = 0; break; }
        cra_ed25519_keypair(seed, pks[i], sks[i]);
        memset(seed, 0, sizeof seed);
    }
    if (!ok) {
        for (int i = 0; i < nkeys; i++) memset(sks[i], 0, sizeof sks[i]);
        free(bytes);
        return -1;
    }

    if (snprintf(sigpath, sizeof sigpath, "%s.sig", filepath) >= (int)sizeof sigpath ||
        snprintf(dssepath, sizeof dssepath, "%s.dsse.json", filepath) >= (int)sizeof dssepath)
        ok = 0;
    if (ok) {
        uint8_t sig[64];
        cra_ed25519_sign((const uint8_t *)bytes, len, sks[0], sig);
        if (cra_sig_save(sigpath, sig) != 0) ok = 0;
    }
    if (ok) {
        const uint8_t (*pkp)[32] = (const uint8_t (*)[32])pks;
        const uint8_t (*skp)[64] = (const uint8_t (*)[64])sks;
        if (dsse_write_n(dssepath, payload_type, (const uint8_t *)bytes, len,
                         pkp, skp, nkeys) != 0) ok = 0;
    }
    if (ok && keyid_out && keyid_sz >= 17) {
        char kid[17];
        cra_keyid_hex(pks[0], kid);
        memcpy(keyid_out, kid, 17);
    }
    for (int i = 0; i < nkeys; i++) memset(sks[i], 0, sizeof sks[i]);
    free(bytes);
    return ok ? 0 : -1;
}
