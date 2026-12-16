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
#include <sys/stat.h>
#include "keys.h"
#include "crypto.h"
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
