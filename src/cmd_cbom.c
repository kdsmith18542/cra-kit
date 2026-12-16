// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit cbom — crypto token scan (M3, docs/03 + docs/05).
 *
 * Honest scope: a token scan is evidence of presence, NOT proof an
 * algorithm is used at runtime, and absence of tokens is NOT proof
 * of absence (indirect calls, vendored binaries, macro indirection).
 * The output says so. Quantum levels per docs/05: Shor-broken = 0,
 * Grover-weakened = 1, classical-OK (AES-256/SHA-384/512) = 2,
 * PQC (ML-KEM/ML-DSA/SLH-DSA, parameter set unknown) = 3.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include <sys/stat.h>
#include "cra.h"
#include "util.h"

#define MAX_EVIDENCE 20
#define MAX_FILES 20000
#define FILE_CAP (8u * 1024u * 1024u)

typedef struct {
    const char *token, *algorithm, *family, *assessment, *migrate;
    int level;
} rule_t;
static const rule_t RULES[] = {
    {"ML-DSA", "ML-DSA", "signature", "pq-safe", "", 3},
    {"ML-KEM", "ML-KEM", "key-establishment", "pq-safe", "", 3},
    {"SLH-DSA", "SLH-DSA", "signature", "pq-safe", "", 3},
    {"mldsa", "ML-DSA", "signature", "pq-safe", "", 3},
    {"mlkem", "ML-KEM", "key-establishment", "pq-safe", "", 3},
    {"Ed25519", "Ed25519", "signature", "shor-broken", "ML-DSA", 0},
    {"ed25519", "Ed25519", "signature", "shor-broken", "ML-DSA", 0},
    {"X25519", "X25519", "key-establishment", "shor-broken", "ML-KEM", 0},
    {"x25519", "X25519", "key-establishment", "shor-broken", "ML-KEM", 0},
    {"ECDSA", "ECDSA", "signature", "shor-broken", "ML-DSA", 0},
    {"ECDH", "ECDH", "key-establishment", "shor-broken", "ML-KEM", 0},
    {"RSA_", "RSA", "signature/key-establishment", "shor-broken", "ML-DSA/ML-KEM", 0},
    {"rsa_", "RSA", "signature/key-establishment", "shor-broken", "ML-DSA/ML-KEM", 0},
    {"DSA_", "DSA", "signature", "shor-broken", "ML-DSA", 0},
    {"DH_", "Diffie-Hellman", "key-establishment", "shor-broken", "ML-KEM", 0},
    {"secp256k1", "ECDSA-secp256k1", "signature", "shor-broken", "ML-DSA", 0},
    {"AES_256", "AES-256", "symmetric", "classical-ok", "", 2},
    {"AES-256", "AES-256", "symmetric", "classical-ok", "", 2},
    {"aes256", "AES-256", "symmetric", "classical-ok", "", 2},
    {"AES_128", "AES-128", "symmetric", "grover-weakened", "AES-256", 1},
    {"AES-128", "AES-128", "symmetric", "grover-weakened", "AES-256", 1},
    {"aes128", "AES-128", "symmetric", "grover-weakened", "AES-256", 1},
    {"AES_", "AES (key size unknown)", "symmetric", "unknown", "confirm key size", 1},
    {"SHA512", "SHA-512", "hash", "classical-ok", "", 2},
    {"SHA-512", "SHA-512", "hash", "classical-ok", "", 2},
    {"sha512", "SHA-512", "hash", "classical-ok", "", 2},
    {"SHA384", "SHA-384", "hash", "classical-ok", "", 2},
    {"SHA256", "SHA-256", "hash", "grover-weakened", "SHA-384/512 for long-lived integrity", 1},
    {"SHA-256", "SHA-256", "hash", "grover-weakened", "SHA-384/512 for long-lived integrity", 1},
    {"sha256", "SHA-256", "hash", "grover-weakened", "SHA-384/512 for long-lived integrity", 1},
    {"SHA1", "SHA-1", "hash", "classically-broken", "SHA-256+", 0},
    {"MD5", "MD5", "hash", "classically-broken", "SHA-256+", 0},
    {"EVP_", "OpenSSL EVP (algorithm unspecified)", "library", "unknown", "identify algorithm", 0},
    {"mbedtls_", "mbedTLS (algorithm unspecified)", "library", "unknown", "identify algorithm", 0},
    {"wolfSSL", "wolfSSL (algorithm unspecified)", "library", "unknown", "identify algorithm", 0},
    {"crypto_sign", "libsodium sign (Ed25519)", "signature", "shor-broken", "ML-DSA", 0},
    {"crypto_box", "libsodium box (X25519)", "key-establishment", "shor-broken", "ML-KEM", 0},
    {NULL, NULL, NULL, NULL, NULL, 0}
};
#define NRULES (sizeof(RULES) / sizeof(RULES[0]) - 1)

typedef struct { char loc[512]; } evidence_t;
typedef struct {
    long hits;
    evidence_t ev[MAX_EVIDENCE];
    int nev;
} finding_t;
static finding_t findings[64];
static int files_scanned;

static int scan_ext(const char *name) {
    static const char *exts[] = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs",
                                 ".go", ".py", ".js", ".ts", ".java", ".toml",
                                 ".txt", ".md", NULL};
    const char *dot = strrchr(name, '.');
    if (!dot) return 0;
    for (int i = 0; exts[i]; i++) if (!strcmp(dot, exts[i])) return 1;
    return 0;
}
static void scan_file(const char *path) {
    size_t len = 0;
    char *buf = cra_read_file(path, FILE_CAP, &len);
    if (!buf) return;
    files_scanned++;
    int lineno = 1;
    char *p = buf;
    while (*p) {
        char *eol = strchr(p, '\n');
        size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
        char save = p[linelen]; p[linelen] = '\0';
        for (size_t r = 0; r < NRULES; r++) {
            if (strstr(p, RULES[r].token)) {
                findings[r].hits++;
                if (findings[r].nev < MAX_EVIDENCE) {
                    snprintf(findings[r].ev[findings[r].nev].loc, 512,
                             "%.480s:%d", path, lineno);
                    findings[r].nev++;
                }
            }
        }
        p[linelen] = save;
        if (!eol) break;
        p = eol + 1; lineno++;
    }
    free(buf);
}
static int name_cmp(const void *a, const void *b) { return strcmp(a, b); }
static void walk(const char *dir, int depth) {
    if (depth > 12 || files_scanned >= MAX_FILES) return;
    DIR *d = opendir(dir);
    if (!d) return;
    /* collect + sort names for deterministic traversal */
    char (*names)[256] = malloc(sizeof(char[256]) * 4096);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && n < 4096) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
            !strcmp(de->d_name, ".git") || !strcmp(de->d_name, "build") ||
            !strcmp(de->d_name, ".crakit")) continue;
        snprintf(names[n], 256, "%s", de->d_name); n++;
    }
    closedir(d);
    qsort(names, (size_t)n, 256, name_cmp);
    for (int i = 0; i < n; i++) {
        char path[1024];
        if (snprintf(path, sizeof(path), "%s/%s", dir, names[i]) >= (int)sizeof(path)) continue;
        struct stat st;
        if (stat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) walk(path, depth + 1);
        else if (S_ISREG(st.st_mode) && scan_ext(names[i])) scan_file(path);
    }
    free(names);
}

int cmd_cbom(int argc, char **argv) {
    const char *root = ".", *out_path = "cbom.json";
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--project-root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out_path = argv[++i];
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: cra-kit cbom [--project-root DIR] [--out cbom.json]\n");
            return 0;
        } else { fprintf(stderr, "cbom: unknown option %s\n", argv[i]); return CRA_EXIT_USAGE; }
    }
    struct stat st;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "cbom: project root %s is not a directory\n", root);
        return CRA_EXIT_POLICY_FAIL;
    }
    memset(findings, 0, sizeof(findings));
    files_scanned = 0;
    walk(root, 0);

    /* aggregate by algorithm: keep worst (lowest) level, sum hits */
    FILE *f = fopen(out_path, "w");
    if (!f) { fprintf(stderr, "cbom: cannot write %s\n", out_path); return CRA_EXIT_POLICY_FAIL; }
    fputs("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n"
          "  \"version\": 1,\n"
          "  \"metadata\": {\"properties\": [{\"name\": \"cra:cbom-method\", "
          "\"value\": \"token-scan: evidence of presence, not proof of use; "
          "absence of tokens is not proof of absence\"}]},\n"
          "  \"components\": [", f);
    int emitted = 0, shor = 0;
    /* deterministic: iterate rules in table order, dedup same algorithm */
    char seen[64][64]; int nseen = 0;
    for (size_t r = 0; r < NRULES; r++) {
        if (!findings[r].hits) continue;
        int dup = 0;
        for (int s = 0; s < nseen; s++) if (!strcmp(seen[s], RULES[r].algorithm)) dup = 1;
        if (dup) continue;
        snprintf(seen[nseen++], 64, "%s", RULES[r].algorithm);
        long hits = 0;
        for (size_t r2 = 0; r2 < NRULES; r2++)
            if (!strcmp(RULES[r2].algorithm, RULES[r].algorithm)) hits += findings[r2].hits;
        if (!strcmp(RULES[r].assessment, "shor-broken")) shor++;
        fprintf(f, "%s\n    {\n      \"type\": \"cryptographic-asset\",\n"
                   "      \"name\": \"", emitted ? "," : "");
        cra_json_escape(f, RULES[r].algorithm);
        fprintf(f, "\",\n      \"cryptoProperties\": {\n"
                   "        \"assetType\": \"algorithm\",\n"
                   "        \"algorithmProperties\": {\"primitive\": \"%s\"},\n"
                   "        \"nistQuantumSecurityLevel\": %d\n      },\n"
                   "      \"properties\": [\n"
                   "        {\"name\": \"cra:quantum-assessment\", \"value\": \"%s\"},\n"
                   "        {\"name\": \"cra:token-hits\", \"value\": \"%ld\"}",
                RULES[r].family, RULES[r].level, RULES[r].assessment, hits);
        if (RULES[r].migrate[0])
            fprintf(f, ",\n        {\"name\": \"cra:migrate-to\", \"value\": \"%s\"}",
                    RULES[r].migrate);
        fputs("\n      ],\n      \"evidence\": [", f);
        int evn = 0;
        for (size_t r2 = 0; r2 < NRULES && evn < MAX_EVIDENCE; r2++) {
            if (strcmp(RULES[r2].algorithm, RULES[r].algorithm)) continue;
            for (int e = 0; e < findings[r2].nev && evn < MAX_EVIDENCE; e++) {
                fprintf(f, "%s\"", evn ? ", " : "");
                cra_json_escape(f, findings[r2].ev[e].loc);
                fputs("\"", f); evn++;
            }
        }
        fputs("]\n    }", f);
        emitted++;
    }
    fputs("\n  ]\n}\n", f);
    if (fclose(f) != 0) return CRA_EXIT_POLICY_FAIL;
    printf("cbom: scanned %d files under %s; %d algorithm(s) with token evidence, "
           "%d Shor-broken; wrote %s\n", files_scanned, root, emitted, shor, out_path);
    printf("cbom: token scan is evidence of presence, not proof of use; "
           "no tokens found would not prove no crypto\n");
    return 0;
}
