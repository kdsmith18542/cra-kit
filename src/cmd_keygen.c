// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit keygen — Ed25519 (default) and optional ML-DSA-65 key pairs.
 * Ed25519 private keys are PKCS#8 PEM (SPKI public); ML-DSA-65 keys use
 * CRA-KIT PEM labels. Private keys may be encrypted with
 * --passphrase-file (Argon2id + XChaCha20-Poly1305). Private files are
 * created 0600; existing files are not overwritten without --force.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include "cra.h"
#include "ed25519.h"
#include "keys.h"
#include "util.h"
#include "monocypher.h"

static int read_passphrase(const char *path, char *out, size_t out_sz) {
    size_t len = 0;
    char *t = cra_read_file(path, 4096, &len);
    if (!t) return -1;
    while (len && (t[len - 1] == '\n' || t[len - 1] == '\r')) t[--len] = '\0';
    int rc = -1;
    if (len && len + 1 <= out_sz) { memcpy(out, t, len + 1); rc = 0; }
    memset(t, 0, len);
    free(t);
    return rc;
}

int cmd_keygen(int argc, char **argv) {
    const char *out = "key.pem", *pub = "pub.pem";
    const char *pq_out = NULL, *pq_pub = NULL, *pass_file = NULL;
    int force = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --out requires a value\n"); return CRA_EXIT_USAGE; }
            out = argv[++i];
        } else if (strcmp(argv[i], "--pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pub requires a value\n"); return CRA_EXIT_USAGE; }
            pub = argv[++i];
        } else if (strcmp(argv[i], "--pq-out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pq-out requires a value\n"); return CRA_EXIT_USAGE; }
            pq_out = argv[++i];
        } else if (strcmp(argv[i], "--pq-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pq-pub requires a value\n"); return CRA_EXIT_USAGE; }
            pq_pub = argv[++i];
        } else if (strcmp(argv[i], "--passphrase-file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --passphrase-file requires a value\n"); return CRA_EXIT_USAGE; }
            pass_file = argv[++i];
        } else if (strcmp(argv[i], "--force") == 0) {
            force = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit keygen [--out key.pem] [--pub pub.pem]\n"
                   "                     [--pq-out pq.pem --pq-pub pq.pub.pem]\n"
                   "                     [--passphrase-file FILE] [--force]\n");
            return 0;
        } else {
            fprintf(stderr, "keygen: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        }
    }
    if ((pq_out && !pq_pub) || (pq_pub && !pq_out)) {
        fprintf(stderr, "keygen: --pq-out and --pq-pub must be supplied together\n");
        return CRA_EXIT_USAGE;
    }
    if (!force && (access(out, F_OK) == 0 || access(pub, F_OK) == 0 ||
                   (pq_out && access(pq_out, F_OK) == 0) ||
                   (pq_pub && access(pq_pub, F_OK) == 0))) {
        fprintf(stderr, "keygen: refusing to overwrite existing key file (use --force)\n");
        return CRA_EXIT_POLICY_FAIL;
    }

    char pass[256];
    int encrypted = 0;
    if (pass_file) {
        if (read_passphrase(pass_file, pass, sizeof pass) != 0) {
            fprintf(stderr, "keygen: cannot read non-empty passphrase from %s\n", pass_file);
            return CRA_EXIT_POLICY_FAIL;
        }
        encrypted = 1;
    }

    uint8_t seed[32], pk[32], sk[64];
    if (cra_random_bytes(seed, sizeof(seed)) != 0) {
        fprintf(stderr, "keygen: cannot read random bytes from /dev/urandom\n");
        return CRA_EXIT_POLICY_FAIL;
    }
    cra_ed25519_keypair(seed, pk, sk);
    if ((encrypted ? cra_key_save_private_enc(out, seed, pass)
                   : cra_key_save_private(out, seed)) != 0) {
        fprintf(stderr, "keygen: cannot write private key %s\n", out);
        goto fail;
    }
    if (cra_key_save_public(pub, pk) != 0) {
        fprintf(stderr, "keygen: cannot write public key %s\n", pub);
        goto fail;
    }
    char keyid[17];
    cra_keyid_hex(pk, keyid);
    printf("keygen: wrote private key %s (0600, %s)\n", out,
           encrypted ? "encrypted" : "unencrypted PKCS#8 PEM");
    printf("keygen: wrote public key %s (SPKI PEM)\n", pub);
    printf("keygen: keyid %s (SHA-256(pub)[0:8])\n", keyid);

    if (pq_out) {
        uint8_t pqsk[CRA_MLDSA_SK_BYTES], pqpk[CRA_MLDSA_PK_BYTES];
        char pqkid[17];
        if (cra_mldsa_keygen(pqpk, pqsk) != 0) {
            fprintf(stderr, "keygen: ML-DSA-65 key generation failed\n");
            crypto_wipe(pqsk, sizeof pqsk);
            goto fail;
        }
        if ((encrypted ? cra_mldsa_save_private_enc(pq_out, pqsk, pqpk, pass)
                       : cra_mldsa_save_private(pq_out, pqsk, pqpk)) != 0) {
            fprintf(stderr, "keygen: cannot write ML-DSA-65 private key %s\n", pq_out);
            crypto_wipe(pqsk, sizeof pqsk);
            goto fail;
        }
        if (cra_mldsa_save_public(pq_pub, pqpk) != 0) {
            fprintf(stderr, "keygen: cannot write ML-DSA-65 public key %s\n", pq_pub);
            crypto_wipe(pqsk, sizeof pqsk);
            goto fail;
        }
        cra_keyid_bytes(pqpk, CRA_MLDSA_PK_BYTES, pqkid);
        crypto_wipe(pqsk, sizeof pqsk);
        printf("keygen: wrote ML-DSA-65 private key %s (0600, %s)\n", pq_out,
               encrypted ? "encrypted" : "unencrypted");
        printf("keygen: wrote ML-DSA-65 public key %s\n", pq_pub);
        printf("keygen: pq keyid %s (SHA-256(pub)[0:8])\n", pqkid);
    }

    memset(seed, 0, sizeof seed);
    memset(sk, 0, sizeof sk);
    memset(pass, 0, sizeof pass);
    if (!encrypted)
        fprintf(stderr, "warning: unencrypted private key — protect it; use KMS/HSM in production\n");
    return 0;

fail:
    memset(seed, 0, sizeof seed);
    memset(sk, 0, sizeof sk);
    memset(pass, 0, sizeof pass);
    return CRA_EXIT_POLICY_FAIL;
}
