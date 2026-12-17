// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit keygen — Ed25519 (default), optional ML-DSA-65, HSS/LMS and XMSS
 * key pairs. Ed25519 private keys are PKCS#8 PEM (SPKI public); ML-DSA-65
 * and hash-based keys use CRA-KIT PEM labels. Private keys may be encrypted
 * with --passphrase-file (Argon2id + XChaCha20-Poly1305). Private files are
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

static int is_p11(const char *p) {
    return p && strncmp(p, "pkcs11:", 7) == 0;
}

static int is_p11key(const char *p) {
    return p && strncmp(p, "pkcs11key:", 10) == 0;
}

int cmd_keygen(int argc, char **argv) {
    const char *out = "key.pem", *pub = "pub.pem";
    const char *pq_out = NULL, *pq_pub = NULL, *pass_file = NULL;
    const char *lms_out = NULL, *lms_pub = NULL;
    const char *xmss_out = NULL, *xmss_pub = NULL;
    int out_set = 0, pub_set = 0;
    int force = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --out requires a value\n"); return CRA_EXIT_USAGE; }
            out = argv[++i];
            out_set = 1;
        } else if (strcmp(argv[i], "--pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pub requires a value\n"); return CRA_EXIT_USAGE; }
            pub = argv[++i];
            pub_set = 1;
        } else if (strcmp(argv[i], "--pq-out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pq-out requires a value\n"); return CRA_EXIT_USAGE; }
            pq_out = argv[++i];
        } else if (strcmp(argv[i], "--pq-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pq-pub requires a value\n"); return CRA_EXIT_USAGE; }
            pq_pub = argv[++i];
        } else if (strcmp(argv[i], "--lms-out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --lms-out requires a value\n"); return CRA_EXIT_USAGE; }
            lms_out = argv[++i];
        } else if (strcmp(argv[i], "--lms-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --lms-pub requires a value\n"); return CRA_EXIT_USAGE; }
            lms_pub = argv[++i];
        } else if (strcmp(argv[i], "--xmss-out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --xmss-out requires a value\n"); return CRA_EXIT_USAGE; }
            xmss_out = argv[++i];
        } else if (strcmp(argv[i], "--xmss-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --xmss-pub requires a value\n"); return CRA_EXIT_USAGE; }
            xmss_pub = argv[++i];
        } else if (strcmp(argv[i], "--passphrase-file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --passphrase-file requires a value\n"); return CRA_EXIT_USAGE; }
            pass_file = argv[++i];
        } else if (strcmp(argv[i], "--force") == 0) {
            force = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit keygen [--out key.pem] [--pub pub.pem]\n"
                   "                     [--pq-out pq.pem --pq-pub pq.pub.pem]\n"
                   "                     [--lms-out lms.pem --lms-pub lms.pub.pem]\n"
                   "                     [--xmss-out xmss.pem --xmss-pub xmss.pub.pem]\n"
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
    if ((lms_out && !lms_pub) || (lms_pub && !lms_out)) {
        fprintf(stderr, "keygen: --lms-out and --lms-pub must be supplied together\n");
        return CRA_EXIT_USAGE;
    }
    if ((xmss_out && !xmss_pub) || (xmss_pub && !xmss_out)) {
        fprintf(stderr, "keygen: --xmss-out and --xmss-pub must be supplied together\n");
        return CRA_EXIT_USAGE;
    }
    /* Standalone LMS/XMSS keygen skips the default Ed25519 pair; explicit
     * --out/--pub, ML-DSA flags, or no new flags still generate Ed25519. */
    int do_ed = out_set || pub_set || pq_out || pq_pub || (!lms_out && !xmss_out);
    {
        int exists = 0, check_err = 0, r;
        const char *paths[8];
        int np = 0;
        if (do_ed) { paths[np++] = out; paths[np++] = pub; }
        if (pq_out) { paths[np++] = pq_out; paths[np++] = pq_pub; }
        if (lms_out) { paths[np++] = lms_out; paths[np++] = lms_pub; }
        if (xmss_out) { paths[np++] = xmss_out; paths[np++] = xmss_pub; }
        for (int pi = 0; pi < np; pi++) {
            r = cra_key_path_exists(paths[pi]);
            if (r < 0) check_err = 1;
            else if (r == 1) exists = 1;
        }
        if (check_err) {
            fprintf(stderr, "keygen: cannot check existing key path "
                            "(PKCS#11 configuration or token error)\n");
            return CRA_EXIT_POLICY_FAIL;
        }
        if (!force && exists) {
            fprintf(stderr, "keygen: refusing to overwrite existing key file (use --force)\n");
            return CRA_EXIT_POLICY_FAIL;
        }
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

    if ((lms_out && (is_p11key(lms_out) || is_p11key(lms_pub))) ||
        (xmss_out && (is_p11key(xmss_out) || is_p11key(xmss_pub)))) {
        fprintf(stderr, "keygen: pkcs11key: paths are supported for Ed25519 and "
                        "ML-DSA-65 keys only\n");
        return CRA_EXIT_USAGE;
    }
    if (do_ed && pq_out && is_p11key(out) && strcmp(out, pq_out) == 0) {
        fprintf(stderr, "keygen: --out and --pq-out must name different token keys\n");
        return CRA_EXIT_USAGE;
    }
    if (pq_out && is_p11key(pq_pub)) {
        fprintf(stderr, "keygen: --pq-pub cannot be a pkcs11key: token key path\n");
        return CRA_EXIT_USAGE;
    }
    uint8_t seed[32], pk[32], sk[64];
    memset(seed, 0, sizeof seed);
    memset(sk, 0, sizeof sk);
    if (do_ed && is_p11key(pub)) {
        fprintf(stderr, "keygen: --pub cannot be a pkcs11key: token key path\n");
        return CRA_EXIT_USAGE;
    }
    if (do_ed) {
        if (is_p11key(out)) {
            if (encrypted) {
                fprintf(stderr, "keygen: --passphrase-file is not applicable to "
                                "pkcs11key: token key objects\n");
                goto fail;
            }
            if (cra_key_generate_pkcs11_ed25519(out, pk) != 0) {
                fprintf(stderr, "keygen: cannot generate PKCS#11 Ed25519 key %s\n", out);
                goto fail;
            }
            if (cra_key_save_public(pub, pk) != 0) {
                fprintf(stderr, "keygen: cannot write public key %s\n", pub);
                goto fail;
            }
            char keyid[17];
            cra_keyid_hex(pk, keyid);
            printf("keygen: wrote private key %s (PKCS#11 token key object, "
                   "non-extractable)\n", out);
            if (is_p11(pub))
                printf("keygen: wrote public key %s (PKCS#11 token)\n", pub);
            else
                printf("keygen: wrote public key %s (SPKI PEM)\n", pub);
            printf("keygen: keyid %s (SHA-256(pub)[0:8])\n", keyid);
        } else {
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
            if (is_p11(out))
                printf("keygen: wrote private key %s (PKCS#11 token, %s)\n", out,
                       encrypted ? "encrypted" : "unencrypted PKCS#8 PEM");
            else
                printf("keygen: wrote private key %s (0600, %s)\n", out,
                       encrypted ? "encrypted" : "unencrypted PKCS#8 PEM");
            if (is_p11(pub))
                printf("keygen: wrote public key %s (PKCS#11 token)\n", pub);
            else
                printf("keygen: wrote public key %s (SPKI PEM)\n", pub);
            printf("keygen: keyid %s (SHA-256(pub)[0:8])\n", keyid);
        }
    }

    if (pq_out && is_p11key(pq_out)) {
        uint8_t pqpk[CRA_MLDSA_PK_BYTES];
        char pqkid[17];
        if (encrypted) {
            fprintf(stderr, "keygen: --passphrase-file is not applicable to "
                            "pkcs11key: token key objects\n");
            goto fail;
        }
        if (cra_mldsa_generate_pkcs11(pq_out, pqpk) != 0) {
            fprintf(stderr, "keygen: cannot generate PKCS#11 ML-DSA-65 key %s\n",
                    pq_out);
            goto fail;
        }
        if (cra_mldsa_save_public(pq_pub, pqpk) != 0) {
            fprintf(stderr, "keygen: cannot write ML-DSA-65 public key %s\n", pq_pub);
            goto fail;
        }
        cra_keyid_bytes(pqpk, CRA_MLDSA_PK_BYTES, pqkid);
        printf("keygen: wrote ML-DSA-65 private key %s (PKCS#11 token key object, "
               "non-extractable)\n", pq_out);
        if (is_p11(pq_pub))
            printf("keygen: wrote ML-DSA-65 public key %s (PKCS#11 token)\n", pq_pub);
        else
            printf("keygen: wrote ML-DSA-65 public key %s\n", pq_pub);
        printf("keygen: pq keyid %s (SHA-256(pub)[0:8])\n", pqkid);
    } else if (pq_out) {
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
        if (is_p11(pq_out))
            printf("keygen: wrote ML-DSA-65 private key %s (PKCS#11 token, %s)\n",
                   pq_out, encrypted ? "encrypted" : "unencrypted");
        else
            printf("keygen: wrote ML-DSA-65 private key %s (0600, %s)\n", pq_out,
                   encrypted ? "encrypted" : "unencrypted");
        if (is_p11(pq_pub))
            printf("keygen: wrote ML-DSA-65 public key %s (PKCS#11 token)\n", pq_pub);
        else
            printf("keygen: wrote ML-DSA-65 public key %s\n", pq_pub);
        printf("keygen: pq keyid %s (SHA-256(pub)[0:8])\n", pqkid);
    }

    if (lms_out) {
        uint8_t *lpub = NULL, *lpriv = NULL;
        size_t lpub_len = 0, lpriv_len = 0;
        char lkid[17];
        if (cra_lms_keygen(&lpub, &lpub_len, &lpriv, &lpriv_len) != 0) {
            fprintf(stderr, "keygen: HSS/LMS key generation failed\n");
            goto fail;
        }
        if ((encrypted ? cra_lms_save_private_enc(lms_out, lpriv, lpriv_len, pass)
                       : cra_lms_save_private(lms_out, lpriv, lpriv_len)) != 0) {
            fprintf(stderr, "keygen: cannot write HSS/LMS private key %s\n", lms_out);
            crypto_wipe(lpriv, lpriv_len);
            free(lpriv); free(lpub);
            goto fail;
        }
        if (cra_lms_save_public(lms_pub, lpub, lpub_len) != 0) {
            fprintf(stderr, "keygen: cannot write HSS/LMS public key %s\n", lms_pub);
            crypto_wipe(lpriv, lpriv_len);
            free(lpriv); free(lpub);
            goto fail;
        }
        cra_keyid_bytes(lpub, lpub_len, lkid);
        crypto_wipe(lpriv, lpriv_len);
        free(lpriv); free(lpub);
        if (is_p11(lms_out))
            printf("keygen: wrote HSS-LMS private key %s (PKCS#11 token, %s)\n",
                   lms_out, encrypted ? "encrypted" : "unencrypted");
        else
            printf("keygen: wrote HSS-LMS private key %s (0600, %s)\n", lms_out,
                   encrypted ? "encrypted" : "unencrypted");
        if (is_p11(lms_pub))
            printf("keygen: wrote HSS-LMS public key %s (PKCS#11 token)\n", lms_pub);
        else
            printf("keygen: wrote HSS-LMS public key %s\n", lms_pub);
        printf("keygen: lms keyid %s (SHA-256(pub)[0:8])\n", lkid);
        printf("keygen: HSS-LMS capacity: %u signatures (stateful; never reuse old private state)\n",
               CRA_LMS_MAX_SIGNATURES);
    }

    if (xmss_out) {
        uint8_t *xpub = NULL, *xpriv = NULL;
        size_t xpub_len = 0, xpriv_len = 0;
        char xkid[17];
        if (cra_xmss_keygen(&xpub, &xpub_len, &xpriv, &xpriv_len) != 0) {
            fprintf(stderr, "keygen: XMSS key generation failed\n");
            goto fail;
        }
        if ((encrypted ? cra_xmss_save_private_enc(xmss_out, xpriv, xpriv_len, pass)
                       : cra_xmss_save_private(xmss_out, xpriv, xpriv_len)) != 0) {
            fprintf(stderr, "keygen: cannot write XMSS private key %s\n", xmss_out);
            crypto_wipe(xpriv, xpriv_len);
            free(xpriv); free(xpub);
            goto fail;
        }
        if (cra_xmss_save_public(xmss_pub, xpub, xpub_len) != 0) {
            fprintf(stderr, "keygen: cannot write XMSS public key %s\n", xmss_pub);
            crypto_wipe(xpriv, xpriv_len);
            free(xpriv); free(xpub);
            goto fail;
        }
        cra_keyid_bytes(xpub, xpub_len, xkid);
        crypto_wipe(xpriv, xpriv_len);
        free(xpriv); free(xpub);
        if (is_p11(xmss_out))
            printf("keygen: wrote XMSS private key %s (PKCS#11 token, %s)\n",
                   xmss_out, encrypted ? "encrypted" : "unencrypted");
        else
            printf("keygen: wrote XMSS private key %s (0600, %s)\n", xmss_out,
                   encrypted ? "encrypted" : "unencrypted");
        if (is_p11(xmss_pub))
            printf("keygen: wrote XMSS public key %s (PKCS#11 token)\n", xmss_pub);
        else
            printf("keygen: wrote XMSS public key %s\n", xmss_pub);
        printf("keygen: xmss keyid %s (SHA-256(pub)[0:8])\n", xkid);
        printf("keygen: XMSS capacity: %u usable signatures (stateful; final tree index reserved as exhausted marker)\n",
               CRA_XMSS_MAX_SIGNATURES);
    }

    memset(seed, 0, sizeof seed);
    memset(sk, 0, sizeof sk);
    memset(pass, 0, sizeof pass);
    if (!encrypted && !(do_ed && is_p11key(out)))
        fprintf(stderr, "warning: unencrypted private key — protect it; use KMS/HSM in production\n");
    return 0;

fail:
    memset(seed, 0, sizeof seed);
    memset(sk, 0, sizeof sk);
    memset(pass, 0, sizeof pass);
    return CRA_EXIT_POLICY_FAIL;
}
