// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit verify — offline signature verification.
 * Supports detached Ed25519 signatures and DSSE envelopes containing
 * Ed25519, ML-DSA-65, HSS/LMS and/or XMSS signatures. Exit 0 on success;
 * any failure (missing/invalid key, sig, bad signature, revoked key,
 * threshold not met, missing args) is fail-closed exit 4.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include "cra.h"
#include "keys.h"
#include "util.h"

#define VERIFY_CAP (256u * 1024u * 1024u)

int cmd_verify(int argc, char **argv) {
    const char *file = NULL, *pub = NULL, *sigpath = NULL, *pqpub = NULL;
    const char *lmspub = NULL, *xmsspub = NULL;
    int min_sigs = 1;
    char default_sig[1024];
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --pub requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            pub = argv[++i];
        } else if (strcmp(argv[i], "--pq-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --pq-pub requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            pqpub = argv[++i];
        } else if (strcmp(argv[i], "--lms-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --lms-pub requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            lmspub = argv[++i];
        } else if (strcmp(argv[i], "--xmss-pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --xmss-pub requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            xmsspub = argv[++i];
        } else if (strcmp(argv[i], "--min-signatures") == 0) {
            char *end = NULL;
            long v;
            if (i + 1 >= argc) { fprintf(stderr, "verify: --min-signatures requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1 || v > 64) {
                fprintf(stderr, "verify: --min-signatures must be 1..64\n");
                return CRA_EXIT_VERIFY_FAIL;
            }
            min_sigs = (int)v;
        } else if (strcmp(argv[i], "--min-revocation-version") == 0) {
            char *end = NULL;
            long v;
            if (i + 1 >= argc) { fprintf(stderr, "verify: --min-revocation-version requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1) {
                fprintf(stderr, "verify: --min-revocation-version must be a positive integer\n");
                return CRA_EXIT_VERIFY_FAIL;
            }
            cra_set_min_revocation_version(v);
        } else if (strcmp(argv[i], "--signature") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --signature requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            sigpath = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit verify FILE [--pub pub.pem|keyring] [--pq-pub pqpub.pem]\n"
                   "                       [--lms-pub lms.pub.pem] [--xmss-pub xmss.pub.pem]\n"
                   "                       [--signature FILE.sig] [--min-signatures N]\n"
                   "                       [--min-revocation-version N]\n");
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "verify: unknown option %s\n", argv[i]);
            return CRA_EXIT_VERIFY_FAIL;
        } else {
            file = argv[i];
        }
    }
    if (!file || (!pub && !pqpub && !lmspub && !xmsspub)) {
        fprintf(stderr, "verify: need FILE and at least one of --pub/--pq-pub/--lms-pub/--xmss-pub\n");
        return CRA_EXIT_VERIFY_FAIL;
    }
    if (!sigpath) {
        if (snprintf(default_sig, sizeof(default_sig), "%s.sig", file) >= (int)sizeof default_sig) {
            fprintf(stderr, "verify: path too long\n");
            return CRA_EXIT_VERIFY_FAIL;
        }
        sigpath = default_sig;
    }

    size_t len = 0;
    char *data = cra_read_file(file, VERIFY_CAP, &len);
    if (!data) {
        printf("verify: FAIL — cannot read %s\n", file);
        return CRA_EXIT_VERIFY_FAIL;
    }
    char keyid[17] = "";
    int valid = 0;
    int ve = 0, vp = 0, vl = 0, vx = 0;
    int vrc = cra_sig_verify_bytes_ex2(sigpath, pub, pqpub, lmspub, xmsspub,
                                       (const uint8_t *)data, len,
                                       min_sigs, keyid, sizeof keyid,
                                       &valid, &ve, &vp, &vl, &vx);
    if (vrc != 0) {
        if (vrc == -2)
            printf("verify: FAIL — %s is signed only by REVOKED key(s)\n", file);
        else if (min_sigs > 1 && valid > 0)
            printf("verify: FAIL — only %d valid signature(s) for %s; "
                   "--min-signatures requires %d\n", valid, file, min_sigs);
        else
            printf("verify: FAIL — signature does not verify for %s "
                   "(detached hex/base64 or DSSE envelope; key or sig mismatch)\n", file);
        free(data);
        return CRA_EXIT_VERIFY_FAIL;
    }
    free(data);
    if (min_sigs > 1 || valid > 1)
        printf("verify: OK — %s has %d valid signature(s); first key %s\n",
               file, valid, keyid);
    else
        printf("verify: OK — %s signed by key %s\n", file, keyid);
    if (ve || vp || vl || vx)
        printf("verify: algorithms: ed25519=%d ml-dsa-65=%d hss-lms=%d xmss=%d\n",
               ve, vp, vl, vx);
    return CRA_EXIT_PASS;
}
