// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit verify — offline Ed25519 detached-signature verification.
 * Valid: exit 0. Any failure (missing/invalid key, sig, bad signature,
 * missing args) is fail-closed exit 4.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include "cra.h"
#include "ed25519.h"
#include "keys.h"
#include "util.h"

#define VERIFY_CAP (256u * 1024u * 1024u)

int cmd_verify(int argc, char **argv) {
    const char *file = NULL, *pub = NULL, *sigpath = NULL;
    char default_sig[1024];
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --pub requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            pub = argv[++i];
        } else if (strcmp(argv[i], "--signature") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "verify: --signature requires a value\n"); return CRA_EXIT_VERIFY_FAIL; }
            sigpath = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit verify FILE --pub pub.pem [--signature FILE.sig]\n");
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "verify: unknown option %s\n", argv[i]);
            return CRA_EXIT_VERIFY_FAIL;
        } else {
            file = argv[i];
        }
    }
    if (!file || !pub) {
        fprintf(stderr, "verify: need FILE and --pub pub.pem\n");
        return CRA_EXIT_VERIFY_FAIL;
    }
    if (!sigpath) {
        if (snprintf(default_sig, sizeof(default_sig), "%s.sig", file) >= (int)sizeof(default_sig)) {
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
    uint8_t pk[32], sig[64];
    if (cra_key_load_public(pub, pk) != 0) {
        printf("verify: FAIL — cannot load Ed25519 public key %s\n", pub);
        free(data);
        return CRA_EXIT_VERIFY_FAIL;
    }
    if (cra_sig_load(sigpath, sig) != 0) {
        printf("verify: FAIL — cannot load signature %s (expected 64-byte Ed25519 sig as hex or base64)\n", sigpath);
        free(data);
        return CRA_EXIT_VERIFY_FAIL;
    }
    int rc = cra_ed25519_verify((const uint8_t *)data, len, pk, sig);
    free(data);
    if (rc != 0) {
        printf("verify: FAIL — invalid Ed25519 signature for %s\n", file);
        return CRA_EXIT_VERIFY_FAIL;
    }
    char keyid[17];
    cra_keyid_hex(pk, keyid);
    printf("verify: OK — %s signed by Ed25519 key %s\n", file, keyid);
    return CRA_EXIT_PASS;
}
