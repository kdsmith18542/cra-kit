// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit sign — sign any file with Ed25519.
 * Writes FILE.sig (detached hex) and FILE.dsse.json (DSSE envelope).
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include "cra.h"
#include "ed25519.h"
#include "keys.h"
#include "util.h"

#define SIGN_CAP (256u * 1024u * 1024u)

static const char *type_for(const char *path) {
    size_t n = strlen(path);
    if (n >= 9 && strcmp(path + n - 9, ".cdx.json") == 0)
        return "application/vnd.cyclonedx+json";
    if (n >= 10 && strcmp(path + n - 10, ".spdx.json") == 0)
        return "application/spdx+json";
    return "application/octet-stream";
}

int cmd_sign(int argc, char **argv) {
    const char *file = NULL, *key = NULL, *type = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --key requires a value\n"); return CRA_EXIT_USAGE; }
            key = argv[++i];
        } else if (strcmp(argv[i], "--type") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --type requires a value\n"); return CRA_EXIT_USAGE; }
            type = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit sign FILE --key key.pem [--type MIME]\n");
            printf("  writes FILE.sig (detached hex) and FILE.dsse.json (DSSE envelope)\n");
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "sign: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        } else {
            file = argv[i];
        }
    }
    if (!file || !key) {
        fprintf(stderr, "sign: need FILE and --key key.pem\n");
        return CRA_EXIT_USAGE;
    }
    const char *ptype = type ? type : type_for(file);
    size_t len = 0;
    char *bytes = cra_read_file(file, SIGN_CAP, &len);
    if (!bytes) {
        fprintf(stderr, "sign: cannot read %s\n", file);
        return CRA_EXIT_POLICY_FAIL;
    }
    uint8_t seed[32], pk[32], sk[64], sig[64];
    if (cra_key_load_private(key, seed) != 0) {
        fprintf(stderr, "sign: cannot load Ed25519 private key %s\n", key);
        free(bytes);
        return CRA_EXIT_POLICY_FAIL;
    }
    cra_ed25519_keypair(seed, pk, sk);
    cra_ed25519_sign((const uint8_t *)bytes, len, sk, sig);
    char sigpath[1024], dssepath[1024];
    int bad = 0;
    if (snprintf(sigpath, sizeof sigpath, "%s.sig", file) >= (int)sizeof sigpath ||
        snprintf(dssepath, sizeof dssepath, "%s.dsse.json", file) >= (int)sizeof dssepath)
        bad = 1;
    int sret = bad ? -1 : cra_sig_save(sigpath, sig);
    int dret = bad ? -1 : cra_dsse_write(dssepath, ptype, (const uint8_t *)bytes, len, pk, sk);
    char keyid[17];
    cra_keyid_hex(pk, keyid);
    free(bytes);
    memset(seed, 0, sizeof seed);
    memset(sk, 0, sizeof sk);
    if (sret != 0 || dret != 0) {
        fprintf(stderr, "sign: cannot write signature for %s\n", file);
        return CRA_EXIT_POLICY_FAIL;
    }
    printf("signed: %s (Ed25519 key %s)\n", sigpath, keyid);
    printf("dsse: %s (type %s, Ed25519 key %s)\n", dssepath, ptype, keyid);
    return 0;
}
