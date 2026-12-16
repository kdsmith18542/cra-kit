// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit sign — sign any file with Ed25519 keys and/or ML-DSA-65,
 * HSS/LMS and XMSS keys. Writes FILE.sig (detached Ed25519, first Ed25519
 * key; only when at least one Ed25519 key is given) and FILE.dsse.json
 * (one signature per key, with alg field).
 */
#include <stdio.h>
#include <string.h>
#include "cra.h"
#include "keys.h"

static const char *type_for(const char *path) {
    size_t n = strlen(path);
    if (n >= 9 && strcmp(path + n - 9, ".cdx.json") == 0)
        return "application/vnd.cyclonedx+json";
    if (n >= 10 && strcmp(path + n - 10, ".spdx.json") == 0)
        return "application/spdx+json";
    return "application/octet-stream";
}

int cmd_sign(int argc, char **argv) {
    const char *file = NULL, *type = NULL, *pqkey = NULL;
    const char *lmskey = NULL, *xmsskey = NULL;
    const char *keys[8];
    int nkeys = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --key requires a value\n"); return CRA_EXIT_USAGE; }
            if (nkeys >= 8) { fprintf(stderr, "sign: at most 8 --key options\n"); return CRA_EXIT_USAGE; }
            keys[nkeys++] = argv[++i];
        } else if (strcmp(argv[i], "--pq-key") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --pq-key requires a value\n"); return CRA_EXIT_USAGE; }
            pqkey = argv[++i];
        } else if (strcmp(argv[i], "--lms-key") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --lms-key requires a value\n"); return CRA_EXIT_USAGE; }
            lmskey = argv[++i];
        } else if (strcmp(argv[i], "--xmss-key") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --xmss-key requires a value\n"); return CRA_EXIT_USAGE; }
            xmsskey = argv[++i];
        } else if (strcmp(argv[i], "--type") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "sign: --type requires a value\n"); return CRA_EXIT_USAGE; }
            type = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit sign FILE --key key.pem [--key key2.pem ...]\n"
                   "                     [--pq-key pq.pem] [--lms-key lms.pem]\n"
                   "                     [--xmss-key xmss.pem] [--type MIME]\n");
            printf("  writes FILE.sig (detached, when Ed25519 --key given) and "
                   "FILE.dsse.json (DSSE envelope)\n");
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "sign: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        } else {
            file = argv[i];
        }
    }
    if (!file || (nkeys < 1 && !lmskey && !xmsskey)) {
        fprintf(stderr, "sign: need FILE and at least one signing key\n");
        return CRA_EXIT_USAGE;
    }
    if (pqkey && nkeys < 1) {
        fprintf(stderr, "sign: --pq-key requires at least one Ed25519 --key\n");
        return CRA_EXIT_USAGE;
    }
    const char *ptype = type ? type : type_for(file);
    char keyid[17] = "";
    if (cra_sign_file_ext(file, ptype, keys, nkeys, pqkey, lmskey, xmsskey,
                          keyid, sizeof keyid) != 0) {
        fprintf(stderr, "sign: cannot sign %s (check file and key permissions/passphrase)\n", file);
        return CRA_EXIT_POLICY_FAIL;
    }
    int total = nkeys + (pqkey ? 1 : 0) + (lmskey ? 1 : 0) + (xmsskey ? 1 : 0);
    if (nkeys > 0)
        printf("signed: %s.sig (Ed25519 key %s)\n", file, keyid);
    printf("dsse: %s.dsse.json (type %s, %d signature%s%s%s%s, key %s)\n",
           file, ptype, total, total == 1 ? "" : "s",
           pqkey ? " incl. ML-DSA-65" : "",
           lmskey ? " incl. HSS-LMS" : "",
           xmsskey ? " incl. XMSS" : "", keyid);
    return 0;
}
