// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit keygen — Ed25519 keypair (PKCS#8 / SPKI PEM, unencrypted).
 * Private key file is created 0600; refuses to overwrite without --force.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include "cra.h"
#include "ed25519.h"
#include "keys.h"

int cmd_keygen(int argc, char **argv) {
    const char *out = "key.pem", *pub = "pub.pem";
    int force = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --out requires a value\n"); return CRA_EXIT_USAGE; }
            out = argv[++i];
        } else if (strcmp(argv[i], "--pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "keygen: --pub requires a value\n"); return CRA_EXIT_USAGE; }
            pub = argv[++i];
        } else if (strcmp(argv[i], "--force") == 0) {
            force = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit keygen [--out key.pem] [--pub pub.pem] [--force]\n");
            return 0;
        } else {
            fprintf(stderr, "keygen: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        }
    }
    if (!force && (access(out, F_OK) == 0 || access(pub, F_OK) == 0)) {
        fprintf(stderr, "keygen: refusing to overwrite existing key file (use --force)\n");
        return CRA_EXIT_POLICY_FAIL;
    }

    uint8_t seed[32], pk[32], sk[64];
    if (cra_random_bytes(seed, sizeof(seed)) != 0) {
        fprintf(stderr, "keygen: cannot read random bytes from /dev/urandom\n");
        return CRA_EXIT_POLICY_FAIL;
    }
    cra_ed25519_keypair(seed, pk, sk);
    if (cra_key_save_private(out, seed) != 0) {
        fprintf(stderr, "keygen: cannot write private key %s\n", out);
        memset(seed, 0, sizeof(seed)); memset(sk, 0, sizeof(sk));
        return CRA_EXIT_POLICY_FAIL;
    }
    if (cra_key_save_public(pub, pk) != 0) {
        fprintf(stderr, "keygen: cannot write public key %s\n", pub);
        memset(seed, 0, sizeof(seed)); memset(sk, 0, sizeof(sk));
        return CRA_EXIT_POLICY_FAIL;
    }
    char keyid[17];
    cra_keyid_hex(pk, keyid);
    memset(seed, 0, sizeof(seed));
    memset(sk, 0, sizeof(sk));
    printf("keygen: wrote private key %s (0600, unencrypted PKCS#8 PEM)\n", out);
    printf("keygen: wrote public key %s (SPKI PEM)\n", pub);
    printf("keygen: keyid %s (SHA-256(pub)[0:8])\n", keyid);
    fprintf(stderr, "warning: unencrypted private key — protect it; use KMS/HSM in production\n");
    return 0;
}
