// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit dsse — DSSE helpers for external (HSM/PKCS#11) signers.
 *
 *  dsse pae FILE [--type MIME] [--out FILE]
 *      Write the DSSE v1 pre-authentication encoding (PAE) bytes for FILE.
 *      An HSM or PKCS#11 tool signs those bytes with Ed25519.
 *
 *  dsse attach FILE --keyid HEX --sig FILE [--pub pub.pem] [--type MIME]
 *                   [--out FILE]
 *      Assemble FILE.dsse.json from an externally produced 64-byte Ed25519
 *      signature (raw 64 bytes, 128 hex characters, or base64). With --pub
 *      the keyid and signature are verified before the envelope is written.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include "cra.h"
#include "keys.h"
#include "ed25519.h"
#include "monocypher.h"
#include "util.h"

#define DSSE_CAP (256u * 1024u * 1024u)

static const char *type_for(const char *path) {
    size_t n = strlen(path);
    if (n >= 9 && strcmp(path + n - 9, ".cdx.json") == 0)
        return "application/vnd.cyclonedx+json";
    if (n >= 10 && strcmp(path + n - 10, ".spdx.json") == 0)
        return "application/spdx+json";
    return "application/octet-stream";
}

static int valid_ptype(const char *t) {
    size_t n = t ? strlen(t) : 0;
    if (n == 0 || n > 512) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)t[i];
        if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\') return 0;
    }
    return 1;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int load_sig_file(const char *path, uint8_t sig[64]) {
    size_t len = 0;
    char *raw = cra_read_file(path, 4096, &len);
    if (!raw) return -1;
    if (len == 64) {
        memcpy(sig, raw, 64);
        free(raw);
        return 0;
    }
    char clean[4096];
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        char c = raw[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        if (n + 1 >= sizeof(clean)) { free(raw); return -1; }
        clean[n++] = c;
    }
    free(raw);
    clean[n] = '\0';
    if (n == 128) {
        int ok = 1;
        for (int i = 0; i < 64; i++) {
            int hi = hexval((unsigned char)clean[2 * i]);
            int lo = hexval((unsigned char)clean[2 * i + 1]);
            if (hi < 0 || lo < 0) { ok = 0; break; }
            sig[i] = (uint8_t)((hi << 4) | lo);
        }
        if (ok) return 0;
    }
    unsigned char bin[96];
    int m = cra_b64_decode(clean, n, bin, sizeof bin);
    if (m == 64) {
        memcpy(sig, bin, 64);
        return 0;
    }
    return -1;
}

static void usage(void) {
    printf("usage: cra-kit dsse pae FILE [--type MIME] [--out FILE]\n"
           "       cra-kit dsse attach FILE --keyid HEX --sig SIGFILE "
           "[--pub pub.pem]\n"
           "                            [--type MIME] [--out FILE]\n"
           "  external HSM/PKCS#11 workflow: export PAE, sign it with "
           "Ed25519, attach signature\n");
}

static int cmd_dsse_pae(int argc, char **argv) {
    const char *file = NULL, *type = NULL, *out = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --type requires a value\n"); return CRA_EXIT_USAGE; }
            type = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --out requires a value\n"); return CRA_EXIT_USAGE; }
            out = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "dsse: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        } else if (!file) {
            file = argv[i];
        } else {
            fprintf(stderr, "dsse: too many arguments\n");
            return CRA_EXIT_USAGE;
        }
    }
    if (!file) {
        fprintf(stderr, "dsse: pae requires FILE\n");
        return CRA_EXIT_USAGE;
    }
    const char *ptype = type ? type : type_for(file);
    if (!valid_ptype(ptype)) {
        fprintf(stderr, "dsse: invalid payload type\n");
        return CRA_EXIT_USAGE;
    }
    char default_out[2048];
    if (!out) {
        if (snprintf(default_out, sizeof default_out, "%s.dsse.pae", file) >=
            (int)sizeof default_out) {
            fprintf(stderr, "dsse: output path too long\n");
            return CRA_EXIT_USAGE;
        }
        out = default_out;
    }
    size_t len = 0;
    char *data = cra_read_file(file, DSSE_CAP, &len);
    if (!data) {
        fprintf(stderr, "dsse: cannot read %s\n", file);
        return CRA_EXIT_POLICY_FAIL;
    }
    size_t pae_len = 0;
    unsigned char *pae = cra_dsse_pae(ptype, (const unsigned char *)data,
                                      len, &pae_len);
    free(data);
    if (!pae) {
        fprintf(stderr, "dsse: cannot build PAE\n");
        return CRA_EXIT_POLICY_FAIL;
    }
    FILE *f = fopen(out, "wb");
    if (!f) {
        fprintf(stderr, "dsse: cannot write %s\n", out);
        crypto_wipe(pae, pae_len);
        free(pae);
        return CRA_EXIT_POLICY_FAIL;
    }
    int ok = (fwrite(pae, 1, pae_len, f) == pae_len);
    if (fclose(f) != 0) ok = 0;
    crypto_wipe(pae, pae_len);
    free(pae);
    if (!ok) {
        fprintf(stderr, "dsse: failed writing %s\n", out);
        return CRA_EXIT_POLICY_FAIL;
    }
    printf("dsse: wrote PAE (%zu bytes, type %s) -> %s\n", pae_len, ptype, out);
    return CRA_EXIT_PASS;
}

static int cmd_dsse_attach(int argc, char **argv) {
    const char *file = NULL, *type = NULL, *out = NULL;
    const char *keyid_in = NULL, *sigfile = NULL, *pub = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --type requires a value\n"); return CRA_EXIT_USAGE; }
            type = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --out requires a value\n"); return CRA_EXIT_USAGE; }
            out = argv[++i];
        } else if (strcmp(argv[i], "--keyid") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --keyid requires a value\n"); return CRA_EXIT_USAGE; }
            keyid_in = argv[++i];
        } else if (strcmp(argv[i], "--sig") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --sig requires a value\n"); return CRA_EXIT_USAGE; }
            sigfile = argv[++i];
        } else if (strcmp(argv[i], "--pub") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "dsse: --pub requires a value\n"); return CRA_EXIT_USAGE; }
            pub = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "dsse: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        } else if (!file) {
            file = argv[i];
        } else {
            fprintf(stderr, "dsse: too many arguments\n");
            return CRA_EXIT_USAGE;
        }
    }
    if (!file || !keyid_in || !sigfile) {
        fprintf(stderr, "dsse: attach requires FILE, --keyid and --sig\n");
        return CRA_EXIT_USAGE;
    }
    if (strlen(keyid_in) != 16) {
        fprintf(stderr, "dsse: --keyid must be 16 hex characters\n");
        return CRA_EXIT_USAGE;
    }
    char keyid[17];
    for (int i = 0; i < 16; i++) {
        int v = hexval((unsigned char)keyid_in[i]);
        if (v < 0) {
            fprintf(stderr, "dsse: --keyid must be 16 hex characters\n");
            return CRA_EXIT_USAGE;
        }
        keyid[i] = (char)tolower((unsigned char)keyid_in[i]);
    }
    keyid[16] = '\0';
    const char *ptype = type ? type : type_for(file);
    if (!valid_ptype(ptype)) {
        fprintf(stderr, "dsse: invalid payload type\n");
        return CRA_EXIT_USAGE;
    }
    char default_out[2048];
    if (!out) {
        if (snprintf(default_out, sizeof default_out, "%s.dsse.json", file) >=
            (int)sizeof default_out) {
            fprintf(stderr, "dsse: output path too long\n");
            return CRA_EXIT_USAGE;
        }
        out = default_out;
    }
    uint8_t sig[64];
    if (load_sig_file(sigfile, sig) != 0) {
        fprintf(stderr, "dsse: cannot read 64-byte Ed25519 signature from %s "
                        "(raw, hex or base64 required)\n", sigfile);
        return CRA_EXIT_POLICY_FAIL;
    }
    size_t len = 0;
    char *data = cra_read_file(file, DSSE_CAP, &len);
    if (!data) {
        fprintf(stderr, "dsse: cannot read %s\n", file);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (pub) {
        uint8_t pk[32];
        if (cra_key_load_public(pub, pk) != 0) {
            fprintf(stderr, "dsse: cannot load Ed25519 public key %s\n", pub);
            free(data);
            return CRA_EXIT_POLICY_FAIL;
        }
        char actual[17];
        cra_keyid_hex(pk, actual);
        if (strcmp(actual, keyid) != 0) {
            fprintf(stderr, "dsse: keyid %s does not match public key %s (%s)\n",
                    keyid, pub, actual);
            free(data);
            return CRA_EXIT_POLICY_FAIL;
        }
        size_t pae_len = 0;
        unsigned char *pae = cra_dsse_pae(ptype, (const unsigned char *)data,
                                          len, &pae_len);
        if (!pae) {
            fprintf(stderr, "dsse: cannot build PAE\n");
            free(data);
            return CRA_EXIT_POLICY_FAIL;
        }
        int vr = cra_ed25519_verify(pae, pae_len, pk, sig);
        crypto_wipe(pae, pae_len);
        free(pae);
        if (vr != 0) {
            fprintf(stderr, "dsse: signature does not verify over DSSE PAE for %s\n", file);
            free(data);
            return CRA_EXIT_POLICY_FAIL;
        }
    }
    int rc = cra_dsse_write_external(out, ptype, (const unsigned char *)data,
                                      len, keyid, sig);
    free(data);
    if (rc != 0) {
        fprintf(stderr, "dsse: cannot write %s\n", out);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (pub)
        printf("dsse: wrote %s (type %s, 1 ed25519 signature, key %s, validated)\n",
               out, ptype, keyid);
    else
        printf("dsse: wrote %s (type %s, 1 ed25519 signature, key %s; "
               "not pre-validated, use --pub)\n", out, ptype, keyid);
    return CRA_EXIT_PASS;
}

int cmd_dsse(int argc, char **argv) {
    if (argc < 1) {
        usage();
        return CRA_EXIT_USAGE;
    }
    if (strcmp(argv[0], "-h") == 0 || strcmp(argv[0], "--help") == 0) {
        usage();
        return 0;
    }
    if (strcmp(argv[0], "pae") == 0) return cmd_dsse_pae(argc - 1, argv + 1);
    if (strcmp(argv[0], "attach") == 0) return cmd_dsse_attach(argc - 1, argv + 1);
    fprintf(stderr, "dsse: unknown subcommand %s (expected pae or attach)\n", argv[0]);
    return CRA_EXIT_USAGE;
}
