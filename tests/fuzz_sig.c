// SPDX-License-Identifier: Apache-2.0
// Fuzz harness for detached signature / DSSE envelope parsing (keys.c).
// Build: see .github/workflows/fuzz.yml for the full source list (includes ML-DSA-65, HSS/LMS and XMSS dependencies).
// Local smoke: cc -O1 -DFUZZ_STANDALONE -Isrc -Ivendor/monocypher -Ivendor/pqclean/ml-dsa-65 -Ivendor/pqclean/common -Ivendor/hash-sigs -Ivendor/xmss -Ivendor/pkcs11 tests/fuzz_sig.c src/keys.c src/ed25519.c src/mldsa.c src/stateful.c src/pkcs11_provider.c src/crypto.c src/util.c plus the vendored crypto sources listed in fuzz.yml -o fuzz_sig
#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include "ed25519.h"
#include "keys.h"

static char fixed_pub_path[128];

/* Create a fixed Ed25519 public key once for the life of the process. */
static int ensure_pubkey(void) {
    static int state = 0; /* 0 = unset, 1 = ready, -1 = failed */
    static const uint8_t seed[32] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};
    uint8_t pk[32], sk[64];
    char dir[] = "/tmp/cra-fuzz-sig-XXXXXX";
    if (state == 1) return 0;
    if (state == -1) return -1;
    if (!mkdtemp(dir)) { state = -1; return -1; }
    if (snprintf(fixed_pub_path, sizeof fixed_pub_path, "%s/pub.pem", dir) >=
        (int)sizeof fixed_pub_path) {
        state = -1;
        return -1;
    }
    cra_ed25519_keypair(seed, pk, sk);
    memset(sk, 0, sizeof sk);
    if (cra_key_save_public(fixed_pub_path, pk) != 0) {
        state = -1;
        return -1;
    }
    state = 1;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 64 * 1024) return 0;
    if (ensure_pubkey() != 0) return 0;
    char path[] = "/tmp/cra-fuzz-sig-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 0;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); remove(path); return 0; }
    if (size) fwrite(data, 1, size, f);
    fclose(f);
    char keyid[17];
    cra_sig_verify_bytes(path, fixed_pub_path,
                         (const unsigned char *)"hello", 5,
                         keyid, sizeof keyid);
    remove(path);
    return 0;
}

#ifdef FUZZ_STANDALONE
int main(int argc, char **argv) {
    if (argc < 2) return 0;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > 1024 * 1024) { fclose(f); return 0; }
    uint8_t *b = malloc((size_t)sz ? (size_t)sz : 1);
    if (!b) { fclose(f); return 0; }
    if (sz > 0 && fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); fclose(f); return 0; }
    fclose(f);
    LLVMFuzzerTestOneInput(b, (size_t)sz);
    free(b);
    return 0;
}
#endif
