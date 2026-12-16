// SPDX-License-Identifier: Apache-2.0
// Fuzz harness for the OSV-style vulnerability matcher.
// Build: clang -fsanitize=fuzzer,address,undefined tests/fuzz_vuln.c src/vuln.c src/util.c -Isrc -o fuzz_vuln
#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include "vuln.h"

static int silenced = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 256 * 1024) return 0;
    if (!silenced) {
        FILE *devnull = freopen("/dev/null", "w", stdout);
        (void)devnull;
        silenced = 1;
    }
    char path[] = "/tmp/cra-vuln-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 0;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); remove(path); return 0; }
    if (size) fwrite(data, 1, size, f);
    fclose(f);

    char names[4][200], versions[4][128], purls[4][512];
    int has[4] = {0, 0, 0, 0};
    memset(names, 0, sizeof names);
    memset(versions, 0, sizeof versions);
    memset(purls, 0, sizeof purls);
    snprintf(names[0], sizeof names[0], "mavlink");
    snprintf(versions[0], sizeof versions[0], "2.0.0");
    has[0] = 1;
    snprintf(names[1], sizeof names[1], "libc");
    vex_pair_t vex[2];
    memset(vex, 0, sizeof vex);
    snprintf(vex[0].cve, sizeof vex[0].cve, "CVE-2026-1111");
    vex[0].clears = 1;
    snprintf(vex[1].cve, sizeof vex[1].cve, "GHSA-aaaa-bbbb-cccc");
    vex[1].clears = 0;

    int e, m, failed;
    vuln_check_file(path, names, versions, purls, has, 2, vex, 2, &e, &m, &failed, NULL, NULL);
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
    if (sz < 0 || sz > 256 * 1024) { fclose(f); return 0; }
    uint8_t *b = malloc((size_t)sz ? (size_t)sz : 1);
    if (!b) { fclose(f); return 0; }
    if (sz > 0 && fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); fclose(f); return 0; }
    fclose(f);
    LLVMFuzzerTestOneInput(b, (size_t)sz);
    free(b);
    return 0;
}
#endif
