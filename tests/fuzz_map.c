// SPDX-License-Identifier: Apache-2.0
// Fuzz harness for the linker-map parser.
// Build: clang -fsanitize=fuzzer,address,undefined -Isrc tests/fuzz_map.c src/map_gnu.c src/map_arm.c src/map_iar.c src/map_other.c -o fuzz_map
// Local smoke: cc -DFUZZ_STANDALONE -Isrc tests/fuzz_map.c src/map_gnu.c src/map_arm.c src/map_iar.c src/map_other.c -o fuzz_map
#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include "parsers.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 1024 * 1024) return 0;
    char path[] = "/tmp/cra-fuzz-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 0;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); remove(path); return 0; }
    if (size) fwrite(data, 1, size, f);
    fclose(f);
    cra_component_t out[16];
    size_t n = 0;
    map_parse_gnu(path, out, 16, &n);
    if (map_is_armlink(path)) map_parse_armlink(path, out, 16, &n);
    if (map_is_iar(path)) map_parse_iar(path, out, 16, &n);
    map_parse_generic(path, out, 16, &n);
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
