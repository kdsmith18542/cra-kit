// SPDX-License-Identifier: Apache-2.0
// Fuzz harness for the strict JSON parser (src/json.c).
// Build: clang -fsanitize=fuzzer,address,undefined tests/fuzz_json.c src/json.c -Isrc -o fuzz_json
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "json.h"

static size_t walk(const cra_json_t *d, int node, int depth) {
    size_t n = 1;
    if (depth > CRA_JSON_MAX_DEPTH + 1) __builtin_trap();
    int t = cra_json_type(d, node);
    if (t == CRA_JSTR) {
        size_t len = 0;
        const char *s = cra_json_str(d, node);
        if (!s) __builtin_trap();
        len = strlen(s);
        if (len != d->nodes[node].slen) __builtin_trap();
    } else if (t == CRA_JARR || t == CRA_JOBJ) {
        for (int c = cra_json_first(d, node); c >= 0; c = cra_json_next(d, c))
            n += walk(d, c, depth + 1);
    }
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 256 * 1024) return 0;
    cra_json_t d;
    if (cra_json_parse(&d, (const char *)data, size, 65536) == 0) {
        size_t n = walk(&d, d.root, 0);
        if (n > (size_t)d.n) __builtin_trap();
        if (cra_json_type(&d, d.root) == CRA_JOBJ) {
            char buf[64];
            long v = 0;
            (void)cra_json_copy(&d, d.root, "payloadType", buf, sizeof buf);
            (void)cra_json_long(&d, cra_json_get(&d, d.root, "version"), &v);
        }
        cra_json_free(&d);
    }
    return 0;
}
