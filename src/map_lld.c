// SPDX-License-Identifier: Apache-2.0
// LLD map format is close enough to GNU for M1 heuristics: reuse GNU parser.
#include <stddef.h>
#include "parsers.h"

int map_parse_lld(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n) {
    return map_parse_gnu(map_path, out, cap, out_n);
}

int map_lld_count_components(const char *map_path) {
    return map_gnu_count_components(map_path);
}
