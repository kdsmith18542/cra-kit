// SPDX-License-Identifier: Apache-2.0
#ifndef PARSERS_H
#define PARSERS_H
#include <stddef.h>

// All return 0 on success, -1 on error. Skeleton returns 0 with TODO.
int map_gnu_count_components(const char *map_path);
int map_lld_count_components(const char *map_path);
int elf_get_build_id(const char *elf_path, char *out, size_t out_sz);
int graph_build_skeleton(void);
int crypto_verify_skeleton(const char *payload, const char *sig);

#endif
