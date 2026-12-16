// SPDX-License-Identifier: Apache-2.0
#ifndef PARSERS_H
#define PARSERS_H
#include <stddef.h>

#define CRA_MAP_MAX_COMPONENTS 4096
#define CRA_COMP_NAME_MAX 512

typedef struct {
    char name[CRA_COMP_NAME_MAX]; // e.g. "libc.a(printf.o)" or "main.o"
} cra_component_t;

// Stream-parse GNU ld / LLD linker maps. Bounded, no recursion, no exec.
// Returns 0 on success (even if 0 components), -1 on I/O or over-limit.
// Never writes past cap; out_n = deduped count.
int map_parse_gnu(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);
int map_parse_lld(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);

// Back-compat wrappers (count only)
int map_gnu_count_components(const char *map_path);
int map_lld_count_components(const char *map_path);

// ELF (mmap-free, read-only stream): extract NT_GNU_BUILD_ID as lowercase hex.
// Returns 0 on success; out[0]=='\0' if no Build-ID present. -1 on I/O / invalid ELF.
int elf_get_build_id(const char *elf_path, char *out, size_t out_sz);
int graph_build_skeleton(void);
int crypto_verify_skeleton(const char *payload, const char *sig);

#endif
