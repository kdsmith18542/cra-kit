// SPDX-License-Identifier: Apache-2.0
#ifndef PARSERS_H
#define PARSERS_H
#include <stddef.h>

#define CRA_MAP_MAX_COMPONENTS 4096
#define CRA_COMP_NAME_MAX 512
#define CRA_PATH_MAX 1024

typedef struct {
    /* Display name: "libc.a(printf.o)" for archive members, "main.o"
     * for plain objects. Basenames only — reproducible across build
     * directories. */
    char name[CRA_COMP_NAME_MAX];
    /* Path as written in the map (archive path for members, object
     * path otherwise). Used to locate bytes for hashing; never emitted
     * verbatim into the SBOM (would leak build-machine layout and
     * break reproducibility). Empty if the map carried no path. */
    char path[CRA_PATH_MAX];
} cra_component_t;

/* Stream-parse GNU ld / LLD linker maps. Bounded, no recursion, no exec.
 * Objects listed under GNU ld's "Discarded input sections" (GC-sections
 * pruning) are excluded: if it wasn't linked, it isn't a component.
 * Returns 0 on success (even if 0 components), -1 on I/O error,
 * over-cap input, over-long line, or more components than cap
 * (fail-closed: never silently truncate the component set).
 * out_n = deduped count. */
int map_parse_gnu(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);
int map_parse_lld(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);
/* Fallback for non-GNU map formats (ARM armlink/Keil, IAR, etc.):
 * scans for object/archive tokens. Used when map_parse_gnu finds none. */
int map_parse_generic(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);

/* Back-compat wrappers (count only) */
int map_gnu_count_components(const char *map_path);
int map_lld_count_components(const char *map_path);

/* ELF (read-only stream): extract NT_GNU_BUILD_ID as lowercase hex.
 * Returns 0 on success; out[0]=='\0' if no Build-ID present.
 * -1 on I/O / invalid ELF. */
int elf_get_build_id(const char *elf_path, char *out, size_t out_sz);

#endif
