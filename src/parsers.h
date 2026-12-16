// SPDX-License-Identifier: Apache-2.0
#ifndef PARSERS_H
#define PARSERS_H
#include <stddef.h>

#define CRA_MAP_MAX_COMPONENTS 4096
#define CRA_COMP_NAME_MAX 512
#define CRA_PATH_MAX 1024

#define CRA_ELF_META_MAX_NEEDED 32
#define CRA_ELF_NEEDED_MAX 256
#define CRA_ELF_RUNPATH_MAX 1024
#define CRA_ELF_PRODUCER_MAX 1024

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
/* Dedicated ARM armlink / Keil linker-map parser.
 * Detects/parses the "Image component sizes" Object Name and Library
 * Member Name tables; "Removing Unused input sections" entries are
 * tracked so objects/members with no included component-size row never
 * enter the component set (objects that do have an included row stay,
 * even if some of their sections were removed). Same bounds/fail-closed
 * contract as map_parse_gnu. */
int map_is_armlink(const char *map_path);
int map_parse_armlink(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);

/* Dedicated IAR ILINK linker-map parser. Parses MODULE SUMMARY rows
 * (including library parent headers + indented member rows -> archive
 * member components) and conservative PLACEMENT SUMMARY rows. Ignores
 * totals/banners and other sections. Same bounds/fail-closed contract. */
int map_is_iar(const char *map_path);
int map_parse_iar(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);

/* Fallback for unknown map formats:
 * scans for object/archive tokens. Used when map_parse_gnu finds none
 * and no dedicated parser matches (or the dedicated parser yields none). */
int map_parse_generic(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n);

/* Back-compat wrappers (count only) */
int map_gnu_count_components(const char *map_path);
int map_lld_count_components(const char *map_path);

/* ELF (read-only stream): extract NT_GNU_BUILD_ID as lowercase hex.
 * Returns 0 on success; out[0]=='\0' if no Build-ID present.
 * -1 on I/O / invalid ELF. */
int elf_get_build_id(const char *elf_path, char *out, size_t out_sz);

/* ELF metadata (read-only, bounded, endian/32/64-aware). Extracts:
 *  - needed: DT_NEEDED names, deduped and sorted lexicographically
 *            (deterministic), up to CRA_ELF_META_MAX_NEEDED entries;
 *  - runpath: DT_RUNPATH if present, else DT_RPATH (as written);
 *  - producer: non-empty printable NUL-separated strings from .comment,
 *              trimmed and joined with "; " (capped).
 * DT_STRTAB is resolved through PT_DYNAMIC + PT_LOAD p_vaddr so it works
 * on stripped binaries (no section headers); .comment uses section
 * headers (including e_shnum==0 extended numbering).
 * Non-ELF input or missing fields returns 0 with empty fields.
 * I/O errors return -1. */
typedef struct {
    char needed[CRA_ELF_META_MAX_NEEDED][CRA_ELF_NEEDED_MAX];
    size_t needed_n;
    char runpath[CRA_ELF_RUNPATH_MAX];
    char producer[CRA_ELF_PRODUCER_MAX];
} cra_elf_meta_t;

int elf_get_meta(const char *elf_path, cra_elf_meta_t *out);

#endif
