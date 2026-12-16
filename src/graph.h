// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_GRAPH_H
#define CRA_GRAPH_H

#include <stddef.h>
#include "parsers.h"

/*
 * normalize/graph (docs/02-ARCHITECTURE.md): merge map components,
 * compile_commands.json entries and build-log link tokens into one
 * deterministic component graph.
 *
 * Identity honesty rule (docs/03): a component only gets a purl when
 * its identity is actually known. Known identities come from either a
 * vendored source path carrying an explicit name+version
 * (vendor/<name>/<version>/..., third_party/<name>-<version>/...) or
 * explicit package ownership metadata matched from dpkg/apk/rpm/Yocto
 * SPDX build inputs (identity_source records which). Everything else is
 * identity=unknown with supplier/license NOASSERTION and NO purl. We
 * never fabricate a package identity from an object filename. When a
 * package ownership match exists it takes precedence over a vendored
 * path-name guess because the package database/SPDX input is
 * authoritative for the matched file.
 */

#define CRA_GRAPH_MAX CRA_MAP_MAX_COMPONENTS

enum cra_origin {
    CRA_ORIGIN_MAP = 1,
    CRA_ORIGIN_CCDB = 2,
    CRA_ORIGIN_BUILD_LOG = 4
};

typedef struct {
    char name[CRA_COMP_NAME_MAX];      /* libc.a(printf.o) / main.o / main.c */
    char archive[CRA_COMP_NAME_MAX];   /* libc.a, or "" */
    char member[CRA_COMP_NAME_MAX];    /* printf.o, or "" */
    char object[CRA_COMP_NAME_MAX];    /* main.o, or "" */
    char source[CRA_PATH_MAX];         /* source path from ccdb, or "" */
    char path[CRA_PATH_MAX];           /* locatable path for hashing, or "" */
    char identity_name[256];           /* known package name, or "" */
    char version[128];                 /* known version, or "" */
    char purl[768];                    /* package purl, or "" if unknown */
    char supplier[256];                /* package supplier, or "" (NOASSERTION) */
    char license[128];                 /* package license, or "" (NOASSERTION) */
    char identity_source[32];          /* vendored|dpkg|apk|rpm|yocto-spdx|"" */
    char sha256[65];                   /* hash of object/member bytes, or "" */
    char hash_status[64];              /* hashed-object | hashed-archive-member | unavailable-* */
    char bom_ref[160];
    int origins;                       /* bitmask of enum cra_origin */
    int identity_known;
} cra_graph_component_t;

typedef struct {
    cra_graph_component_t *items;      /* caller-owned storage */
    size_t cap;
    size_t n;
} cra_graph_t;

void graph_init(cra_graph_t *g, cra_graph_component_t *storage, size_t cap);

/* Add components parsed from a linker map. Returns 0, or -1 if the
 * graph cap would be exceeded (fail-closed, no silent truncation). */
int graph_add_map(cra_graph_t *g, const cra_component_t *comps, size_t n);

/* Add one build-log link token (object or archive path). */
int graph_add_link_token(cra_graph_t *g, const char *token);

/*
 * Merge one compile_commands.json entry. If a component with the same
 * object basename already exists (map/build-log), the entry enriches
 * it (source path, vendored identity) instead of adding a duplicate —
 * link-trace pruning: TUs that were compiled but not linked do not
 * become components when map data is present. If `prune_unlinked` is
 * 0 (no map/build-log), the TU becomes a component itself.
 * object_hint may be "" (derived from source basename).
 */
int graph_add_ccdb_entry(cra_graph_t *g, const char *source,
                         const char *object_hint, int prune_unlinked);

/*
 * Finalize: dedup-merge, deterministic sort (by name, then archive,
 * member, source), purl generation for known identities, SHA-256 of
 * component bytes where locatable (object file, or the member bytes
 * inside a locatable ar archive), and deterministic bom-refs.
 * search_dir (may be NULL) is tried as a prefix for relative paths,
 * e.g. the directory containing the map file.
 */
int graph_finalize(cra_graph_t *g, const char *search_dir);

/* pkg:generic purl with percent-encoding. Returns 0, -1 if the
 * identity is empty or does not fit. Exposed for tests. */
int graph_make_purl(const char *name, const char *version,
                    char *out, size_t out_sz);

/* Extract vendored identity from a source path. Returns 1 and fills
 * name/version when the path carries vendor/<name>/<version>/ or
 * third_party/<name>-<version>/ (also vendored/, external/, deps/).
 * Returns 0 when identity is not honestly known. Exposed for tests. */
int graph_vendored_identity(const char *path, char *name, size_t name_sz,
                            char *version, size_t version_sz);

#endif
