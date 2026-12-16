// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_PKGOWN_H
#define CRA_PKGOWN_H

#include <stddef.h>
#include "graph.h"
#include "parsers.h"

/*
 * Package ownership enrichment for `cra-kit sbom`.
 *
 * Build inputs (dpkg sysroot, apk sysroot, rpm manifest, Yocto SPDX JSON)
 * are parsed into a bounded ownership database. Matching is deterministic:
 * installed-file entries match a component path/source by exact path or
 * path-segment suffix (so a sysroot path /tmp/sys/usr/lib/libfoo.a matches
 * an owned file /usr/lib/libfoo.a); for archive components the archive
 * path is used when the graph path still carries "lib.a(member.o)".
 *
 * Yocto SPDX heuristic (documented here because it is intentionally
 * conservative):
 *  - owned file paths come from top-level files[] resolved through
 *    package CONTAINS/CONTAINED_BY relationships or package hasFiles[],
 *    and from nested package files[]. File names may be relative or
 *    absolute; they match a component source/path by path-segment suffix,
 *    falling back to basename equality.
 *  - additionally a package name may match as a whole path segment in
 *    component source/path, optionally immediately followed by
 *    "-<version>" in the same segment or "/<version>" as the next segment
 *    (a Yocto version/release suffix such as "-r0" is accepted after the
 *    version). Names shorter than 2 characters and names containing a
 *    slash are ignored for this hint.
 *
 * Tie-break when several entries match the same component:
 *  1. longest matched path suffix (for the Yocto name hint, the matched
 *     name/version token length),
 *  2. lexicographically smallest source ("apk" < "dpkg" < "rpm" < "yocto-spdx"),
 *  3. lexicographically smallest package name, then version, then path.
 * Explicit package ownership takes precedence over a vendored path guess;
 * the applied provenance is recorded in the component's identity_source.
 *
 * All parsers are offline, bounded (64 MiB input cap, fixed entry/path
 * caps) and fail closed on unreadable, malformed or over-cap input.
 */

#define CRA_PKGOWN_MAX_ENTRIES 32768

typedef struct {
    char source[16];         /* dpkg | apk | rpm | yocto-spdx */
    char name[256];
    char version[128];
    char purl[768];
    char supplier[256];      /* normalized; "NOASSERTION" when unknown */
    char license[128];       /* normalized; "NOASSERTION" when unknown */
    char path[CRA_PATH_MAX]; /* normalized owned path, "" for package-level */
} cra_pkgown_entry_t;

typedef struct {
    cra_pkgown_entry_t *entries;
    size_t n;
    size_t cap;
} cra_pkgown_db_t;

void pkgown_init(cra_pkgown_db_t *db);
void pkgown_free(cra_pkgown_db_t *db);

/* Load DIR/var/lib/dpkg/status (+ info/<name>.list) and/or
 * DIR/lib/apk/db/installed (fallback DIR/var/lib/apk/db/installed).
 * Fails if neither db is present or either present db is malformed,
 * unreadable or over cap. */
int pkgown_load_dir(cra_pkgown_db_t *db, const char *dir);

/* Load rpm query manifest: 5-TAB header lines
 * NAME VERSION-RELEASE ARCH LICENSE VENDOR followed by "/..." file lines. */
int pkgown_load_rpm_manifest(cra_pkgown_db_t *db, const char *path);

/* Load Yocto create-spdx SPDX 2.2/2.3 JSON. Fails closed on unreadable/
 * malformed JSON, unsupported spdxVersion, or missing/empty packages[]. */
int pkgown_load_yocto_spdx(cra_pkgown_db_t *db, const char *path);

/* Enrich graph components in place before graph_finalize(). Matches are
 * deterministic; matched components get identity_name/version/purl,
 * supplier, license, identity_known=1 and identity_source. *out_owned
 * (optional) receives the number of matched components. Returns 0, or -1
 * on invalid arguments/copy overflow. */
int graph_apply_ownership(cra_graph_t *g, const cra_pkgown_db_t *db,
                          size_t *out_owned);

#endif
