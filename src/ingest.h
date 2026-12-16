// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_INGEST_H
#define CRA_INGEST_H

#include "graph.h"

/*
 * Ingest build truth beyond the map:
 *  - compile_commands.json (CMake/Ninja/Bear): TU -> source + object.
 *    Entries enrich linked components; with prune_unlinked set, TUs
 *    that were compiled but not linked do not become components.
 *  - build.log link lines: object/archive tokens actually passed to
 *    the linker.
 * Both bounded and fail-closed: malformed input is an error, never a
 * silently empty graph. No network, no exec.
 */

int ingest_ccdb(const char *ccdb_path, cra_graph_t *g, int prune_unlinked,
                size_t *out_entries);
int ingest_build_log(const char *log_path, cra_graph_t *g, size_t *out_tokens);

#endif
