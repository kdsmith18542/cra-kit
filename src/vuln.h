// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_VULN_H
#define CRA_VULN_H
#include <stddef.h>

#define MAX_VEX_PAIRS 4096

typedef struct {
    char cve[32];
    char verdict[32];
    int clears;
} vex_pair_t;

/*
 * Evaluate an offline OSV-style vulnerability file against SBOM
 * components. Supported inputs: a single OSV record object, a JSON
 * array of OSV records, or {"vulns":[ ... ]} / {"vulnerabilities":[ ... ]}.
 * Per record: id, aliases[], affected[].package.name,
 * affected[].versions[] (explicit) and affected[].ranges[].events[]
 * (introduced / fixed / last_affected) with a deterministic
 * version comparison.
 *
 * A matching component is cleared only by a VEX verdict that clears one
 * of the record's ids/aliases. Component with no version matching a
 * package name is treated as affected (fail-closed: cannot rule out).
 *
 * Prints per-match lines. Returns 0 on success (including matches),
 * -1 on unreadable/malformed file. Counts are returned via out params.
 */
/* Optional per-match reporting callback: `failed` is 1 for an uncleared
 * match and 0 for a VEX-cleared match; `msg` ends with a newline. When
 * NULL, lines are printed to stdout directly. */
typedef void (*vuln_report_fn)(void *ud, int failed, const char *msg);

int vuln_check_file(const char *vuln_path,
                    char names[][200], char versions[][128],
                    const int *has_version, int ncomp,
                    const vex_pair_t *vex, int nvex,
                    int *out_entries, int *out_matched, int *out_failed,
                    vuln_report_fn report, void *report_ud);

/* Deterministic version comparison (numeric runs numerically, alpha
 * runs case-insensitively). Returns <0, 0, >0. Exposed for tests. */
int cra_vercmp(const char *a, const char *b);

#endif
