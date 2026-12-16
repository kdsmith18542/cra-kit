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

/* Optional per-match reporting callback: `failed` is 1 for an uncleared
 * match and 0 for a VEX-cleared match; `msg` ends with a newline. When
 * NULL, lines are printed to stdout directly. */
typedef void (*vuln_report_fn)(void *ud, int failed, const char *msg);

/*
 * Evaluate an offline OSV-style vulnerability file against SBOM
 * components. Supported inputs: a single OSV record object, a JSON
 * array of OSV records, or {"vulns":[ ... ]} / {"vulnerabilities":[ ... ]}.
 * Per record: id, aliases[], withdrawn, severity[],
 * database_specific.severity, affected[].package.{name,ecosystem},
 * affected[].versions[] (explicit) and affected[].ranges[].events[]
 * (introduced / fixed / last_affected) with a deterministic version
 * comparison.
 *
 * Withdrawn records: a record with a non-empty withdrawn ISO-8601
 * timestamp string is counted in entries but is never matched or failed.
 *
 * Severity: matched report lines append " [severity: ...]" when
 * available, using the first severity[] entry (TYPE:SCORE / SCORE /
 * TYPE) or, if absent, database_specific.severity (e.g. "HIGH").
 *
 * Purls: name and version segments are percent-decoded (for example
 * "%40" -> "@", "%2F" -> "/", "%2B" -> "+"); '+' is not decoded as
 * space. Malformed %XX sequences fail open to the raw segment.
 * Qualifiers ("?") and subpaths ("#") are stripped before extracting
 * the version, and only the final path segment is used as the name.
 *
 * Matching: package name and component name/purl name; when the OSV
 * package names an ecosystem with a known purl type, the component
 * purl must have that type (ecosystem-aware). A missing component
 * version falls back to the purl version; if neither is available the
 * component is treated as affected (fail-closed: cannot rule out).
 *
 * A matching component is cleared only by a VEX verdict that clears one
 * of the record's ids/aliases.
 *
 * Prints per-match lines via report/stdout. Returns 0 on success
 * (including matches), -1 on unreadable/malformed file. Counts are
 * returned via out params.
 */
int vuln_check_file(const char *vuln_path,
                    char names[][200], char versions[][128], char purls[][512],
                    const int *has_version, int ncomp,
                    const vex_pair_t *vex, int nvex,
                    int *out_entries, int *out_matched, int *out_failed,
                    vuln_report_fn report, void *report_ud);

/*
 * Resolve CISA KEV cveID entries through OSV-style records: only KEV
 * CVEs that match an OSV record id/alias and an SBOM component
 * (package/ecosystem/version as above) are reported, as
 * "KEV <cve> (OSV <id>) ...". KEV entries without a matching OSV record
 * are not flagged. Withdrawn OSV records never match or flag a KEV CVE
 * (a KEV CVE whose only OSV record is withdrawn is not reported).
 * kev_json is the KEV snapshot JSON text (already validated by the
 * caller). Same report/return semantics as vuln_check_file.
 */
int vuln_check_kev_osv(const char *vuln_path, const char *kev_json,
                       char names[][200], char versions[][128], char purls[][512],
                       const int *has_version, int ncomp,
                       const vex_pair_t *vex, int nvex,
                       int *out_entries, int *out_matched, int *out_failed,
                       vuln_report_fn report, void *report_ud);

/* Deterministic version comparison (numeric runs numerically, alpha
 * runs case-insensitively). Returns <0, 0, >0. */
int cra_vercmp(const char *a, const char *b);

#endif
