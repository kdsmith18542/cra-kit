// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_POLICY_H
#define CRA_POLICY_H
#include <stddef.h>

#define CRA_POLICY_MAX_LIST 64
#define CRA_POLICY_STR_MAX 256

/* Parsed .crakit/policy.toml (strict TOML subset, no sections/tables).
 * Every key is optional; has_* records whether the key was present so
 * callers can preserve legacy defaults when it was omitted. */
typedef struct {
    int has_require_signature, require_signature;
    int has_min_signatures, min_signatures;
    int has_require_vex, require_vex;
    int has_require_vulnerability_scan, require_vulnerability_scan;
    int has_require_kev, require_kev;
    int has_require_binary, require_binary;
    int has_max_kev_age_days, max_kev_age_days;
    int has_allowed_licenses, n_allowed_licenses;
    char allowed_licenses[CRA_POLICY_MAX_LIST][CRA_POLICY_STR_MAX];
    int has_denied_licenses, n_denied_licenses;
    char denied_licenses[CRA_POLICY_MAX_LIST][CRA_POLICY_STR_MAX];
    int has_required_algorithms, n_required_algorithms;
    char required_algorithms[CRA_POLICY_MAX_LIST][CRA_POLICY_STR_MAX];
} cra_policy_t;

/* Parse strict TOML-subset policy text into p (p is cleared first).
 * Rejects unknown/duplicate keys, type mismatches, out-of-range values,
 * sections/tables, syntax errors and trailing garbage. Returns 0 on
 * success; -1 on failure with a human-readable reason in err. */
int cra_policy_parse(const char *text, size_t len, cra_policy_t *p,
                     char *err, size_t err_sz);

/* Load and parse policy file at path. Missing/unreadable/oversized and
 * malformed files all fail closed: returns -1 with reason in err. */
int cra_policy_load(const char *path, cra_policy_t *p,
                    char *err, size_t err_sz);

#endif
