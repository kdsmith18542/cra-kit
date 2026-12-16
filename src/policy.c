// SPDX-License-Identifier: Apache-2.0
/*
 * Optional policy rule engine configuration parser for `cra-kit check`.
 *
 * Strict, self-contained TOML subset parser (zero runtime dependencies,
 * fail-closed):
 *   - blank lines and `# ...` comments
 *   - single-line `key = value` statements
 *   - values: true/false, non-negative decimal integers, basic
 *     double-quoted strings with escapes \\ \" \n \t, and single-line
 *     arrays of quoted strings ["A", "B"]
 *   - no sections/tables, no unknown/duplicate keys, no trailing garbage
 *   - bounded line length (4096 bytes) and file size (64 KiB)
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <sys/stat.h>
#include "policy.h"

#define POLICY_MAX_BYTES (64u * 1024u)
#define POLICY_MAX_LINE 4096u
#define POLICY_MAX_KEY 64u

static void pol_err(char *err, size_t err_sz, const char *fmt, ...) {
    va_list ap;
    if (!err || err_sz == 0) return;
    va_start(ap, fmt);
    vsnprintf(err, err_sz, fmt, ap);
    va_end(ap);
}

static const char *skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

/* Accept end-of-line, whitespace, or a comment after a parsed value. */
static int finish_value(const char *p, int lineno, const char *key,
                        const char *expect, char *err, size_t err_sz) {
    p = skip_ws(p);
    if (*p == '\0' || *p == '#') return 0;
    pol_err(err, err_sz, "line %d: key '%s' expects %s (trailing characters)",
            lineno, key, expect);
    return -1;
}

static int parse_bool(const char **pp, int *out, int lineno, const char *key,
                      char *err, size_t err_sz) {
    const char *p = *pp;
    const char *start = p;
    size_t tlen;
    int val;
    while (*p && *p != ' ' && *p != '\t' && *p != '#') p++;
    tlen = (size_t)(p - start);
    if (tlen == 4 && memcmp(start, "true", 4) == 0) val = 1;
    else if (tlen == 5 && memcmp(start, "false", 5) == 0) val = 0;
    else {
        pol_err(err, err_sz, "line %d: key '%s' expects boolean true/false",
                lineno, key);
        return -1;
    }
    if (finish_value(p, lineno, key, "boolean true/false", err, err_sz) != 0)
        return -1;
    *out = val;
    *pp = p;
    return 0;
}

static int parse_int(const char **pp, long *out, int lineno, const char *key,
                     char *err, size_t err_sz) {
    const char *p = *pp;
    const char *start = p;
    size_t tlen;
    unsigned long v = 0;
    while (*p && *p != ' ' && *p != '\t' && *p != '#') {
        if (!isdigit((unsigned char)*p)) {
            pol_err(err, err_sz,
                    "line %d: key '%s' expects a non-negative integer",
                    lineno, key);
            return -1;
        }
        if (v <= 100000000UL) v = v * 10 + (unsigned long)(*p - '0');
        else v = 100000001UL; /* saturate; range check rejects below */
        p++;
    }
    tlen = (size_t)(p - start);
    if (tlen == 0) {
        pol_err(err, err_sz, "line %d: key '%s' expects a non-negative integer",
                lineno, key);
        return -1;
    }
    if (tlen > 1 && start[0] == '0') {
        pol_err(err, err_sz,
                "line %d: key '%s' has invalid integer (leading zero)",
                lineno, key);
        return -1;
    }
    if (finish_value(p, lineno, key, "a non-negative integer", err, err_sz) != 0)
        return -1;
    *out = (long)v;
    *pp = p;
    return 0;
}

static int parse_quoted(const char **pp, char *out, size_t out_sz,
                        int lineno, const char *key, char *err, size_t err_sz) {
    const char *p = *pp;
    size_t w = 0;
    if (*p != '"') {
        pol_err(err, err_sz, "line %d: key '%s' expects a quoted string",
                lineno, key);
        return -1;
    }
    p++;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p;
        char ch;
        if (c < 0x20) {
            pol_err(err, err_sz, "line %d: key '%s' has control character in string",
                    lineno, key);
            return -1;
        }
        if (c == '\\') {
            char e = *++p;
            if (e == '\\') ch = '\\';
            else if (e == '"') ch = '"';
            else if (e == 'n') ch = '\n';
            else if (e == 't') ch = '\t';
            else {
                pol_err(err, err_sz,
                        "line %d: key '%s' has unsupported escape sequence",
                        lineno, key);
                return -1;
            }
            p++;
        } else {
            ch = (char)c;
            p++;
        }
        if (w + 1 >= out_sz) {
            pol_err(err, err_sz, "line %d: key '%s' string too long (max %zu)",
                    lineno, key, out_sz - 1);
            return -1;
        }
        out[w++] = ch;
    }
    if (*p != '"') {
        pol_err(err, err_sz, "line %d: key '%s' has unterminated string",
                lineno, key);
        return -1;
    }
    p++;
    out[w] = '\0';
    *pp = p;
    return 0;
}

static int parse_string_array(const char **pp, char (*items)[CRA_POLICY_STR_MAX],
                              int *out_n, int lineno, const char *key,
                              char *err, size_t err_sz) {
    const char *p = *pp;
    int n = 0;
    if (*p != '[') {
        pol_err(err, err_sz,
                "line %d: key '%s' expects an array of quoted strings",
                lineno, key);
        return -1;
    }
    p++;
    p = skip_ws(p);
    if (*p == ']') {
        p++;
    } else {
        for (;;) {
            if (*p != '"') {
                pol_err(err, err_sz,
                        "line %d: key '%s' expects an array of quoted strings",
                        lineno, key);
                return -1;
            }
            if (n >= CRA_POLICY_MAX_LIST) {
                pol_err(err, err_sz,
                        "line %d: key '%s' has too many entries (max %d)",
                        lineno, key, CRA_POLICY_MAX_LIST);
                return -1;
            }
            if (parse_quoted(&p, items[n], CRA_POLICY_STR_MAX, lineno, key,
                             err, err_sz) != 0)
                return -1;
            n++;
            p = skip_ws(p);
            if (*p == ',') {
                p++;
                p = skip_ws(p);
                if (*p == ']') {
                    pol_err(err, err_sz,
                            "line %d: key '%s' trailing comma in array",
                            lineno, key);
                    return -1;
                }
                continue;
            }
            if (*p == ']') {
                p++;
                break;
            }
            pol_err(err, err_sz,
                    "line %d: key '%s' expects ',' or ']' in array",
                    lineno, key);
            return -1;
        }
    }
    if (finish_value(p, lineno, key, "an array of quoted strings",
                     err, err_sz) != 0)
        return -1;
    *out_n = n;
    *pp = p;
    return 0;
}

enum pol_key {
    PK_REQUIRE_SIGNATURE,
    PK_MIN_SIGNATURES,
    PK_REQUIRE_VEX,
    PK_REQUIRE_VULN,
    PK_REQUIRE_KEV,
    PK_REQUIRE_BINARY,
    PK_MAX_KEV_AGE,
    PK_ALLOWED_LICENSES,
    PK_DENIED_LICENSES,
    PK_REQUIRED_ALGORITHMS,
    PK_NONE
};

static enum pol_key lookup_key(const char *key) {
    if (strcmp(key, "require_signature") == 0) return PK_REQUIRE_SIGNATURE;
    if (strcmp(key, "min_signatures") == 0) return PK_MIN_SIGNATURES;
    if (strcmp(key, "require_vex") == 0) return PK_REQUIRE_VEX;
    if (strcmp(key, "require_vulnerability_scan") == 0) return PK_REQUIRE_VULN;
    if (strcmp(key, "require_kev") == 0) return PK_REQUIRE_KEV;
    if (strcmp(key, "require_binary") == 0) return PK_REQUIRE_BINARY;
    if (strcmp(key, "max_kev_age_days") == 0) return PK_MAX_KEV_AGE;
    if (strcmp(key, "allowed_licenses") == 0) return PK_ALLOWED_LICENSES;
    if (strcmp(key, "denied_licenses") == 0) return PK_DENIED_LICENSES;
    if (strcmp(key, "required_algorithms") == 0) return PK_REQUIRED_ALGORITHMS;
    return PK_NONE;
}

static int policy_alg_valid(const char *a) {
    return strcmp(a, "ed25519") == 0 || strcmp(a, "ml-dsa-65") == 0 ||
           strcmp(a, "hss-lms") == 0 || strcmp(a, "xmss") == 0;
}

static int parse_line(const char *buf, int lineno, cra_policy_t *p,
                      char *err, size_t err_sz) {
    const char *s = skip_ws(buf);
    const char *kstart, *pcur;
    size_t klen;
    char key[POLICY_MAX_KEY];
    enum pol_key kind;
    int *has = NULL;

    if (*s == '\0' || *s == '#') return 0;
    if (*s == '[') {
        pol_err(err, err_sz, "line %d: sections/tables are not supported", lineno);
        return -1;
    }
    kstart = s;
    pcur = s;
    while (isalnum((unsigned char)*pcur) || *pcur == '_') pcur++;
    klen = (size_t)(pcur - kstart);
    if (klen == 0) {
        pol_err(err, err_sz, "line %d: expected key = value statement", lineno);
        return -1;
    }
    if (klen >= sizeof key) {
        pol_err(err, err_sz, "line %d: key name too long", lineno);
        return -1;
    }
    memcpy(key, kstart, klen);
    key[klen] = '\0';
    pcur = skip_ws(pcur);
    if (*pcur != '=') {
        pol_err(err, err_sz, "line %d: expected '=' after key '%s'",
                lineno, key);
        return -1;
    }
    pcur++;
    pcur = skip_ws(pcur);
    if (*pcur == '\0' || *pcur == '#') {
        pol_err(err, err_sz, "line %d: missing value for key '%s'",
                lineno, key);
        return -1;
    }

    kind = lookup_key(key);
    if (kind == PK_NONE) {
        pol_err(err, err_sz, "line %d: unknown key '%s'", lineno, key);
        return -1;
    }
    switch (kind) {
    case PK_REQUIRE_SIGNATURE: has = &p->has_require_signature; break;
    case PK_MIN_SIGNATURES: has = &p->has_min_signatures; break;
    case PK_REQUIRE_VEX: has = &p->has_require_vex; break;
    case PK_REQUIRE_VULN: has = &p->has_require_vulnerability_scan; break;
    case PK_REQUIRE_KEV: has = &p->has_require_kev; break;
    case PK_REQUIRE_BINARY: has = &p->has_require_binary; break;
    case PK_MAX_KEV_AGE: has = &p->has_max_kev_age_days; break;
    case PK_ALLOWED_LICENSES: has = &p->has_allowed_licenses; break;
    case PK_DENIED_LICENSES: has = &p->has_denied_licenses; break;
    case PK_REQUIRED_ALGORITHMS: has = &p->has_required_algorithms; break;
    default: break;
    }
    if (has && *has) {
        pol_err(err, err_sz, "line %d: duplicate key '%s'", lineno, key);
        return -1;
    }

    switch (kind) {
    case PK_REQUIRE_SIGNATURE: {
        int v;
        if (parse_bool(&pcur, &v, lineno, key, err, err_sz) != 0) return -1;
        p->require_signature = v;
        p->has_require_signature = 1;
        break;
    }
    case PK_REQUIRE_VEX: {
        int v;
        if (parse_bool(&pcur, &v, lineno, key, err, err_sz) != 0) return -1;
        p->require_vex = v;
        p->has_require_vex = 1;
        break;
    }
    case PK_REQUIRE_VULN: {
        int v;
        if (parse_bool(&pcur, &v, lineno, key, err, err_sz) != 0) return -1;
        p->require_vulnerability_scan = v;
        p->has_require_vulnerability_scan = 1;
        break;
    }
    case PK_REQUIRE_KEV: {
        int v;
        if (parse_bool(&pcur, &v, lineno, key, err, err_sz) != 0) return -1;
        p->require_kev = v;
        p->has_require_kev = 1;
        break;
    }
    case PK_REQUIRE_BINARY: {
        int v;
        if (parse_bool(&pcur, &v, lineno, key, err, err_sz) != 0) return -1;
        p->require_binary = v;
        p->has_require_binary = 1;
        break;
    }
    case PK_MIN_SIGNATURES:
    case PK_MAX_KEV_AGE: {
        long v;
        int lo = 1;
        int hi = (kind == PK_MIN_SIGNATURES) ? 64 : 3650;
        if (parse_int(&pcur, &v, lineno, key, err, err_sz) != 0) return -1;
        if (v < lo || v > hi) {
            pol_err(err, err_sz, "line %d: key '%s' value %ld out of range %d..%d",
                    lineno, key, v, lo, hi);
            return -1;
        }
        if (kind == PK_MIN_SIGNATURES) {
            p->min_signatures = (int)v;
            p->has_min_signatures = 1;
        } else {
            p->max_kev_age_days = (int)v;
            p->has_max_kev_age_days = 1;
        }
        break;
    }
    case PK_ALLOWED_LICENSES:
    case PK_DENIED_LICENSES: {
        char (*dst)[CRA_POLICY_STR_MAX] =
            (kind == PK_ALLOWED_LICENSES) ? p->allowed_licenses
                                          : p->denied_licenses;
        int n = 0;
        if (parse_string_array(&pcur, dst, &n, lineno, key, err, err_sz) != 0)
            return -1;
        if (kind == PK_ALLOWED_LICENSES) {
            p->n_allowed_licenses = n;
            p->has_allowed_licenses = 1;
        } else {
            p->n_denied_licenses = n;
            p->has_denied_licenses = 1;
        }
        break;
    }
    case PK_REQUIRED_ALGORITHMS: {
        int n = 0;
        if (parse_string_array(&pcur, p->required_algorithms, &n, lineno, key,
                               err, err_sz) != 0)
            return -1;
        for (int i = 0; i < n; i++) {
            if (!policy_alg_valid(p->required_algorithms[i])) {
                pol_err(err, err_sz,
                        "line %d: key '%s' has unknown algorithm '%s' "
                        "(expected ed25519, ml-dsa-65, hss-lms or xmss)",
                        lineno, key, p->required_algorithms[i]);
                return -1;
            }
            for (int j = 0; j < i; j++) {
                if (strcmp(p->required_algorithms[i],
                           p->required_algorithms[j]) == 0) {
                    pol_err(err, err_sz,
                            "line %d: key '%s' lists algorithm '%s' twice",
                            lineno, key, p->required_algorithms[i]);
                    return -1;
                }
            }
        }
        p->n_required_algorithms = n;
        p->has_required_algorithms = 1;
        break;
    }
    default:
        return -1;
    }
    return 0;
}

int cra_policy_parse(const char *text, size_t len, cra_policy_t *p,
                     char *err, size_t err_sz) {
    size_t off = 0;
    int lineno = 0;
    if (!text || !p) {
        pol_err(err, err_sz, "invalid policy input");
        return -1;
    }
    memset(p, 0, sizeof *p);
    if (memchr(text, '\0', len) != NULL) {
        pol_err(err, err_sz, "malformed: NUL byte in policy file");
        return -1;
    }
    while (off < len) {
        const char *line = text + off;
        const char *nl = memchr(line, '\n', len - off);
        size_t llen = nl ? (size_t)(nl - line) : (len - off);
        char buf[POLICY_MAX_LINE + 1];
        lineno++;
        off += llen + (nl ? 1 : 0);
        if (llen > POLICY_MAX_LINE) {
            pol_err(err, err_sz, "line %d: line too long (max %u bytes)",
                    lineno, POLICY_MAX_LINE);
            return -1;
        }
        if (llen > 0 && line[llen - 1] == '\r') llen--;
        memcpy(buf, line, llen);
        buf[llen] = '\0';
        if (parse_line(buf, lineno, p, err, err_sz) != 0) return -1;
    }
    return 0;
}

int cra_policy_load(const char *path, cra_policy_t *p,
                    char *err, size_t err_sz) {
    struct stat st;
    FILE *f;
    size_t len;
    char *buf;
    int rc;

    if (!path || !*path) {
        pol_err(err, err_sz, "missing policy path");
        return -1;
    }
    f = fopen(path, "rb");
    if (!f) {
        pol_err(err, err_sz, "missing or unreadable");
        return -1;
    }
    if (fstat(fileno(f), &st) != 0) {
        fclose(f);
        pol_err(err, err_sz, "missing or unreadable");
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fclose(f);
        pol_err(err, err_sz, "not a regular file");
        return -1;
    }
    if (st.st_size < 0 || (unsigned long long)st.st_size > POLICY_MAX_BYTES) {
        fclose(f);
        pol_err(err, err_sz, "too large (max %u bytes)", POLICY_MAX_BYTES);
        return -1;
    }
    len = (size_t)st.st_size;
    buf = malloc(len + 1);
    if (!buf) {
        fclose(f);
        pol_err(err, err_sz, "out of memory");
        return -1;
    }
    if (len && fread(buf, 1, len, f) != len) {
        free(buf);
        fclose(f);
        pol_err(err, err_sz, "missing or unreadable");
        return -1;
    }
    fclose(f);
    buf[len] = '\0';
    rc = cra_policy_parse(buf, len, p, err, err_sz);
    if (rc != 0 && err && err_sz) {
        char tmp[256];
        snprintf(tmp, sizeof tmp, "malformed: %s", err);
        snprintf(err, err_sz, "%s", tmp);
    }
    free(buf);
    return rc;
}
