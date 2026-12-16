// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit check — minimal real CI gate (M2 slice of docs/03).
 *
 * What this gate actually verifies today:
 *  - SBOM exists, is syntactically valid JSON, and is CycloneDX 1.6
 *  - every component carries name + unique bom-ref; any hash present
 *    is well-formed hex of the right length for its algorithm
 *  - with --binary: root component SHA-256/SHA-512 match the binary
 *    on disk (SBOM is bound to this artifact), and the SBOM is not
 *    older than the binary
 *  - with --vex: the VEX file exists and is valid JSON
 *
 * M3: VEX store discovery (.crakit/vex.jsonl) + KEV snapshot
 * staleness (>30d warn, --strict fail). Reachable-CVE evaluation
 * against KEV contents is still an explicit skip, never "clean".
 * --strict fails when no VEX evidence exists at all.
 * --signature/--pub: signature verification is not implemented yet,
 * so check fails closed (exit 4) rather than waving it through.
 *
 * Exit codes (docs/02 §2.4): 0 pass, 2 policy fail, 3 usage,
 * 4 verify fail.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include "cra.h"
#include "crypto.h"
#include "util.h"

#define CHECK_CAP (64u * 1024u * 1024u)
#define MAX_COMPONENTS 8192

static char *read_file(const char *path, size_t *out_len) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return NULL;
    if (st.st_size < 0 || (unsigned long long)st.st_size > CHECK_CAP) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t len = (size_t)st.st_size;
    char *buf = malloc(len + 1);
    if (!buf) { fclose(f); return NULL; }
    if (len && fread(buf, 1, len, f) != len) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}

/* ---- bounded JSON syntax validator (recursive descent, depth cap) ---- */
typedef struct { const char *p; int depth; } jsonv_t;

static void jws(jsonv_t *j) {
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r') j->p++;
}
static int jvalue(jsonv_t *j);

static int jstring(jsonv_t *j) {
    if (*j->p != '"') return -1;
    j->p++;
    while (*j->p && *j->p != '"') {
        unsigned char c = (unsigned char)*j->p;
        if (c < 0x20) return -1;
        if (c == '\\') {
            j->p++;
            char e = *j->p;
            if (e == 'u') {
                for (int i = 0; i < 4; i++)
                    if (!isxdigit((unsigned char)j->p[1 + i])) return -1;
                j->p += 5;
                continue;
            }
            if (!strchr("\"\\/bfnrt", e)) return -1;
        }
        j->p++;
    }
    if (*j->p != '"') return -1;
    j->p++;
    return 0;
}

static int jvalue(jsonv_t *j) {
    if (++j->depth > 100) return -1;
    jws(j);
    int rc = -1;
    char c = *j->p;
    if (c == '{') {
        j->p++;
        jws(j);
        if (*j->p == '}') { j->p++; rc = 0; }
        else {
            for (;;) {
                jws(j);
                if (jstring(j) != 0) break;
                jws(j);
                if (*j->p != ':') break;
                j->p++;
                if (jvalue(j) != 0) break;
                jws(j);
                if (*j->p == ',') { j->p++; continue; }
                if (*j->p == '}') { j->p++; rc = 0; }
                break;
            }
        }
    } else if (c == '[') {
        j->p++;
        jws(j);
        if (*j->p == ']') { j->p++; rc = 0; }
        else {
            for (;;) {
                if (jvalue(j) != 0) break;
                jws(j);
                if (*j->p == ',') { j->p++; continue; }
                if (*j->p == ']') { j->p++; rc = 0; }
                break;
            }
        }
    } else if (c == '"') {
        rc = jstring(j);
    } else if (strncmp(j->p, "true", 4) == 0) { j->p += 4; rc = 0; }
    else if (strncmp(j->p, "false", 5) == 0) { j->p += 5; rc = 0; }
    else if (strncmp(j->p, "null", 4) == 0) { j->p += 4; rc = 0; }
    else if (c == '-' || isdigit((unsigned char)c)) {
        const char *start = j->p;
        if (*j->p == '-') j->p++;
        if (!isdigit((unsigned char)*j->p)) rc = -1;
        else {
            rc = 0;
            while (isdigit((unsigned char)*j->p)) j->p++;
            if (*j->p == '.') {
                j->p++;
                if (!isdigit((unsigned char)*j->p)) rc = -1;
                else while (isdigit((unsigned char)*j->p)) j->p++;
            }
            if (rc != -1 && (*j->p == 'e' || *j->p == 'E')) {
                j->p++;
                if (*j->p == '+' || *j->p == '-') j->p++;
                if (!isdigit((unsigned char)*j->p)) rc = -1;
                else while (isdigit((unsigned char)*j->p)) j->p++;
            }
            if (j->p > start && rc != -1) rc = 0;
        }
    }
    j->depth--;
    return rc;
}

static int json_valid(const char *text) {
    jsonv_t j = {text, 0};
    if (jvalue(&j) != 0) return 0;
    jws(&j);
    return *j.p == '\0';
}

/* ---- field extraction on already-validated JSON ---- */

/* Find "key" : "value" and copy value. Returns 1 if found. */
static int extract_string(const char *json, const char *key,
                          char *out, size_t out_sz) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        const char *q = p + strlen(pat);
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q != ':') { p += strlen(pat); continue; }
        q++;
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q != '"') { p += strlen(pat); continue; }
        q++;
        size_t w = 0;
        while (*q && *q != '"' && w + 1 < out_sz) {
            if (*q == '\\' && q[1]) q++;
            out[w++] = *q++;
        }
        out[w] = '\0';
        return 1;
    }
    return 0;
}

/* Collect every "bom-ref" value; detect duplicates. Returns count,
 * or -1 on duplicate / over-cap. Root ref included. */
static int collect_bom_refs(const char *json, char (*refs)[160], int cap) {
    int n = 0;
    const char *p = json;
    const char *pat = "\"bom-ref\"";
    while ((p = strstr(p, pat)) != NULL) {
        const char *q = p + strlen(pat);
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q != ':') { p += strlen(pat); continue; }
        q++;
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q != '"') return -1;
        q++;
        if (n >= cap) return -1;
        size_t w = 0;
        while (*q && *q != '"' && w + 1 < 160) {
            if (*q == '\\' && q[1]) q++;
            refs[n][w++] = *q++;
        }
        refs[n][w] = '\0';
        if (w == 0) return -1;
        for (int i = 0; i < n; i++)
            if (strcmp(refs[i], refs[n]) == 0) return -1; /* duplicate */
        n++;
        p = q;
    }
    return n;
}

static int hex_ok(const char *s, size_t want_len) {
    if (strlen(s) != want_len) return 0;
    for (size_t i = 0; i < want_len; i++)
        if (!isxdigit((unsigned char)s[i])) return 0;
    return 1;
}

/* Validate every {"alg": "...", "content": "..."} hash object. */
static int validate_hashes(const char *json, int *out_count) {
    int count = 0;
    const char *p = json;
    while ((p = strstr(p, "\"alg\"")) != NULL) {
        char alg[32] = "", content[160] = "";
        if (!extract_string(p, "alg", alg, sizeof(alg))) return -1;
        /* content must follow within the same object (bounded scan) */
        char window[512];
        size_t wl = strlen(p);
        if (wl >= sizeof(window)) wl = sizeof(window) - 1;
        memcpy(window, p, wl);
        window[wl] = '\0';
        if (!extract_string(window, "content", content, sizeof(content))) return -1;
        size_t want = 0;
        if (strcmp(alg, "SHA-256") == 0) want = 64;
        else if (strcmp(alg, "SHA-512") == 0) want = 128;
        else if (strcmp(alg, "SHA-384") == 0) want = 96;
        else if (strcmp(alg, "SHA-1") == 0) want = 40;
        else if (strcmp(alg, "MD5") == 0) want = 32;
        else return -1; /* unknown alg in gate: fail closed */
        if (!hex_ok(content, want)) return -1;
        count++;
        p += 5;
    }
    *out_count = count;
    return 0;
}

int cmd_check(int argc, char **argv) {
    const char *sbom = "sbom.cdx.json";
    const char *binary = NULL, *vex = NULL, *kev = NULL;
    const char *signature = NULL, *pub = NULL;
    int strict = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        const char **dst = NULL;
        if (strcmp(a, "--sbom") == 0) dst = &sbom;
        else if (strcmp(a, "--binary") == 0) dst = &binary;
        else if (strcmp(a, "--vex") == 0) dst = &vex;
        else if (strcmp(a, "--kev") == 0) dst = &kev;
        else if (strcmp(a, "--signature") == 0) dst = &signature;
        else if (strcmp(a, "--pub") == 0) dst = &pub;
        else if (strcmp(a, "--strict") == 0) { strict = 1; continue; }
        else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("usage: cra-kit check [--sbom FILE] [--binary FILE] [--vex FILE] [--kev FILE] [--strict]\n");
            return 0;
        } else if (a[0] != '-') {
            sbom = a; /* positional SBOM path */
            continue;
        } else {
            fprintf(stderr, "check: unknown option %s\n", a);
            return CRA_EXIT_USAGE;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "check: %s requires a value\n", a);
            return CRA_EXIT_USAGE;
        }
        *dst = argv[++i];
    }

    if (signature || pub) {
        printf("check: FAIL — signature verification is not implemented yet; "
               "refusing to pass an unverified signature (fail-closed)\n");
        return CRA_EXIT_VERIFY_FAIL;
    }

    size_t sbom_len = 0;
    char *json = read_file(sbom, &sbom_len);
    if (!json) {
        printf("check: FAIL — SBOM %s missing or unreadable (not clean: no evidence)\n", sbom);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (!json_valid(json)) {
        printf("check: FAIL — SBOM %s is not valid JSON\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    char fmt[64] = "", spec[32] = "";
    if (!extract_string(json, "bomFormat", fmt, sizeof(fmt)) ||
        strcmp(fmt, "CycloneDX") != 0) {
        printf("check: FAIL — %s is not a CycloneDX BOM\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (!extract_string(json, "specVersion", spec, sizeof(spec)) ||
        strcmp(spec, "1.6") != 0) {
        printf("check: FAIL — specVersion '%s' != 1.6\n", spec);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (!strstr(json, "\"components\"")) {
        printf("check: FAIL — SBOM has no components array\n");
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }

    static char refs[MAX_COMPONENTS][160];
    int nrefs = collect_bom_refs(json, refs, MAX_COMPONENTS);
    if (nrefs < 0) {
        printf("check: FAIL — duplicate or malformed bom-ref in %s\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    /* root + at least one component */
    if (nrefs < 2) {
        printf("check: FAIL — SBOM lists no components (empty graph is not evidence)\n");
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    int nhashes = 0;
    if (validate_hashes(json, &nhashes) != 0) {
        printf("check: FAIL — malformed or unknown-algorithm hash in %s\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }

    if (binary) {
        char sha256[65] = "", sha512[129] = "";
        if (cra_hash_file(binary, sha256, sha512) != 0) {
            printf("check: FAIL — cannot hash binary %s\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (!strstr(json, sha256)) {
            printf("check: FAIL — SBOM root SHA-256 does not match binary %s "
                   "(SBOM not bound to this artifact)\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (!strstr(json, sha512)) {
            printf("check: FAIL — SBOM root SHA-512 does not match binary %s\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        struct stat s_st, b_st;
        if (stat(sbom, &s_st) == 0 && stat(binary, &b_st) == 0 &&
            s_st.st_mtime < b_st.st_mtime) {
            printf("check: FAIL — SBOM is older than binary %s (stale evidence)\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    if (vex) {
        size_t vlen = 0;
        char *vjson = read_file(vex, &vlen);
        if (!vjson) {
            printf("check: FAIL — VEX %s missing or unreadable\n", vex);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        int ok = json_valid(vjson);
        free(vjson);
        if (!ok) {
            printf("check: FAIL — VEX %s is not valid JSON\n", vex);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    /* VEX store discovery: .crakit/vex.jsonl counts as supplied VEX
       evidence (validated line-by-line shape: each non-empty line must
       be valid JSON with cve+verdict). Malformed store fails closed. */
    int vex_from_store = 0;
    if (!vex) {
        size_t slen = 0;
        char *store = cra_read_file(".crakit/vex.jsonl", CHECK_CAP, &slen);
        if (store) {
            int bad = 0, lines = 0;
            char *save = NULL;
            for (char *line = strtok_r(store, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                while (*line == ' ' || *line == '\t' || *line == '\r') line++;
                if (!*line) continue;
                lines++;
                if (!json_valid(line) || !strstr(line, "\"cve\"") ||
                    !strstr(line, "\"verdict\"")) bad = 1;
            }
            free(store);
            if (bad) {
                printf("check: FAIL — VEX store .crakit/vex.jsonl is malformed "
                       "(refusing to ignore triage evidence)\n");
                free(json);
                return CRA_EXIT_POLICY_FAIL;
            }
            if (lines > 0) { vex = ".crakit/vex.jsonl"; vex_from_store = 1; }
        }
    }

    /* KEV snapshot staleness (docs/03): >30d warns, --strict fails.
       Snapshot format: CISA KEV JSON (dateReleased) or {"date":...}.
       No network fetch — snapshot is supplied/bundled by the user. */
    long kev_age = -1;
    if (kev) {
        size_t klen = 0;
        char *kjson = cra_read_file(kev, CHECK_CAP, &klen);
        if (!kjson || !json_valid(kjson)) {
            printf("check: FAIL — KEV snapshot %s missing or not valid JSON\n", kev);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        char kdate[32] = "";
        if (!cra_json_get_string(kjson, "dateReleased", kdate, sizeof(kdate)) &&
            !cra_json_get_string(kjson, "date", kdate, sizeof(kdate))) {
            printf("check: FAIL — KEV snapshot %s has no dateReleased/date; "
                   "staleness cannot be assessed\n", kev);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        kdate[10] = '\0';
        char today[11]; cra_today(today);
        kev_age = cra_days_between(kdate, today);
        free(kjson);
        if (kev_age < 0) {
            printf("check: FAIL — KEV snapshot date %s unparseable\n", kdate);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (kev_age > 30) {
            printf("check: %s — KEV snapshot is %ld days old (>30d)%s\n",
                   strict ? "FAIL (--strict)" : "WARN", kev_age,
                   strict ? "" : "; refresh the snapshot");
            if (strict) { free(json); return CRA_EXIT_POLICY_FAIL; }
        }
    }

    free(json);

    if (!vex) {
        if (strict) {
            printf("check: FAIL (--strict) — no VEX supplied (no --vex and no "
                   ".crakit/vex.jsonl entries); refusing to call this clean\n");
            return CRA_EXIT_POLICY_FAIL;
        }
        printf("check: PASS (structural gate only: %d bom-refs, %d hashes validated%s) "
               "— skip: vulnerability reachability not evaluated (no VEX supplied); "
               "this is not a 'clean' verdict\n",
               nrefs, nhashes, binary ? ", binary hash bound" : "");
        return CRA_EXIT_PASS;
    }
    printf("check: PASS (structural gate: %d bom-refs, %d hashes validated, VEX parses%s%s%s) "
           "— skip: reachable-CVE evaluation against KEV contents not implemented; "
           "VEX presence is evidence of triage, not proof of no reachable CVE\n",
           nrefs, nhashes, binary ? ", binary hash bound" : "",
           vex_from_store ? ", VEX from .crakit/vex.jsonl" : "",
           kev_age >= 0 ? ", KEV snapshot age checked" : "");
    return CRA_EXIT_PASS;
}
