// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * cra-kit check — offline CI gate over SBOM, binary, signature, VEX,
 * KEV and OSV-style vulnerability data.
 *
 * Verifies:
 *  - SBOM exists, is valid JSON, CycloneDX 1.6, unique bom-refs,
 *    at least one component, well-formed hashes
 *  - with --binary: SBOM root SHA-256/SHA-512 match the binary and the
 *    SBOM is not older than the binary
 *  - with --signature and --pub/--pq-pub/--lms-pub/--xmss-pub: detached
 *    Ed25519 or DSSE (Ed25519 / ML-DSA-65 / HSS-LMS / XMSS) signature is
 *    valid and not revoked; exit 4 on failure
 *  - VEX file/store parses (fail-closed)
 *  - --vuln: OSV-style records matched by package name and version
 *    ranges against SBOM components; uncleared match = exit 2
 *  - --kev: snapshot age check (>30d warn, --strict fail) and content
 *    matching against components; uncleared match = exit 2
 *  - --strict: requires VEX evidence to be present
 *  - --policy FILE / .crakit/policy.toml: optional CI policy rules
 *    (evidence requirements, KEV max age, allowed/denied licenses);
 *    policy failures are reported under SARIF rule CRA-POLICY, exit 2
 *  - --sarif FILE: writes SARIF 2.1.0 results (atexit, all paths)
 *
 * Exit codes: 0 pass, 2 policy fail, 3 usage, 4 verify fail.
 * Missing evidence is reported as FAIL or skip, never as clean.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/stat.h>
#include "cra.h"
#include "crypto.h"
#include "keys.h"
#include "util.h"
#include "vuln.h"
#include "policy.h"

#define CHECK_CAP (64u * 1024u * 1024u)
#define MAX_COMPONENTS 8192

/* ---- optional SARIF 2.1.0 output (--sarif FILE) ---- */

#define SF_MAX 128
static struct {
    char path[1024];
    char artifact[1024];
    int registered;
    int n;
    struct { char level[16]; char rule[32]; char msg[512]; } items[SF_MAX];
} g_sf;

static void sf_escape(FILE *f, const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c == '\n') fputs("\\n", f);
        else if (c == '\r') fputs("\\r", f);
        else if (c == '\t') fputs("\\t", f);
        else if (c < 0x20) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
}

static void sf_write(void) {
    FILE *f;
    int i;
    if (!g_sf.path[0]) return;
    f = fopen(g_sf.path, "w");
    if (!f) {
        fprintf(stderr, "check: cannot write SARIF %s\n", g_sf.path);
        return;
    }
    fprintf(f, "{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n"
               "  \"version\": \"2.1.0\",\n  \"runs\": [\n    {\n"
               "      \"tool\": {\"driver\": {\"name\": \"cra-kit\", \"version\": \"%s\", "
               "\"informationUri\": \"https://github.com/kdsmith18542/cra-kit\"}},\n"
               "      \"results\": [", CRA_VERSION);
    for (i = 0; i < g_sf.n; i++) {
        fprintf(f, "%s\n        {\"ruleId\": \"%s\", \"level\": \"%s\", \"message\": {\"text\": \"",
                i ? "," : "", g_sf.items[i].rule, g_sf.items[i].level);
        sf_escape(f, g_sf.items[i].msg);
        fprintf(f, "\"}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": \"");
        sf_escape(f, g_sf.artifact[0] ? g_sf.artifact : "sbom.cdx.json");
        fprintf(f, "\"}}}]}");
    }
    fprintf(f, "\n      ]\n    }\n  ]\n}\n");
    fclose(f);
}

static void sf_record(const char *level, const char *rule, const char *fmt, va_list ap) {
    if (!g_sf.path[0] || g_sf.n >= SF_MAX) return;
    snprintf(g_sf.items[g_sf.n].level, sizeof g_sf.items[g_sf.n].level, "%s", level);
    snprintf(g_sf.items[g_sf.n].rule, sizeof g_sf.items[g_sf.n].rule, "%s", rule);
    vsnprintf(g_sf.items[g_sf.n].msg, sizeof g_sf.items[g_sf.n].msg, fmt, ap);
    g_sf.n++;
}

/* printf-equivalent that also records an error SARIF result. */
static void sf_fail(const char *rule, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    va_start(ap2, fmt);
    sf_record("error", rule, fmt, ap2);
    va_end(ap2);
}

/* printf-equivalent with explicit SARIF level (error / warning / note). */
static void sf_level(const char *level, const char *rule, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    va_start(ap2, fmt);
    sf_record(level, rule, fmt, ap2);
    va_end(ap2);
}

/* Record a SARIF note without printing to stdout. */
static void sf_note(const char *rule, const char *fmt, ...) {
    va_list ap;
    if (!g_sf.path[0] || g_sf.n >= SF_MAX) return;
    snprintf(g_sf.items[g_sf.n].level, sizeof g_sf.items[g_sf.n].level, "note");
    snprintf(g_sf.items[g_sf.n].rule, sizeof g_sf.items[g_sf.n].rule, "%s", rule);
    va_start(ap, fmt);
    vsnprintf(g_sf.items[g_sf.n].msg, sizeof g_sf.items[g_sf.n].msg, fmt, ap);
    va_end(ap);
    g_sf.n++;
}

/* Record a SARIF result from an already formatted message (no printing). */
static void sf_msg(const char *level, const char *rule, const char *msg) {
    if (!g_sf.path[0] || g_sf.n >= SF_MAX) return;
    snprintf(g_sf.items[g_sf.n].level, sizeof g_sf.items[g_sf.n].level, "%s", level);
    snprintf(g_sf.items[g_sf.n].rule, sizeof g_sf.items[g_sf.n].rule, "%s", rule);
    snprintf(g_sf.items[g_sf.n].msg, sizeof g_sf.items[g_sf.n].msg, "%s", msg);
    g_sf.n++;
}

/* Per-match callback for vuln_check_file: prints the line and records
 * uncleared matches as SARIF errors (with CVE details). */
static void vuln_report(void *ud, int failed, const char *msg) {
    (void)ud;
    fputs(msg, stdout);
    if (failed) sf_msg("error", "CRA-VULN", msg);
}

static char *read_file(const char *path, size_t *out_len) {
    struct stat st;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > CHECK_CAP) {
        fclose(f);
        return NULL;
    }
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

/* ---- VEX verdicts + KEV matching (M4) ---- */

static int verdict_clears(const char *v) {
    /* store verdicts: not_affected|fixed clear; CycloneDX VEX states:
       not_affected|resolved clear. affected/exploitable/under_investigation/
       in_triage do NOT clear (fail-closed). */
    return strcmp(v, "not_affected") == 0 || strcmp(v, "fixed") == 0 ||
           strcmp(v, "resolved") == 0;
}

static void add_vex_pair(vex_pair_t *pairs, int *n, const char *cve, const char *verdict) {
    if (*n >= MAX_VEX_PAIRS || !cve[0] || !verdict[0]) return;
    snprintf(pairs[*n].cve, sizeof pairs[*n].cve, "%s", cve);
    snprintf(pairs[*n].verdict, sizeof pairs[*n].verdict, "%s", verdict);
    pairs[*n].clears = verdict_clears(verdict);
    (*n)++;
}

/* Extract component name + optional version from the "components" array.
 * Root component (metadata) is intentionally excluded. */
static int collect_components(const char *json, char names[][200],
                              char versions[][128], char purls[][512],
                              int *has_version, int cap) {
    const char *sec = strstr(json, "\"components\"");
    const char *p;
    int n = 0;
    if (!sec) return 0;
    p = sec;
    while (n < cap) {
        const char *ref = strstr(p, "\"bom-ref\"");
        const char *npos, *nextref;
        if (!ref) break;
        npos = strstr(ref, "\"name\"");
        if (!npos) break;
        nextref = strstr(ref + 9, "\"bom-ref\"");
        if (nextref && nextref < npos) { p = nextref; continue; }
        if (extract_string(npos, "name", names[n], 200)) {
            versions[n][0] = '\0';
            purls[n][0] = '\0';
            has_version[n] = 0;
            const char *vpos = strstr(npos, "\"version\"");
            if (vpos && (!nextref || vpos < nextref)) {
                if (extract_string(vpos, "version", versions[n], 128) && versions[n][0])
                    has_version[n] = 1;
            }
            const char *ppos = strstr(npos, "\"purl\"");
            if (ppos && (!nextref || ppos < nextref))
                extract_string(ppos, "purl", purls[n], 512);
            n++;
        }
        p = npos + 6;
    }
    return n;
}

/* Component base token: strip archive member "(", extension ".", lowercase [a-z0-9] */
static void comp_base_token(const char *in, char *out, size_t out_sz) {
    size_t o = 0;
    for (const char *p = in; *p && o + 1 < out_sz; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '(' || c == '.') break;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out[o++] = (char)c;
    }
    out[o] = '\0';
}

/* Deliberately simple, documented heuristic: component base name vs
 * each alphanumeric word of the KEV product/vendorProject string.
 * Match on equality, component-contains-word (word >= 4 chars), or
 * "lib" prefix stripped. No fabricated CVE -> component mapping. */
static int name_matches_product(const char *comp, const char *product) {
    char c[200], w[200];
    size_t lc;
    const char *p = product;
    comp_base_token(comp, c, sizeof c);
    lc = strlen(c);
    if (lc < 2) return 0;
    while (*p) {
        size_t o = 0;
        while (*p && !isalnum((unsigned char)*p)) p++;
        while (*p && isalnum((unsigned char)*p)) {
            unsigned char ch = (unsigned char)*p++;
            if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch - 'A' + 'a');
            if (o + 1 < sizeof w) w[o++] = (char)ch;
        }
        w[o] = '\0';
        if (o < 3) continue;
        if (strcmp(c, w) == 0) return 1;
        if (strncmp(c, "lib", 3) == 0 && strcmp(c + 3, w) == 0) return 1;
        if (o >= 4 && strstr(c, w)) return 1;
    }
    return 0;
}

/* Walk CISA KEV JSON vulnerabilities: for each CVE whose product/vendor
 * matches an SBOM component, require a clearing VEX verdict. */
static void kev_check(const char *kjson, char names[][200], int nnames,
                      const vex_pair_t *vex, int nvex,
                      int *out_entries, int *out_matched, int *out_failed) {
    int entries = 0, matched = 0, failed = 0;
    const char *p = kjson;
    while ((p = strstr(p, "\"cveID\"")) != NULL) {
        char cve[64] = "", product[128] = "";
        const char *next;
        if (!extract_string(p, "cveID", cve, sizeof cve)) { p += 7; continue; }
        entries++;
        next = strstr(p + 7, "\"cveID\"");
        const char *pp = strstr(p, "\"product\"");
        if (pp && (!next || pp < next))
            extract_string(pp, "product", product, sizeof product);
        if (!product[0]) {
            const char *vp = strstr(p, "\"vendorProject\"");
            if (vp && (!next || vp < next))
                extract_string(vp, "vendorProject", product, sizeof product);
        }
        if (product[0]) {
            for (int i = 0; i < nnames; i++) {
                if (!name_matches_product(names[i], product)) continue;
                matched++;
                const vex_pair_t *v = NULL;
                for (int k = 0; k < nvex; k++)
                    if (strcmp(vex[k].cve, cve) == 0) {
                        v = &vex[k];
                        if (v->clears) break;
                    }
                if (v && v->clears) {
                    printf("check: KEV %s matched component '%s' (product '%s') "
                           "— cleared by VEX (%s)\n", cve, names[i], product, v->verdict);
                } else {
                    sf_fail("CRA-KEV", "check: FAIL — KEV %s affects component '%s' (product '%s'): %s\n",
                           cve, names[i], product,
                           v ? "VEX verdict does not clear it" : "no VEX triage entry");
                    failed++;
                }
            }
        }
        p += 7;
    }
    *out_entries = entries;
    *out_matched = matched;
    *out_failed = failed;
}

/* ---- policy license evaluation (CycloneDX component licenses) ---- */

#define LIC_MAX_ENTRIES 64
#define LIC_BUF CRA_POLICY_STR_MAX

typedef struct { const char *p; } lj_t;

static void lj_ws(lj_t *j) {
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r')
        j->p++;
}

static int lj_hex4(const char *s, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)s[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else return -1;
        v = (v << 4) | d;
    }
    *out = v;
    return 0;
}

static void lj_put(char *out, size_t out_sz, size_t *w, char c, int *trunc) {
    if (!out) return;
    if (*w + 1 < out_sz) out[(*w)++] = c;
    else if (trunc) *trunc = 1;
}

static int lj_str(lj_t *j, char *out, size_t out_sz, int *truncated) {
    size_t w = 0;
    if (*j->p != '"') return -1;
    if (truncated) *truncated = 0;
    if (out && out_sz) out[0] = '\0';
    j->p++;
    while (*j->p && *j->p != '"') {
        unsigned char c = (unsigned char)*j->p;
        if (c < 0x20) return -1;
        if (c == '\\') {
            char e = *++j->p;
            if (e == 'u') {
                unsigned cp;
                if (lj_hex4(j->p + 1, &cp) != 0) return -1;
                j->p += 5;
                if (cp < 0x80) {
                    lj_put(out, out_sz, &w, (char)cp, truncated);
                } else if (cp < 0x800) {
                    lj_put(out, out_sz, &w, (char)(0xC0 | (cp >> 6)), truncated);
                    lj_put(out, out_sz, &w, (char)(0x80 | (cp & 0x3F)), truncated);
                } else {
                    lj_put(out, out_sz, &w, (char)(0xE0 | (cp >> 12)), truncated);
                    lj_put(out, out_sz, &w, (char)(0x80 | ((cp >> 6) & 0x3F)), truncated);
                    lj_put(out, out_sz, &w, (char)(0x80 | (cp & 0x3F)), truncated);
                }
                continue;
            }
            char ch;
            switch (e) {
            case '"': ch = '"'; break;
            case '\\': ch = '\\'; break;
            case '/': ch = '/'; break;
            case 'b': ch = '\b'; break;
            case 'f': ch = '\f'; break;
            case 'n': ch = '\n'; break;
            case 'r': ch = '\r'; break;
            case 't': ch = '\t'; break;
            default: return -1;
            }
            j->p++;
            lj_put(out, out_sz, &w, ch, truncated);
            continue;
        }
        j->p++;
        lj_put(out, out_sz, &w, (char)c, truncated);
    }
    if (*j->p != '"') return -1;
    j->p++;
    if (out && out_sz) out[w] = '\0';
    return 0;
}

static int lj_skip(lj_t *j, int depth) {
    if (depth > 100) return -1;
    lj_ws(j);
    char c = *j->p;
    if (c == '"') return lj_str(j, NULL, 0, NULL);
    if (c == '{') {
        j->p++; lj_ws(j);
        if (*j->p == '}') { j->p++; return 0; }
        for (;;) {
            lj_ws(j);
            if (lj_str(j, NULL, 0, NULL) != 0) return -1;
            lj_ws(j);
            if (*j->p != ':') return -1;
            j->p++;
            if (lj_skip(j, depth + 1) != 0) return -1;
            lj_ws(j);
            if (*j->p == ',') { j->p++; continue; }
            if (*j->p == '}') { j->p++; return 0; }
            return -1;
        }
    }
    if (c == '[') {
        j->p++; lj_ws(j);
        if (*j->p == ']') { j->p++; return 0; }
        for (;;) {
            if (lj_skip(j, depth + 1) != 0) return -1;
            lj_ws(j);
            if (*j->p == ',') { j->p++; continue; }
            if (*j->p == ']') { j->p++; return 0; }
            return -1;
        }
    }
    if (strncmp(j->p, "true", 4) == 0) { j->p += 4; return 0; }
    if (strncmp(j->p, "false", 5) == 0) { j->p += 5; return 0; }
    if (strncmp(j->p, "null", 4) == 0) { j->p += 4; return 0; }
    if (c == '-' || isdigit((unsigned char)c)) {
        if (*j->p == '-') j->p++;
        if (!isdigit((unsigned char)*j->p)) return -1;
        while (isdigit((unsigned char)*j->p)) j->p++;
        if (*j->p == '.') {
            j->p++;
            if (!isdigit((unsigned char)*j->p)) return -1;
            while (isdigit((unsigned char)*j->p)) j->p++;
        }
        if (*j->p == 'e' || *j->p == 'E') {
            j->p++;
            if (*j->p == '+' || *j->p == '-') j->p++;
            if (!isdigit((unsigned char)*j->p)) return -1;
            while (isdigit((unsigned char)*j->p)) j->p++;
        }
        return 0;
    }
    return -1;
}

static void lic_add(char vals[][LIC_BUF], int bad[], int *n, int *overflow,
                    const char *v, int truncated) {
    if (*n >= LIC_MAX_ENTRIES) { *overflow = 1; return; }
    snprintf(vals[*n], LIC_BUF, "%s", v);
    bad[*n] = truncated;
    (*n)++;
}

/* Parse one CycloneDX license choice object:
 *   {"license":{"name":"X"}} | {"license":{"id":"MIT"}} |
 *   {"expression":"MIT OR Apache-2.0"} */
static int lic_parse_choice(lj_t *j, char vals[][LIC_BUF], int bad[],
                            int *n, int *overflow) {
    char expr[LIC_BUF] = "", lid[LIC_BUF] = "", lname[LIC_BUF] = "";
    int has_expr = 0, expr_bad = 0;
    int has_lid = 0, lid_bad = 0, has_lname = 0, lname_bad = 0;

    lj_ws(j);
    if (*j->p != '{') return -1;
    j->p++; lj_ws(j);
    if (*j->p == '}') { j->p++; return 0; }
    for (;;) {
        char key[64];
        int ktr = 0;
        lj_ws(j);
        if (lj_str(j, key, sizeof key, &ktr) != 0) return -1;
        lj_ws(j);
        if (*j->p != ':') return -1;
        j->p++;
        lj_ws(j);
        if (!ktr && strcmp(key, "expression") == 0 && *j->p == '"') {
            if (lj_str(j, expr, sizeof expr, &expr_bad) != 0) return -1;
            has_expr = 1;
        } else if (!ktr && strcmp(key, "license") == 0 && *j->p == '{') {
            j->p++; lj_ws(j);
            if (*j->p == '}') {
                j->p++;
            } else {
                for (;;) {
                    char lkey[64];
                    int lktr = 0;
                    lj_ws(j);
                    if (lj_str(j, lkey, sizeof lkey, &lktr) != 0) return -1;
                    lj_ws(j);
                    if (*j->p != ':') return -1;
                    j->p++;
                    lj_ws(j);
                    if (!lktr && strcmp(lkey, "id") == 0 && *j->p == '"') {
                        if (lj_str(j, lid, sizeof lid, &lid_bad) != 0) return -1;
                        has_lid = 1;
                    } else if (!lktr && strcmp(lkey, "name") == 0 && *j->p == '"') {
                        if (lj_str(j, lname, sizeof lname, &lname_bad) != 0)
                            return -1;
                        has_lname = 1;
                    } else {
                        if (lj_skip(j, 0) != 0) return -1;
                    }
                    lj_ws(j);
                    if (*j->p == ',') { j->p++; continue; }
                    if (*j->p == '}') { j->p++; break; }
                    return -1;
                }
            }
        } else {
            if (lj_skip(j, 0) != 0) return -1;
        }
        lj_ws(j);
        if (*j->p == ',') { j->p++; continue; }
        if (*j->p == '}') { j->p++; break; }
        return -1;
    }
    if (has_expr) lic_add(vals, bad, n, overflow, expr, expr_bad);
    if (has_lid) lic_add(vals, bad, n, overflow, lid, lid_bad);
    if (has_lname) lic_add(vals, bad, n, overflow, lname, lname_bad);
    return 0;
}

static int lic_parse_array(lj_t *j, char vals[][LIC_BUF], int bad[],
                           int *n, int *overflow) {
    lj_ws(j);
    if (*j->p != '[') return -1;
    j->p++; lj_ws(j);
    if (*j->p == ']') { j->p++; return 0; }
    for (;;) {
        if (lic_parse_choice(j, vals, bad, n, overflow) != 0) return -1;
        lj_ws(j);
        if (*j->p == ',') { j->p++; continue; }
        if (*j->p == ']') { j->p++; return 0; }
        return -1;
    }
}

static int pol_list_has(const char (*list)[CRA_POLICY_STR_MAX], int n,
                        const char *v) {
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], v) == 0) return 1;
    return 0;
}

static int lic_check_component(lj_t *j, const cra_policy_t *pol, int *nviol) {
    char name[200] = "";
    int has_name = 0;
    char vals[LIC_MAX_ENTRIES][LIC_BUF];
    int bad[LIC_MAX_ENTRIES];
    int nlic = 0, overflow = 0;

    lj_ws(j);
    if (*j->p != '{') return -1;
    j->p++; lj_ws(j);
    if (*j->p == '}') {
        j->p++;
    } else {
        for (;;) {
            char key[64];
            int ktr = 0;
            lj_ws(j);
            if (lj_str(j, key, sizeof key, &ktr) != 0) return -1;
            lj_ws(j);
            if (*j->p != ':') return -1;
            j->p++;
            lj_ws(j);
            if (!ktr && strcmp(key, "name") == 0 && *j->p == '"') {
                if (lj_str(j, name, sizeof name, NULL) != 0) return -1;
                has_name = 1;
            } else if (!ktr && strcmp(key, "licenses") == 0 && *j->p == '[') {
                if (lic_parse_array(j, vals, bad, &nlic, &overflow) != 0)
                    return -1;
            } else {
                if (lj_skip(j, 0) != 0) return -1;
            }
            lj_ws(j);
            if (*j->p == ',') { j->p++; continue; }
            if (*j->p == '}') { j->p++; break; }
            return -1;
        }
    }

    const char *disp = (has_name && name[0]) ? name : "(unnamed)";
    if (overflow) {
        sf_fail("CRA-POLICY", "check: FAIL — policy: component '%s' has too "
                "many license entries\n", disp);
        (*nviol)++;
    }
    int count = nlic > 0 ? nlic : 1;
    for (int i = 0; i < count; i++) {
        const char *v = nlic > 0 ? vals[i] : "NOASSERTION";
        int is_bad = nlic > 0 ? bad[i] : 0;
        if (pol->has_allowed_licenses) {
            if (is_bad ||
                !pol_list_has(pol->allowed_licenses, pol->n_allowed_licenses, v)) {
                sf_fail("CRA-POLICY", "check: FAIL — policy: component '%s' "
                        "license '%s' is not allowed\n", disp, v);
                (*nviol)++;
            }
        }
        if (pol->has_denied_licenses && !is_bad &&
            pol_list_has(pol->denied_licenses, pol->n_denied_licenses, v)) {
            sf_fail("CRA-POLICY", "check: FAIL — policy: component '%s' "
                    "license '%s' is denied\n", disp, v);
            (*nviol)++;
        }
    }
    return 0;
}

/* Scan top-level "components" array and report license policy violations.
 * Returns 0 on success (even with violations), -1 if the SBOM shape cannot
 * be traversed (fail closed). */
static int policy_license_scan(const char *json, const cra_policy_t *pol,
                               int *nviol) {
    lj_t j = {json};
    char key[64];
    int ktr = 0, found = 0;

    lj_ws(&j);
    if (*j.p != '{') return -1;
    j.p++; lj_ws(&j);
    if (*j.p == '}') return -1;
    for (;;) {
        lj_ws(&j);
        if (lj_str(&j, key, sizeof key, &ktr) != 0) return -1;
        lj_ws(&j);
        if (*j.p != ':') return -1;
        j.p++;
        lj_ws(&j);
        if (!ktr && strcmp(key, "components") == 0 && *j.p == '[') {
            found = 1;
            j.p++; lj_ws(&j);
            if (*j.p == ']') {
                j.p++;
            } else {
                for (;;) {
                    if (lic_check_component(&j, pol, nviol) != 0) return -1;
                    lj_ws(&j);
                    if (*j.p == ',') { j.p++; continue; }
                    if (*j.p == ']') { j.p++; break; }
                    return -1;
                }
            }
        } else {
            if (lj_skip(&j, 0) != 0) return -1;
        }
        lj_ws(&j);
        if (*j.p == ',') { j.p++; continue; }
        if (*j.p == '}') { j.p++; break; }
        return -1;
    }
    lj_ws(&j);
    if (*j.p != '\0') return -1;
    return found ? 0 : -1;
}

int cmd_check(int argc, char **argv) {
    const char *sbom = "sbom.cdx.json";
    const char *binary = NULL, *vex = NULL, *kev = NULL, *vuln = NULL, *sarif = NULL;
    const char *signature = NULL, *pub = NULL, *pqpub = NULL;
    const char *lmspub = NULL, *xmsspub = NULL;
    const char *policy_arg = NULL;
    static cra_policy_t policy;
    int policy_loaded = 0;
    const char *policy_name = NULL;
    int strict = 0, min_sigs = 1;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        const char **dst = NULL;
        if (strcmp(a, "--min-signatures") == 0) {
            char *end = NULL;
            long v;
            if (i + 1 >= argc) {
                fprintf(stderr, "check: --min-signatures requires a value\n");
                return CRA_EXIT_USAGE;
            }
            v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1 || v > 64) {
                fprintf(stderr, "check: --min-signatures must be 1..64\n");
                return CRA_EXIT_USAGE;
            }
            min_sigs = (int)v;
            continue;
        }
        if (strcmp(a, "--min-revocation-version") == 0) {
            char *end = NULL;
            long v;
            if (i + 1 >= argc) {
                fprintf(stderr, "check: --min-revocation-version requires a value\n");
                return CRA_EXIT_USAGE;
            }
            v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1) {
                fprintf(stderr, "check: --min-revocation-version must be a positive integer\n");
                return CRA_EXIT_USAGE;
            }
            cra_set_min_revocation_version(v);
            continue;
        }
        if (strcmp(a, "--sbom") == 0) dst = &sbom;
        else if (strcmp(a, "--binary") == 0) dst = &binary;
        else if (strcmp(a, "--vex") == 0) dst = &vex;
        else if (strcmp(a, "--kev") == 0) dst = &kev;
        else if (strcmp(a, "--vuln") == 0) dst = &vuln;
        else if (strcmp(a, "--sarif") == 0) dst = &sarif;
        else if (strcmp(a, "--signature") == 0) dst = &signature;
        else if (strcmp(a, "--pub") == 0) dst = &pub;
        else if (strcmp(a, "--pq-pub") == 0) dst = &pqpub;
        else if (strcmp(a, "--lms-pub") == 0) dst = &lmspub;
        else if (strcmp(a, "--xmss-pub") == 0) dst = &xmsspub;
        else if (strcmp(a, "--policy") == 0) dst = &policy_arg;
        else if (strcmp(a, "--strict") == 0) { strict = 1; continue; }
        else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("usage: cra-kit check [--sbom FILE] [--binary FILE] [--vex FILE] "
                   "[--vuln OSV.json] [--kev FILE]\n"
                   "                       [--signature FILE --pub FILE|KEYRING "
                   "[--pq-pub FILE] [--lms-pub FILE] [--xmss-pub FILE]\n"
                   "                       [--min-signatures N] [--min-revocation-version N]]\n"
                   "                       [--policy FILE] [--sarif OUT.sarif] [--strict]\n");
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

    int has_pub = (pub != NULL || pqpub != NULL || lmspub != NULL || xmsspub != NULL);
    if ((signature && !has_pub) || (!signature && has_pub)) {
        fprintf(stderr, "check: --signature requires --pub/--pq-pub/--lms-pub/--xmss-pub, and vice versa\n");
        return CRA_EXIT_USAGE;
    }
    /* Auto-discover offline vulnerability data from the project directory. */
    if (!kev && access(".crakit/kev.json", R_OK) == 0) kev = ".crakit/kev.json";
    if (!vuln && access(".crakit/vuln.json", R_OK) == 0) vuln = ".crakit/vuln.json";
    if (sarif) {
        if (snprintf(g_sf.path, sizeof g_sf.path, "%s", sarif) >= (int)sizeof g_sf.path) {
            fprintf(stderr, "check: --sarif path too long\n");
            return CRA_EXIT_USAGE;
        }
        snprintf(g_sf.artifact, sizeof g_sf.artifact, "%s", sbom);
        if (!g_sf.registered) {
            atexit(sf_write);
            g_sf.registered = 1;
        }
    }
    /* Policy: explicit --policy FILE, or auto-discover .crakit/policy.toml.
       Missing explicit file or malformed policy fails closed. */
    if (!policy_arg) {
        struct stat pst;
        if (stat(".crakit/policy.toml", &pst) == 0)
            policy_arg = ".crakit/policy.toml";
    }
    if (policy_arg) {
        char perr[256] = "";
        memset(&policy, 0, sizeof policy);
        if (cra_policy_load(policy_arg, &policy, perr, sizeof perr) != 0) {
            sf_fail("CRA-POLICY", "check: FAIL — policy %s: %s\n", policy_arg, perr);
            return CRA_EXIT_POLICY_FAIL;
        }
        policy_loaded = 1;
        policy_name = policy_arg;
    }
    if (policy_loaded) {
        int need_sig = (policy.has_require_signature && policy.require_signature) ||
                       (policy.has_min_signatures && policy.min_signatures > 1) ||
                       (policy.has_required_algorithms &&
                        policy.n_required_algorithms > 0);
        if (need_sig && !signature) {
            sf_fail("CRA-POLICY", "check: FAIL — policy %s requires a signature "
                    "(--signature with --pub/--pq-pub/--lms-pub/--xmss-pub)\n", policy_name);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (policy.has_min_signatures && policy.min_signatures > min_sigs)
            min_sigs = policy.min_signatures;
        if (policy.has_require_binary && policy.require_binary && !binary) {
            sf_fail("CRA-POLICY", "check: FAIL — policy %s requires --binary\n",
                    policy_name);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (policy.has_require_vulnerability_scan &&
            policy.require_vulnerability_scan && !vuln) {
            sf_fail("CRA-POLICY", "check: FAIL — policy %s requires vulnerability "
                    "scan evidence (--vuln FILE or .crakit/vuln.json)\n", policy_name);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (policy.has_require_kev && policy.require_kev && !kev) {
            sf_fail("CRA-POLICY", "check: FAIL — policy %s requires KEV evidence "
                    "(--kev FILE or .crakit/kev.json)\n", policy_name);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    size_t sbom_len = 0;
    char *json = read_file(sbom, &sbom_len);
    if (!json) {
        sf_fail("CRA-SBOM", "check: FAIL — SBOM %s missing or unreadable (not clean: no evidence)\n", sbom);
        return CRA_EXIT_POLICY_FAIL;
    }
    int sig_verified = 0;
    int sig_valid = 0, sig_ve = 0, sig_vp = 0, sig_vl = 0, sig_vx = 0;
    char sig_keyid[17] = "";
    if (signature) {
        int vrc = cra_sig_verify_bytes_ex2(signature, pub, pqpub, lmspub, xmsspub,
                                           (const uint8_t *)json, sbom_len,
                                           min_sigs, sig_keyid, sizeof sig_keyid,
                                           &sig_valid, &sig_ve, &sig_vp, &sig_vl, &sig_vx);
        if (vrc != 0) {
            if (vrc == -2)
                sf_fail("CRA-SIGNATURE", "check: FAIL — signature on %s was made only by a "
                       "REVOKED key\n", sbom);
            else if (min_sigs > 1 && sig_valid > 0)
                sf_fail("CRA-SIGNATURE", "check: FAIL — only %d valid signature(s) for %s; "
                       "--min-signatures requires %d\n", sig_valid, sbom, min_sigs);
            else
                sf_fail("CRA-SIGNATURE", "check: FAIL — signature verification failed for %s\n", sbom);
            free(json);
            return CRA_EXIT_VERIFY_FAIL;
        }
        sig_verified = 1;
        printf("check: signature verified (%d valid, key %s)\n", sig_valid, sig_keyid);
        if (pqpub || lmspub || xmsspub)
            printf("check: signature algorithms: ed25519=%d ml-dsa-65=%d hss-lms=%d xmss=%d\n",
                   sig_ve, sig_vp, sig_vl, sig_vx);
        if (policy_loaded && policy.has_required_algorithms) {
            int missing = 0;
            for (int i = 0; i < policy.n_required_algorithms; i++) {
                const char *a = policy.required_algorithms[i];
                int count = 0;
                if (strcmp(a, "ed25519") == 0) count = sig_ve;
                else if (strcmp(a, "ml-dsa-65") == 0) count = sig_vp;
                else if (strcmp(a, "hss-lms") == 0) count = sig_vl;
                else if (strcmp(a, "xmss") == 0) count = sig_vx;
                if (count < 1) {
                    sf_fail("CRA-POLICY", "check: FAIL — policy %s requires a valid "
                           "signature with algorithm '%s'\n", policy_name, a);
                    missing++;
                }
            }
            if (missing > 0) {
                free(json);
                return CRA_EXIT_POLICY_FAIL;
            }
        }
    }
    if (!json_valid(json)) {
        sf_fail("CRA-SBOM", "check: FAIL — SBOM %s is not valid JSON\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    char fmt[64] = "", spec[32] = "";
    if (!extract_string(json, "bomFormat", fmt, sizeof(fmt)) ||
        strcmp(fmt, "CycloneDX") != 0) {
        sf_fail("CRA-SBOM", "check: FAIL — %s is not a CycloneDX BOM\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (!extract_string(json, "specVersion", spec, sizeof(spec)) ||
        strcmp(spec, "1.6") != 0) {
        sf_fail("CRA-SBOM", "check: FAIL — specVersion '%s' != 1.6\n", spec);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    if (!strstr(json, "\"components\"")) {
        sf_fail("CRA-SBOM", "check: FAIL — SBOM has no components array\n");
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }

    static char refs[MAX_COMPONENTS][160];
    int nrefs = collect_bom_refs(json, refs, MAX_COMPONENTS);
    if (nrefs < 0) {
        sf_fail("CRA-SBOM", "check: FAIL — duplicate or malformed bom-ref in %s\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    /* root + at least one component */
    if (nrefs < 2) {
        sf_fail("CRA-SBOM", "check: FAIL — SBOM lists no components (empty graph is not evidence)\n");
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }
    int nhashes = 0;
    if (validate_hashes(json, &nhashes) != 0) {
        sf_fail("CRA-SBOM", "check: FAIL — malformed or unknown-algorithm hash in %s\n", sbom);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }

    if (binary) {
        char sha256[65] = "", sha512[129] = "";
        if (cra_hash_file(binary, sha256, sha512) != 0) {
            sf_fail("CRA-SBOM", "check: FAIL — cannot hash binary %s\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (!strstr(json, sha256)) {
            sf_fail("CRA-SBOM", "check: FAIL — SBOM root SHA-256 does not match binary %s "
                   "(SBOM not bound to this artifact)\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (!strstr(json, sha512)) {
            sf_fail("CRA-SBOM", "check: FAIL — SBOM root SHA-512 does not match binary %s\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        struct stat s_st, b_st;
        if (stat(sbom, &s_st) == 0 && stat(binary, &b_st) == 0 &&
            s_st.st_mtime < b_st.st_mtime) {
            sf_fail("CRA-SBOM", "check: FAIL — SBOM is older than binary %s (stale evidence)\n", binary);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    static vex_pair_t vpairs[MAX_VEX_PAIRS];
    int nvex = 0;
    if (vex) {
        size_t vlen = 0;
        char *vjson = read_file(vex, &vlen);
        if (!vjson) {
            sf_fail("CRA-VEX", "check: FAIL — VEX %s missing or unreadable\n", vex);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        int ok = json_valid(vjson);
        if (ok) {
            if (strstr(vjson, "\"statements\"")) {
                /* OpenVEX: statements[].vulnerability.name + statements[].status */
                const char *p = vjson;
                while ((p = strstr(p, "\"vulnerability\"")) != NULL && nvex < MAX_VEX_PAIRS) {
                    const char *next = strstr(p + 15, "\"vulnerability\"");
                    const char *end = next ? next : p + strlen(p);
                    char cve[64] = "", status[64] = "";
                    const char *np = strstr(p, "\"name\"");
                    const char *sp = strstr(p, "\"status\"");
                    if (np && np < end) extract_string(np, "name", cve, sizeof cve);
                    if (sp && sp < end) extract_string(sp, "status", status, sizeof status);
                    if (cve[0] && status[0]) add_vex_pair(vpairs, &nvex, cve, status);
                    if (!next) break;
                    p = next;
                }
            } else {
                /* CycloneDX VEX: {"vulnerabilities":[{"id":"CVE-...", "analysis":{"state":"..."}}]} */
                const char *p = vjson;
                while ((p = strstr(p, "\"id\"")) != NULL && nvex < MAX_VEX_PAIRS) {
                    char id[64] = "", state[64] = "";
                    if (!extract_string(p, "id", id, sizeof id)) { p += 4; continue; }
                    const char *next = strstr(p + 4, "\"id\"");
                    const char *sp = strstr(p, "\"state\"");
                    if (sp && (!next || sp < next))
                        extract_string(sp, "state", state, sizeof state);
                    if (id[0] && state[0]) add_vex_pair(vpairs, &nvex, id, state);
                    p += 4;
                }
            }
        }
        free(vjson);
        if (!ok) {
            sf_fail("CRA-VEX", "check: FAIL — VEX %s is not valid JSON\n", vex);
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
                else {
                    char cve[32] = "", verdict[32] = "";
                    if (cra_json_get_string(line, "cve", cve, sizeof cve) &&
                        cra_json_get_string(line, "verdict", verdict, sizeof verdict))
                        add_vex_pair(vpairs, &nvex, cve, verdict);
                }
            }
            free(store);
            if (bad) {
                sf_fail("CRA-VEX", "check: FAIL — VEX store .crakit/vex.jsonl is malformed "
                       "(refusing to ignore triage evidence)\n");
                free(json);
                return CRA_EXIT_POLICY_FAIL;
            }
            if (lines > 0) { vex = ".crakit/vex.jsonl"; vex_from_store = 1; }
        }
    }
    if (policy_loaded && policy.has_require_vex && policy.require_vex && !vex) {
        sf_fail("CRA-POLICY", "check: FAIL — policy %s requires VEX evidence "
                "(--vex FILE or non-empty .crakit/vex.jsonl)\n", policy_name);
        free(json);
        return CRA_EXIT_POLICY_FAIL;
    }

    /* Component list (name, optional version, purl) used for matching. */
    static char comp_names[512][200], comp_versions[512][128], comp_purls[512][512];
    static int comp_has_version[512];
    int ncomp = collect_components(json, comp_names, comp_versions, comp_purls,
                                   comp_has_version, 512);

    if (policy_loaded &&
        (policy.has_allowed_licenses || policy.has_denied_licenses)) {
        int lviol = 0;
        if (policy_license_scan(json, &policy, &lviol) != 0) {
            sf_fail("CRA-POLICY", "check: FAIL — policy %s: cannot parse SBOM "
                    "component licenses\n", policy_name);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (lviol > 0) {
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    /* KEV snapshot staleness + content matching. Snapshot format: CISA
       KEV JSON (dateReleased + vulnerabilities[].cveID/product) or
       {"date":...}. No network fetch — snapshot supplied by the user.
       When an OSV file is also supplied, KEV CVEs are resolved through
       OSV records (package/ecosystem/version) instead of name heuristics. */
    long kev_age = -1;
    int kev_entries = 0, kev_matched = 0, kev_failed = 0;
    if (kev) {
        size_t klen = 0;
        char *kjson = cra_read_file(kev, CHECK_CAP, &klen);
        if (!kjson || !json_valid(kjson)) {
            sf_fail("CRA-KEV", "check: FAIL — KEV snapshot %s missing or not valid JSON\n", kev);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        char kdate[32] = "";
        if (!cra_json_get_string(kjson, "dateReleased", kdate, sizeof(kdate)) &&
            !cra_json_get_string(kjson, "date", kdate, sizeof(kdate))) {
            sf_fail("CRA-KEV", "check: FAIL — KEV snapshot %s has no dateReleased/date; "
                   "staleness cannot be assessed\n", kev);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        kdate[10] = '\0';
        char today[11]; cra_today(today);
        kev_age = cra_days_between(kdate, today);
        if (kev_age < 0) {
            sf_fail("CRA-KEV", "check: FAIL — KEV snapshot date %s unparseable\n", kdate);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        int policy_stale = policy_loaded && policy.has_max_kev_age_days &&
                           kev_age > policy.max_kev_age_days;
        int strict_stale = strict && kev_age > 30;
        if (policy_stale && (!strict_stale || policy.max_kev_age_days < 30)) {
            sf_fail("CRA-POLICY", "check: FAIL — KEV snapshot is %ld days old "
                    "(policy max %d days)\n", kev_age, policy.max_kev_age_days);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (kev_age > 30) {
            sf_level(strict ? "error" : "warning", "CRA-KEV", "check: %s — KEV snapshot is %ld days old (>30d)%s\n",
                   strict ? "FAIL (--strict)" : "WARN", kev_age,
                   strict ? "" : "; refresh the snapshot");
            if (strict) { free(kjson); free(json); return CRA_EXIT_POLICY_FAIL; }
        }
        if (vuln) {
            if (vuln_check_kev_osv(vuln, kjson, comp_names, comp_versions, comp_purls,
                                   comp_has_version, ncomp, vpairs, nvex,
                                   &kev_entries, &kev_matched, &kev_failed,
                                   vuln_report, NULL) != 0) {
                sf_fail("CRA-KEV", "check: FAIL — cannot resolve KEV CVEs through OSV records (%s)\n", vuln);
                free(kjson); free(json);
                return CRA_EXIT_POLICY_FAIL;
            }
        } else {
            kev_check(kjson, comp_names, ncomp, vpairs, nvex,
                      &kev_entries, &kev_matched, &kev_failed);
        }
        free(kjson);
        if (kev_failed > 0) {
            sf_fail("CRA-KEV", "check: FAIL — %d KEV-matched CVE(s) not cleared by VEX "
                   "(%d KEV entries, %d component match(es))\n",
                   kev_failed, kev_entries, kev_matched);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    /* OSV-style vulnerability file: package + ecosystem/version matching. */
    int vuln_entries = 0, vuln_matched = 0, vuln_failed = 0;
    if (vuln) {
        if (vuln_check_file(vuln, comp_names, comp_versions, comp_purls, comp_has_version, ncomp,
                            vpairs, nvex, &vuln_entries, &vuln_matched, &vuln_failed,
                            vuln_report, NULL) != 0) {
            sf_fail("CRA-VULN", "check: FAIL — vulnerability file %s unreadable or invalid OSV JSON\n", vuln);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (vuln_failed > 0) {
            sf_fail("CRA-VULN", "check: FAIL — %d vulnerability match(es) not cleared by VEX "
                   "(%d records, %d component match(es))\n",
                   vuln_failed, vuln_entries, vuln_matched);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    free(json);

    char sig_note[96] = "";
    if (sig_verified)
        snprintf(sig_note, sizeof sig_note, ", signature %s verified", sig_keyid);
    char kev_note[192] = "";
    if (kev)
        snprintf(kev_note, sizeof kev_note, ", KEV: %d entries, %d matched",
                 kev_entries, kev_matched);
    char vuln_note[192] = "";
    if (vuln)
        snprintf(vuln_note, sizeof vuln_note, ", vuln-db: %d records, %d matched",
                 vuln_entries, vuln_matched);
    char policy_note[256] = "";
    if (policy_loaded)
        snprintf(policy_note, sizeof policy_note, ", policy %s passed",
                 policy_name);
    int eval_done = (kev || vuln);

    if (!vex) {
        if (strict) {
            sf_fail("CRA-VEX", "check: FAIL (--strict) — no VEX supplied (no --vex and no "
                   ".crakit/vex.jsonl entries); refusing to call this clean\n");
            return CRA_EXIT_POLICY_FAIL;
        }
        sf_note("CRA-VULN", "vulnerability reachability not evaluated (no VEX supplied)");
        printf("check: PASS (structural gate only: %d bom-refs, %d hashes validated%s%s%s%s%s) "
               "— skip: vulnerability reachability not evaluated (no VEX supplied%s); "
               "this is not a 'clean' verdict\n",
               nrefs, nhashes, binary ? ", binary hash bound" : "",
               sig_note, kev_note, vuln_note, policy_note,
               eval_done ? "" : " and no --kev/--vuln");
        return CRA_EXIT_PASS;
    }
    if (!eval_done)
        sf_note("CRA-VULN", "reachable-CVE evaluation against KEV/vuln DB not performed (no --kev/--vuln supplied)");
    printf("check: PASS (structural gate: %d bom-refs, %d hashes validated, VEX parses%s%s%s%s%s%s) "
           "— %s\n",
           nrefs, nhashes, binary ? ", binary hash bound" : "",
           vex_from_store ? ", VEX from .crakit/vex.jsonl" : "",
           sig_note, kev_note, vuln_note, policy_note,
           eval_done ? "matched vulnerability records cleared by VEX or none matched"
                     : "skip: reachable-CVE evaluation against KEV/vuln DB not performed "
                       "(no --kev/--vuln supplied)");
    return CRA_EXIT_PASS;
}
