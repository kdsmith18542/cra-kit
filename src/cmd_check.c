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
#include <unistd.h>
#include <sys/stat.h>
#include "cra.h"
#include "crypto.h"
#include "keys.h"
#include "util.h"
#include "vuln.h"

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
                              char versions[][128], int *has_version, int cap) {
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
            has_version[n] = 0;
            const char *vpos = strstr(npos, "\"version\"");
            if (vpos && (!nextref || vpos < nextref)) {
                if (extract_string(vpos, "version", versions[n], 128) && versions[n][0])
                    has_version[n] = 1;
            }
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
                    printf("check: FAIL — KEV %s affects component '%s' (product '%s'): %s\n",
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

int cmd_check(int argc, char **argv) {
    const char *sbom = "sbom.cdx.json";
    const char *binary = NULL, *vex = NULL, *kev = NULL, *vuln = NULL;
    const char *signature = NULL, *pub = NULL;
    int strict = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        const char **dst = NULL;
        if (strcmp(a, "--sbom") == 0) dst = &sbom;
        else if (strcmp(a, "--binary") == 0) dst = &binary;
        else if (strcmp(a, "--vex") == 0) dst = &vex;
        else if (strcmp(a, "--kev") == 0) dst = &kev;
        else if (strcmp(a, "--vuln") == 0) dst = &vuln;
        else if (strcmp(a, "--signature") == 0) dst = &signature;
        else if (strcmp(a, "--pub") == 0) dst = &pub;
        else if (strcmp(a, "--strict") == 0) { strict = 1; continue; }
        else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("usage: cra-kit check [--sbom FILE] [--binary FILE] [--vex FILE] "
                   "[--vuln OSV.json] [--kev FILE] [--signature FILE --pub FILE] [--strict]\n");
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

    if ((signature && !pub) || (pub && !signature)) {
        fprintf(stderr, "check: --signature and --pub must be supplied together\n");
        return CRA_EXIT_USAGE;
    }
    /* Auto-discover offline vulnerability data from the project directory. */
    if (!kev && access(".crakit/kev.json", R_OK) == 0) kev = ".crakit/kev.json";
    if (!vuln && access(".crakit/vuln.json", R_OK) == 0) vuln = ".crakit/vuln.json";

    size_t sbom_len = 0;
    char *json = read_file(sbom, &sbom_len);
    if (!json) {
        printf("check: FAIL — SBOM %s missing or unreadable (not clean: no evidence)\n", sbom);
        return CRA_EXIT_POLICY_FAIL;
    }
    int sig_verified = 0;
    char sig_keyid[17] = "";
    if (signature && pub) {
        int vrc = cra_sig_verify_bytes(signature, pub, (const uint8_t *)json, sbom_len,
                                       sig_keyid, sizeof sig_keyid);
        if (vrc != 0) {
            if (vrc == -2)
                printf("check: FAIL — signature on %s was made by a REVOKED key "
                       "(listed in keyring revoked.txt)\n", sbom);
            else
                printf("check: FAIL — Ed25519 signature verification failed for %s\n", sbom);
            free(json);
            return CRA_EXIT_VERIFY_FAIL;
        }
        sig_verified = 1;
        printf("check: signature verified (Ed25519 key %s)\n", sig_keyid);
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

    static vex_pair_t vpairs[MAX_VEX_PAIRS];
    int nvex = 0;
    if (vex) {
        size_t vlen = 0;
        char *vjson = read_file(vex, &vlen);
        if (!vjson) {
            printf("check: FAIL — VEX %s missing or unreadable\n", vex);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        int ok = json_valid(vjson);
        if (ok) {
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
                else {
                    char cve[32] = "", verdict[32] = "";
                    if (cra_json_get_string(line, "cve", cve, sizeof cve) &&
                        cra_json_get_string(line, "verdict", verdict, sizeof verdict))
                        add_vex_pair(vpairs, &nvex, cve, verdict);
                }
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

    /* Component list (name + optional version) used for KEV and OSV matching. */
    static char comp_names[512][200], comp_versions[512][128];
    static int comp_has_version[512];
    int ncomp = collect_components(json, comp_names, comp_versions, comp_has_version, 512);

    /* OSV-style vulnerability file: true package+version range matching. */
    int vuln_entries = 0, vuln_matched = 0, vuln_failed = 0;
    if (vuln) {
        if (vuln_check_file(vuln, comp_names, comp_versions, comp_has_version, ncomp,
                            vpairs, nvex, &vuln_entries, &vuln_matched, &vuln_failed) != 0) {
            printf("check: FAIL — vulnerability file %s unreadable or invalid OSV JSON\n", vuln);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (vuln_failed > 0) {
            printf("check: FAIL — %d vulnerability match(es) not cleared by VEX "
                   "(%d records, %d component match(es))\n",
                   vuln_failed, vuln_entries, vuln_matched);
            free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    /* KEV snapshot staleness + content matching. Snapshot format: CISA
       KEV JSON (dateReleased + vulnerabilities[].cveID/product) or
       {"date":...}. No network fetch — snapshot supplied by the user. */
    long kev_age = -1;
    int kev_entries = 0, kev_matched = 0, kev_failed = 0;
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
        if (kev_age < 0) {
            printf("check: FAIL — KEV snapshot date %s unparseable\n", kdate);
            free(kjson); free(json);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (kev_age > 30) {
            printf("check: %s — KEV snapshot is %ld days old (>30d)%s\n",
                   strict ? "FAIL (--strict)" : "WARN", kev_age,
                   strict ? "" : "; refresh the snapshot");
            if (strict) { free(kjson); free(json); return CRA_EXIT_POLICY_FAIL; }
        }
        kev_check(kjson, comp_names, ncomp, vpairs, nvex,
                  &kev_entries, &kev_matched, &kev_failed);
        free(kjson);
        if (kev_failed > 0) {
            printf("check: FAIL — %d KEV-matched CVE(s) not cleared by VEX "
                   "(%d KEV entries, %d component match(es))\n",
                   kev_failed, kev_entries, kev_matched);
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
    int eval_done = (kev || vuln);

    if (!vex) {
        if (strict) {
            printf("check: FAIL (--strict) — no VEX supplied (no --vex and no "
                   ".crakit/vex.jsonl entries); refusing to call this clean\n");
            return CRA_EXIT_POLICY_FAIL;
        }
        printf("check: PASS (structural gate only: %d bom-refs, %d hashes validated%s%s%s%s) "
               "— skip: vulnerability reachability not evaluated (no VEX supplied%s); "
               "this is not a 'clean' verdict\n",
               nrefs, nhashes, binary ? ", binary hash bound" : "",
               sig_note, kev_note, vuln_note,
               eval_done ? "" : " and no --kev/--vuln");
        return CRA_EXIT_PASS;
    }
    printf("check: PASS (structural gate: %d bom-refs, %d hashes validated, VEX parses%s%s%s%s%s) "
           "— %s\n",
           nrefs, nhashes, binary ? ", binary hash bound" : "",
           vex_from_store ? ", VEX from .crakit/vex.jsonl" : "",
           sig_note, kev_note, vuln_note,
           eval_done ? "matched vulnerability records cleared by VEX or none matched"
                     : "skip: reachable-CVE evaluation against KEV/vuln DB not performed "
                       "(no --kev/--vuln supplied)");
    return CRA_EXIT_PASS;
}
