// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit diff — compare two CycloneDX SBOMs component-by-component.
 * Components are keyed by name+version; a matching component is
 * reported changed when SHA-256, SHA-512, purl, or license (first
 * license expression/id/name, or NOASSERTION) differs. One
 * deterministic line is printed per differing field; SHA-256-only
 * changes keep the "(sha256 A -> B)" form. Added / removed / changed
 * output is sorted and deterministic. `--fail-on-findings` exits 2
 * when differences exist.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cra.h"
#include "util.h"

#define DIFF_MAX 2048
#define DIFF_CAP (64u * 1024u * 1024u)

typedef struct {
    char name[200];
    char version[128];
    char sha256[65];
    char sha512[129];
    char purl[512];
    char license[256];
} dcomp_t;

static dcomp_t comps_a[DIFF_MAX], comps_b[DIFF_MAX];

static int field_between(const char *start, const char *end, const char *key,
                         char *out, size_t out_sz) {
    char pat[64];
    if (snprintf(pat, sizeof pat, "\"%s\"", key) >= (int)sizeof pat) return 0;
    const char *p = start;
    while (p < end) {
        const char *f = strstr(p, pat);
        const char *q;
        if (!f || f >= end) return 0;
        q = f + strlen(pat);
        if (q >= end) return 0;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')) q++;
            if (q < end && *q == '"') {
                size_t w = 0;
                q++;
                while (q < end && *q != '"' && w + 1 < out_sz) {
                    if (*q == '\\' && q + 1 < end) q++;
                    out[w++] = *q++;
                }
                out[w] = '\0';
                return 1;
            }
        }
        p = f + strlen(pat);
    }
    return 0;
}

/* Pointer to the value after "key": within [start, end), or NULL. */
static const char *find_value(const char *start, const char *end, const char *key) {
    char pat[64];
    const char *p = start;
    if (snprintf(pat, sizeof pat, "\"%s\"", key) >= (int)sizeof pat) return NULL;
    while (p < end) {
        const char *f = strstr(p, pat);
        const char *q;
        if (!f || f >= end) return NULL;
        q = f + strlen(pat);
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')) q++;
            if (q < end) return q;
        }
        p = f + strlen(pat);
    }
    return NULL;
}

/* End of the JSON object opening at '{', bounded by end. */
static const char *object_end(const char *open, const char *end) {
    int depth = 0, in_str = 0, esc = 0;
    for (const char *p = open; p < end; p++) {
        char c = *p;
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
            continue;
        }
        if (c == '"') in_str = 1;
        else if (c == '{') depth++;
        else if (c == '}') {
            depth--;
            if (depth == 0) return p + 1;
        }
    }
    return end;
}

static int parse_hash(const char *start, const char *end, const char *alg,
                      char *out, size_t out_sz) {
    char pat[32];
    const char *h = start;
    if (snprintf(pat, sizeof pat, "\"%s\"", alg) >= (int)sizeof pat) return 0;
    while (h < end && (h = strstr(h, pat)) != NULL && h < end) {
        const char *content = strstr(h, "\"content\"");
        if (content && content < end)
            return field_between(content, end, "content", out, out_sz);
        h += strlen(pat);
    }
    return 0;
}

/* First licenses[] entry: expression, else license.id, else
 * license.name. Returns 0 when absent (caller keeps NOASSERTION). */
static int parse_license(const char *start, const char *end,
                         char *out, size_t out_sz) {
    const char *licenses = find_value(start, end, "licenses");
    const char *entry, *entry_end, *lic, *lic_end;
    if (!licenses || *licenses != '[') return 0;
    entry = licenses + 1;
    while (entry < end && (*entry == ' ' || *entry == '\t' ||
                           *entry == '\n' || *entry == '\r')) entry++;
    if (entry >= end || *entry != '{') return 0;
    entry_end = object_end(entry, end);
    if (entry_end <= entry) return 0;
    if (field_between(entry, entry_end, "expression", out, out_sz)) return 1;
    lic = find_value(entry, entry_end, "license");
    if (lic && *lic == '{') {
        lic_end = object_end(lic, entry_end);
        if (field_between(lic, lic_end, "id", out, out_sz)) return 1;
        if (field_between(lic, lic_end, "name", out, out_sz)) return 1;
    }
    return 0;
}

static int parse_components(const char *path, dcomp_t *out) {
    size_t len = 0;
    char *json = cra_read_file(path, DIFF_CAP, &len);
    const char *sec, *p;
    int n = 0;
    if (!json) return -1;
    sec = strstr(json, "\"components\"");
    if (!sec) { free(json); return -1; }
    p = sec;
    while (n < DIFF_MAX) {
        const char *ref = strstr(p, "\"bom-ref\"");
        const char *nextref, *end;
        dcomp_t *c;
        if (!ref) break;
        nextref = strstr(ref + 9, "\"bom-ref\"");
        end = nextref ? nextref : json + len;
        c = &out[n];
        memset(c, 0, sizeof *c);
        snprintf(c->license, sizeof c->license, "NOASSERTION");
        if (field_between(ref, end, "name", c->name, sizeof c->name)) {
            field_between(ref, end, "version", c->version, sizeof c->version);
            field_between(ref, end, "purl", c->purl, sizeof c->purl);
            parse_hash(ref, end, "SHA-256", c->sha256, sizeof c->sha256);
            parse_hash(ref, end, "SHA-512", c->sha512, sizeof c->sha512);
            parse_license(ref, end, c->license, sizeof c->license);
            n++;
        }
        p = ref + 9;
    }
    free(json);
    return n;
}

static int cmp_key(const void *a, const void *b) {
    const dcomp_t *x = a, *y = b;
    int c = strcmp(x->name, y->name);
    if (c) return c;
    return strcmp(x->version, y->version);
}

static int find_comp(const dcomp_t *arr, int n, const dcomp_t *key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        int c = cmp_key(&arr[mid], key);
        if (c == 0) return mid;
        if (c < 0) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

static void print_comp(const char *what, const dcomp_t *c) {
    printf("diff: %s %s", what, c->name);
    if (c->version[0]) printf(" %s", c->version);
    printf("\n");
}

static void print_field_change(const dcomp_t *c, const char *field,
                               const char *oldv, const char *newv) {
    printf("diff: changed %s", c->name);
    if (c->version[0]) printf(" %s", c->version);
    printf(" (%s %s -> %s)\n", field,
           oldv && *oldv ? oldv : "(none)",
           newv && *newv ? newv : "(none)");
}

int cmd_diff(int argc, char **argv) {
    const char *a = NULL, *b = NULL;
    int fail = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--fail-on-findings") == 0) { fail = 1; continue; }
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit diff A.cdx.json B.cdx.json [--fail-on-findings]\n"
                   "  compares components by name/version, sha256, sha512, purl and license\n");
            return 0;
        }
        if (argv[i][0] == '-') {
            fprintf(stderr, "diff: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        }
        if (!a) a = argv[i];
        else if (!b) b = argv[i];
        else { fprintf(stderr, "diff: too many arguments\n"); return CRA_EXIT_USAGE; }
    }
    if (!a || !b) {
        fprintf(stderr, "diff: need two SBOM files\n");
        return CRA_EXIT_USAGE;
    }
    int na = parse_components(a, comps_a);
    int nb = parse_components(b, comps_b);
    if (na < 0) { printf("diff: FAIL — cannot read CycloneDX SBOM %s\n", a); return CRA_EXIT_POLICY_FAIL; }
    if (nb < 0) { printf("diff: FAIL — cannot read CycloneDX SBOM %s\n", b); return CRA_EXIT_POLICY_FAIL; }
    qsort(comps_a, (size_t)na, sizeof(dcomp_t), cmp_key);
    qsort(comps_b, (size_t)nb, sizeof(dcomp_t), cmp_key);

    int added = 0, removed = 0, changed = 0, same = 0;
    for (int i = 0; i < na; i++) {
        int j = find_comp(comps_b, nb, &comps_a[i]);
        if (j < 0) {
            print_comp("removed", &comps_a[i]);
            removed++;
        } else {
            int fields = 0;
            if (strcmp(comps_a[i].sha256, comps_b[j].sha256) != 0) {
                print_field_change(&comps_a[i], "sha256",
                                   comps_a[i].sha256, comps_b[j].sha256);
                fields++;
            }
            if (strcmp(comps_a[i].sha512, comps_b[j].sha512) != 0) {
                print_field_change(&comps_a[i], "sha512",
                                   comps_a[i].sha512, comps_b[j].sha512);
                fields++;
            }
            if (strcmp(comps_a[i].purl, comps_b[j].purl) != 0) {
                print_field_change(&comps_a[i], "purl",
                                   comps_a[i].purl, comps_b[j].purl);
                fields++;
            }
            if (strcmp(comps_a[i].license, comps_b[j].license) != 0) {
                print_field_change(&comps_a[i], "license",
                                   comps_a[i].license, comps_b[j].license);
                fields++;
            }
            if (fields) changed++;
            else same++;
        }
    }
    for (int j = 0; j < nb; j++) {
        if (find_comp(comps_a, na, &comps_b[j]) < 0) {
            print_comp("added", &comps_b[j]);
            added++;
        }
    }
    printf("diff: %d added, %d removed, %d changed, %d unchanged\n",
           added, removed, changed, same);
    if (fail && (added + removed + changed) > 0) return CRA_EXIT_POLICY_FAIL;
    return CRA_EXIT_PASS;
}
