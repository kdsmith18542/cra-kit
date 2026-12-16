// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit diff — compare two CycloneDX SBOMs component-by-component.
 * Reports added / removed / changed (SHA-256) components, sorted and
 * deterministic. `--fail-on-findings` exits 2 when differences exist.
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
        if (field_between(ref, end, "name", c->name, sizeof c->name)) {
            field_between(ref, end, "version", c->version, sizeof c->version);
            const char *sha = strstr(ref, "\"SHA-256\"");
            if (sha && sha < end) {
                const char *content = strstr(sha, "\"content\"");
                if (content && content < end)
                    field_between(content, end, "content", c->sha256, sizeof c->sha256);
            }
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

int cmd_diff(int argc, char **argv) {
    const char *a = NULL, *b = NULL;
    int fail = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--fail-on-findings") == 0) { fail = 1; continue; }
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit diff A.cdx.json B.cdx.json [--fail-on-findings]\n");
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
        } else if (comps_a[i].sha256[0] && comps_b[j].sha256[0] &&
                   strcmp(comps_a[i].sha256, comps_b[j].sha256) != 0) {
            printf("diff: changed %s%s%s (sha256 %s -> %s)\n",
                   comps_a[i].name, comps_a[i].version[0] ? " " : "",
                   comps_a[i].version, comps_a[i].sha256, comps_b[j].sha256);
            changed++;
        } else {
            same++;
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
