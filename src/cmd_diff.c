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
#include "json.h"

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

/* Hash content for alg from the component's "hashes" array (0 = none,
 * -1 = malformed). */
static int comp_hash(const cra_json_t *d, int comp, const char *alg,
                     char *out, size_t out_sz) {
    int hs = cra_json_get(d, comp, "hashes");
    for (int h = cra_json_first(d, hs); h >= 0; h = cra_json_next(d, h)) {
        const char *a = cra_json_str(d, cra_json_get(d, h, "alg"));
        if (a && strcmp(a, alg) == 0) return cra_json_copy(d, h, "content", out, out_sz);
    }
    return 0;
}

/* First licenses[] entry: expression, else license.id, else
 * license.name. Returns 0 when absent (caller keeps NOASSERTION), -1 when
 * present but too long. */
static int comp_license(const cra_json_t *d, int comp, char *out, size_t out_sz) {
    int entry = cra_json_first(d, cra_json_get(d, comp, "licenses"));
    int r, lic;
    char tmp[256];
    if (cra_json_type(d, entry) != CRA_JOBJ) return 0;
    if ((r = cra_json_copy(d, entry, "expression", tmp, sizeof tmp)) != 0) goto done;
    lic = cra_json_get(d, entry, "license");
    if ((r = cra_json_copy(d, lic, "id", tmp, sizeof tmp)) != 0) goto done;
    if ((r = cra_json_copy(d, lic, "name", tmp, sizeof tmp)) != 0) goto done;
    return 0;
done:
    if (r < 0 || strlen(tmp) >= out_sz) return -1;
    snprintf(out, out_sz, "%s", tmp);
    return 1;
}

static int walk_components(const cra_json_t *d, int arr, dcomp_t *out, int *n) {
    for (int c = cra_json_first(d, arr); c >= 0; c = cra_json_next(d, c)) {
        int sub;
        if (cra_json_type(d, c) != CRA_JOBJ) return -1;
        if (cra_json_get(d, c, "name") >= 0) {
            dcomp_t *x;
            if (*n >= DIFF_MAX) return -1;
            x = &out[*n];
            memset(x, 0, sizeof *x);
            snprintf(x->license, sizeof x->license, "NOASSERTION");
            if (cra_json_copy(d, c, "name", x->name, sizeof x->name) != 1 ||
                cra_json_copy(d, c, "version", x->version, sizeof x->version) < 0 ||
                cra_json_copy(d, c, "purl", x->purl, sizeof x->purl) < 0 ||
                comp_hash(d, c, "SHA-256", x->sha256, sizeof x->sha256) < 0 ||
                comp_hash(d, c, "SHA-512", x->sha512, sizeof x->sha512) < 0 ||
                comp_license(d, c, x->license, sizeof x->license) < 0)
                return -1;
            (*n)++;
        }
        sub = cra_json_get(d, c, "components");
        if (sub >= 0 && walk_components(d, sub, out, n) != 0) return -1;
    }
    return 0;
}

/* Components of a CycloneDX SBOM (top-level "components", nested
 * included). Returns the count, or -1 when the file is unreadable, not
 * strict JSON, has no components array, a malformed or oversized field,
 * or more than DIFF_MAX components. */
static int parse_components(const char *path, dcomp_t *out) {
    size_t len = 0;
    char *json = cra_read_file(path, DIFF_CAP, &len);
    cra_json_t d;
    int arr, n = 0, rc = -1;
    if (!json) return -1;
    if (cra_json_parse(&d, json, len, 0) == 0) {
        arr = cra_json_get(&d, d.root, "components");
        if (cra_json_type(&d, arr) == CRA_JARR &&
            walk_components(&d, arr, out, &n) == 0)
            rc = n;
        cra_json_free(&d);
    }
    free(json);
    return rc;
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
    if (na < 0) { printf("diff: FAIL — cannot read CycloneDX SBOM %s (invalid JSON, malformed component or over %d components)\n", a, DIFF_MAX); return CRA_EXIT_POLICY_FAIL; }
    if (nb < 0) { printf("diff: FAIL — cannot read CycloneDX SBOM %s (invalid JSON, malformed component or over %d components)\n", b, DIFF_MAX); return CRA_EXIT_POLICY_FAIL; }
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
