// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit vex — vulnerability triage store (M3, docs/03).
 *
 * Storage decision: append-only JSONL at .crakit/vex.jsonl instead of
 * the SQLite vex.db named in docs/03. Rationale: zero external deps /
 * single static binary is a hard project constraint; JSONL is
 * diff-able, append-only (audit-friendly, hash-chainable later), and
 * the store is small (one line per triage decision). Spec deviation
 * is deliberate and flagged in the PR.
 *
 * Fail-closed: a malformed store line aborts list/export/check with
 * an error naming the line — entries are never silently dropped.
 * not_affected requires --justification and --component (docs/03:
 * evidence for authority).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "cra.h"
#include "util.h"
#include "json.h"

#define VEX_CAP (16u * 1024u * 1024u)
#define VEX_MAX 8192

typedef struct {
    char cve[32], verdict[32], justification[512], product[256],
         component[256], date[16];
} vex_entry_t;

static const char *VERDICTS[] = {"affected", "not_affected", "fixed",
                                 "under_investigation", NULL};
static const char *cdx_state(const char *v) {
    if (!strcmp(v, "affected")) return "exploitable";
    if (!strcmp(v, "not_affected")) return "not_affected";
    if (!strcmp(v, "fixed")) return "resolved";
    return "in_triage"; /* under_investigation */
}
static int verdict_ok(const char *v) {
    for (int i = 0; VERDICTS[i]; i++) if (!strcmp(v, VERDICTS[i])) return 1;
    return 0;
}
static int cve_ok(const char *s) {
    if (strncmp(s, "CVE-", 4) != 0) return 0;
    const char *p = s + 4;
    int nd = 0;
    while (isdigit((unsigned char)*p)) { p++; nd++; }
    if (nd != 4 || *p != '-') return 0;
    p++; nd = 0;
    while (isdigit((unsigned char)*p)) { p++; nd++; }
    return nd >= 4 && *p == '\0';
}

/* Load store. Missing file = empty store (rc 0, n=0) only if allow_missing.
   Malformed line -> rc -1 with message. */
static int vex_load(const char *store, vex_entry_t *entries, int *out_n,
                    int allow_missing) {
    *out_n = 0;
    size_t len = 0;
    char *buf = cra_read_file(store, VEX_CAP, &len);
    if (!buf) {
        if (allow_missing) return 0;
        fprintf(stderr, "vex: store %s missing or unreadable\n", store);
        return -1;
    }
    int lineno = 0;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        lineno++;
        while (*line == ' ' || *line == '\t' || *line == '\r') line++;
        if (!*line) continue;
        if (*out_n >= VEX_MAX) {
            fprintf(stderr, "vex: store exceeds %d entries\n", VEX_MAX);
            free(buf); return -1;
        }
        vex_entry_t *e = &entries[*out_n];
        memset(e, 0, sizeof(*e));
        cra_json_t d;
        int bad = cra_json_parse(&d, line, strlen(line), 4096) != 0 ||
                  cra_json_type(&d, d.root) != CRA_JOBJ;
        if (!bad) {
            bad = cra_json_copy(&d, d.root, "cve", e->cve, sizeof(e->cve)) != 1 ||
                  cra_json_copy(&d, d.root, "verdict", e->verdict, sizeof(e->verdict)) != 1 ||
                  cra_json_copy(&d, d.root, "justification", e->justification,
                                sizeof(e->justification)) < 0 ||
                  cra_json_copy(&d, d.root, "product", e->product, sizeof(e->product)) < 0 ||
                  cra_json_copy(&d, d.root, "component", e->component,
                                sizeof(e->component)) < 0 ||
                  cra_json_copy(&d, d.root, "date", e->date, sizeof(e->date)) < 0;
            cra_json_free(&d);
        }
        if (bad || !cve_ok(e->cve) || !verdict_ok(e->verdict)) {
            fprintf(stderr, "vex: malformed store %s line %d — refusing to "
                            "drop entries silently\n", store, lineno);
            free(buf); return -1;
        }
        if (!strcmp(e->verdict, "not_affected") &&
            (!e->justification[0] || !e->component[0])) {
            fprintf(stderr, "vex: store %s line %d: not_affected without "
                            "justification/component evidence\n", store, lineno);
            free(buf); return -1;
        }
        (*out_n)++;
    }
    free(buf);
    return 0;
}
static int entry_cmp(const void *a, const void *b) {
    const vex_entry_t *x = a, *y = b;
    int c = strcmp(x->cve, y->cve);
    if (c) return c;
    c = strcmp(x->component, y->component);
    if (c) return c;
    c = strcmp(x->product, y->product);
    if (c) return c;
    return strcmp(x->verdict, y->verdict);
}

static int vex_add(const char *store, int argc, char **argv) {
    const char *cve = NULL, *verdict = NULL, *just = "", *product = "",
               *component = "";
    for (int i = 0; i < argc; i++) {
        const char **dst = NULL;
        if (!strcmp(argv[i], "--cve")) dst = &cve;
        else if (!strcmp(argv[i], "--verdict")) dst = &verdict;
        else if (!strcmp(argv[i], "--justification")) dst = &just;
        else if (!strcmp(argv[i], "--product")) dst = &product;
        else if (!strcmp(argv[i], "--component")) dst = &component;
        else { fprintf(stderr, "vex add: unknown option %s\n", argv[i]); return CRA_EXIT_USAGE; }
        if (i + 1 >= argc) { fprintf(stderr, "vex add: %s requires a value\n", argv[i]); return CRA_EXIT_USAGE; }
        *dst = argv[++i];
    }
    if (!cve || !cve_ok(cve)) {
        fprintf(stderr, "vex add: --cve must look like CVE-YYYY-NNNN+\n");
        return CRA_EXIT_USAGE;
    }
    if (!verdict || !verdict_ok(verdict)) {
        fprintf(stderr, "vex add: --verdict must be affected|not_affected|fixed|under_investigation\n");
        return CRA_EXIT_USAGE;
    }
    if (!strcmp(verdict, "not_affected") && (!*just || !*component)) {
        fprintf(stderr, "vex add: not_affected requires --justification and "
                        "--component (evidence for authority, docs/03)\n");
        return CRA_EXIT_USAGE;
    }
    if (strlen(cve) >= sizeof(((vex_entry_t *)0)->cve) ||
        strlen(just) >= sizeof(((vex_entry_t *)0)->justification) ||
        strlen(product) >= sizeof(((vex_entry_t *)0)->product) ||
        strlen(component) >= sizeof(((vex_entry_t *)0)->component)) {
        fprintf(stderr, "vex add: value too long (cve < 32, justification "
                        "< 512, product and component < 256 bytes)\n");
        return CRA_EXIT_USAGE;
    }
    /* validate existing store before appending — never append to corruption */
    static vex_entry_t entries[VEX_MAX];
    int n = 0;
    if (vex_load(store, entries, &n, 1) != 0) return CRA_EXIT_POLICY_FAIL;
    if (cra_mkdir_parent(store) != 0) {
        fprintf(stderr, "vex: cannot create parent dir for %s\n", store);
        return CRA_EXIT_POLICY_FAIL;
    }
    FILE *f = fopen(store, "a");
    if (!f) { fprintf(stderr, "vex: cannot append to %s\n", store); return CRA_EXIT_POLICY_FAIL; }
    char today[11]; cra_today(today);
    fputs("{\"cve\":\"", f); cra_json_escape(f, cve);
    fputs("\",\"verdict\":\"", f); cra_json_escape(f, verdict);
    fputs("\",\"justification\":\"", f); cra_json_escape(f, just);
    fputs("\",\"product\":\"", f); cra_json_escape(f, product);
    fputs("\",\"component\":\"", f); cra_json_escape(f, component);
    fprintf(f, "\",\"date\":\"%s\"}\n", today);
    if (fclose(f) != 0) { fprintf(stderr, "vex: write failed\n"); return CRA_EXIT_POLICY_FAIL; }
    printf("vex: recorded %s %s (%d entries in %s)\n", cve, verdict, n + 1, store);
    return 0;
}

static int vex_list(const char *store) {
    static vex_entry_t entries[VEX_MAX];
    int n = 0;
    if (vex_load(store, entries, &n, 0) != 0) return CRA_EXIT_POLICY_FAIL;
    qsort(entries, (size_t)n, sizeof(vex_entry_t), entry_cmp);
    printf("%-18s %-20s %-24s %s\n", "CVE", "VERDICT", "COMPONENT", "DATE");
    for (int i = 0; i < n; i++)
        printf("%-18s %-20s %-24s %s\n", entries[i].cve, entries[i].verdict,
               entries[i].component[0] ? entries[i].component : "-",
               entries[i].date[0] ? entries[i].date : "-");
    printf("%d entr%s\n", n, n == 1 ? "y" : "ies");
    return 0;
}

static int vex_export(const char *store, const char *out_path) {
    static vex_entry_t entries[VEX_MAX];
    int n = 0;
    if (vex_load(store, entries, &n, 0) != 0) return CRA_EXIT_POLICY_FAIL;
    qsort(entries, (size_t)n, sizeof(vex_entry_t), entry_cmp);
    FILE *f = out_path ? fopen(out_path, "w") : stdout;
    if (!f) { fprintf(stderr, "vex export: cannot write %s\n", out_path); return CRA_EXIT_POLICY_FAIL; }
    fputs("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n"
          "  \"version\": 1,\n  \"vulnerabilities\": [", f);
    for (int i = 0; i < n; i++) {
        vex_entry_t *e = &entries[i];
        fprintf(f, "%s\n    {\n      \"id\": \"", i ? "," : "");
        cra_json_escape(f, e->cve);
        fputs("\",\n      \"analysis\": {\n        \"state\": \"", f);
        fputs(cdx_state(e->verdict), f);
        fputs("\"", f);
        if (e->justification[0]) {
            fputs(",\n        \"detail\": \"", f);
            cra_json_escape(f, e->justification);
            fputs("\"", f);
        }
        fputs("\n      }", f);
        if (e->component[0] || e->product[0]) {
            fputs(",\n      \"affects\": [{\"ref\": \"", f);
            cra_json_escape(f, e->component[0] ? e->component : e->product);
            fputs("\"}]", f);
        }
        fputs("\n    }", f);
    }
    fputs("\n  ]\n}\n", f);
    if (out_path && fclose(f) != 0) return CRA_EXIT_POLICY_FAIL;
    if (out_path) printf("vex: exported %d entries to %s (CycloneDX VEX)\n", n, out_path);
    return 0;
}

int cmd_vex(int argc, char **argv) {
    const char *store = ".crakit/vex.jsonl";
    /* pull --store out wherever it appears */
    char *args[64]; int na = 0;
    for (int i = 0; i < argc && na < 63; i++) {
        if (!strcmp(argv[i], "--store")) {
            if (i + 1 >= argc) { fprintf(stderr, "vex: --store requires a value\n"); return CRA_EXIT_USAGE; }
            store = argv[++i];
        } else args[na++] = argv[i];
    }
    if (na < 1) {
        printf("usage: cra-kit vex add --cve CVE-... --verdict V [--justification ...] "
               "[--component ...] [--product ...] [--store FILE]\n"
               "       cra-kit vex list [--store FILE]\n"
               "       cra-kit vex export [--out vex.json] [--store FILE]\n");
        return CRA_EXIT_USAGE;
    }
    if (!strcmp(args[0], "add")) return vex_add(store, na - 1, args + 1);
    if (!strcmp(args[0], "list")) return vex_list(store);
    if (!strcmp(args[0], "export")) {
        const char *out = NULL;
        for (int i = 1; i < na; i++) {
            if (!strcmp(args[i], "--out") && i + 1 < na) out = args[++i];
            else { fprintf(stderr, "vex export: unknown option %s\n", args[i]); return CRA_EXIT_USAGE; }
        }
        return vex_export(store, out);
    }
    fprintf(stderr, "vex: unknown subcommand %s\n", args[0]);
    return CRA_EXIT_USAGE;
}
