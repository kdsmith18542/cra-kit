// SPDX-License-Identifier: Apache-2.0
/*
 * vuln.c — offline OSV-style vulnerability matching with version ranges.
 * Small self-contained JSON parser (bounded node pool + depth cap),
 * no external dependencies.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "vuln.h"
#include "util.h"

#define VULN_MAX_RECORDS 4096
#define VULN_FILE_CAP (64u * 1024u * 1024u)

/* ---- minimal JSON DOM ---- */
enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };
typedef struct {
    int type;
    char *s;     /* string/number value (owned) */
    char *key;   /* object member key (owned) */
    int first;   /* first child / -1 */
    int next;    /* next sibling / -1 */
} jv_t;

typedef struct {
    const char *p;
    jv_t *pool;
    int n, cap;
    int err;
    int depth;
} jp_t;

static void jskip(jp_t *j) {
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r') j->p++;
}

static int jnew(jp_t *j, int type, char *s, char *key) {
    if (j->err || j->n >= j->cap) {
        free(s); free(key);
        j->err = 1;
        return -1;
    }
    int i = j->n++;
    j->pool[i].type = type;
    j->pool[i].s = s;
    j->pool[i].key = key;
    j->pool[i].first = -1;
    j->pool[i].next = -1;
    return i;
}

static char *jstring_raw(jp_t *j) {
    if (*j->p != '"') { j->err = 1; return NULL; }
    j->p++;
    size_t cap = 64, len = 0;
    char *out = malloc(cap);
    if (!out) { j->err = 1; return NULL; }
    while (*j->p && *j->p != '"') {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '\\') {
            char e = *j->p;
            if (!e) break;
            j->p++;
            switch (e) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u': {
                unsigned int v = 0;
                for (int k = 0; k < 4; k++) {
                    unsigned char h = (unsigned char)*j->p;
                    if (!isxdigit(h)) { j->err = 1; free(out); return NULL; }
                    v = (v << 4) | (unsigned int)(h <= '9' ? h - '0' : ((h | 32) - 'a' + 10));
                    j->p++;
                }
                c = v < 0x80 ? (unsigned char)v : '?';
                break;
            }
            default: c = (unsigned char)e; break;
            }
        }
        if (len + 2 > cap) {
            if (cap > (1u << 20)) { j->err = 1; free(out); return NULL; }
            cap *= 2;
            char *nb = realloc(out, cap);
            if (!nb) { j->err = 1; free(out); return NULL; }
            out = nb;
        }
        out[len++] = (char)c;
    }
    if (*j->p != '"') { j->err = 1; free(out); return NULL; }
    j->p++;
    out[len] = '\0';
    return out;
}

static int jparse_value(jp_t *j, int *out);

static int jparse_obj(jp_t *j, int *out) {
    j->p++; /* '{' */
    int obj = jnew(j, J_OBJ, NULL, NULL);
    if (obj < 0) return -1;
    int last = -1;
    jskip(j);
    if (*j->p == '}') { j->p++; *out = obj; return 0; }
    for (;;) {
        jskip(j);
        if (*j->p != '"') { j->err = 1; return -1; }
        char *key = jstring_raw(j);
        if (!key) return -1;
        jskip(j);
        if (*j->p != ':') { free(key); j->err = 1; return -1; }
        j->p++;
        int val = -1;
        if (jparse_value(j, &val) != 0) { free(key); return -1; }
        j->pool[val].key = key;
        if (last < 0) j->pool[obj].first = val; else j->pool[last].next = val;
        last = val;
        jskip(j);
        if (*j->p == ',') { j->p++; continue; }
        if (*j->p == '}') { j->p++; *out = obj; return 0; }
        j->err = 1;
        return -1;
    }
}

static int jparse_arr(jp_t *j, int *out) {
    j->p++; /* '[' */
    int arr = jnew(j, J_ARR, NULL, NULL);
    if (arr < 0) return -1;
    int last = -1;
    jskip(j);
    if (*j->p == ']') { j->p++; *out = arr; return 0; }
    for (;;) {
        int val = -1;
        if (jparse_value(j, &val) != 0) return -1;
        if (last < 0) j->pool[arr].first = val; else j->pool[last].next = val;
        last = val;
        jskip(j);
        if (*j->p == ',') { j->p++; continue; }
        if (*j->p == ']') { j->p++; *out = arr; return 0; }
        j->err = 1;
        return -1;
    }
}

static int jparse_value(jp_t *j, int *out) {
    jskip(j);
    if (j->err) return -1;
    if (++j->depth > 100) { j->err = 1; return -1; }
    int rc = -1;
    char c = *j->p;
    if (c == '{') {
        rc = jparse_obj(j, out);
    } else if (c == '[') {
        rc = jparse_arr(j, out);
    } else if (c == '"') {
        char *s = jstring_raw(j);
        if (s) {
            int i = jnew(j, J_STR, s, NULL);
            if (i >= 0) { *out = i; rc = 0; }
        }
    } else if (c == '-' || isdigit((unsigned char)c)) {
        const char *st = j->p;
        if (*j->p == '-') j->p++;
        while (isdigit((unsigned char)*j->p)) j->p++;
        if (*j->p == '.') { j->p++; while (isdigit((unsigned char)*j->p)) j->p++; }
        if (*j->p == 'e' || *j->p == 'E') {
            j->p++;
            if (*j->p == '+' || *j->p == '-') j->p++;
            while (isdigit((unsigned char)*j->p)) j->p++;
        }
        size_t n = (size_t)(j->p - st);
        char *s = malloc(n + 1);
        if (!s) { j->err = 1; }
        else {
            memcpy(s, st, n); s[n] = '\0';
            int i = jnew(j, J_NUM, s, NULL);
            if (i >= 0) { *out = i; rc = 0; }
        }
    } else if (!strncmp(j->p, "true", 4)) {
        j->p += 4;
        int i = jnew(j, J_BOOL, NULL, NULL);
        if (i >= 0) { *out = i; rc = 0; }
    } else if (!strncmp(j->p, "false", 5)) {
        j->p += 5;
        int i = jnew(j, J_BOOL, NULL, NULL);
        if (i >= 0) { *out = i; rc = 0; }
    } else if (!strncmp(j->p, "null", 4)) {
        j->p += 4;
        int i = jnew(j, J_NULL, NULL, NULL);
        if (i >= 0) { *out = i; rc = 0; }
    }
    j->depth--;
    return rc;
}

static void jfree(jp_t *j) {
    for (int i = 0; i < j->n; i++) { free(j->pool[i].s); free(j->pool[i].key); }
    free(j->pool);
}

static int jfind(const jp_t *j, int obj, const char *key) {
    if (obj < 0 || j->pool[obj].type != J_OBJ) return -1;
    for (int c = j->pool[obj].first; c >= 0; c = j->pool[c].next)
        if (j->pool[c].key && strcmp(j->pool[c].key, key) == 0) return c;
    return -1;
}

static const char *jstr(const jp_t *j, int node) {
    if (node < 0 || j->pool[node].type != J_STR) return NULL;
    return j->pool[node].s;
}

/* ---- version comparison ---- */
static int lower_ch(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A' + 'a';
    return c;
}

int cra_vercmp(const char *a, const char *b) {
    for (;;) {
        while (*a && !isalnum((unsigned char)*a)) a++;
        while (*b && !isalnum((unsigned char)*b)) b++;
        if (!*a && !*b) return 0;
        if (!*a) return -1;
        if (!*b) return 1;
        int da = isdigit((unsigned char)*a), db = isdigit((unsigned char)*b);
        if (da && db) {
            while (*a == '0' && isdigit((unsigned char)a[1])) a++;
            while (*b == '0' && isdigit((unsigned char)b[1])) b++;
            const char *sa = a, *sb = b;
            while (isdigit((unsigned char)*a)) a++;
            while (isdigit((unsigned char)*b)) b++;
            size_t la = (size_t)(a - sa), lb = (size_t)(b - sb);
            if (la != lb) return la < lb ? -1 : 1;
            int c = memcmp(sa, sb, la);
            if (c) return c < 0 ? -1 : 1;
        } else {
            const char *sa = a, *sb = b;
            while (*a && isalpha((unsigned char)*a)) a++;
            while (*b && isalpha((unsigned char)*b)) b++;
            size_t la = (size_t)(a - sa), lb = (size_t)(b - sb);
            size_t m = la < lb ? la : lb;
            for (size_t i = 0; i < m; i++) {
                int ca = lower_ch((unsigned char)sa[i]);
                int cb = lower_ch((unsigned char)sb[i]);
                if (ca != cb) return ca < cb ? -1 : 1;
            }
            if (la != lb) return la < lb ? -1 : 1;
        }
    }
}

/* ---- matching helpers ---- */
static void vnorm(const char *in, char *out, size_t out_sz, int cut_punct) {
    size_t o = 0;
    for (const char *p = in; *p && o + 1 < out_sz; p++) {
        unsigned char c = (unsigned char)*p;
        if (cut_punct && (c == '.' || c == '(')) break;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out[o++] = (char)c;
    }
    out[o] = '\0';
}

static int pkg_matches(const char *comp, const char *pkg) {
    char c[200], p[200];
    vnorm(comp, c, sizeof c, 1);
    vnorm(pkg, p, sizeof p, 0);
    size_t lc = strlen(c), lp = strlen(p);
    if (lp < 2 || lc < 2) return 0;
    if (strcmp(c, p) == 0) return 1;
    if (strncmp(c, "lib", 3) == 0 && strcmp(c + 3, p) == 0) return 1;
    if (lp >= 4 && strstr(c, p)) return 1;
    return 0;
}

static int ver_in_list(const jp_t *j, int arr, const char *ver) {
    if (arr < 0 || j->pool[arr].type != J_ARR) return 0;
    for (int c = j->pool[arr].first; c >= 0; c = j->pool[c].next) {
        const char *s = jstr(j, c);
        if (s && strcmp(s, ver) == 0) return 1;
    }
    return 0;
}

static int range_affects(const jp_t *j, int range, const char *ver) {
    int events = jfind(j, range, "events");
    if (events < 0) return 0;
    int affected = 0;
    for (int e = j->pool[events].first; e >= 0; e = j->pool[e].next) {
        int intro = jfind(j, e, "introduced");
        int fixed = jfind(j, e, "fixed");
        int last = jfind(j, e, "last_affected");
        if (intro >= 0) {
            const char *s = jstr(j, intro);
            if (s && (strcmp(s, "0") == 0 || cra_vercmp(ver, s) >= 0)) affected = 1;
        } else if (fixed >= 0) {
            const char *s = jstr(j, fixed);
            if (s && cra_vercmp(ver, s) >= 0) affected = 0;
        } else if (last >= 0) {
            const char *s = jstr(j, last);
            if (s && cra_vercmp(ver, s) > 0) affected = 0;
        }
    }
    return affected;
}

static int vuln_affects_version(const jp_t *j, int aff, const char *ver) {
    int versions = jfind(j, aff, "versions");
    int ranges = jfind(j, aff, "ranges");
    int has_v = versions >= 0 && j->pool[versions].type == J_ARR && j->pool[versions].first >= 0;
    int has_r = ranges >= 0 && j->pool[ranges].type == J_ARR && j->pool[ranges].first >= 0;
    if (has_v && ver_in_list(j, versions, ver)) return 1;
    if (has_r) {
        for (int r = j->pool[ranges].first; r >= 0; r = j->pool[r].next)
            if (range_affects(j, r, ver)) return 1;
    }
    if (!has_v && !has_r) return 1; /* no version constraints: affects all */
    return 0;
}

static int vex_clears(const vex_pair_t *vex, int nvex, const char *const *ids, int nids) {
    for (int k = 0; k < nvex; k++) {
        if (!vex[k].clears) continue;
        for (int z = 0; z < nids; z++)
            if (ids[z] && strcmp(vex[k].cve, ids[z]) == 0) return 1;
    }
    return 0;
}

static const char *prefer_cve(const char *const *ids, int nids) {
    for (int i = 0; i < nids; i++)
        if (ids[i] && strncmp(ids[i], "CVE-", 4) == 0) return ids[i];
    return nids && ids[0] ? ids[0] : "?";
}

static void process_record(const jp_t *j, int rec,
                           char names[][200], char versions[][128],
                           const int *has_version, int ncomp,
                           const vex_pair_t *vex, int nvex,
                           int *entries, int *matched, int *failed,
                           vuln_report_fn report, void *report_ud) {
    const char *ids[32];
    int nids = 0;
    const char *id = jstr(j, jfind(j, rec, "id"));
    if (id) ids[nids++] = id;
    int al = jfind(j, rec, "aliases");
    if (al >= 0 && j->pool[al].type == J_ARR) {
        for (int c = j->pool[al].first; c >= 0 && nids < 32; c = j->pool[c].next) {
            const char *s = jstr(j, c);
            if (s) ids[nids++] = s;
        }
    }
    int affected = jfind(j, rec, "affected");
    if (affected < 0 || j->pool[affected].type != J_ARR) return;
    (*entries)++;
    for (int a = j->pool[affected].first; a >= 0; a = j->pool[a].next) {
        int pkg = jfind(j, a, "package");
        if (pkg < 0) continue;
        const char *pname = jstr(j, jfind(j, pkg, "name"));
        if (!pname) continue;
        for (int i = 0; i < ncomp; i++) {
            char msg[640];
            if (!pkg_matches(names[i], pname)) continue;
            int hit = !has_version[i] || vuln_affects_version(j, a, versions[i]);
            if (!hit) continue;
            (*matched)++;
            if (vex_clears(vex, nvex, ids, nids)) {
                snprintf(msg, sizeof msg,
                         "check: vuln %s matched component '%s' %s (package '%s') "
                         "— cleared by VEX\n",
                         prefer_cve(ids, nids), names[i],
                         has_version[i] ? versions[i] : "(no version)", pname);
                if (report) report(report_ud, 0, msg);
                else fputs(msg, stdout);
            } else {
                snprintf(msg, sizeof msg,
                         "check: FAIL — vuln %s affects component '%s' %s (package '%s'): %s\n",
                         prefer_cve(ids, nids), names[i],
                         has_version[i] ? versions[i] : "(no version)", pname,
                         has_version[i] ? "no clearing VEX triage entry"
                                        : "no version in SBOM; cannot rule out");
                if (report) report(report_ud, 1, msg);
                else fputs(msg, stdout);
                (*failed)++;
            }
        }
    }
}

int vuln_check_file(const char *vuln_path,
                    char names[][200], char versions[][128],
                    const int *has_version, int ncomp,
                    const vex_pair_t *vex, int nvex,
                    int *out_entries, int *out_matched, int *out_failed,
                    vuln_report_fn report, void *report_ud) {
    *out_entries = *out_matched = *out_failed = 0;
    size_t len = 0;
    char *text = cra_read_file(vuln_path, VULN_FILE_CAP, &len);
    if (!text) return -1;

    jp_t j;
    memset(&j, 0, sizeof j);
    j.p = text;
    j.cap = 65536;
    j.pool = malloc(sizeof(jv_t) * (size_t)j.cap);
    if (!j.pool) { free(text); return -1; }
    int root = -1;
    if (jparse_value(&j, &root) != 0) { jfree(&j); free(text); return -1; }
    jskip(&j);
    if (*j.p != '\0') { jfree(&j); free(text); return -1; }

    int records[VULN_MAX_RECORDS];
    int nrec = 0;
    if (j.pool[root].type == J_ARR) {
        for (int c = j.pool[root].first; c >= 0; c = j.pool[c].next) {
            if (nrec >= VULN_MAX_RECORDS) { jfree(&j); free(text); return -1; }
            records[nrec++] = c;
        }
    } else if (j.pool[root].type == J_OBJ) {
        int va = jfind(&j, root, "vulns");
        if (va < 0) va = jfind(&j, root, "vulnerabilities");
        if (va >= 0 && j.pool[va].type == J_ARR) {
            for (int c = j.pool[va].first; c >= 0; c = j.pool[c].next) {
                if (nrec >= VULN_MAX_RECORDS) { jfree(&j); free(text); return -1; }
                records[nrec++] = c;
            }
        } else {
            records[nrec++] = root;
        }
    } else {
        jfree(&j); free(text); return -1;
    }

    for (int r = 0; r < nrec; r++) {
        if (j.pool[records[r]].type != J_OBJ) { jfree(&j); free(text); return -1; }
        process_record(&j, records[r], names, versions, has_version, ncomp,
                       vex, nvex, out_entries, out_matched, out_failed,
                       report, report_ud);
    }
    jfree(&j);
    free(text);
    return 0;
}
