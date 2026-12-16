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


/* ---- purl + ecosystem helpers ---- */

static int hex_digit(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decode src[0..len) into out. '+' is a literal character, never
 * a space. Malformed %XX escapes (or an encoded NUL) fail open by
 * copying the raw segment instead of crashing. out is always
 * NUL-terminated when out_sz > 0. */
static void purl_decode(const char *src, size_t len, char *out, size_t out_sz) {
    size_t o = 0, i = 0;
    int bad = 0;
    if (!out_sz) return;
    while (i < len) {
        unsigned char c = (unsigned char)src[i];
        if (c == '%') {
            int hi, lo;
            unsigned char d;
            if (i + 2 >= len) { bad = 1; break; }
            hi = hex_digit((unsigned char)src[i + 1]);
            lo = hex_digit((unsigned char)src[i + 2]);
            if (hi < 0 || lo < 0) { bad = 1; break; }
            d = (unsigned char)((hi << 4) | lo);
            if (d == 0) { bad = 1; break; }
            if (o + 1 < out_sz) out[o++] = (char)d;
            i += 3;
        } else {
            if (o + 1 < out_sz) out[o++] = (char)c;
            i++;
        }
    }
    if (bad) {
        size_t n = len;
        if (n >= out_sz) n = out_sz - 1;
        memcpy(out, src, n);
        out[n] = '\0';
        return;
    }
    out[o] = '\0';
}

static int purl_parse(const char *purl, char *type, size_t type_sz,
                      char *name, size_t name_sz, char *ver, size_t ver_sz) {
    const char *p, *slash, *end, *q, *at, *nend, *nstart, *seg;
    size_t tl, nl;
    if (!purl || strncmp(purl, "pkg:", 4) != 0) return 0;
    if (!type_sz || !name_sz) return 0;
    p = purl + 4;
    slash = strchr(p, '/');
    if (!slash) return 0;
    tl = (size_t)(slash - p);
    if (tl >= type_sz) tl = type_sz - 1;
    memcpy(type, p, tl);
    type[tl] = '\0';
    p = slash + 1;
    end = p + strlen(p);
    /* Strip qualifiers ('?') and subpath ('#') before extracting version. */
    q = p;
    while (q < end && *q != '?' && *q != '#') q++;
    /* The version separator is the last '@' in the final path segment;
     * a leading '@' with no later separator is a literal scope marker. */
    seg = p;
    for (const char *t = p; t < q; t++)
        if (*t == '/') seg = t + 1;
    at = NULL;
    for (const char *t = seg; t < q; t++)
        if (*t == '@') at = t;
    if (at == seg) at = NULL;
    nend = at ? at : q;
    nstart = p;
    for (const char *t = p; t < nend; t++)
        if (*t == '/') nstart = t + 1;
    nl = (size_t)(nend - nstart);
    purl_decode(nstart, nl, name, name_sz);
    if (ver && ver_sz) {
        purl_decode(at ? at + 1 : q,
                    at ? (size_t)(q - (at + 1)) : 0,
                    ver, ver_sz);
    }
    return 1;
}

/* OSV ecosystem name -> purl type (prefix match; ecosystems may carry
 * version suffixes such as "Debian:12"). Returns NULL when unmapped. */
static const char *ecosystem_purl_type(const char *eco) {
    static const char *const deb[] = {"Debian", "Ubuntu", NULL};
    static const char *const rpm[] = {"Red Hat", "Rocky Linux", "Fedora",
                                      "CentOS", "openSUSE", "SUSE", NULL};
    static const char *const pypi[] = {"PyPI", NULL};
    static const char *const npm_e[] = {"npm", NULL};
    static const char *const cargo[] = {"crates.io", NULL};
    static const char *const golang[] = {"Go", NULL};
    static const char *const maven[] = {"Maven", NULL};
    static const char *const nuget[] = {"NuGet", NULL};
    static const char *const gem[] = {"RubyGems", NULL};
    static const char *const composer[] = {"Packagist", NULL};
    static const char *const github[] = {"GitHub Actions", NULL};
    static const char *const generic[] = {"generic", "GENERIC", NULL};
    static const char *const apk[] = {"Alpine", NULL};
    struct { const char *const *names; const char *type; } map[] = {
        {deb, "deb"}, {apk, "apk"}, {rpm, "rpm"}, {pypi, "pypi"},
        {npm_e, "npm"}, {cargo, "cargo"}, {golang, "golang"}, {maven, "maven"},
        {nuget, "nuget"}, {gem, "gem"}, {composer, "composer"},
        {github, "github"}, {generic, "generic"}, {NULL, NULL}};
    if (!eco || !*eco) return NULL;
    for (int i = 0; map[i].names; i++) {
        for (int k = 0; map[i].names[k]; k++) {
            size_t n = strlen(map[i].names[k]);
            if (strncmp(eco, map[i].names[k], n) == 0 &&
                (eco[n] == '\0' || eco[n] == ':'))
                return map[i].type;
        }
    }
    return NULL;
}

static int comp_matches_package(const char *comp_name, const char *purl,
                                const char *pkg_name, const char *ecosystem) {
    char ptype[32] = "", pname[200] = "", pver[128] = "";
    int have_purl = purl_parse(purl, ptype, sizeof ptype, pname, sizeof pname,
                               pver, sizeof pver);
    const char *want_type = ecosystem_purl_type(ecosystem);
    if (ecosystem && *ecosystem && want_type) {
        /* Ecosystem-specific advisory: require a purl of that ecosystem. */
        if (!have_purl || strcmp(ptype, want_type) != 0) return 0;
        return pname[0] ? pkg_matches(pname, pkg_name) : pkg_matches(comp_name, pkg_name);
    }
    if (have_purl && pname[0] && pkg_matches(pname, pkg_name)) return 1;
    return pkg_matches(comp_name, pkg_name);
}

/* Component version: explicit SBOM version, else version from purl. */
static const char *comp_version(const int *has_version, char versions[][128],
                                char purls[][512], int i, char *buf, size_t buf_sz) {
    char ptype[32], pname[200], pver[128];
    if (has_version[i]) return versions[i];
    if (purl_parse(purls[i], ptype, sizeof ptype, pname, sizeof pname, pver, sizeof pver) &&
        pver[0]) {
        snprintf(buf, buf_sz, "%s", pver);
        return buf;
    }
    return NULL;
}

static int record_ids(const jp_t *j, int rec, const char **ids, int max_ids) {
    int nids = 0;
    const char *id = jstr(j, jfind(j, rec, "id"));
    if (id && nids < max_ids) ids[nids++] = id;
    int al = jfind(j, rec, "aliases");
    if (al >= 0 && j->pool[al].type == J_ARR) {
        for (int c = j->pool[al].first; c >= 0 && nids < max_ids; c = j->pool[c].next) {
            const char *s = jstr(j, c);
            if (s) ids[nids++] = s;
        }
    }
    return nids;
}

static int record_in_filter(const char *const *ids, int nids,
                            char filter[][64], int nfilter) {
    for (int f = 0; f < nfilter; f++)
        for (int i = 0; i < nids; i++)
            if (ids[i] && strcmp(ids[i], filter[f]) == 0) return 1;
    return 0;
}

/* ---- OSV database handling + evaluation ---- */

typedef struct {
    jp_t j;
    int records[VULN_MAX_RECORDS];
    int nrec;
} vuln_db_t;

static void db_free(vuln_db_t *db, char *text) {
    jfree(&db->j);
    free(text);
}

static int db_load(const char *path, char **text_out, vuln_db_t *db) {
    size_t len = 0;
    char *text = cra_read_file(path, VULN_FILE_CAP, &len);
    int root = -1;
    memset(db, 0, sizeof *db);
    if (!text) return -1;
    db->j.p = text;
    db->j.cap = 65536;
    db->j.pool = malloc(sizeof(jv_t) * (size_t)db->j.cap);
    if (!db->j.pool) { free(text); return -1; }
    if (jparse_value(&db->j, &root) != 0) { db_free(db, text); return -1; }
    jskip(&db->j);
    if (*db->j.p != '\0') { db_free(db, text); return -1; }
    if (db->j.pool[root].type == J_ARR) {
        for (int c = db->j.pool[root].first; c >= 0; c = db->j.pool[c].next) {
            if (db->nrec >= VULN_MAX_RECORDS) { db_free(db, text); return -1; }
            db->records[db->nrec++] = c;
        }
    } else if (db->j.pool[root].type == J_OBJ) {
        int va = jfind(&db->j, root, "vulns");
        if (va < 0) va = jfind(&db->j, root, "vulnerabilities");
        if (va >= 0 && db->j.pool[va].type == J_ARR) {
            for (int c = db->j.pool[va].first; c >= 0; c = db->j.pool[c].next) {
                if (db->nrec >= VULN_MAX_RECORDS) { db_free(db, text); return -1; }
                db->records[db->nrec++] = c;
            }
        } else {
            db->records[db->nrec++] = root;
        }
    } else {
        db_free(db, text);
        return -1;
    }
    *text_out = text;
    return 0;
}

static void emit_line(vuln_report_fn report, void *ud, int failed, const char *msg) {
    if (report) report(ud, failed, msg);
    else fputs(msg, stdout);
}

/* Deterministic severity text for a record: first OSV severity[] entry
 * with a type/score (formatted TYPE:SCORE, SCORE, or TYPE), else the
 * database_specific.severity string (e.g. "HIGH"). Returns 1 when text
 * was produced. */
static int record_severity(const jp_t *j, int rec, char *out, size_t out_sz) {
    int sev_arr, ds;
    if (!out_sz) return 0;
    out[0] = '\0';
    sev_arr = jfind(j, rec, "severity");
    if (sev_arr >= 0 && j->pool[sev_arr].type == J_ARR) {
        for (int c = j->pool[sev_arr].first; c >= 0; c = j->pool[c].next) {
            const char *type, *score;
            if (j->pool[c].type != J_OBJ) continue;
            type = jstr(j, jfind(j, c, "type"));
            score = jstr(j, jfind(j, c, "score"));
            if (!type && !score) continue;
            if (type && score && *type && *score)
                snprintf(out, out_sz, "%s:%s", type, score);
            else if (score && *score)
                snprintf(out, out_sz, "%s", score);
            else if (type && *type)
                snprintf(out, out_sz, "%s", type);
            else
                continue;
            return 1;
        }
    }
    ds = jfind(j, rec, "database_specific");
    if (ds >= 0 && j->pool[ds].type == J_OBJ) {
        const char *s = jstr(j, jfind(j, ds, "severity"));
        if (s && *s) {
            snprintf(out, out_sz, "%s", s);
            return 1;
        }
    }
    return 0;
}

static void eval_db(const vuln_db_t *db,
                    char names[][200], char versions[][128], char purls[][512],
                    const int *has_version, int ncomp,
                    const vex_pair_t *vex, int nvex,
                    char filter[][64], int nfilter, int kev_mode,
                    int *entries, int *matched, int *failed,
                    vuln_report_fn report, void *ud) {
    const jp_t *j = &db->j;
    for (int r = 0; r < db->nrec; r++) {
        int rec = db->records[r];
        const char *ids[32];
        int nids = record_ids(j, rec, ids, 32);
        int affected;
        const char *withdrawn;
        char sev[160], sev_suffix[192];
        if (kev_mode && !record_in_filter(ids, nids, filter, nfilter)) continue;
        /* Withdrawn OSV records are counted in entries but never matched. */
        withdrawn = jstr(j, jfind(j, rec, "withdrawn"));
        if (withdrawn && *withdrawn) { (*entries)++; continue; }
        affected = jfind(j, rec, "affected");
        if (affected < 0 || j->pool[affected].type != J_ARR) continue;
        (*entries)++;
        if (record_severity(j, rec, sev, sizeof sev))
            snprintf(sev_suffix, sizeof sev_suffix, " [severity: %s]", sev);
        else
            sev_suffix[0] = '\0';
        for (int a = j->pool[affected].first; a >= 0; a = j->pool[a].next) {
            int pkg = jfind(j, a, "package");
            const char *pname, *eco;
            if (pkg < 0) continue;
            pname = jstr(j, jfind(j, pkg, "name"));
            eco = jstr(j, jfind(j, pkg, "ecosystem"));
            if (!pname) continue;
            for (int i = 0; i < ncomp; i++) {
                char msg[1536], vbuf[128], label[192];
                const char *ver;
                int hit;
                if (!comp_matches_package(names[i], purls[i], pname, eco)) continue;
                ver = comp_version(has_version, versions, purls, i, vbuf, sizeof vbuf);
                hit = ver ? vuln_affects_version(j, a, ver) : 1;
                if (!hit) continue;
                (*matched)++;
                if (kev_mode) {
                    const char *cve = prefer_cve(ids, nids);
                    const char *oid = jstr(j, jfind(j, rec, "id"));
                    if (oid && strcmp(oid, cve) != 0)
                        snprintf(label, sizeof label, "KEV %s (OSV %s)", cve, oid);
                    else
                        snprintf(label, sizeof label, "KEV %s", cve);
                } else {
                    snprintf(label, sizeof label, "vuln %s", prefer_cve(ids, nids));
                }
                if (vex_clears(vex, nvex, ids, nids)) {
                    snprintf(msg, sizeof msg,
                             "check: %s matched component '%s' %s (package '%s') "
                             "— cleared by VEX%s\n",
                             label, names[i], ver ? ver : "(no version)", pname,
                             sev_suffix);
                    emit_line(report, ud, 0, msg);
                } else {
                    snprintf(msg, sizeof msg,
                             "check: FAIL — %s %s component '%s' %s (package '%s'): %s%s\n",
                             label,
                             kev_mode ? "affects" : "affects",
                             names[i], ver ? ver : "(no version)", pname,
                             ver ? "no clearing VEX triage entry"
                                 : "no version in SBOM; cannot rule out",
                             sev_suffix);
                    emit_line(report, ud, 1, msg);
                    (*failed)++;
                }
            }
        }
    }
}

int vuln_check_file(const char *vuln_path,
                    char names[][200], char versions[][128], char purls[][512],
                    const int *has_version, int ncomp,
                    const vex_pair_t *vex, int nvex,
                    int *out_entries, int *out_matched, int *out_failed,
                    vuln_report_fn report, void *report_ud) {
    char *text = NULL;
    vuln_db_t db;
    *out_entries = *out_matched = *out_failed = 0;
    if (db_load(vuln_path, &text, &db) != 0) return -1;
    eval_db(&db, names, versions, purls, has_version, ncomp, vex, nvex,
            NULL, 0, 0, out_entries, out_matched, out_failed, report, report_ud);
    db_free(&db, text);
    return 0;
}

int vuln_check_kev_osv(const char *vuln_path, const char *kev_json,
                       char names[][200], char versions[][128], char purls[][512],
                       const int *has_version, int ncomp,
                       const vex_pair_t *vex, int nvex,
                       int *out_entries, int *out_matched, int *out_failed,
                       vuln_report_fn report, void *report_ud) {
    char (*filter)[64];
    int nfilter = 0, rc;
    char *text = NULL;
    vuln_db_t db;
    jp_t kj;
    int root = -1, vulns;

    *out_entries = *out_matched = *out_failed = 0;
    filter = malloc(sizeof(char[64]) * 4096);
    if (!filter) return -1;
    memset(&kj, 0, sizeof kj);
    kj.p = kev_json;
    kj.cap = 65536;
    kj.pool = malloc(sizeof(jv_t) * (size_t)kj.cap);
    if (!kj.pool) { free(filter); return -1; }
    if (jparse_value(&kj, &root) != 0) { jfree(&kj); free(filter); return -1; }
    jskip(&kj);
    if (*kj.p != '\0') { jfree(&kj); free(filter); return -1; }
    vulns = jfind(&kj, root, "vulnerabilities");
    if (vulns >= 0 && kj.pool[vulns].type == J_ARR) {
        for (int c = kj.pool[vulns].first; c >= 0 && nfilter < 4096; c = kj.pool[c].next) {
            const char *id = jstr(&kj, jfind(&kj, c, "cveID"));
            if (id) snprintf(filter[nfilter++], 64, "%s", id);
        }
    }
    jfree(&kj);
    if (nfilter == 0) { free(filter); return 0; }
    if (db_load(vuln_path, &text, &db) != 0) { free(filter); return -1; }
    eval_db(&db, names, versions, purls, has_version, ncomp, vex, nvex,
            filter, nfilter, 1, out_entries, out_matched, out_failed, report, report_ud);
    db_free(&db, text);
    rc = 0;
    free(filter);
    return rc;
}
