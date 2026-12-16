// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * Build-input driven package ownership database for `cra-kit sbom`:
 * dpkg sysroot, apk sysroot, rpm query manifest, Yocto SPDX JSON.
 * See pkgown.h for the matching rules and Yocto heuristic.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>
#include "pkgown.h"

#define PKGOWN_SIZE_CAP (64u * 1024u * 1024u)
#define PKGOWN_LINE_MAX 8192
#define PKGOWN_JSON_DEPTH 64
#define PKGOWN_MAX_PACKAGES 4096
#define PKGOWN_MAX_FILES 32768
#define PKGOWN_MAX_RELS 65536
#define YP_ID_MAX 256
#define NOASSERTION "NOASSERTION"

/* ---- common helpers ---- */

static int copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst || !dst_sz || !src) return -1;
    size_t n = strlen(src);
    if (n >= dst_sz) return -1;
    memcpy(dst, src, n + 1);
    return 0;
}

static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') b = p + 1;
    return b;
}

static void trim_inplace(char *s) {
    if (!s) return;
    char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

static int normalize_path(const char *in, char *out, size_t out_sz) {
    if (!in || !out || out_sz < 2) return -1;
    size_t w = 0;
    int prev_slash = 0;
    for (const char *p = in; *p; p++) {
        unsigned char uc = (unsigned char)*p;
        if (uc < 0x20 || uc == 0x7f) return -1;
        char c = (uc == '\\') ? '/' : (char)uc;
        if (c == '/') {
            if (prev_slash) continue;
            prev_slash = 1;
        } else {
            prev_slash = 0;
        }
        if (w + 1 >= out_sz) return -1;
        out[w++] = c;
    }
    while (w > 1 && out[w - 1] == '/') w--;
    out[w] = '\0';
    /* Drop "." segments (e.g. "./usr/bin" or "/usr/./bin"). */
    char *r = out, *d = out;
    int absolute = (*r == '/');
    if (absolute) {
        *d++ = '/';
        r++;
    }
    while (*r) {
        char *seg = r;
        while (*r && *r != '/') r++;
        size_t seg_len = (size_t)(r - seg);
        if (seg_len && !(seg_len == 1 && seg[0] == '.')) {
            if (d > out && d[-1] != '/') *d++ = '/';
            memmove(d, seg, seg_len);
            d += seg_len;
        }
        while (*r == '/') r++;
    }
    *d = '\0';
    return 0;
}

static int valid_purl_part(const char *s) {
    if (!s || !*s) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20 || *p == 0x7f) return 0;
        if (*p == '/' || *p == '?' || *p == '#') return 0;
    }
    return 1;
}

/* Path component used when constructing .list filenames: no separators,
 * no dot-only names, printable safe subset. */
static int safe_path_component(const char *s) {
    if (!s || !*s || s[0] == '.') return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!(isalnum(*p) || *p == '+' || *p == '-' || *p == '.' ||
              *p == '_' || *p == '~' || *p == ':'))
            return 0;
    }
    return 1;
}

static int make_pkg_purl(char *out, size_t out_sz, const char *type,
                         const char *name, const char *version,
                         const char *arch) {
    if (!type || !valid_purl_part(name) || !valid_purl_part(version))
        return -1;
    int n;
    if (arch && *arch) {
        if (!valid_purl_part(arch)) return -1;
        n = snprintf(out, out_sz, "pkg:%s/%s@%s?arch=%s",
                     type, name, version, arch);
    } else {
        n = snprintf(out, out_sz, "pkg:%s/%s@%s", type, name, version);
    }
    if (n < 0 || (size_t)n >= out_sz) return -1;
    return 0;
}

static int strip_maintainer_email(const char *in, char *out, size_t out_sz) {
    char buf[512];
    if (copy_str(buf, sizeof(buf), in ? in : "") != 0) return -1;
    trim_inplace(buf);
    size_t n = strlen(buf);
    if (n && buf[n - 1] == '>') {
        char *lt = strrchr(buf, '<');
        if (lt) {
            *lt = '\0';
            trim_inplace(buf);
        }
    }
    if (!buf[0]) return copy_str(out, out_sz, NOASSERTION);
    return copy_str(out, out_sz, buf);
}

static int normalize_yocto_supplier(const char *in, char *out, size_t out_sz) {
    char buf[512];
    if (copy_str(buf, sizeof(buf), in ? in : "") != 0) return -1;
    trim_inplace(buf);
    const char *p = buf;
    if (strncmp(p, "Organization:", 13) == 0) {
        p += 13;
        while (*p == ' ' || *p == '\t') p++;
    } else if (strncmp(p, "Person:", 7) == 0) {
        p += 7;
        while (*p == ' ' || *p == '\t') p++;
    }
    if (!*p || strcmp(p, NOASSERTION) == 0)
        return copy_str(out, out_sz, NOASSERTION);
    return copy_str(out, out_sz, p);
}

static void pkgown_db_init(cra_pkgown_db_t *db) {
    if (!db) return;
    db->entries = NULL;
    db->n = 0;
    db->cap = 0;
}

void pkgown_init(cra_pkgown_db_t *db) {
    pkgown_db_init(db);
}

void pkgown_free(cra_pkgown_db_t *db) {
    if (!db) return;
    free(db->entries);
    db->entries = NULL;
    db->n = 0;
    db->cap = 0;
}

static cra_pkgown_entry_t *db_add(cra_pkgown_db_t *db) {
    if (!db) return NULL;
    if (db->n >= CRA_PKGOWN_MAX_ENTRIES) return NULL;
    if (db->n == db->cap) {
        size_t ncap = db->cap ? db->cap * 2 : 256;
        if (ncap > CRA_PKGOWN_MAX_ENTRIES) ncap = CRA_PKGOWN_MAX_ENTRIES;
        cra_pkgown_entry_t *ne = realloc(db->entries, ncap * sizeof(*ne));
        if (!ne) return NULL;
        db->entries = ne;
        db->cap = ncap;
    }
    cra_pkgown_entry_t *e = &db->entries[db->n++];
    memset(e, 0, sizeof(*e));
    return e;
}

static int read_line(FILE *f, char *buf, size_t buf_sz) {
    if (!fgets(buf, (int)buf_sz, f)) return ferror(f) ? -1 : 0;
    size_t n = strlen(buf);
    if (n == buf_sz - 1 && buf[n - 1] != '\n' && !feof(f)) return -1;
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    return 1;
}

static int open_regular_bounded(const char *path, FILE **out, struct stat *st) {
    if (!path || !*path || !out) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fstat(fileno(f), st) != 0 || !S_ISREG(st->st_mode) ||
        st->st_size < 0 || (unsigned long long)st->st_size > PKGOWN_SIZE_CAP) {
        fclose(f);
        return -1;
    }
    *out = f;
    return 0;
}

static int read_file_bounded(const char *path, char **out, size_t *out_len) {
    FILE *f = NULL;
    struct stat st;
    if (open_regular_bounded(path, &f, &st) != 0) return -1;
    size_t len = (size_t)st.st_size;
    char *buf = malloc(len + 1);
    if (!buf) { fclose(f); return -1; }
    if (len && fread(buf, 1, len, f) != len) {
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    buf[len] = '\0';
    *out = buf;
    if (out_len) *out_len = len;
    return 0;
}

/* ---- dpkg sysroot ---- */

typedef struct {
    char name[256];
    char version[128];
    char arch[128];
    char maint[512];
} dpkg_meta_t;

static int add_owned_entry(cra_pkgown_db_t *db, const char *source,
                           const char *name, const char *version,
                           const char *purl, const char *supplier,
                           const char *license, const char *path) {
    cra_pkgown_entry_t *e = db_add(db);
    if (!e) return -1;
    if (copy_str(e->source, sizeof(e->source), source) != 0 ||
        copy_str(e->name, sizeof(e->name), name) != 0 ||
        copy_str(e->version, sizeof(e->version), version) != 0 ||
        copy_str(e->purl, sizeof(e->purl), purl) != 0 ||
        copy_str(e->supplier, sizeof(e->supplier), supplier) != 0 ||
        copy_str(e->license, sizeof(e->license), license) != 0 ||
        copy_str(e->path, sizeof(e->path), path ? path : "") != 0)
        return -1;
    return 0;
}

static int parse_dpkg_list(cra_pkgown_db_t *db, const char *list_path,
                           const char *name, const char *version,
                           const char *purl, const char *supplier) {
    FILE *f = NULL;
    struct stat st;
    if (open_regular_bounded(list_path, &f, &st) != 0) return -1;
    char line[PKGOWN_LINE_MAX];
    int rc = 0, rr;
    while ((rr = read_line(f, line, sizeof(line))) == 1) {
        if (!line[0]) continue;
        if (line[0] != '/') { rc = -1; break; }
        size_t ll = strlen(line);
        if (ll && line[ll - 1] == '/') continue; /* directory entry */
        char norm[CRA_PATH_MAX];
        if (normalize_path(line, norm, sizeof(norm)) != 0 || !norm[0]) {
            rc = -1;
            break;
        }
        if (norm[0] == '/' && norm[1] == '\0') continue;
        if (add_owned_entry(db, "dpkg", name, version, purl, supplier,
                            NOASSERTION, norm) != 0) {
            rc = -1;
            break;
        }
    }
    if (rr < 0) rc = -1;
    fclose(f);
    return rc;
}

static int dpkg_finalize_stanza(cra_pkgown_db_t *db, const char *dir,
                                dpkg_meta_t *m, size_t *pkg_count) {
    if (!m->name[0] || !m->version[0]) return -1;
    if (!safe_path_component(m->name)) return -1;
    if (m->arch[0] && !safe_path_component(m->arch)) return -1;
    if (!valid_purl_part(m->version)) return -1;
    if (m->arch[0] && strcmp(m->arch, "(none)") == 0) m->arch[0] = '\0';

    char purl[768];
    if (make_pkg_purl(purl, sizeof(purl), "deb", m->name, m->version,
                      m->arch) != 0)
        return -1;
    char supplier[256];
    if (strip_maintainer_email(m->maint, supplier, sizeof(supplier)) != 0)
        return -1;

    int found = 0;
    struct stat st;
    char list_path[CRA_PATH_MAX];
    int n = snprintf(list_path, sizeof(list_path), "%s/var/lib/dpkg/info/%s.list",
                     dir, m->name);
    if (n < 0 || (size_t)n >= sizeof(list_path)) return -1;
    if (stat(list_path, &st) == 0) {
        found = 1;
    } else if (errno != ENOENT) {
        return -1;
    }
    if (!found && m->arch[0]) {
        n = snprintf(list_path, sizeof(list_path),
                     "%s/var/lib/dpkg/info/%s:%s.list", dir, m->name, m->arch);
        if (n < 0 || (size_t)n >= sizeof(list_path)) return -1;
        if (stat(list_path, &st) == 0) {
            found = 1;
        } else if (errno != ENOENT) {
            return -1;
        }
    }
    if (found) {
        if (parse_dpkg_list(db, list_path, m->name, m->version, purl,
                            supplier) != 0)
            return -1;
    }
    (*pkg_count)++;
    return 0;
}

static int parse_dpkg_status(cra_pkgown_db_t *db, const char *dir,
                             const char *status_path, size_t *pkg_count) {
    FILE *f = NULL;
    struct stat st;
    if (open_regular_bounded(status_path, &f, &st) != 0) return -1;
    char line[PKGOWN_LINE_MAX];
    dpkg_meta_t m;
    memset(&m, 0, sizeof(m));
    int seen_field = 0, rc = 0, rr;
    while ((rr = read_line(f, line, sizeof(line))) == 1) {
        if (!line[0]) {
            if (seen_field) {
                if (dpkg_finalize_stanza(db, dir, &m, pkg_count) != 0) {
                    rc = -1;
                    break;
                }
            }
            memset(&m, 0, sizeof(m));
            seen_field = 0;
            continue;
        }
        if (line[0] == ' ' || line[0] == '\t') {
            if (!seen_field) { rc = -1; break; }
            continue;
        }
        char *colon = strchr(line, ':');
        if (!colon) { rc = -1; break; }
        *colon = '\0';
        char *key = line;
        size_t kl = strlen(key);
        if (kl == 0) { rc = -1; break; }
        int bad = 0;
        for (size_t i = 0; i < kl; i++) {
            unsigned char c = (unsigned char)key[i];
            if (c <= 0x20 || c == 0x7f) { bad = 1; break; }
        }
        if (bad) { rc = -1; break; }
        char *val = colon + 1;
        trim_inplace(val);
        if (strcmp(key, "Package") == 0) {
            if (copy_str(m.name, sizeof(m.name), val) != 0) { rc = -1; break; }
        } else if (strcmp(key, "Version") == 0) {
            if (copy_str(m.version, sizeof(m.version), val) != 0) { rc = -1; break; }
        } else if (strcmp(key, "Architecture") == 0) {
            if (copy_str(m.arch, sizeof(m.arch), val) != 0) { rc = -1; break; }
        } else if (strcmp(key, "Maintainer") == 0) {
            if (copy_str(m.maint, sizeof(m.maint), val) != 0) { rc = -1; break; }
        }
        seen_field = 1;
    }
    if (rr < 0) rc = -1;
    if (rc == 0 && seen_field) {
        if (dpkg_finalize_stanza(db, dir, &m, pkg_count) != 0) rc = -1;
    }
    fclose(f);
    return rc;
}

/* ---- apk sysroot ---- */

typedef struct {
    char (*items)[CRA_PATH_MAX];
    size_t n;
    size_t cap;
} path_list_t;

static void path_list_free(path_list_t *pl) {
    free(pl->items);
    pl->items = NULL;
    pl->n = 0;
    pl->cap = 0;
}

static int path_list_push(path_list_t *pl, const char *path) {
    if (pl->n >= CRA_PKGOWN_MAX_ENTRIES) return -1;
    if (pl->n == pl->cap) {
        size_t ncap = pl->cap ? pl->cap * 2 : 16;
        if (ncap > CRA_PKGOWN_MAX_ENTRIES) ncap = CRA_PKGOWN_MAX_ENTRIES;
        char (*ni)[CRA_PATH_MAX] = realloc(pl->items, ncap * sizeof(*ni));
        if (!ni) return -1;
        pl->items = ni;
        pl->cap = ncap;
    }
    if (copy_str(pl->items[pl->n], CRA_PATH_MAX, path) != 0) return -1;
    pl->n++;
    return 0;
}

static int apk_finalize_para(cra_pkgown_db_t *db, const char *name,
                             const char *version, const char *lic,
                             const char *arch, const char *maint,
                             const path_list_t *pl, size_t *pkg_count) {
    if (!name[0] || !version[0]) return -1;
    const char *use_arch = arch;
    if (use_arch[0] && strcmp(use_arch, "(none)") == 0) use_arch = "";
    char purl[768];
    if (make_pkg_purl(purl, sizeof(purl), "apk", name, version,
                      use_arch) != 0)
        return -1;
    char supplier[256];
    if (strip_maintainer_email(maint, supplier, sizeof(supplier)) != 0)
        return -1;
    char licsel[128];
    if (lic[0]) {
        if (copy_str(licsel, sizeof(licsel), lic) != 0) return -1;
    } else {
        if (copy_str(licsel, sizeof(licsel), NOASSERTION) != 0) return -1;
    }
    for (size_t i = 0; i < pl->n; i++) {
        if (add_owned_entry(db, "apk", name, version, purl, supplier,
                            licsel, pl->items[i]) != 0)
            return -1;
    }
    (*pkg_count)++;
    return 0;
}

static int parse_apk_installed(cra_pkgown_db_t *db, const char *path,
                               size_t *pkg_count) {
    FILE *f = NULL;
    struct stat st;
    if (open_regular_bounded(path, &f, &st) != 0) return -1;
    char line[PKGOWN_LINE_MAX];
    char name[256] = "", version[128] = "", lic[128] = "", arch[128] = "";
    char maint[512] = "", curdir[CRA_PATH_MAX] = "";
    path_list_t pl;
    memset(&pl, 0, sizeof(pl));
    int seen_field = 0, rc = 0, rr;
    while ((rr = read_line(f, line, sizeof(line))) == 1) {
        if (!line[0]) {
            if (seen_field) {
                if (apk_finalize_para(db, name, version, lic, arch, maint,
                                      &pl, pkg_count) != 0) {
                    rc = -1;
                    break;
                }
            }
            name[0] = version[0] = lic[0] = arch[0] = maint[0] = '\0';
            curdir[0] = '\0';
            pl.n = 0;
            seen_field = 0;
            continue;
        }
        if (strlen(line) < 2 || line[1] != ':') { rc = -1; break; }
        char key = line[0];
        char *val = line + 2;
        trim_inplace(val);
        if (key == 'P') {
            if (name[0]) { rc = -1; break; }
            if (copy_str(name, sizeof(name), val) != 0) { rc = -1; break; }
        } else if (key == 'V') {
            if (version[0]) { rc = -1; break; }
            if (copy_str(version, sizeof(version), val) != 0) { rc = -1; break; }
        } else if (key == 'L') {
            if (copy_str(lic, sizeof(lic), val) != 0) { rc = -1; break; }
        } else if (key == 'A') {
            if (copy_str(arch, sizeof(arch), val) != 0) { rc = -1; break; }
        } else if (key == 'm') {
            if (copy_str(maint, sizeof(maint), val) != 0) { rc = -1; break; }
        } else if (key == 'F') {
            if (normalize_path(val, curdir, sizeof(curdir)) != 0) { rc = -1; break; }
        } else if (key == 'R') {
            if (!val[0]) { rc = -1; break; }
            char rnorm[CRA_PATH_MAX];
            if (normalize_path(val, rnorm, sizeof(rnorm)) != 0 || !rnorm[0]) {
                rc = -1;
                break;
            }
            char combined[CRA_PATH_MAX];
            if (rnorm[0] == '/') {
                if (copy_str(combined, sizeof(combined), rnorm) != 0) {
                    rc = -1;
                    break;
                }
            } else {
                const char *d = curdir;
                while (*d == '/') d++;
                size_t dl = strlen(d);
                while (dl && d[dl - 1] == '/') dl--;
                const char *r = rnorm;
                while (*r == '/') r++;
                int n;
                if (dl)
                    n = snprintf(combined, sizeof(combined), "/%.*s/%s",
                                 (int)dl, d, r);
                else
                    n = snprintf(combined, sizeof(combined), "/%s", r);
                if (n < 0 || (size_t)n >= sizeof(combined)) { rc = -1; break; }
            }
            if (combined[0] != '/') { rc = -1; break; }
            if (path_list_push(&pl, combined) != 0) { rc = -1; break; }
        }
        seen_field = 1;
    }
    if (rr < 0) rc = -1;
    if (rc == 0 && seen_field) {
        if (apk_finalize_para(db, name, version, lic, arch, maint, &pl,
                              pkg_count) != 0)
            rc = -1;
    }
    path_list_free(&pl);
    fclose(f);
    return rc;
}

int pkgown_load_dir(cra_pkgown_db_t *db, const char *dir) {
    if (!db || !dir || !*dir) return -1;
    int loaded = 0;
    struct stat st;
    char path[CRA_PATH_MAX];
    int n;

    n = snprintf(path, sizeof(path), "%s/var/lib/dpkg/status", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return -1;
    if (stat(path, &st) == 0) {
        size_t count = 0;
        if (parse_dpkg_status(db, dir, path, &count) != 0 || count == 0)
            return -1;
        loaded++;
    } else if (errno != ENOENT) {
        return -1;
    }

    int apk_seen = 0;
    n = snprintf(path, sizeof(path), "%s/lib/apk/db/installed", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return -1;
    if (stat(path, &st) == 0) {
        size_t count = 0;
        if (parse_apk_installed(db, path, &count) != 0 || count == 0)
            return -1;
        loaded++;
        apk_seen = 1;
    } else if (errno != ENOENT) {
        return -1;
    }
    if (!apk_seen) {
        n = snprintf(path, sizeof(path), "%s/var/lib/apk/db/installed", dir);
        if (n < 0 || (size_t)n >= sizeof(path)) return -1;
        if (stat(path, &st) == 0) {
            size_t count = 0;
            if (parse_apk_installed(db, path, &count) != 0 || count == 0)
                return -1;
            loaded++;
        } else if (errno != ENOENT) {
            return -1;
        }
    }
    if (!loaded) return -1;
    return 0;
}

/* ---- rpm manifest ---- */

int pkgown_load_rpm_manifest(cra_pkgown_db_t *db, const char *path) {
    if (!db || !path || !*path) return -1;
    FILE *f = NULL;
    struct stat st;
    if (open_regular_bounded(path, &f, &st) != 0) return -1;
    char line[PKGOWN_LINE_MAX];
    char name[256] = "", version[128] = "", arch[128] = "";
    char lic[128] = "", supplier[256] = "", purl[768] = "";
    int have_pkg = 0, rc = 0, rr;
    size_t pkg_count = 0;
    while ((rr = read_line(f, line, sizeof(line))) == 1) {
        if (!line[0]) { rc = -1; break; }
        if (line[0] == '/') {
            if (!have_pkg) { rc = -1; break; }
            char norm[CRA_PATH_MAX];
            if (normalize_path(line, norm, sizeof(norm)) != 0 || !norm[0]) {
                rc = -1;
                break;
            }
            if (add_owned_entry(db, "rpm", name, version, purl, supplier,
                                lic, norm) != 0) {
                rc = -1;
                break;
            }
            continue;
        }
        char *fields[5];
        int nf = 0;
        char *p = line;
        for (;;) {
            if (nf >= 5) { rc = -1; break; }
            fields[nf++] = p;
            char *tab = strchr(p, '\t');
            if (!tab) break;
            *tab = '\0';
            p = tab + 1;
        }
        if (rc) break;
        if (nf != 5) { rc = -1; break; }
        trim_inplace(fields[0]);
        trim_inplace(fields[1]);
        trim_inplace(fields[2]);
        trim_inplace(fields[3]);
        trim_inplace(fields[4]);
        if (!fields[0][0] || !fields[1][0]) { rc = -1; break; }
        if (strcmp(fields[0], "(none)") == 0 ||
            strcmp(fields[1], "(none)") == 0) { rc = -1; break; }
        if (!safe_path_component(fields[0])) { rc = -1; break; }
        if (copy_str(name, sizeof(name), fields[0]) != 0 ||
            copy_str(version, sizeof(version), fields[1]) != 0) {
            rc = -1;
            break;
        }
        if (!valid_purl_part(name) || !valid_purl_part(version)) {
            rc = -1;
            break;
        }
        if (!fields[2][0] || strcmp(fields[2], "(none)") == 0) {
            arch[0] = '\0';
        } else if (copy_str(arch, sizeof(arch), fields[2]) != 0) {
            rc = -1;
            break;
        }
        if (!fields[3][0] || strcmp(fields[3], "(none)") == 0) {
            if (copy_str(lic, sizeof(lic), NOASSERTION) != 0) { rc = -1; break; }
        } else if (copy_str(lic, sizeof(lic), fields[3]) != 0) {
            rc = -1;
            break;
        }
        if (!fields[4][0] || strcmp(fields[4], "(none)") == 0) {
            if (copy_str(supplier, sizeof(supplier), NOASSERTION) != 0) {
                rc = -1;
                break;
            }
        } else if (copy_str(supplier, sizeof(supplier), fields[4]) != 0) {
            rc = -1;
            break;
        }
        if (make_pkg_purl(purl, sizeof(purl), "rpm", name, version,
                          arch) != 0) {
            rc = -1;
            break;
        }
        have_pkg = 1;
        pkg_count++;
    }
    if (rr < 0) rc = -1;
    fclose(f);
    if (rc != 0) return -1;
    if (pkg_count == 0) return -1;
    return 0;
}

/* ---- small bounded JSON scanner for Yocto SPDX ---- */

static void jskip_ws(const char **pp) {
    const char *p = *pp;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    *pp = p;
}

static int jhex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int js_string(const char **pp, char *out, size_t out_sz, int *truncated) {
    const char *p = *pp;
    if (*p != '"') return -1;
    p++;
    size_t w = 0;
    int tr = 0;
    while (*p && *p != '"') {
        unsigned char uc = (unsigned char)*p++;
        char c;
        if (uc < 0x20) return -1;
        if (uc == '\\') {
            char e = *p++;
            switch (e) {
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'u': {
                    unsigned v = 0;
                    for (int i = 0; i < 4; i++) {
                        int h = jhex(*p);
                        if (h < 0) return -1;
                        p++;
                        v = (v << 4) | (unsigned)h;
                    }
                    c = (v < 0x80) ? (char)v : '?';
                    break;
                }
                default: return -1;
            }
        } else {
            c = (char)uc;
        }
        if (out && out_sz) {
            if (w + 1 < out_sz) out[w++] = c;
            else tr = 1;
        }
    }
    if (*p != '"') return -1;
    p++;
    if (out && out_sz) out[w] = '\0';
    if (truncated) *truncated = tr;
    *pp = p;
    return 0;
}

static int js_string_checked(const char **pp, char *out, size_t out_sz) {
    int tr = 0;
    if (js_string(pp, out, out_sz, &tr) != 0) return -1;
    return tr ? -1 : 0;
}

static int js_skip_value(const char **pp, int depth) {
    if (depth > PKGOWN_JSON_DEPTH) return -1;
    jskip_ws(pp);
    const char *p = *pp;
    if (*p == '{') {
        p++;
        jskip_ws(&p);
        if (*p == '}') { *pp = p + 1; return 0; }
        for (;;) {
            jskip_ws(&p);
            if (js_string(&p, NULL, 0, NULL) != 0) return -1;
            jskip_ws(&p);
            if (*p != ':') return -1;
            p++;
            if (js_skip_value(&p, depth + 1) != 0) return -1;
            jskip_ws(&p);
            if (*p == ',') { p++; continue; }
            if (*p == '}') { p++; break; }
            return -1;
        }
        *pp = p;
        return 0;
    }
    if (*p == '[') {
        p++;
        jskip_ws(&p);
        if (*p == ']') { *pp = p + 1; return 0; }
        for (;;) {
            if (js_skip_value(&p, depth + 1) != 0) return -1;
            jskip_ws(&p);
            if (*p == ',') { p++; continue; }
            if (*p == ']') { p++; break; }
            return -1;
        }
        *pp = p;
        return 0;
    }
    if (*p == '"') {
        if (js_string(&p, NULL, 0, NULL) != 0) return -1;
        *pp = p;
        return 0;
    }
    if (strncmp(p, "true", 4) == 0) { *pp = p + 4; return 0; }
    if (strncmp(p, "false", 5) == 0) { *pp = p + 5; return 0; }
    if (strncmp(p, "null", 4) == 0) { *pp = p + 4; return 0; }
    if (*p == '-' || isdigit((unsigned char)*p)) {
        if (*p == '-') p++;
        if (*p == '0') {
            p++;
        } else if (*p >= '1' && *p <= '9') {
            while (isdigit((unsigned char)*p)) p++;
        } else {
            return -1;
        }
        if (*p == '.') {
            p++;
            if (!isdigit((unsigned char)*p)) return -1;
            while (isdigit((unsigned char)*p)) p++;
        }
        if (*p == 'e' || *p == 'E') {
            p++;
            if (*p == '+' || *p == '-') p++;
            if (!isdigit((unsigned char)*p)) return -1;
            while (isdigit((unsigned char)*p)) p++;
        }
        *pp = p;
        return 0;
    }
    return -1;
}

static int str_ieq(const char *a, const char *b) {
    for (; *a && *b; a++, b++) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return 0;
    }
    return *a == '\0' && *b == '\0';
}

typedef struct {
    char spdxid[YP_ID_MAX];
    char name[256];
    char version[128];
    char license[128];
    char supplier[256];
    char purl[768];
} yp_pkg_t;

typedef struct {
    char spdxid[YP_ID_MAX];
    char filename[CRA_PATH_MAX];
} yp_file_t;

typedef struct {
    int from_pkg;
    size_t pkg_idx;
    char element[YP_ID_MAX];
    char type[64];
    char related[YP_ID_MAX];
} yp_rel_t;

typedef struct {
    yp_pkg_t *pkgs;
    size_t npkgs, cap_pkgs;
    yp_file_t *files;
    size_t nfiles, cap_files;
    yp_rel_t *rels;
    size_t nrels, cap_rels;
} yp_doc_t;

static void yp_doc_free(yp_doc_t *d) {
    free(d->pkgs);
    free(d->files);
    free(d->rels);
    memset(d, 0, sizeof(*d));
}

static yp_pkg_t *yp_new_pkg(yp_doc_t *d) {
    if (d->npkgs >= PKGOWN_MAX_PACKAGES) return NULL;
    if (d->npkgs == d->cap_pkgs) {
        size_t ncap = d->cap_pkgs ? d->cap_pkgs * 2 : 16;
        if (ncap > PKGOWN_MAX_PACKAGES) ncap = PKGOWN_MAX_PACKAGES;
        yp_pkg_t *ni = realloc(d->pkgs, ncap * sizeof(*ni));
        if (!ni) return NULL;
        d->pkgs = ni;
        d->cap_pkgs = ncap;
    }
    yp_pkg_t *p = &d->pkgs[d->npkgs++];
    memset(p, 0, sizeof(*p));
    return p;
}

static yp_file_t *yp_new_file(yp_doc_t *d) {
    if (d->nfiles >= PKGOWN_MAX_FILES) return NULL;
    if (d->nfiles == d->cap_files) {
        size_t ncap = d->cap_files ? d->cap_files * 2 : 32;
        if (ncap > PKGOWN_MAX_FILES) ncap = PKGOWN_MAX_FILES;
        yp_file_t *ni = realloc(d->files, ncap * sizeof(*ni));
        if (!ni) return NULL;
        d->files = ni;
        d->cap_files = ncap;
    }
    yp_file_t *f = &d->files[d->nfiles++];
    memset(f, 0, sizeof(*f));
    return f;
}

static yp_rel_t *yp_new_rel(yp_doc_t *d) {
    if (d->nrels >= PKGOWN_MAX_RELS) return NULL;
    if (d->nrels == d->cap_rels) {
        size_t ncap = d->cap_rels ? d->cap_rels * 2 : 64;
        if (ncap > PKGOWN_MAX_RELS) ncap = PKGOWN_MAX_RELS;
        yp_rel_t *ni = realloc(d->rels, ncap * sizeof(*ni));
        if (!ni) return NULL;
        d->rels = ni;
        d->cap_rels = ncap;
    }
    yp_rel_t *r = &d->rels[d->nrels++];
    memset(r, 0, sizeof(*r));
    return r;
}

static int parse_file_obj(const char **pp, yp_file_t *f) {
    memset(f, 0, sizeof(*f));
    const char *p = *pp;
    jskip_ws(&p);
    if (*p != '{') return -1;
    p++;
    jskip_ws(&p);
    if (*p == '}') return -1;
    for (;;) {
        jskip_ws(&p);
        if (*p != '"') return -1;
        char key[64];
        int tr = 0;
        if (js_string(&p, key, sizeof(key), &tr) != 0) return -1;
        jskip_ws(&p);
        if (*p != ':') return -1;
        p++;
        jskip_ws(&p);
        if (!tr && strcmp(key, "SPDXID") == 0) {
            if (js_string_checked(&p, f->spdxid, sizeof(f->spdxid)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "fileName") == 0) {
            char raw[CRA_PATH_MAX];
            if (js_string_checked(&p, raw, sizeof(raw)) != 0) return -1;
            trim_inplace(raw);
            if (!raw[0] ||
                normalize_path(raw, f->filename, sizeof(f->filename)) != 0 ||
                !f->filename[0])
                return -1;
        } else {
            if (js_skip_value(&p, 0) != 0) return -1;
        }
        jskip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == '}') { p++; break; }
        return -1;
    }
    if (!f->spdxid[0] || !f->filename[0]) return -1;
    *pp = p;
    return 0;
}

static int parse_external_refs(const char **pp, yp_pkg_t *pkg) {
    const char *p = *pp;
    jskip_ws(&p);
    if (*p != '[') return -1;
    p++;
    jskip_ws(&p);
    if (*p == ']') { *pp = p + 1; return 0; }
    for (;;) {
        jskip_ws(&p);
        if (*p != '{') return -1;
        p++;
        char rtype[64] = "", loc[768] = "";
        jskip_ws(&p);
        int closed = 0;
        if (*p == '}') {
            p++;
            closed = 1;
        }
        while (!closed) {
            if (*p != '"') return -1;
            char key[64];
            int tr = 0;
            if (js_string(&p, key, sizeof(key), &tr) != 0) return -1;
            jskip_ws(&p);
            if (*p != ':') return -1;
            p++;
            jskip_ws(&p);
            if (!tr && strcmp(key, "referenceType") == 0) {
                if (js_string_checked(&p, rtype, sizeof(rtype)) != 0)
                    return -1;
            } else if (!tr && strcmp(key, "referenceLocator") == 0) {
                if (js_string_checked(&p, loc, sizeof(loc)) != 0)
                    return -1;
            } else {
                if (js_skip_value(&p, 0) != 0) return -1;
            }
            jskip_ws(&p);
            if (*p == ',') { p++; jskip_ws(&p); continue; }
            if (*p == '}') { p++; closed = 1; break; }
            return -1;
        }
        if (str_ieq(rtype, "purl") && loc[0] && !pkg->purl[0]) {
            if (copy_str(pkg->purl, sizeof(pkg->purl), loc) != 0) return -1;
        }
        jskip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == ']') { p++; break; }
        return -1;
    }
    *pp = p;
    return 0;
}

static int add_hasfile_rel(yp_doc_t *doc, size_t pkg_idx,
                           const char *fileid) {
    yp_rel_t *r = yp_new_rel(doc);
    if (!r) return -1;
    r->from_pkg = 1;
    r->pkg_idx = pkg_idx;
    if (copy_str(r->type, sizeof(r->type), "HASFILE") != 0 ||
        copy_str(r->related, sizeof(r->related), fileid) != 0)
        return -1;
    return 0;
}

static int parse_has_files(const char **pp, yp_doc_t *doc, size_t pkg_idx) {
    const char *p = *pp;
    jskip_ws(&p);
    if (*p != '[') return -1;
    p++;
    jskip_ws(&p);
    if (*p == ']') { *pp = p + 1; return 0; }
    for (;;) {
        jskip_ws(&p);
        if (*p != '"') return -1;
        char id[YP_ID_MAX];
        if (js_string_checked(&p, id, sizeof(id)) != 0 || !id[0]) return -1;
        if (add_hasfile_rel(doc, pkg_idx, id) != 0) return -1;
        jskip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == ']') { p++; break; }
        return -1;
    }
    *pp = p;
    return 0;
}

static int parse_pkg_files(const char **pp, yp_doc_t *doc, size_t pkg_idx) {
    const char *p = *pp;
    jskip_ws(&p);
    if (*p != '[') return -1;
    p++;
    jskip_ws(&p);
    if (*p == ']') { *pp = p + 1; return 0; }
    for (;;) {
        jskip_ws(&p);
        if (*p == '"') {
            char id[YP_ID_MAX];
            if (js_string_checked(&p, id, sizeof(id)) != 0 || !id[0])
                return -1;
            if (add_hasfile_rel(doc, pkg_idx, id) != 0) return -1;
        } else if (*p == '{') {
            yp_file_t *f = yp_new_file(doc);
            if (!f) return -1;
            if (parse_file_obj(&p, f) != 0) return -1;
            char id[YP_ID_MAX];
            if (copy_str(id, sizeof(id), f->spdxid) != 0) return -1;
            if (add_hasfile_rel(doc, pkg_idx, id) != 0) return -1;
        } else {
            return -1;
        }
        jskip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == ']') { p++; break; }
        return -1;
    }
    *pp = p;
    return 0;
}

static int parse_package_obj(const char **pp, yp_doc_t *doc) {
    size_t pkg_idx = doc->npkgs;
    yp_pkg_t *pkg = yp_new_pkg(doc);
    if (!pkg) return -1;
    char declared[128] = "", concluded[128] = "", supplier_raw[512] = "";
    const char *p = *pp;
    jskip_ws(&p);
    if (*p != '{') return -1;
    p++;
    jskip_ws(&p);
    if (*p == '}') return -1;
    for (;;) {
        jskip_ws(&p);
        if (*p != '"') return -1;
        char key[64];
        int tr = 0;
        if (js_string(&p, key, sizeof(key), &tr) != 0) return -1;
        jskip_ws(&p);
        if (*p != ':') return -1;
        p++;
        jskip_ws(&p);
        if (!tr && strcmp(key, "SPDXID") == 0) {
            if (js_string_checked(&p, pkg->spdxid, sizeof(pkg->spdxid)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "name") == 0) {
            if (js_string_checked(&p, pkg->name, sizeof(pkg->name)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "versionInfo") == 0) {
            if (js_string_checked(&p, pkg->version, sizeof(pkg->version)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "licenseDeclared") == 0) {
            if (js_string_checked(&p, declared, sizeof(declared)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "licenseConcluded") == 0) {
            if (js_string_checked(&p, concluded, sizeof(concluded)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "supplier") == 0) {
            if (js_string_checked(&p, supplier_raw, sizeof(supplier_raw)) != 0)
                return -1;
        } else if (!tr && strcmp(key, "externalRefs") == 0) {
            if (parse_external_refs(&p, pkg) != 0) return -1;
        } else if (!tr && strcmp(key, "hasFiles") == 0) {
            if (parse_has_files(&p, doc, pkg_idx) != 0) return -1;
        } else if (!tr && strcmp(key, "files") == 0) {
            if (parse_pkg_files(&p, doc, pkg_idx) != 0) return -1;
        } else {
            if (js_skip_value(&p, 0) != 0) return -1;
        }
        jskip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == '}') { p++; break; }
        return -1;
    }
    if (!pkg->spdxid[0] || !pkg->name[0]) return -1;
    trim_inplace(pkg->name);
    if (!pkg->name[0]) return -1;
    trim_inplace(pkg->version);
    if (strcmp(pkg->version, NOASSERTION) == 0 ||
        strcmp(pkg->version, "NONE") == 0)
        pkg->version[0] = '\0';
    trim_inplace(declared);
    trim_inplace(concluded);
    if (declared[0] && strcmp(declared, NOASSERTION) != 0) {
        if (copy_str(pkg->license, sizeof(pkg->license), declared) != 0)
            return -1;
    } else if (concluded[0] && strcmp(concluded, NOASSERTION) != 0) {
        if (copy_str(pkg->license, sizeof(pkg->license), concluded) != 0)
            return -1;
    } else {
        if (copy_str(pkg->license, sizeof(pkg->license), NOASSERTION) != 0)
            return -1;
    }
    if (normalize_yocto_supplier(supplier_raw, pkg->supplier,
                                 sizeof(pkg->supplier)) != 0)
        return -1;
    trim_inplace(pkg->purl);
    if (pkg->purl[0]) {
        if (strncmp(pkg->purl, "pkg:", 4) != 0) return -1;
    } else {
        if (graph_make_purl(pkg->name, pkg->version[0] ? pkg->version : NULL,
                            pkg->purl, sizeof(pkg->purl)) != 0)
            return -1;
    }
    *pp = p;
    return 0;
}

static int parse_relationship_obj(const char **pp, yp_doc_t *doc) {
    char elem[YP_ID_MAX] = "", rtype[64] = "", related[YP_ID_MAX] = "";
    const char *p = *pp;
    jskip_ws(&p);
    if (*p != '{') return -1;
    p++;
    jskip_ws(&p);
    if (*p == '}') return -1;
    for (;;) {
        jskip_ws(&p);
        if (*p != '"') return -1;
        char key[64];
        int tr = 0;
        if (js_string(&p, key, sizeof(key), &tr) != 0) return -1;
        jskip_ws(&p);
        if (*p != ':') return -1;
        p++;
        jskip_ws(&p);
        if (!tr && strcmp(key, "spdxElementId") == 0) {
            if (js_string_checked(&p, elem, sizeof(elem)) != 0) return -1;
        } else if (!tr && strcmp(key, "relationshipType") == 0) {
            if (js_string_checked(&p, rtype, sizeof(rtype)) != 0) return -1;
        } else if (!tr && strcmp(key, "relatedSpdxElement") == 0) {
            if (js_string_checked(&p, related, sizeof(related)) != 0) return -1;
        } else {
            if (js_skip_value(&p, 0) != 0) return -1;
        }
        jskip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == '}') { p++; break; }
        return -1;
    }
    if (!elem[0] || !rtype[0] || !related[0]) return -1;
    yp_rel_t *r = yp_new_rel(doc);
    if (!r) return -1;
    r->from_pkg = 0;
    if (copy_str(r->element, sizeof(r->element), elem) != 0 ||
        copy_str(r->type, sizeof(r->type), rtype) != 0 ||
        copy_str(r->related, sizeof(r->related), related) != 0)
        return -1;
    *pp = p;
    return 0;
}

static int find_pkg(const yp_doc_t *doc, const char *id, size_t *idx) {
    for (size_t i = 0; i < doc->npkgs; i++) {
        if (strcmp(doc->pkgs[i].spdxid, id) == 0) {
            *idx = i;
            return 1;
        }
    }
    return 0;
}

static int find_file(const yp_doc_t *doc, const char *id, size_t *idx) {
    for (size_t i = 0; i < doc->nfiles; i++) {
        if (strcmp(doc->files[i].spdxid, id) == 0) {
            *idx = i;
            return 1;
        }
    }
    return 0;
}

static int add_yocto_entry(cra_pkgown_db_t *db, const yp_pkg_t *pkg,
                           const char *path) {
    cra_pkgown_entry_t *e = db_add(db);
    if (!e) return -1;
    if (copy_str(e->source, sizeof(e->source), "yocto-spdx") != 0 ||
        copy_str(e->name, sizeof(e->name), pkg->name) != 0 ||
        copy_str(e->version, sizeof(e->version), pkg->version) != 0 ||
        copy_str(e->purl, sizeof(e->purl), pkg->purl) != 0 ||
        copy_str(e->supplier, sizeof(e->supplier), pkg->supplier) != 0 ||
        copy_str(e->license, sizeof(e->license), pkg->license) != 0 ||
        copy_str(e->path, sizeof(e->path), path ? path : "") != 0)
        return -1;
    return 0;
}

int pkgown_load_yocto_spdx(cra_pkgown_db_t *db, const char *path) {
    if (!db || !path || !*path) return -1;
    char *buf = NULL;
    if (read_file_bounded(path, &buf, NULL) != 0) return -1;
    yp_doc_t doc;
    memset(&doc, 0, sizeof(doc));
    const char *p = buf;
    jskip_ws(&p);
    int rc = 0;
    if (*p != '{') { free(buf); return -1; }
    p++;
    jskip_ws(&p);
    int seen_ver = 0, seen_pkgs = 0;
    if (*p == '}') {
        p++;
    } else {
        for (;;) {
            jskip_ws(&p);
            if (*p != '"') { rc = -1; break; }
            char key[64];
            int tr = 0;
            if (js_string(&p, key, sizeof(key), &tr) != 0) { rc = -1; break; }
            jskip_ws(&p);
            if (*p != ':') { rc = -1; break; }
            p++;
            jskip_ws(&p);
            if (!tr && strcmp(key, "spdxVersion") == 0) {
                char v[64];
                if (js_string_checked(&p, v, sizeof(v)) != 0) { rc = -1; break; }
                if (strcmp(v, "SPDX-2.2") != 0 && strcmp(v, "SPDX-2.3") != 0) {
                    rc = -1;
                    break;
                }
                seen_ver = 1;
            } else if (!tr && strcmp(key, "packages") == 0) {
                if (*p != '[') { rc = -1; break; }
                p++;
                jskip_ws(&p);
                if (*p == ']') {
                    p++;
                } else {
                    for (;;) {
                        jskip_ws(&p);
                        if (*p != '{') { rc = -1; break; }
                        if (parse_package_obj(&p, &doc) != 0) { rc = -1; break; }
                        jskip_ws(&p);
                        if (*p == ',') { p++; continue; }
                        if (*p == ']') { p++; break; }
                        rc = -1;
                        break;
                    }
                }
                if (rc) break;
                seen_pkgs = 1;
            } else if (!tr && strcmp(key, "files") == 0) {
                if (*p != '[') { rc = -1; break; }
                p++;
                jskip_ws(&p);
                if (*p == ']') {
                    p++;
                } else {
                    for (;;) {
                        jskip_ws(&p);
                        if (*p != '{') { rc = -1; break; }
                        yp_file_t *f = yp_new_file(&doc);
                        if (!f) { rc = -1; break; }
                        if (parse_file_obj(&p, f) != 0) { rc = -1; break; }
                        jskip_ws(&p);
                        if (*p == ',') { p++; continue; }
                        if (*p == ']') { p++; break; }
                        rc = -1;
                        break;
                    }
                }
                if (rc) break;
            } else if (!tr && strcmp(key, "relationships") == 0) {
                if (*p != '[') { rc = -1; break; }
                p++;
                jskip_ws(&p);
                if (*p == ']') {
                    p++;
                } else {
                    for (;;) {
                        jskip_ws(&p);
                        if (*p != '{') { rc = -1; break; }
                        if (parse_relationship_obj(&p, &doc) != 0) {
                            rc = -1;
                            break;
                        }
                        jskip_ws(&p);
                        if (*p == ',') { p++; continue; }
                        if (*p == ']') { p++; break; }
                        rc = -1;
                        break;
                    }
                }
                if (rc) break;
            } else {
                if (js_skip_value(&p, 0) != 0) { rc = -1; break; }
            }
            jskip_ws(&p);
            if (*p == ',') { p++; continue; }
            if (*p == '}') { p++; break; }
            rc = -1;
            break;
        }
    }
    if (rc == 0) {
        jskip_ws(&p);
        if (*p != '\0') rc = -1;
    }
    if (rc == 0 && (!seen_ver || !seen_pkgs || doc.npkgs == 0)) rc = -1;
    if (rc == 0) {
        for (size_t i = 0; i < doc.npkgs; i++) {
            if (add_yocto_entry(db, &doc.pkgs[i], "") != 0) {
                rc = -1;
                break;
            }
        }
    }
    for (size_t ri = 0; rc == 0 && ri < doc.nrels; ri++) {
        const yp_rel_t *r = &doc.rels[ri];
        if (r->from_pkg) {
            if (r->pkg_idx >= doc.npkgs) { rc = -1; break; }
            if (strcmp(r->type, "HASFILE") == 0) {
                size_t fi;
                if (find_file(&doc, r->related, &fi)) {
                    if (add_yocto_entry(db, &doc.pkgs[r->pkg_idx],
                                        doc.files[fi].filename) != 0) {
                        rc = -1;
                        break;
                    }
                }
            }
        } else if (strcmp(r->type, "CONTAINS") == 0) {
            size_t pi, fi;
            if (find_pkg(&doc, r->element, &pi) &&
                find_file(&doc, r->related, &fi)) {
                if (add_yocto_entry(db, &doc.pkgs[pi],
                                    doc.files[fi].filename) != 0) {
                    rc = -1;
                    break;
                }
            }
        } else if (strcmp(r->type, "CONTAINED_BY") == 0) {
            size_t pi, fi;
            if (find_pkg(&doc, r->related, &pi) &&
                find_file(&doc, r->element, &fi)) {
                if (add_yocto_entry(db, &doc.pkgs[pi],
                                    doc.files[fi].filename) != 0) {
                    rc = -1;
                    break;
                }
            }
        }
    }
    yp_doc_free(&doc);
    free(buf);
    return rc;
}

/* ---- matching + graph enrichment ---- */

/* Exact path or path-segment suffix match (leading slashes ignored). */
static int installed_match(const char *cand, const char *owned) {
    const char *c = cand;
    const char *o = owned;
    while (*c == '/') c++;
    while (*o == '/') o++;
    if (!*o) return 0;
    size_t lc = strlen(c), lo = strlen(o);
    if (lc == lo && memcmp(c, o, lo) == 0) return (int)lo;
    if (lc > lo && c[lc - lo - 1] == '/' && memcmp(c + lc - lo, o, lo) == 0)
        return (int)lo;
    return 0;
}

static int yocto_file_match(const char *cand, const char *file) {
    const char *c = cand;
    const char *f = file;
    while (*c == '/') c++;
    while (*f == '/') f++;
    if (!*f || strcmp(f, ".") == 0) return 0;
    size_t lc = strlen(c), lf = strlen(f);
    if (lc == lf && memcmp(c, f, lf) == 0) return (int)lf;
    if (lc > lf && c[lc - lf - 1] == '/' && memcmp(c + lc - lf, f, lf) == 0)
        return (int)lf;
    const char *cb = base_name(c);
    const char *fb = base_name(f);
    if (*fb && strcmp(cb, fb) == 0) {
        size_t bl = strlen(fb);
        if (bl > 0 && bl < 1000000u) return (int)bl;
    }
    return 0;
}

static int seg_starts_version(const char *seg, size_t sl, const char *ver) {
    size_t vl = strlen(ver);
    if (!vl || sl < vl) return 0;
    if (memcmp(seg, ver, vl) != 0) return 0;
    if (sl == vl) return 1;
    char c = seg[vl];
    return c == '-' || c == '_' || c == '.' || c == '+';
}

static int yocto_name_hint(const char *cand, const char *name,
                           const char *version) {
    size_t nl = strlen(name);
    if (nl < 2 || nl >= 256) return 0;
    if (strchr(name, '/') || strchr(name, '\\')) return 0;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    if (!strstr(cand, name)) return 0;
    int best = 0;
    const char *p = cand;
    while (*p) {
        while (*p == '/') p++;
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t sl = (size_t)(p - seg);
        if (!sl) continue;
        const char *q = p;
        while (*q == '/') q++;
        const char *nseg = q;
        while (*q && *q != '/') q++;
        size_t nsl = (size_t)(q - nseg);
        int sc = 0;
        if (sl == nl && memcmp(seg, name, nl) == 0) {
            sc = (int)nl;
            if (version && *version && nsl &&
                seg_starts_version(nseg, nsl, version)) {
                long vscore = (long)nl + 1 + (long)nsl;
                if (vscore < 1000000) sc = (int)vscore;
            }
        } else if (version && *version) {
            size_t vl = strlen(version);
            if (sl > nl + 1 + vl && memcmp(seg, name, nl) == 0 &&
                seg[nl] == '-' &&
                memcmp(seg + nl + 1, version, vl) == 0) {
                char c = seg[nl + 1 + vl];
                if (c == '-' || c == '_' || c == '.' || c == '+')
                    sc = (sl < 1000000u) ? (int)sl : 0;
            } else if (sl == nl + 1 + vl && memcmp(seg, name, nl) == 0 &&
                       seg[nl] == '-' &&
                       memcmp(seg + nl + 1, version, vl) == 0) {
                sc = (int)sl;
            }
        }
        if (sc > best) best = sc;
    }
    return best;
}

static int entry_less(const cra_pkgown_entry_t *a,
                      const cra_pkgown_entry_t *b) {
    int r = strcmp(a->source, b->source);
    if (r) return r < 0;
    r = strcmp(a->name, b->name);
    if (r) return r < 0;
    r = strcmp(a->version, b->version);
    if (r) return r < 0;
    r = strcmp(a->path, b->path);
    if (r) return r < 0;
    r = strcmp(a->purl, b->purl);
    if (r) return r < 0;
    r = strcmp(a->supplier, b->supplier);
    if (r) return r < 0;
    r = strcmp(a->license, b->license);
    if (r) return r < 0;
    return 0;
}

static int component_candidate(const char *in, int strip_archive_member,
                               char *out, size_t out_sz) {
    if (!in || !*in) return -1;
    if (strip_archive_member) {
        const char *dot_a = strstr(in, ".a(");
        if (dot_a) {
            size_t alen = (size_t)(dot_a - in) + 2;
            if (alen >= out_sz || alen >= CRA_PATH_MAX) return -1;
            char tmp[CRA_PATH_MAX];
            memcpy(tmp, in, alen);
            tmp[alen] = '\0';
            return normalize_path(tmp, out, out_sz);
        }
    }
    return normalize_path(in, out, out_sz);
}

int graph_apply_ownership(cra_graph_t *g, const cra_pkgown_db_t *db,
                          size_t *out_owned) {
    if (out_owned) *out_owned = 0;
    if (!g || !db) return -1;
    if (g->n && !g->items) return -1;
    size_t owned = 0;
    for (size_t ci = 0; ci < g->n; ci++) {
        cra_graph_component_t *c = &g->items[ci];
        char cand_path[CRA_PATH_MAX], cand_src[CRA_PATH_MAX];
        const char *cands[2];
        int nc = 0;
        if (c->path[0] &&
            component_candidate(c->path, 1, cand_path, sizeof(cand_path)) == 0 &&
            cand_path[0])
            cands[nc++] = cand_path;
        if (c->source[0] &&
            component_candidate(c->source, 0, cand_src, sizeof(cand_src)) == 0 &&
            cand_src[0]) {
            if (nc == 0 || strcmp(cands[0], cand_src) != 0)
                cands[nc++] = cand_src;
        }
        if (nc == 0 || db->n == 0) continue;
        const cra_pkgown_entry_t *best = NULL;
        size_t best_score = 0;
        for (size_t ei = 0; ei < db->n; ei++) {
            const cra_pkgown_entry_t *e = &db->entries[ei];
            size_t score = 0;
            if (strcmp(e->source, "yocto-spdx") == 0) {
                for (int k = 0; k < nc; k++) {
                    if (e->path[0]) {
                        int sc = yocto_file_match(cands[k], e->path);
                        if (sc > 0 && (size_t)sc > score) score = (size_t)sc;
                    }
                    if (e->name[0]) {
                        int sc = yocto_name_hint(cands[k], e->name, e->version);
                        if (sc > 0 && (size_t)sc > score) score = (size_t)sc;
                    }
                }
            } else {
                if (!e->path[0]) continue;
                for (int k = 0; k < nc; k++) {
                    int sc = installed_match(cands[k], e->path);
                    if (sc > 0 && (size_t)sc > score) score = (size_t)sc;
                }
            }
            if (score == 0) continue;
            if (!best || score > best_score ||
                (score == best_score && entry_less(e, best))) {
                best = e;
                best_score = score;
            }
        }
        if (!best) continue;
        if (copy_str(c->identity_name, sizeof(c->identity_name), best->name) != 0 ||
            copy_str(c->version, sizeof(c->version), best->version) != 0 ||
            copy_str(c->purl, sizeof(c->purl), best->purl) != 0 ||
            copy_str(c->supplier, sizeof(c->supplier), best->supplier) != 0 ||
            copy_str(c->license, sizeof(c->license), best->license) != 0 ||
            copy_str(c->identity_source, sizeof(c->identity_source),
                     best->source) != 0)
            return -1;
        c->identity_known = 1;
        owned++;
    }
    if (out_owned) *out_owned = owned;
    return 0;
}
