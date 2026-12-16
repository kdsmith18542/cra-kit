// SPDX-License-Identifier: Apache-2.0
/*
 * normalize/graph: deterministic component graph from build truth.
 * See graph.h for the identity-honesty rule.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include "graph.h"
#include "crypto.h"

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst_sz) return;
    snprintf(dst, dst_sz, "%s", src ? src : "");
}

static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') b = p + 1;
    return b;
}

static int ends_with(const char *s, const char *suffix) {
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcmp(s + a - b, suffix) == 0;
}

void graph_init(cra_graph_t *g, cra_graph_component_t *storage, size_t cap) {
    g->items = storage;
    g->cap = cap;
    g->n = 0;
    if (storage && cap) memset(storage, 0, cap * sizeof(*storage));
}

/* Split "libc.a(printf.o)" into archive/member; plain "main.o" into object. */
static void split_name(cra_graph_component_t *c) {
    const char *open = strstr(c->name, ".a(");
    size_t len = strlen(c->name);
    if (open && len > 0 && c->name[len - 1] == ')') {
        size_t alen = (size_t)(open - c->name) + 2; /* include ".a" */
        if (alen >= sizeof(c->archive)) alen = sizeof(c->archive) - 1;
        memcpy(c->archive, c->name, alen);
        c->archive[alen] = '\0';
        size_t mlen = len - alen - 2; /* strip '(' and ')' */
        if (mlen >= sizeof(c->member)) mlen = sizeof(c->member) - 1;
        memcpy(c->member, c->name + alen + 1, mlen);
        c->member[mlen] = '\0';
        copy_str(c->object, sizeof(c->object), c->member);
    } else {
        copy_str(c->object, sizeof(c->object), base_name(c->name));
    }
}

static cra_graph_component_t *graph_find(cra_graph_t *g, const char *name) {
    for (size_t i = 0; i < g->n; i++)
        if (strcmp(g->items[i].name, name) == 0) return &g->items[i];
    return NULL;
}

static cra_graph_component_t *graph_new(cra_graph_t *g) {
    if (g->n >= g->cap) return NULL;
    cra_graph_component_t *c = &g->items[g->n++];
    memset(c, 0, sizeof(*c));
    copy_str(c->hash_status, sizeof(c->hash_status), "unavailable-not-located");
    return c;
}

int graph_add_map(cra_graph_t *g, const cra_component_t *comps, size_t n) {
    for (size_t i = 0; i < n; i++) {
        cra_graph_component_t *c = graph_find(g, comps[i].name);
        if (!c) {
            c = graph_new(g);
            if (!c) return -1;
            copy_str(c->name, sizeof(c->name), comps[i].name);
            split_name(c);
        }
        c->origins |= CRA_ORIGIN_MAP;
        if (!c->path[0] && comps[i].path[0])
            copy_str(c->path, sizeof(c->path), comps[i].path);
    }
    return 0;
}

int graph_add_link_token(cra_graph_t *g, const char *token) {
    if (!token || !*token) return 0;
    const char *base = base_name(token);
    char name[CRA_COMP_NAME_MAX];
    copy_str(name, sizeof(name), base);
    cra_graph_component_t *c = graph_find(g, name);
    if (!c) {
        c = graph_new(g);
        if (!c) return -1;
        copy_str(c->name, sizeof(c->name), name);
        split_name(c);
        if (ends_with(name, ".a")) {
            /* Whole archive on the link line: members unknown until a
             * map says which were pulled. Record honestly as archive. */
            copy_str(c->archive, sizeof(c->archive), name);
            c->object[0] = '\0';
        }
    }
    c->origins |= CRA_ORIGIN_BUILD_LOG;
    if (!c->path[0]) copy_str(c->path, sizeof(c->path), token);
    return 0;
}

/* Derive object basename from a source path: src/main.c -> main.o */
static void object_from_source(const char *source, char *out, size_t out_sz) {
    const char *base = base_name(source);
    copy_str(out, out_sz, base);
    char *dot = strrchr(out, '.');
    if (dot && dot != out) snprintf(dot, out_sz - (size_t)(dot - out), ".o");
    else snprintf(out + strlen(out), out_sz - strlen(out), ".o");
}

int graph_add_ccdb_entry(cra_graph_t *g, const char *source,
                         const char *object_hint, int prune_unlinked) {
    if (!source || !*source) return 0;
    char object[CRA_COMP_NAME_MAX];
    if (object_hint && *object_hint)
        copy_str(object, sizeof(object), base_name(object_hint));
    else
        object_from_source(source, object, sizeof(object));

    /* Enrich an existing linked component with the same object name.
     * Archive members match on member name too. */
    cra_graph_component_t *c = NULL;
    for (size_t i = 0; i < g->n; i++) {
        if (strcmp(g->items[i].object, object) == 0 && g->items[i].object[0]) {
            c = &g->items[i];
            break;
        }
    }
    if (!c) {
        if (prune_unlinked) return 0; /* compiled but not linked: prune */
        c = graph_new(g);
        if (!c) return -1;
        copy_str(c->name, sizeof(c->name), object);
        split_name(c);
    }
    c->origins |= CRA_ORIGIN_CCDB;
    if (!c->source[0]) copy_str(c->source, sizeof(c->source), source);
    if (!c->identity_known) {
        char nm[256], ver[128];
        if (graph_vendored_identity(source, nm, sizeof(nm), ver, sizeof(ver))) {
            copy_str(c->identity_name, sizeof(c->identity_name), nm);
            copy_str(c->version, sizeof(c->version), ver);
            copy_str(c->identity_source, sizeof(c->identity_source), "vendored");
            c->identity_known = 1;
        }
    }
    return 0;
}

/* ---- vendored identity ---- */

static int looks_like_version(const char *s) {
    /* 1.2, 1.2.3, v1.2.3, 2024.01 — must start with digit or v+digit
     * and contain only [0-9A-Za-z.+-]. */
    if (!*s) return 0;
    const char *p = s;
    if (*p == 'v' || *p == 'V') p++;
    if (!isdigit((unsigned char)*p)) return 0;
    int has_digit = 0;
    for (; *p; p++) {
        if (isdigit((unsigned char)*p)) has_digit = 1;
        else if (*p != '.' && *p != '-' && *p != '+' && !isalpha((unsigned char)*p)) return 0;
    }
    return has_digit;
}

static int looks_like_version_n(const char *s, size_t n) {
    char buf[128];
    if (n == 0 || n >= sizeof(buf)) return 0;
    memcpy(buf, s, n); buf[n] = '\0';
    return looks_like_version(buf);
}

static int is_vendor_dir(const char *seg, size_t len) {
    static const char *dirs[] = {"vendor", "vendored", "third_party",
                                 "third-party", "external", "deps", NULL};
    for (int i = 0; dirs[i]; i++)
        if (strlen(dirs[i]) == len && strncmp(seg, dirs[i], len) == 0) return 1;
    return 0;
}

int graph_vendored_identity(const char *path, char *name, size_t name_sz,
                            char *version, size_t version_sz) {
    if (!path) return 0;
    /* Walk path segments; look for <vendor-dir>/<name>/<version>/...
     * or <vendor-dir>/<name>-<version>/... */
    const char *p = path;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        const char *seg = p;
        while (*p && *p != '/' && *p != '\\') p++;
        size_t seg_len = (size_t)(p - seg);
        if (!is_vendor_dir(seg, seg_len)) continue;
        /* next segment */
        const char *q = p;
        while (*q == '/' || *q == '\\') q++;
        const char *nseg = q;
        while (*q && *q != '/' && *q != '\\') q++;
        size_t nlen = (size_t)(q - nseg);
        if (nlen == 0 || nlen >= name_sz) return 0;
        /* form 1: <name>-<version> in one segment */
        const char *dash = NULL;
        for (size_t i = 0; i < nlen; i++)
            if (nseg[i] == '-' && i + 1 < nlen && looks_like_version_n(nseg + i + 1, nlen - i - 1))
                dash = nseg + i;
        if (dash) {
            size_t nm_len = (size_t)(dash - nseg);
            size_t ver_len = nlen - nm_len - 1;
            if (nm_len == 0 || nm_len >= name_sz || ver_len >= version_sz) return 0;
            memcpy(name, nseg, nm_len); name[nm_len] = '\0';
            memcpy(version, dash + 1, ver_len); version[ver_len] = '\0';
            if (version[0] == 'v' || version[0] == 'V')
                memmove(version, version + 1, strlen(version));
            return 1;
        }
        /* form 2: <name>/<version>/ */
        const char *r = q;
        while (*r == '/' || *r == '\\') r++;
        const char *vseg = r;
        while (*r && *r != '/' && *r != '\\') r++;
        size_t vlen = (size_t)(r - vseg);
        if (vlen == 0 || vlen >= version_sz) return 0;
        char vbuf[128];
        if (vlen >= sizeof(vbuf)) return 0;
        memcpy(vbuf, vseg, vlen); vbuf[vlen] = '\0';
        if (!looks_like_version(vbuf)) return 0;
        memcpy(name, nseg, nlen); name[nlen] = '\0';
        copy_str(version, version_sz, vbuf[0] == 'v' || vbuf[0] == 'V' ? vbuf + 1 : vbuf);
        return 1;
    }
    return 0;
}

/* ---- purl ---- */

static int purl_encode(const char *in, char *out, size_t out_sz, size_t *used) {
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        int unreserved = isalnum(*p) || *p == '-' || *p == '.' || *p == '_' || *p == '~';
        if (unreserved) {
            if (*used + 1 >= out_sz) return -1;
            out[(*used)++] = (char)*p;
        } else {
            if (*used + 3 >= out_sz) return -1;
            snprintf(out + *used, out_sz - *used, "%%%02X", *p);
            *used += 3;
        }
    }
    out[*used] = '\0';
    return 0;
}

int graph_make_purl(const char *name, const char *version,
                    char *out, size_t out_sz) {
    if (!name || !*name || !out || out_sz < 16) return -1;
    size_t used = 0;
    const char *prefix = "pkg:generic/";
    size_t plen = strlen(prefix);
    if (plen >= out_sz) return -1;
    memcpy(out, prefix, plen);
    used = plen;
    out[used] = '\0';
    /* purl names are lowercase by convention */
    char lower[256];
    size_t nl = strlen(name);
    if (nl >= sizeof(lower)) return -1;
    for (size_t i = 0; i < nl; i++) lower[i] = (char)tolower((unsigned char)name[i]);
    lower[nl] = '\0';
    if (purl_encode(lower, out, out_sz, &used) != 0) return -1;
    if (version && *version) {
        if (used + 1 >= out_sz) return -1;
        out[used++] = '@';
        out[used] = '\0';
        if (purl_encode(version, out, out_sz, &used) != 0) return -1;
    }
    return 0;
}

/* ---- hashing component bytes ---- */

/* Try path as-is, then relative to search_dir. Returns 1 if a regular
 * file was found and resolved[] holds the usable path. */
static int resolve_path(const char *path, const char *search_dir,
                        char *resolved, size_t resolved_sz) {
    struct stat st;
    if (path && *path && stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        copy_str(resolved, resolved_sz, path);
        return 1;
    }
    if (path && *path && search_dir && *search_dir && path[0] != '/') {
        snprintf(resolved, resolved_sz, "%s/%s", search_dir, path);
        if (stat(resolved, &st) == 0 && S_ISREG(st.st_mode)) return 1;
        /* also try basename under search_dir (map paths are often
         * relative to a different build root) */
        snprintf(resolved, resolved_sz, "%s/%s", search_dir, base_name(path));
        if (stat(resolved, &st) == 0 && S_ISREG(st.st_mode)) return 1;
    }
    return 0;
}

/* Hash one member's bytes inside an ar archive. Format: "!<arch>\n"
 * then 60-byte headers (name[16] mtime[12] uid[6] gid[6] mode[8]
 * size[10] magic[2]="`\n"), data padded to even. GNU long names via
 * "//" string table and "/<offset>" are handled; BSD "#1/" too. */
static int hash_ar_member(const char *archive_path, const char *member,
                          char sha256_hex[65]) {
    FILE *f = fopen(archive_path, "rb");
    if (!f) return -1;
    char magic[8];
    if (fread(magic, 1, 8, f) != 8 || memcmp(magic, "!<arch>\n", 8) != 0) {
        fclose(f);
        return -1;
    }
    static char strtab[65536];
    size_t strtab_len = 0;
    char hdr[60];
    while (fread(hdr, 1, 60, f) == 60) {
        if (hdr[58] != '`' || hdr[59] != '\n') break;
        char sizebuf[11];
        memcpy(sizebuf, hdr + 48, 10);
        sizebuf[10] = '\0';
        long size = strtol(sizebuf, NULL, 10);
        if (size < 0 || size > 512L * 1024 * 1024) break;
        char name[17];
        memcpy(name, hdr, 16);
        name[16] = '\0';
        for (int i = 15; i >= 0 && name[i] == ' '; i--) name[i] = '\0';

        long data_at = ftell(f);
        if (data_at < 0) break;

        if (strcmp(name, "//") == 0) {
            size_t take = (size_t)size < sizeof(strtab) - 1 ? (size_t)size : sizeof(strtab) - 1;
            if (fread(strtab, 1, take, f) != take) break;
            strtab[take] = '\0';
            strtab_len = take;
        } else {
            /* Resolve member name */
            char resolved[512];
            long name_prefix = 0; /* BSD #1/<len> */
            if (name[0] == '/' && isdigit((unsigned char)name[1])) {
                long off = strtol(name + 1, NULL, 10);
                if (off < 0 || (size_t)off >= strtab_len) { /* skip */ resolved[0] = '\0'; }
                else {
                    copy_str(resolved, sizeof(resolved), strtab + off);
                    char *nl = strchr(resolved, '\n');
                    if (nl) *nl = '\0';
                    size_t rl = strlen(resolved);
                    if (rl && resolved[rl - 1] == '/') resolved[rl - 1] = '\0';
                }
            } else if (strncmp(name, "#1/", 3) == 0) {
                name_prefix = strtol(name + 3, NULL, 10);
                if (name_prefix < 0 || name_prefix > 500 || name_prefix > size) break;
                if (fread(resolved, 1, (size_t)name_prefix, f) != (size_t)name_prefix) break;
                resolved[name_prefix] = '\0';
            } else {
                copy_str(resolved, sizeof(resolved), name);
                size_t rl = strlen(resolved);
                if (rl && resolved[rl - 1] == '/') resolved[rl - 1] = '\0';
            }
            if (strcmp(base_name(resolved), member) == 0) {
                /* Hash member bytes (excluding BSD name prefix). */
                if (fseek(f, data_at + name_prefix, SEEK_SET) != 0) break;
                cra_sha256_t ctx;
                cra_sha256_init(&ctx);
                long remaining = size - name_prefix;
                unsigned char buf[16384];
                while (remaining > 0) {
                    size_t want = remaining > (long)sizeof(buf) ? sizeof(buf) : (size_t)remaining;
                    size_t got = fread(buf, 1, want, f);
                    if (got == 0) { fclose(f); return -1; }
                    cra_sha256_update(&ctx, buf, got);
                    remaining -= (long)got;
                }
                unsigned char dig[32];
                cra_sha256_final(&ctx, dig);
                static const char HEX[] = "0123456789abcdef";
                for (int i = 0; i < 32; i++) {
                    sha256_hex[2*i] = HEX[dig[i] >> 4];
                    sha256_hex[2*i+1] = HEX[dig[i] & 15];
                }
                sha256_hex[64] = '\0';
                fclose(f);
                return 0;
            }
        }
        long next = data_at + size + (size & 1);
        if (fseek(f, next, SEEK_SET) != 0) break;
    }
    fclose(f);
    return -1;
}

static void hash_component(cra_graph_component_t *c, const char *search_dir) {
    char resolved[CRA_PATH_MAX];
    if (c->archive[0] && c->member[0]) {
        if (resolve_path(c->path, search_dir, resolved, sizeof(resolved)) &&
            hash_ar_member(resolved, c->member, c->sha256) == 0) {
            copy_str(c->hash_status, sizeof(c->hash_status), "hashed-archive-member");
            return;
        }
        copy_str(c->hash_status, sizeof(c->hash_status),
                 c->path[0] ? "unavailable-archive-not-located"
                            : "unavailable-no-path-in-map");
        return;
    }
    if (resolve_path(c->path, search_dir, resolved, sizeof(resolved)) &&
        cra_hash_file(resolved, c->sha256, NULL) == 0) {
        copy_str(c->hash_status, sizeof(c->hash_status), "hashed-object");
        return;
    }
    /* ccdb-only component: hash the source file we actually have.
     * Labelled as such — source hash, not object hash. */
    if (c->source[0] && resolve_path(c->source, search_dir, resolved, sizeof(resolved)) &&
        cra_hash_file(resolved, c->sha256, NULL) == 0) {
        copy_str(c->hash_status, sizeof(c->hash_status), "hashed-source");
        return;
    }
    copy_str(c->hash_status, sizeof(c->hash_status),
             c->path[0] || c->source[0] ? "unavailable-not-located"
                                        : "unavailable-no-path");
}

/* ---- finalize ---- */

static int cmp_component(const void *a, const void *b) {
    const cra_graph_component_t *x = a, *y = b;
    int r = strcmp(x->name, y->name);
    if (r) return r;
    r = strcmp(x->archive, y->archive);
    if (r) return r;
    r = strcmp(x->member, y->member);
    if (r) return r;
    return strcmp(x->source, y->source);
}

static void copy_identity_fields(cra_graph_component_t *dst,
                                 const cra_graph_component_t *src) {
    copy_str(dst->identity_name, sizeof(dst->identity_name), src->identity_name);
    copy_str(dst->version, sizeof(dst->version), src->version);
    copy_str(dst->purl, sizeof(dst->purl), src->purl);
    copy_str(dst->supplier, sizeof(dst->supplier), src->supplier);
    copy_str(dst->license, sizeof(dst->license), src->license);
    copy_str(dst->identity_source, sizeof(dst->identity_source),
             src->identity_source);
    dst->identity_known = src->identity_known;
}

int graph_finalize(cra_graph_t *g, const char *search_dir) {
    if (g->n > 1) qsort(g->items, g->n, sizeof(*g->items), cmp_component);
    /* Merge exact duplicates (same name+archive+member) after sort. */
    size_t w = 0;
    for (size_t i = 0; i < g->n; i++) {
        if (w > 0 && strcmp(g->items[w-1].name, g->items[i].name) == 0 &&
            strcmp(g->items[w-1].archive, g->items[i].archive) == 0 &&
            strcmp(g->items[w-1].member, g->items[i].member) == 0) {
            cra_graph_component_t *dst = &g->items[w-1], *src = &g->items[i];
            dst->origins |= src->origins;
            if (!dst->path[0]) copy_str(dst->path, sizeof(dst->path), src->path);
            if (!dst->source[0]) copy_str(dst->source, sizeof(dst->source), src->source);
            if (!dst->identity_known && src->identity_known) {
                copy_identity_fields(dst, src);
            } else if (dst->identity_known && src->identity_known &&
                       strcmp(dst->identity_source, "vendored") == 0 &&
                       src->identity_source[0] &&
                       strcmp(src->identity_source, "vendored") != 0) {
                /* Explicit package ownership beats a vendored path guess. */
                copy_identity_fields(dst, src);
            } else {
                if (!dst->supplier[0] && src->supplier[0])
                    copy_str(dst->supplier, sizeof(dst->supplier), src->supplier);
                if (!dst->license[0] && src->license[0])
                    copy_str(dst->license, sizeof(dst->license), src->license);
                if (!dst->identity_source[0] && src->identity_source[0])
                    copy_str(dst->identity_source, sizeof(dst->identity_source),
                             src->identity_source);
                if (!dst->purl[0] && src->purl[0]) {
                    copy_str(dst->purl, sizeof(dst->purl), src->purl);
                    if (src->identity_name[0])
                        copy_str(dst->identity_name, sizeof(dst->identity_name),
                                 src->identity_name);
                    if (src->version[0])
                        copy_str(dst->version, sizeof(dst->version), src->version);
                    dst->identity_known = 1;
                }
            }
            continue;
        }
        if (w != i) g->items[w] = g->items[i];
        w++;
    }
    g->n = w;

    for (size_t i = 0; i < g->n; i++) {
        cra_graph_component_t *c = &g->items[i];
        if (c->identity_known && !c->purl[0])
            graph_make_purl(c->identity_name, c->version, c->purl, sizeof(c->purl));
        hash_component(c, search_dir);
        /* Deterministic bom-ref from canonical identity string. This
         * is an identifier, not a content hash, and is never emitted
         * as one. */
        char canon[2600];
        snprintf(canon, sizeof(canon), "%s|%s|%s|%s",
                 c->name, c->archive, c->member, c->source);
        char hex[65];
        cra_sha256_hex(canon, strlen(canon), hex);
        snprintf(c->bom_ref, sizeof(c->bom_ref), "urn:cra-kit:component:%.16s", hex);
    }
    return 0;
}
