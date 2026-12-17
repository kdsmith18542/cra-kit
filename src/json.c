// SPDX-License-Identifier: Apache-2.0
/*
 * json.c — strict, bounded JSON DOM parser (see json.h).
 */
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include "json.h"

typedef struct {
    const char *p, *end;
    cra_json_t *d;
    int depth;
    int err;
} jctx_t;

static void ws(jctx_t *c) {
    while (c->p < c->end &&
           (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r'))
        c->p++;
}

static int newnode(jctx_t *c, int type) {
    cra_json_t *d = c->d;
    if (d->n >= d->max) { c->err = 1; return -1; }
    if (d->n >= d->cap) {
        int ncap = d->cap ? d->cap * 2 : 256;
        if (ncap > d->max) ncap = d->max;
        cra_jnode_t *nn = realloc(d->nodes, sizeof(*nn) * (size_t)ncap);
        if (!nn) { c->err = 1; return -1; }
        d->nodes = nn;
        d->cap = ncap;
    }
    cra_jnode_t *x = &d->nodes[d->n];
    memset(x, 0, sizeof *x);
    x->type = type;
    x->first = x->next = -1;
    return d->n++;
}

static int hex4(jctx_t *c, unsigned *out) {
    unsigned v = 0;
    if (c->end - c->p < 4) return -1;
    for (int i = 0; i < 4; i++) {
        unsigned char h = (unsigned char)c->p[i];
        unsigned dv;
        if (h >= '0' && h <= '9') dv = h - '0';
        else if (h >= 'a' && h <= 'f') dv = h - 'a' + 10;
        else if (h >= 'A' && h <= 'F') dv = h - 'A' + 10;
        else return -1;
        v = (v << 4) | dv;
    }
    c->p += 4;
    *out = v;
    return 0;
}

/* Parses a string at c->p (which must be '"'); returns malloc'd UTF-8. */
static char *parse_string(jctx_t *c, size_t *outlen) {
    const char *s;
    size_t cap, n = 0;
    char *out;
    if (c->p >= c->end || *c->p != '"') { c->err = 1; return NULL; }
    c->p++;
    s = c->p;
    while (s < c->end && *s != '"') s += (*s == '\\' && s + 1 < c->end) ? 2 : 1;
    if (s >= c->end) { c->err = 1; return NULL; }
    cap = (size_t)(s - c->p) + 1; /* decoded form is never longer */
    out = malloc(cap);
    if (!out) { c->err = 1; return NULL; }
    while (c->p < c->end && *c->p != '"') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch < 0x20) goto bad;
        if (ch != '\\') { out[n++] = (char)ch; c->p++; continue; }
        c->p++;
        if (c->p >= c->end) goto bad;
        switch (*c->p++) {
        case '"': out[n++] = '"'; break;
        case '\\': out[n++] = '\\'; break;
        case '/': out[n++] = '/'; break;
        case 'b': out[n++] = '\b'; break;
        case 'f': out[n++] = '\f'; break;
        case 'n': out[n++] = '\n'; break;
        case 'r': out[n++] = '\r'; break;
        case 't': out[n++] = '\t'; break;
        case 'u': {
            unsigned u, lo;
            if (hex4(c, &u) != 0 || u == 0) goto bad;
            if (u >= 0xDC00 && u <= 0xDFFF) goto bad;
            if (u >= 0xD800 && u <= 0xDBFF) {
                if (c->end - c->p < 6 || c->p[0] != '\\' || c->p[1] != 'u') goto bad;
                c->p += 2;
                if (hex4(c, &lo) != 0 || lo < 0xDC00 || lo > 0xDFFF) goto bad;
                u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
            }
            /* \uXXXX is 6 bytes (12 for a pair); UTF-8 needs at most 4. */
            if (u < 0x80) out[n++] = (char)u;
            else if (u < 0x800) {
                out[n++] = (char)(0xC0 | (u >> 6));
                out[n++] = (char)(0x80 | (u & 0x3F));
            } else if (u < 0x10000) {
                out[n++] = (char)(0xE0 | (u >> 12));
                out[n++] = (char)(0x80 | ((u >> 6) & 0x3F));
                out[n++] = (char)(0x80 | (u & 0x3F));
            } else {
                out[n++] = (char)(0xF0 | (u >> 18));
                out[n++] = (char)(0x80 | ((u >> 12) & 0x3F));
                out[n++] = (char)(0x80 | ((u >> 6) & 0x3F));
                out[n++] = (char)(0x80 | (u & 0x3F));
            }
            break;
        }
        default: goto bad;
        }
    }
    if (c->p >= c->end) goto bad;
    c->p++; /* closing quote */
    out[n] = '\0';
    *outlen = n;
    return out;
bad:
    free(out);
    c->err = 1;
    return NULL;
}

static int parse_value(jctx_t *c);

static int keycmp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int dup_keys(const cra_json_t *d, int obj, int count) {
    char **keys;
    int i = 0, dup = 0;
    if (count < 2) return 0;
    if (count <= 8) {
        for (int a = d->nodes[obj].first; a >= 0; a = d->nodes[a].next)
            for (int b = d->nodes[a].next; b >= 0; b = d->nodes[b].next)
                if (strcmp(d->nodes[a].key, d->nodes[b].key) == 0) return 1;
        return 0;
    }
    keys = malloc(sizeof(char *) * (size_t)count);
    if (!keys) return 1;
    for (int m = d->nodes[obj].first; m >= 0; m = d->nodes[m].next) keys[i++] = d->nodes[m].key;
    qsort(keys, (size_t)count, sizeof(char *), keycmp);
    for (i = 1; i < count; i++)
        if (strcmp(keys[i - 1], keys[i]) == 0) { dup = 1; break; }
    free(keys);
    return dup;
}

static int parse_object(jctx_t *c) {
    int obj = newnode(c, CRA_JOBJ), last = -1, count = 0;
    if (obj < 0) return -1;
    c->p++; /* '{' */
    ws(c);
    if (c->p < c->end && *c->p == '}') { c->p++; return obj; }
    for (;;) {
        size_t klen;
        char *key;
        int val;
        ws(c);
        key = parse_string(c, &klen);
        if (!key) return -1;
        ws(c);
        if (c->p >= c->end || *c->p != ':') { free(key); c->err = 1; return -1; }
        c->p++;
        val = parse_value(c);
        if (val < 0) { free(key); return -1; }
        c->d->nodes[val].key = key;
        if (last < 0) c->d->nodes[obj].first = val;
        else c->d->nodes[last].next = val;
        last = val;
        count++;
        ws(c);
        if (c->p < c->end && *c->p == ',') { c->p++; continue; }
        if (c->p < c->end && *c->p == '}') { c->p++; break; }
        c->err = 1;
        return -1;
    }
    if (dup_keys(c->d, obj, count)) { c->err = 1; return -1; }
    return obj;
}

static int parse_array(jctx_t *c) {
    int arr = newnode(c, CRA_JARR), last = -1;
    if (arr < 0) return -1;
    c->p++; /* '[' */
    ws(c);
    if (c->p < c->end && *c->p == ']') { c->p++; return arr; }
    for (;;) {
        int val = parse_value(c);
        if (val < 0) return -1;
        if (last < 0) c->d->nodes[arr].first = val;
        else c->d->nodes[last].next = val;
        last = val;
        ws(c);
        if (c->p < c->end && *c->p == ',') { c->p++; continue; }
        if (c->p < c->end && *c->p == ']') { c->p++; return arr; }
        c->err = 1;
        return -1;
    }
}

static int isdig(const jctx_t *c) { return c->p < c->end && *c->p >= '0' && *c->p <= '9'; }

static int parse_number(jctx_t *c) {
    const char *st = c->p;
    int node;
    if (c->p < c->end && *c->p == '-') c->p++;
    if (!isdig(c)) { c->err = 1; return -1; }
    if (*c->p == '0') c->p++;
    else while (isdig(c)) c->p++;
    if (c->p < c->end && *c->p == '.') {
        c->p++;
        if (!isdig(c)) { c->err = 1; return -1; }
        while (isdig(c)) c->p++;
    }
    if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
        c->p++;
        if (c->p < c->end && (*c->p == '+' || *c->p == '-')) c->p++;
        if (!isdig(c)) { c->err = 1; return -1; }
        while (isdig(c)) c->p++;
    }
    node = newnode(c, CRA_JNUM);
    if (node < 0) return -1;
    size_t n = (size_t)(c->p - st);
    char *s = malloc(n + 1);
    if (!s) { c->err = 1; return -1; }
    memcpy(s, st, n);
    s[n] = '\0';
    c->d->nodes[node].s = s;
    c->d->nodes[node].slen = n;
    return node;
}

static int literal(jctx_t *c, const char *word, int type, int bval) {
    size_t n = strlen(word);
    if ((size_t)(c->end - c->p) < n || memcmp(c->p, word, n) != 0) { c->err = 1; return -1; }
    c->p += n;
    int node = newnode(c, type);
    if (node >= 0) c->d->nodes[node].bval = bval;
    return node;
}

static int parse_value(jctx_t *c) {
    int r = -1;
    ws(c);
    if (c->err || c->p >= c->end) { c->err = 1; return -1; }
    if (++c->depth > CRA_JSON_MAX_DEPTH) { c->err = 1; return -1; }
    switch (*c->p) {
    case '{': r = parse_object(c); break;
    case '[': r = parse_array(c); break;
    case '"': {
        size_t n;
        char *s = parse_string(c, &n);
        if (!s) break;
        r = newnode(c, CRA_JSTR);
        if (r < 0) { free(s); break; }
        c->d->nodes[r].s = s;
        c->d->nodes[r].slen = n;
        break;
    }
    case 't': r = literal(c, "true", CRA_JBOOL, 1); break;
    case 'f': r = literal(c, "false", CRA_JBOOL, 0); break;
    case 'n': r = literal(c, "null", CRA_JNULL, 0); break;
    default:
        if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) r = parse_number(c);
        else c->err = 1;
    }
    c->depth--;
    return c->err ? -1 : r;
}

void cra_json_free(cra_json_t *doc) {
    if (!doc) return;
    for (int i = 0; i < doc->n; i++) {
        free(doc->nodes[i].s);
        free(doc->nodes[i].key);
    }
    free(doc->nodes);
    memset(doc, 0, sizeof *doc);
    doc->root = -1;
}

int cra_json_parse(cra_json_t *doc, const char *text, size_t len, int max_nodes) {
    jctx_t c;
    memset(doc, 0, sizeof *doc);
    doc->root = -1;
    doc->max = max_nodes > 0 ? max_nodes : CRA_JSON_DEFAULT_NODES;
    if (!text || memchr(text, '\0', len)) return -1;
    c.p = text;
    c.end = text + len;
    c.d = doc;
    c.depth = 0;
    c.err = 0;
    doc->root = parse_value(&c);
    if (!c.err && doc->root >= 0) {
        ws(&c);
        if (c.p == c.end) return 0;
    }
    cra_json_free(doc);
    return -1;
}

int cra_json_valid(const char *text, size_t len) {
    cra_json_t d;
    if (cra_json_parse(&d, text, len, 0) != 0) return 0;
    cra_json_free(&d);
    return 1;
}

int cra_json_type(const cra_json_t *d, int node) {
    if (!d || node < 0 || node >= d->n) return -1;
    return d->nodes[node].type;
}

int cra_json_get(const cra_json_t *d, int obj, const char *key) {
    if (cra_json_type(d, obj) != CRA_JOBJ) return -1;
    for (int m = d->nodes[obj].first; m >= 0; m = d->nodes[m].next)
        if (strcmp(d->nodes[m].key, key) == 0) return m;
    return -1;
}

const char *cra_json_str(const cra_json_t *d, int node) {
    if (cra_json_type(d, node) != CRA_JSTR) return NULL;
    return d->nodes[node].s;
}

int cra_json_first(const cra_json_t *d, int node) {
    int t = cra_json_type(d, node);
    if (t != CRA_JARR && t != CRA_JOBJ) return -1;
    return d->nodes[node].first;
}

int cra_json_next(const cra_json_t *d, int node) {
    if (cra_json_type(d, node) < 0) return -1;
    return d->nodes[node].next;
}

int cra_json_count(const cra_json_t *d, int node) {
    int n = 0;
    for (int m = cra_json_first(d, node); m >= 0; m = d->nodes[m].next) n++;
    return n;
}

int cra_json_long(const cra_json_t *d, int node, long *out) {
    const char *s;
    char *e;
    long v;
    if (cra_json_type(d, node) != CRA_JNUM) return -1;
    s = d->nodes[node].s;
    if (strpbrk(s, ".eE")) return -1;
    errno = 0;
    v = strtol(s, &e, 10);
    if (errno == ERANGE || *e) return -1;
    *out = v;
    return 0;
}

int cra_json_copy(const cra_json_t *d, int obj, const char *key,
                  char *out, size_t outsz) {
    int m = cra_json_get(d, obj, key);
    if (outsz) out[0] = '\0';
    if (m < 0) return 0;
    if (d->nodes[m].type != CRA_JSTR || d->nodes[m].slen >= outsz) return -1;
    memcpy(out, d->nodes[m].s, d->nodes[m].slen + 1);
    return 1;
}
