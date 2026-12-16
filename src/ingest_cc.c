// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * compile_commands.json + build.log ingest.
 *
 * The ccdb parser is a bounded scanner, not a general JSON library:
 * it walks string tokens and, per top-level object, captures the
 * "file", "directory", "output" and "command"/"arguments" values it
 * needs. Structure is validated enough to fail closed on truncation
 * (unbalanced braces / unterminated strings are errors).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include "ingest.h"

#define INGEST_CAP (64u * 1024u * 1024u)

static char *read_file(const char *path, size_t *out_len) {
    struct stat st;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > INGEST_CAP) {
        fclose(f);
        return NULL;
    }
    size_t len = (size_t)st.st_size;
    char *buf = malloc(len + 1);
    if (!buf) { fclose(f); return NULL; }
    if (len && fread(buf, 1, len, f) != len) { free(buf); fclose(f); return NULL; }
    fclose(f);
    buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}

/* Parse a JSON string starting at *pp (pointing at '"'). Writes the
 * unescaped value into out. Returns 0 and advances *pp past the
 * closing quote, or -1 on malformed/over-long string. */
static int json_string(const char **pp, char *out, size_t out_sz) {
    const char *p = *pp;
    if (*p != '"') return -1;
    p++;
    size_t w = 0;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\') {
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
                    /* Only ASCII \u00XX is materialized; other code
                     * points become '?' rather than guessing UTF-8
                     * for paths (fail-visible, not fail-silent). */
                    unsigned v = 0;
                    for (int i = 0; i < 4; i++) {
                        char h = *p++;
                        v <<= 4;
                        if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
                        else return -1;
                    }
                    c = (v < 0x80) ? (char)v : '?';
                    break;
                }
                default: return -1;
            }
        }
        if (w + 1 >= out_sz) return -1;
        out[w++] = c;
    }
    if (*p != '"') return -1;
    out[w] = '\0';
    *pp = p + 1;
    return 0;
}

static void skip_ws(const char **pp) {
    while (**pp == ' ' || **pp == '\t' || **pp == '\n' || **pp == '\r') (*pp)++;
}

/* Extract "-o <object>" (or "-o<object>") from a command string. */
static void object_from_command(const char *cmd, char *out, size_t out_sz) {
    out[0] = '\0';
    const char *p = cmd;
    while ((p = strstr(p, "-o")) != NULL) {
        int boundary_before = (p == cmd || p[-1] == ' ' || p[-1] == '\t' || p[-1] == '"');
        const char *v = p + 2;
        if (boundary_before && (*v == ' ' || *v == '\t')) {
            while (*v == ' ' || *v == '\t') v++;
        } else if (!boundary_before || !*v || *v == ' ') {
            p += 2;
            continue;
        }
        size_t w = 0;
        while (v[w] && v[w] != ' ' && v[w] != '\t' && v[w] != '"' && w + 1 < out_sz) {
            out[w] = v[w];
            w++;
        }
        out[w] = '\0';
        if (strstr(out, ".o") || strstr(out, ".obj")) return;
        out[0] = '\0';
        p += 2;
    }
}

int ingest_ccdb(const char *ccdb_path, cra_graph_t *g, int prune_unlinked,
                size_t *out_entries) {
    if (out_entries) *out_entries = 0;
    size_t len = 0;
    char *buf = read_file(ccdb_path, &len);
    if (!buf) return -1;

    const char *p = buf;
    skip_ws(&p);
    if (*p != '[') { free(buf); return -1; }
    p++;

    size_t entries = 0;
    int rc = 0;
    for (;;) {
        skip_ws(&p);
        if (*p == ']') { p++; break; }
        if (*p == ',') { p++; continue; }
        if (*p != '{') { rc = -1; break; }
        p++;
        char file[CRA_PATH_MAX] = "", directory[CRA_PATH_MAX] = "";
        char output[CRA_PATH_MAX] = "", command[4096] = "";
        int closed = 0;
        while (*p) {
            skip_ws(&p);
            if (*p == '}') { p++; closed = 1; break; }
            if (*p == ',') { p++; continue; }
            if (*p != '"') { rc = -1; break; }
            char key[64];
            if (json_string(&p, key, sizeof(key)) != 0) { rc = -1; break; }
            skip_ws(&p);
            if (*p != ':') { rc = -1; break; }
            p++;
            skip_ws(&p);
            if (*p == '"') {
                /* Capture values we care about; skip others (bounded). */
                char *dst = NULL;
                size_t dst_sz = 0;
                if (strcmp(key, "file") == 0) { dst = file; dst_sz = sizeof(file); }
                else if (strcmp(key, "directory") == 0) { dst = directory; dst_sz = sizeof(directory); }
                else if (strcmp(key, "output") == 0) { dst = output; dst_sz = sizeof(output); }
                else if (strcmp(key, "command") == 0) { dst = command; dst_sz = sizeof(command); }
                if (dst) {
                    if (json_string(&p, dst, dst_sz) != 0) { rc = -1; break; }
                } else {
                    char scratch[1024];
                    /* Long unknown strings: scan without storing. */
                    const char *save = p;
                    if (json_string(&p, scratch, sizeof(scratch)) != 0) {
                        /* retry with a manual skip for very long values */
                        p = save + 1;
                        int ok = 0;
                        while (*p) {
                            if (*p == '\\') { p += 2; continue; }
                            if (*p == '"') { p++; ok = 1; break; }
                            p++;
                        }
                        if (!ok) { rc = -1; break; }
                    }
                }
            } else if (*p == '[') {
                /* "arguments": [...] — collect into command buffer. */
                p++;
                size_t used = strlen(command);
                while (*p) {
                    skip_ws(&p);
                    if (*p == ']') { p++; break; }
                    if (*p == ',') { p++; continue; }
                    if (*p != '"') { rc = -1; break; }
                    char arg[1024];
                    if (json_string(&p, arg, sizeof(arg)) != 0) { rc = -1; break; }
                    size_t alen = strlen(arg);
                    if (used + alen + 2 < sizeof(command)) {
                        if (used) command[used++] = ' ';
                        memcpy(command + used, arg, alen);
                        used += alen;
                        command[used] = '\0';
                    }
                }
                if (rc) break;
            } else {
                /* number/bool/null: skip token */
                while (*p && *p != ',' && *p != '}') p++;
            }
        }
        if (rc) break;
        if (!closed) { rc = -1; break; }
        if (!file[0]) continue; /* entry without file: nothing to add */

        /* Resolve source path against directory for identity checks;
         * keep the as-written file for display determinism. */
        char source[CRA_PATH_MAX];
        if (file[0] != '/' && directory[0]) {
            size_t dl = strlen(directory), fl = strlen(file);
            if (dl + 1 + fl >= sizeof(source)) { rc = -1; break; }
            memcpy(source, directory, dl);
            source[dl] = '/';
            memcpy(source + dl + 1, file, fl + 1);
        } else {
            snprintf(source, sizeof(source), "%s", file);
        }

        char object[CRA_PATH_MAX];
        if (output[0]) snprintf(object, sizeof(object), "%s", output);
        else object_from_command(command, object, sizeof(object));

        if (graph_add_ccdb_entry(g, source, object, prune_unlinked) != 0) {
            rc = -1;
            break;
        }
        entries++;
    }
    free(buf);
    if (rc != 0) return -1;
    if (out_entries) *out_entries = entries;
    return 0;
}

/* ---- build.log ---- */

static int token_is_link_input(const char *tok) {
    size_t n = strlen(tok);
    if (n < 3) return 0;
    if (tok[0] == '-') return 0; /* flags, -lfoo resolved by map, not here */
    return (n >= 2 && tok[n-2] == '.' && (tok[n-1] == 'o' || tok[n-1] == 'O')) ||
           (n >= 4 && strcmp(tok + n - 4, ".obj") == 0) ||
           (n >= 2 && tok[n-2] == '.' && tok[n-1] == 'a');
}

int ingest_build_log(const char *log_path, cra_graph_t *g, size_t *out_tokens) {
    if (out_tokens) *out_tokens = 0;
    size_t len = 0;
    char *buf = read_file(log_path, &len);
    if (!buf) return -1;
    size_t tokens = 0;
    int rc = 0;
    char *p = buf;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;
        char *start = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        size_t tlen = (size_t)(p - start);
        if (tlen == 0 || tlen >= CRA_PATH_MAX) continue;
        char tok[CRA_PATH_MAX];
        memcpy(tok, start, tlen);
        tok[tlen] = '\0';
        /* strip surrounding quotes/punctuation from log noise */
        char *t = tok;
        while (*t == '"' || *t == '\'' || *t == '(') t++;
        size_t tl = strlen(t);
        while (tl && (t[tl-1] == '"' || t[tl-1] == '\'' || t[tl-1] == ')' ||
                      t[tl-1] == ',' || t[tl-1] == ';' || t[tl-1] == ':'))
            t[--tl] = '\0';
        if (token_is_link_input(t)) {
            if (graph_add_link_token(g, t) != 0) { rc = -1; break; }
            tokens++;
        }
    }
    free(buf);
    if (rc != 0) return -1;
    if (out_tokens) *out_tokens = tokens;
    return 0;
}
