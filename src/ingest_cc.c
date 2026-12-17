// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * compile_commands.json + build.log ingest.
 *
 * compile_commands.json is read with the shared strict JSON parser
 * (json.h): each entry's "file", "directory", "output", "command" and
 * "arguments" values are taken as written; malformed JSON, a non-string
 * field or an over-long path fails closed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include "ingest.h"
#include "json.h"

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

static int is_object_name(const char *s) {
    return strstr(s, ".o") || strstr(s, ".obj");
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
        if (is_object_name(out)) return;
        out[0] = '\0';
        p += 2;
    }
}

/* Extract the object from an "arguments" array: "-o", "<object>" or
 * "-o<object>". Returns -1 on a non-string or over-long element. */
static int object_from_arguments(const cra_json_t *d, int args, char *out, size_t out_sz) {
    out[0] = '\0';
    for (int a = cra_json_first(d, args); a >= 0; a = cra_json_next(d, a)) {
        const char *v = cra_json_str(d, a), *obj = NULL;
        if (!v) return -1;
        if (strcmp(v, "-o") == 0) {
            int n = cra_json_next(d, a);
            obj = n >= 0 ? cra_json_str(d, n) : NULL;
            if (!obj) return -1;
            a = n;
        } else if (strncmp(v, "-o", 2) == 0) {
            obj = v + 2;
        }
        if (obj && is_object_name(obj)) {
            if (strlen(obj) >= out_sz) return -1;
            snprintf(out, out_sz, "%s", obj);
            return 0;
        }
    }
    return 0;
}

int ingest_ccdb(const char *ccdb_path, cra_graph_t *g, int prune_unlinked,
                size_t *out_entries) {
    if (out_entries) *out_entries = 0;
    size_t len = 0;
    char *buf = read_file(ccdb_path, &len);
    if (!buf) return -1;

    cra_json_t d;
    if (cra_json_parse(&d, buf, len, 0) != 0 || cra_json_type(&d, d.root) != CRA_JARR) {
        if (d.nodes) cra_json_free(&d);
        free(buf);
        return -1;
    }

    size_t entries = 0;
    int rc = 0;
    for (int e = cra_json_first(&d, d.root); e >= 0; e = cra_json_next(&d, e)) {
        char file[CRA_PATH_MAX] = "", directory[CRA_PATH_MAX] = "";
        char output[CRA_PATH_MAX] = "", argobj[CRA_PATH_MAX] = "";
        const char *command = "";
        int cmd = cra_json_get(&d, e, "command");
        int args = cra_json_get(&d, e, "arguments");
        if (cra_json_type(&d, e) != CRA_JOBJ ||
            cra_json_copy(&d, e, "file", file, sizeof file) < 0 ||
            cra_json_copy(&d, e, "directory", directory, sizeof directory) < 0 ||
            cra_json_copy(&d, e, "output", output, sizeof output) < 0 ||
            (cmd >= 0 && !cra_json_str(&d, cmd)) ||
            (args >= 0 && (cra_json_type(&d, args) != CRA_JARR ||
                           object_from_arguments(&d, args, argobj, sizeof argobj) != 0))) {
            rc = -1;
            break;
        }
        if (cmd >= 0) command = cra_json_str(&d, cmd);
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
        else if (argobj[0]) snprintf(object, sizeof(object), "%s", argobj);
        else object_from_command(command, object, sizeof(object));

        if (graph_add_ccdb_entry(g, source, object, prune_unlinked) != 0) {
            rc = -1;
            break;
        }
        entries++;
    }
    cra_json_free(&d);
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
