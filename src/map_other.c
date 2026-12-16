// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * Generic linker-map fallback for toolchains that do not use a
 * GNU-style map (e.g. ARM armlink / Keil, IAR ILINK). Scans map lines
 * for whitespace-delimited object, archive or archive(member) tokens.
 * Only used when the GNU parser finds no components.
 */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "parsers.h"

#define MAP_SIZE_CAP (256u * 1024u * 1024u)
#define LINE_BUF 4096

static int already_have(cra_component_t *out, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++) if (strcmp(out[i].name, name) == 0) return 1;
    return 0;
}

static int token_to_component(const char *tok, size_t len, char *out, size_t out_sz) {
    char buf[CRA_COMP_NAME_MAX];
    char *paren, *arch;
    size_t blen, arch_len;
    int is_obj, is_ar;
    const char *base;

    while (len && (tok[len - 1] == ',' || tok[len - 1] == ';')) len--;
    if (len < 4 || len >= sizeof(buf)) return 0;
    memcpy(buf, tok, len);
    buf[len] = '\0';

    paren = strchr(buf, '(');
    if (paren) {
        char *close;
        if (!strstr(buf, ".a(")) return 0;
        close = strchr(paren, ')');
        if (!close || !strstr(paren, ".o")) return 0;
        arch_len = (size_t)(paren - buf);
        arch = buf;
        for (size_t i = 0; i < arch_len; i++)
            if (buf[i] == '/' || buf[i] == '\\') arch = buf + i + 1;
        snprintf(out, out_sz, "%s", arch);
        return 1;
    }

    blen = strlen(buf);
    is_obj = (blen > 2 && (strcmp(buf + blen - 2, ".o") == 0 ||
                           (blen > 4 && strcmp(buf + blen - 4, ".obj") == 0)));
    is_ar = (blen > 2 && strcmp(buf + blen - 2, ".a") == 0);
    if (!is_obj && !is_ar) return 0;
    base = buf;
    for (const char *p = buf; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    if (strlen(base) < 4) return 0;
    if (strncmp(base, ".o", 2) == 0 || strncmp(base, ".a", 2) == 0) return 0;
    snprintf(out, out_sz, "%s", base);
    return 1;
}

int map_parse_generic(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n) {
    if (out_n) *out_n = 0;
    if (!map_path || !*map_path) return 0;
    struct stat st;
    FILE *f = fopen(map_path, "r");
    if (!f) return -1;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > MAP_SIZE_CAP) {
        fclose(f);
        return -1;
    }
    char line[LINE_BUF];
    char name[CRA_COMP_NAME_MAX];
    size_t n = 0;
    while (fgets(line, sizeof(line), f)) {
        const char *p = line;
        while (*p) {
            const char *t;
            size_t tlen;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if (!*p) break;
            t = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
            tlen = (size_t)(p - t);
            if (token_to_component(t, tlen, name, sizeof(name))) {
                if (!already_have(out, n, name) && n < cap && n < CRA_MAP_MAX_COMPONENTS) {
                    snprintf(out[n].name, sizeof(out[n].name), "%s", name);
                    n++;
                }
            }
        }
    }
    fclose(f);
    if (out_n) *out_n = n;
    return 0;
}
