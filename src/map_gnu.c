// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * GNU ld / LLD linker-map parser.
 *
 * Extracts the objects that actually contributed to the link:
 *  - archive members:  /path/to/libc.a(printf.o)
 *  - plain objects:    /path/to/main.o   (trailing token of a line)
 *
 * Build-truth rule: objects listed under GNU ld's
 * "Discarded input sections" heading were garbage-collected
 * (--gc-sections) and did NOT contribute; they are excluded.
 *
 * Bounded and fail-closed: 256 MiB input cap, 8 KiB line cap,
 * component cap enforced with an error (never silent truncation).
 */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "parsers.h"

#define MAP_SIZE_CAP (256u * 1024u * 1024u)
#define LINE_BUF 8192

static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') b = p + 1;
    return b;
}

static int is_space(char c) { return c == ' ' || c == '\t'; }

/*
 * Find "path/lib.a(member.o)" anywhere in the line.
 * On success fills name="lib.a(member.o)", path="path/lib.a".
 * Returns 1 found, 0 not present, -1 malformed/over-long.
 */
static int extract_archive_member(const char *line, char *name, size_t name_sz,
                                  char *path, size_t path_sz) {
    const char *dot_a = strstr(line, ".a(");
    if (!dot_a) return 0;
    const char *close = strchr(dot_a, ')');
    if (!close) return -1;
    /* archive path token: walk left to whitespace */
    const char *start = dot_a;
    while (start > line && !is_space(*(start - 1))) start--;
    /* member: between '(' and ')', must look like an object file */
    const char *member = dot_a + 3;
    size_t member_len = (size_t)(close - member);
    if (member_len < 3 || member_len >= CRA_COMP_NAME_MAX) return -1;
    char member_buf[CRA_COMP_NAME_MAX];
    memcpy(member_buf, member, member_len);
    member_buf[member_len] = '\0';
    if (!strstr(member_buf, ".o") && !strstr(member_buf, ".obj")) return 0;
    if (strchr(member_buf, '/') || strchr(member_buf, ' ')) return 0;

    size_t path_len = (size_t)(dot_a - start) + 2; /* include ".a" */
    if (path_len >= path_sz) return -1;
    memcpy(path, start, path_len);
    path[path_len] = '\0';

    const char *archive_base = base_name(path);
    if (snprintf(name, name_sz, "%s(%s)", archive_base, member_buf) >= (int)name_sz)
        return -1;
    return 1;
}

/*
 * Trailing object token: "... /path/main.o" at end of line.
 * Fills name="main.o", path="/path/main.o".
 */
static int extract_object(const char *line, char *name, size_t name_sz,
                          char *path, size_t path_sz) {
    size_t len = strlen(line);
    while (len && (line[len-1] == '\n' || line[len-1] == '\r' ||
                   line[len-1] == ' ' || line[len-1] == '\t')) len--;
    if (len < 3) return 0;
    int is_obj = (len >= 2 && line[len-2] == '.' &&
                  (line[len-1] == 'o' || line[len-1] == 'O')) ||
                 (len >= 4 && strncmp(line + len - 4, ".obj", 4) == 0);
    if (!is_obj) return 0;
    const char *end = line + len;
    const char *tok = end;
    while (tok > line && !is_space(*(tok - 1))) tok--;
    if (*tok == '(' || strchr(tok, '(')) return 0; /* archive case */
    size_t tok_len = (size_t)(end - tok);
    if (tok_len >= path_sz) return -1;
    memcpy(path, tok, tok_len);
    path[tok_len] = '\0';
    if (snprintf(name, name_sz, "%s", base_name(path)) >= (int)name_sz) return -1;
    return 1;
}

/* LLD form: "build/main.o:(.text.main)" anywhere in the line. */
static int extract_lld_object(const char *line, char *name, size_t name_sz,
                              char *path, size_t path_sz) {
    const char *dot_o = strstr(line, ".o:(");
    if (!dot_o) dot_o = strstr(line, ".obj:(");
    if (!dot_o) return 0;
    const char *start = dot_o;
    while (start > line && !is_space(*(start - 1))) start--;
    size_t ext = (strncmp(dot_o, ".obj:(", 6) == 0) ? 4 : 2;
    size_t path_len = (size_t)(dot_o - start) + ext;
    if (path_len >= path_sz) return -1;
    memcpy(path, start, path_len);
    path[path_len] = '\0';
    if (strchr(path, '(')) return 0; /* archive member, handled elsewhere */
    if (snprintf(name, name_sz, "%s", base_name(path)) >= (int)name_sz) return -1;
    return 1;
}

static int already_have(cra_component_t *out, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++)
        if (strcmp(out[i].name, name) == 0) return 1;
    return 0;
}

int map_parse_gnu(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n) {
    if (out_n) *out_n = 0;
    if (!map_path || !*map_path) return 0; /* no map = 0 components */
    if (!out || cap == 0) return -1;
    struct stat st;
    FILE *f = fopen(map_path, "r");
    if (!f) return -1;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > MAP_SIZE_CAP) {
        fclose(f);
        return -1;
    }

    char line[LINE_BUF];
    size_t n = 0;
    int in_discarded = 0;
    int rc = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t llen = strlen(line);
        if (llen == sizeof(line) - 1 && line[llen - 1] != '\n' && !feof(f)) {
            rc = -1; /* over-long line: fail closed, do not guess */
            break;
        }
        /* Section tracking for GC-sections pruning. The discarded
         * list ends at the next top-level heading. */
        if (strncmp(line, "Discarded input sections", 24) == 0) {
            in_discarded = 1;
            continue;
        }
        if (in_discarded &&
            (strncmp(line, "Memory Configuration", 20) == 0 ||
             strncmp(line, "Linker script and memory map", 28) == 0 ||
             strncmp(line, "Archive member included", 23) == 0)) {
            in_discarded = 0;
        }
        if (in_discarded) continue;

        char name[CRA_COMP_NAME_MAX];
        char path[CRA_PATH_MAX];
        int found = extract_archive_member(line, name, sizeof(name), path, sizeof(path));
        if (found < 0) { rc = -1; break; }
        if (!found && (strstr(line, ".o") || strstr(line, ".obj"))) {
            found = extract_object(line, name, sizeof(name), path, sizeof(path));
            if (found < 0) { rc = -1; break; }
            if (!found) {
                found = extract_lld_object(line, name, sizeof(name), path, sizeof(path));
                if (found < 0) { rc = -1; break; }
            }
        }
        if (found && name[0] && !already_have(out, n, name)) {
            if (n >= cap || n >= CRA_MAP_MAX_COMPONENTS) { rc = -1; break; }
            snprintf(out[n].name, sizeof(out[n].name), "%s", name);
            snprintf(out[n].path, sizeof(out[n].path), "%s", path);
            n++;
        }
    }
    if (ferror(f)) rc = -1;
    fclose(f);
    if (rc != 0) return -1;
    if (out_n) *out_n = n;
    return 0;
}

int map_gnu_count_components(const char *map_path) {
    static cra_component_t buf[CRA_MAP_MAX_COMPONENTS];
    size_t n = 0;
    if (map_parse_gnu(map_path, buf, CRA_MAP_MAX_COMPONENTS, &n) != 0) return -1;
    return (int)n;
}
