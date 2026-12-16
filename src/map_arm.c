// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * Dedicated ARM armlink / Keil linker-map parser.
 *
 * armlink maps contain an "Image component sizes" section with tables
 * headed by "Object Name" and "Library Member Name". Rows are decimal
 * size columns followed by the object/archive-member token:
 *
 *   104   12   0   4   0   512   src/main.o
 *    36    0   0   4   0     0   C:\Keil\ARM\lib\libc_nano.a(printf.o)
 *
 * Totals rows ("Object Totals", "Library Totals", "Grand Totals") have
 * no object token and are ignored. The "Removing Unused input sections
 * from the image." list names objects/sections that were pruned:
 * removal-only entries are never added; an object/member that also has
 * an included component-size row stays in the component set.
 *
 * Bounded and fail-closed: 256 MiB input cap, 8 KiB line cap, component
 * cap enforced with an error (never silent truncation).
 */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "parsers.h"

#define MAP_SIZE_CAP (256u * 1024u * 1024u)
#define LINE_BUF 8192

typedef enum {
    ARM_STATE_NONE = 0,
    ARM_STATE_OBJECTS,
    ARM_STATE_LIBMEM,
    ARM_STATE_REMOVING
} arm_state_t;

static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') b = p + 1;
    return b;
}

static int is_hspace(char c) { return c == ' ' || c == '\t'; }

static char lower_ch(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static int ends_with_obj(const char *s, size_t len) {
    if (len >= 3 && s[len - 2] == '.' && lower_ch(s[len - 1]) == 'o') return 1;
    if (len >= 5 && s[len - 4] == '.' &&
        lower_ch(s[len - 3]) == 'o' && lower_ch(s[len - 2]) == 'b' &&
        lower_ch(s[len - 1]) == 'j') return 1;
    return 0;
}

/*
 * Convert an object/archive-member token to a component.
 * name is always basename-only ("main.o", "libc.a(printf.o)");
 * path preserves the map path ("dir/main.o") or archive path
 * ("dir/libc.a").
 * Returns 1 on success, 0 if not an object/member token, -1 on
 * over-long/malformed input (fail closed).
 */
static int token_to_component(const char *tok, size_t len,
                              char *name, size_t name_sz,
                              char *path, size_t path_sz) {
    if (len == 0) return 0;
    if (len >= CRA_PATH_MAX) return -1;

    char buf[CRA_PATH_MAX];
    memcpy(buf, tok, len);
    buf[len] = '\0';

    char *dot_a = strstr(buf, ".a(");
    if (dot_a) {
        char *open = dot_a + 2;
        char *close = strchr(open + 1, ')');
        if (!close) return -1;
        if (close[1] != '\0') return 0; /* not a pure archive-member token */
        const char *member = open + 1;
        size_t member_len = (size_t)(close - member);
        if (member_len == 0 || member_len >= CRA_COMP_NAME_MAX) return -1;
        if (!ends_with_obj(member, member_len)) return 0;
        if (strchr(member, '/') || strchr(member, '\\') ||
            strchr(member, ' ')) return 0;
        size_t path_len = (size_t)(dot_a - buf) + 2;
        if (path_len == 0 || path_len >= path_sz) return -1;
        memcpy(path, buf, path_len);
        path[path_len] = '\0';
        const char *archive_base = base_name(path);
        char member_buf[CRA_COMP_NAME_MAX];
        memcpy(member_buf, member, member_len);
        member_buf[member_len] = '\0';
        if (snprintf(name, name_sz, "%s(%s)", archive_base, member_buf) >=
            (int)name_sz) return -1;
        return 1;
    }

    if (strchr(buf, '(')) return 0;
    if (!ends_with_obj(buf, len)) return 0;
    if (len >= path_sz) return -1;
    memcpy(path, buf, len);
    path[len] = '\0';
    const char *base = base_name(path);
    if (strlen(base) < 3) return 0;
    if (snprintf(name, name_sz, "%s", base) >= (int)name_sz) return -1;
    return 1;
}

/* Return 1 if line is a component-size table row (>=2 decimal columns
 * followed by a final token). Copies the final token to tok_out. */
static int parse_numeric_row(const char *line, char *tok_out, size_t tok_sz) {
    const char *start = line;
    while (is_hspace(*start)) start++;
    size_t len = strlen(start);
    while (len && is_hspace(start[len - 1])) len--;
    if (len == 0) return 0;

    const char *end = start + len;
    const char *last = end;
    while (last > start && !is_hspace(*(last - 1))) last--;
    if (last == start) return 0;
    if (!is_hspace(*(last - 1))) return 0;
    size_t last_len = (size_t)(end - last);
    if (last_len == 0 || last_len >= tok_sz) return -1;

    /* Every token before the final one must be a decimal number. */
    size_t numeric = 0;
    const char *p = start;
    while (p < last) {
        while (p < last && is_hspace(*p)) p++;
        if (p >= last) break;
        const char *t = p;
        while (p < last && !is_hspace(*p)) p++;
        size_t tlen = (size_t)(p - t);
        if (tlen == 0) return 0;
        for (size_t i = 0; i < tlen; i++)
            if (t[i] < '0' || t[i] > '9') return 0;
        numeric++;
    }
    if (numeric < 2) return 0;
    memcpy(tok_out, last, last_len);
    tok_out[last_len] = '\0';
    return 1;
}

/*
 * Parse a "Removing <object>(section), (N bytes)." line.
 * Accepts "Removing main.o(i.sec), ..." and
 * "Removing lib.a(m.o)(i.sec)" and produces the component token.
 * Returns 1 found, 0 not a removal entry, -1 malformed/over-long.
 */
static int parse_removal_line(const char *tline,
                              char *name, size_t name_sz,
                              char *path, size_t path_sz) {
    if (strncmp(tline, "Removing", 8) != 0) return 0;
    const char *p = tline + 8;
    if (!is_hspace(*p)) return 0;
    while (is_hspace(*p)) p++;
    const char *tok = p;
    while (*p && !is_hspace(*p) && *p != ',') p++;
    size_t len = (size_t)(p - tok);
    while (len && (tok[len - 1] == ',' || tok[len - 1] == ';')) len--;
    if (len && tok[len - 1] == '.') len--;
    if (len == 0) return 0;
    if (len >= CRA_PATH_MAX) return -1;

    char buf[CRA_PATH_MAX];
    memcpy(buf, tok, len);
    buf[len] = '\0';

    char *dot_a = strstr(buf, ".a(");
    if (dot_a) {
        char *open = dot_a + 2;
        char *close = strchr(open + 1, ')');
        if (!close) return -1;
        const char *member = open + 1;
        size_t member_len = (size_t)(close - member);
        if (member_len == 0 || member_len >= CRA_COMP_NAME_MAX) return -1;
        if (!ends_with_obj(member, member_len)) return 0;
        if (strchr(member, '/') || strchr(member, '\\') ||
            strchr(member, ' ')) return 0;
        size_t path_len = (size_t)(dot_a - buf) + 2;
        if (path_len >= path_sz) return -1;
        memcpy(path, buf, path_len);
        path[path_len] = '\0';
        char member_buf[CRA_COMP_NAME_MAX];
        memcpy(member_buf, member, member_len);
        member_buf[member_len] = '\0';
        if (snprintf(name, name_sz, "%s(%s)", base_name(path), member_buf) >=
            (int)name_sz) return -1;
        return 1;
    }

    char *paren = strchr(buf, '(');
    if (paren) {
        len = (size_t)(paren - buf);
        buf[len] = '\0';
    }
    return token_to_component(buf, len, name, name_sz, path, path_sz);
}

static int already_have(cra_component_t *out, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++)
        if (strcmp(out[i].name, name) == 0) return (int)i + 1;
    return 0;
}

int map_is_armlink(const char *map_path) {
    if (!map_path || !*map_path) return 0;
    struct stat st;
    FILE *f = fopen(map_path, "r");
    if (!f) return 0;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > MAP_SIZE_CAP) {
        fclose(f);
        return 0;
    }
    char line[LINE_BUF];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "Image component sizes") ||
            strstr(line, "Object Name") ||
            strstr(line, "Library Member Name") ||
            strstr(line, "Object Totals") ||
            strstr(line, "Removing Unused input sections")) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

int map_parse_armlink(const char *map_path, cra_component_t *out, size_t cap,
                      size_t *out_n) {
    if (out_n) *out_n = 0;
    if (!map_path || !*map_path) return 0;
    if (!out || cap == 0) return -1;
    struct stat st;
    FILE *f = fopen(map_path, "r");
    if (!f) return -1;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > MAP_SIZE_CAP) {
        fclose(f);
        return -1;
    }

    static char removed[CRA_MAP_MAX_COMPONENTS][CRA_COMP_NAME_MAX];
    size_t removed_n = 0;
    char line[LINE_BUF];
    char tok[CRA_PATH_MAX];
    char name[CRA_COMP_NAME_MAX];
    char path[CRA_PATH_MAX];
    arm_state_t state = ARM_STATE_NONE;
    size_t n = 0;
    int rc = 0;

    while (fgets(line, sizeof(line), f)) {
        size_t llen = strlen(line);
        if (llen == sizeof(line) - 1 && line[llen - 1] != '\n' && !feof(f)) {
            rc = -1; /* over-long line: fail closed */
            break;
        }
        size_t ll = llen;
        while (ll && (line[ll - 1] == '\n' || line[ll - 1] == '\r')) line[--ll] = '\0';

        const char *tline = line;
        while (*tline == ' ' || *tline == '\t') tline++;

        if (*tline == '\0') continue;

        if (strstr(tline, "Removing Unused input sections")) {
            state = ARM_STATE_REMOVING;
            continue;
        }
        if (strstr(tline, "Image component sizes")) {
            state = ARM_STATE_NONE;
            continue;
        }
        if (strstr(tline, "Library Member Name")) {
            state = ARM_STATE_LIBMEM;
            continue;
        }
        if (strstr(tline, "Object Name")) {
            state = ARM_STATE_OBJECTS;
            continue;
        }
        if (strstr(tline, "Library Name") ||
            strstr(tline, "Object Totals") ||
            strstr(tline, "Library Totals") ||
            strstr(tline, "Grand Totals")) {
            state = ARM_STATE_NONE;
            continue;
        }

        /* Dashed/equals separator lines carry no data. */
        {
            int sep = 1;
            for (const char *p = tline; *p; p++) {
                if (*p != '-' && *p != '=' && *p != ' ' && *p != '\t') {
                    sep = 0;
                    break;
                }
            }
            if (sep) continue;
        }

        if (state == ARM_STATE_OBJECTS || state == ARM_STATE_LIBMEM) {
            int r = parse_numeric_row(tline, tok, sizeof(tok));
            if (r < 0) { rc = -1; break; }
            if (r > 0) {
                int tr = token_to_component(tok, strlen(tok), name, sizeof(name),
                                            path, sizeof(path));
                if (tr < 0) { rc = -1; break; }
                if (tr > 0) {
                    int idx = already_have(out, n, name);
                    if (idx) {
                        if (!out[idx - 1].path[0] && path[0])
                            snprintf(out[idx - 1].path, sizeof(out[idx - 1].path),
                                     "%s", path);
                    } else {
                        if (n >= cap || n >= CRA_MAP_MAX_COMPONENTS) {
                            rc = -1;
                            break;
                        }
                        snprintf(out[n].name, sizeof(out[n].name), "%s", name);
                        snprintf(out[n].path, sizeof(out[n].path), "%s", path);
                        n++;
                    }
                }
            }
            continue;
        }

        if (state == ARM_STATE_REMOVING) {
            if (strncmp(tline, "Removing", 8) == 0 &&
                (tline[8] == ' ' || tline[8] == '\t')) {
                int rr = parse_removal_line(tline, name, sizeof(name),
                                            path, sizeof(path));
                if (rr < 0) { rc = -1; break; }
                if (rr > 0) {
                    int seen = 0;
                    for (size_t i = 0; i < removed_n; i++)
                        if (strcmp(removed[i], name) == 0) { seen = 1; break; }
                    if (!seen) {
                        if (removed_n >= CRA_MAP_MAX_COMPONENTS) {
                            rc = -1;
                            break;
                        }
                        snprintf(removed[removed_n], sizeof(removed[removed_n]),
                                 "%s", name);
                        removed_n++;
                    }
                }
            } else {
                /* A non-removal line ends the removal list. */
                state = ARM_STATE_NONE;
            }
            continue;
        }
    }
    if (ferror(f)) rc = -1;
    fclose(f);
    if (rc != 0) return -1;
    /* Included component-size rows always win over removal entries:
     * objects with an included row are already in out, while objects
     * that appear only in "Removing ..." were never added. */
    (void)removed;
    (void)removed_n;
    if (out_n) *out_n = n;
    return 0;
}
