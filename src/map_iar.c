// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
/*
 * Dedicated IAR ILINK linker-map parser.
 *
 * The build-truth section is "*** MODULE SUMMARY": rows carry a
 * module/object token followed by numeric columns (ro code / ro data /
 * rw data):
 *
 *     Module                    ro code  ro data  rw data
 *     ------                    -------  -------  -------
 *     main.o                         104        0        4
 *     libfoo.a: [2]
 *       member.o                      36        0        0
 *
 * Library parent headers ("libfoo.a: [2]") scope the following more
 * indented member rows, producing "libfoo.a(member.o)" components with
 * the archive path preserved in path[] for hashing. Totals, header
 * repeats, and banners (*** ENTRY LIST, etc.) are ignored.
 * PLACEMENT SUMMARY rows (address/size columns ending in a module token
 * with optional [n] annotation) are also parsed conservatively, since
 * some trimmed IAR maps only carry module names there.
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
    IAR_STATE_NONE = 0,
    IAR_STATE_PLACEMENT,
    IAR_STATE_MODULE
} iar_state_t;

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

static int all_digits(const char *s, size_t len) {
    if (len == 0) return 0;
    for (size_t i = 0; i < len; i++)
        if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}

/* Strip a trailing "[123]" annotation from s[0..len). */
static size_t strip_annotation(const char *s, size_t len) {
    if (len < 3 || s[len - 1] != ']') return len;
    size_t i = len - 1;
    size_t j = i;
    while (j > 0 && s[j - 1] >= '0' && s[j - 1] <= '9') j--;
    if (j < i && j > 0 && s[j - 1] == '[') return j - 1;
    return len;
}

static size_t leading_indent(const char *s) {
    size_t cols = 0;
    while (*s == ' ' || *s == '\t') {
        cols += (*s == '\t') ? 4u : 1u;
        s++;
    }
    return cols;
}

/* Convert an object/archive-member token to a component (basename name,
 * as-written path). Returns 1 found, 0 ignore, -1 fail-closed. */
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
        if (close[1] != '\0') return 0;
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
        char member_buf[CRA_COMP_NAME_MAX];
        memcpy(member_buf, member, member_len);
        member_buf[member_len] = '\0';
        if (snprintf(name, name_sz, "%s(%s)", base_name(path), member_buf) >=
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

static int add_component(cra_component_t *out, size_t *n, size_t cap,
                         const char *name, const char *path) {
    for (size_t i = 0; i < *n; i++) {
        if (strcmp(out[i].name, name) == 0) {
            if (!out[i].path[0] && path[0])
                snprintf(out[i].path, sizeof(out[i].path), "%s", path);
            return 0;
        }
    }
    if (*n >= cap || *n >= CRA_MAP_MAX_COMPONENTS) return -1;
    snprintf(out[*n].name, sizeof(out[*n].name), "%s", name);
    snprintf(out[*n].path, sizeof(out[*n].path), "%s", path);
    (*n)++;
    return 0;
}

/*
 * Recognize a library parent line:
 *   libfoo.a:  [2]
 *   C:\IAR\lib\dl7M_tln.a: [3]
 *   libfoo.a [2]:
 * Returns 1 and fills archive path, 0 not a parent, -1 over-long.
 */
static int parse_library_parent(const char *tline, char *archive,
                                size_t archive_sz) {
    const char *p = tline;
    const char *t0 = p;
    while (*p && !is_hspace(*p)) p++;
    size_t tlen = (size_t)(p - t0);
    if (tlen == 0 || tlen >= CRA_PATH_MAX) return tlen >= CRA_PATH_MAX ? -1 : 0;
    char tok[CRA_PATH_MAX];
    memcpy(tok, t0, tlen);
    tok[tlen] = '\0';

    size_t tl = tlen;
    int had_colon = 0;
    if (tl && tok[tl - 1] == ':') {
        had_colon = 1;
        tok[--tl] = '\0';
    }
    tl = strip_annotation(tok, tl);
    tok[tl] = '\0';
    if (!(tl >= 3 && tok[tl - 2] == '.' && tok[tl - 1] == 'a')) return 0;

    if (!had_colon) {
        const char *q = p;
        while (is_hspace(*q)) q++;
        if (*q == '[') {
            const char *rb = strchr(q, ']');
            if (rb && all_digits(q + 1, (size_t)(rb - (q + 1)))) {
                q = rb + 1;
                while (is_hspace(*q)) q++;
                if (*q == ':') had_colon = 1;
            }
        }
    }
    if (!had_colon) return 0;
    if (tl >= archive_sz) return -1;
    memcpy(archive, tok, tl);
    archive[tl] = '\0';
    return 1;
}

/*
 * Parse a MODULE SUMMARY row: <token> [ [n] ] <numeric>...
 * Returns 1 with name/path, 0 if not a module row, -1 fail-closed.
 */
static int parse_module_row(const char *tline, int have_parent,
                            const char *parent_archive,
                            char *name, size_t name_sz,
                            char *path, size_t path_sz) {
    const char *p = tline;
    const char *t0 = p;
    while (*p && !is_hspace(*p)) p++;
    size_t tlen = (size_t)(p - t0);
    size_t clen = strip_annotation(t0, tlen);
    if (clen == 0) return 0;
    if (clen >= CRA_PATH_MAX) return -1;
    char tok[CRA_PATH_MAX];
    memcpy(tok, t0, clen);
    tok[clen] = '\0';

    int is_member_token = strstr(tok, ".a(") != NULL;
    if (!is_member_token && !ends_with_obj(tok, clen)) return 0;

    const char *q = p;
    while (is_hspace(*q)) q++;
    if (*q == '[') {
        const char *rb = strchr(q, ']');
        if (!rb || !all_digits(q + 1, (size_t)(rb - (q + 1)))) return 0;
        q = rb + 1;
    }
    size_t numeric = 0;
    while (*q) {
        while (is_hspace(*q)) q++;
        if (!*q) break;
        const char *nt = q;
        while (*q && !is_hspace(*q)) q++;
        size_t nlen = (size_t)(q - nt);
        if (nlen >= 3 && nt[0] == '[' && nt[nlen - 1] == ']' &&
            all_digits(nt + 1, nlen - 2)) continue;
        if (!all_digits(nt, nlen)) return 0;
        numeric++;
    }
    if (numeric == 0) return 0;

    if (is_member_token) {
        return token_to_component(tok, clen, name, name_sz, path, path_sz);
    }
    if (have_parent) {
        const char *ab = base_name(parent_archive);
        const char *mb = base_name(tok);
        if (snprintf(name, name_sz, "%s(%s)", ab, mb) >= (int)name_sz) return -1;
        if (snprintf(path, path_sz, "%s", parent_archive) >= (int)path_sz)
            return -1;
        return 1;
    }
    if (snprintf(name, name_sz, "%s", base_name(tok)) >= (int)name_sz)
        return -1;
    if (snprintf(path, path_sz, "%s", tok) >= (int)path_sz) return -1;
    return 1;
}

/*
 * Parse a conservative PLACEMENT SUMMARY row: must contain a 0x...
 * token and end in an object/archive-member token with optional [n].
 * Returns 1 found, 0 ignore, -1 fail-closed.
 */
static int parse_placement_row(const char *tline, char *name, size_t name_sz,
                               char *path, size_t path_sz) {
    size_t len = strlen(tline);
    while (len && is_hspace(tline[len - 1])) len--;
    if (len == 0) return 0;
    const char *end = tline + len;

    if (*(end - 1) == ']') {
        const char *rb = end - 1;
        while (rb > tline && rb[-1] >= '0' && rb[-1] <= '9') rb--;
        if (rb < end - 1 && rb > tline && rb[-1] == '[') {
            end = rb - 1;
            while (end > tline && is_hspace(*(end - 1))) end--;
        }
    }
    if (end <= tline) return 0;
    const char *tok = end;
    while (tok > tline && !is_hspace(*(tok - 1))) tok--;
    size_t tlen = (size_t)(end - tok);
    if (tlen == 0) return 0;
    if (tlen >= CRA_PATH_MAX) return -1;

    int has_hex = 0;
    const char *p = tline;
    while (p < tok) {
        while (p < tok && is_hspace(*p)) p++;
        if (p >= tok) break;
        const char *s = p;
        while (p < tok && !is_hspace(*p)) p++;
        if ((size_t)(p - s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
            has_hex = 1;
    }
    if (!has_hex) return 0;

    char buf[CRA_PATH_MAX];
    memcpy(buf, tok, tlen);
    buf[tlen] = '\0';
    if (!strstr(buf, ".a(") && !ends_with_obj(buf, tlen)) return 0;
    return token_to_component(buf, tlen, name, name_sz, path, path_sz);
}

int map_is_iar(const char *map_path) {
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
        if (strstr(line, "MODULE SUMMARY") ||
            strstr(line, "PLACEMENT SUMMARY") ||
            strstr(line, "IAR ELF Linker") ||
            strstr(line, "IAR Linker") ||
            strstr(line, "*** ENTRY LIST")) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

int map_parse_iar(const char *map_path, cra_component_t *out, size_t cap,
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

    char line[LINE_BUF];
    char name[CRA_COMP_NAME_MAX];
    char path[CRA_PATH_MAX];
    char parent_archive[CRA_PATH_MAX] = "";
    size_t parent_indent = 0;
    int have_parent = 0;
    iar_state_t state = IAR_STATE_NONE;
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

        if (strstr(tline, "MODULE SUMMARY")) {
            state = IAR_STATE_MODULE;
            have_parent = 0;
            continue;
        }
        if (strstr(tline, "PLACEMENT SUMMARY")) {
            state = IAR_STATE_PLACEMENT;
            have_parent = 0;
            continue;
        }
        if (strstr(tline, "***") || strstr(tline, "ENTRY LIST") ||
            strstr(tline, "CROSS REFERENCE")) {
            state = IAR_STATE_NONE;
            have_parent = 0;
            continue;
        }
        if (state == IAR_STATE_NONE) continue;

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

        if (strncmp(tline, "Total", 5) == 0 ||
            strstr(tline, "Grand Total") ||
            strcmp(tline, "Module") == 0 ||
            strncmp(tline, "Module ", 7) == 0) {
            have_parent = 0;
            continue;
        }

        if (state == IAR_STATE_MODULE) {
            size_t indent = leading_indent(line);
            char arch[CRA_PATH_MAX];
            int pr = parse_library_parent(tline, arch, sizeof(arch));
            if (pr < 0) { rc = -1; break; }
            if (pr > 0) {
                snprintf(parent_archive, sizeof(parent_archive), "%s", arch);
                parent_indent = indent;
                have_parent = 1;
                continue;
            }
            if (have_parent && indent <= parent_indent) have_parent = 0;
            int mr = parse_module_row(tline, have_parent, parent_archive,
                                      name, sizeof(name), path, sizeof(path));
            if (mr < 0) { rc = -1; break; }
            if (mr > 0) {
                if (add_component(out, &n, cap, name, path) != 0) {
                    rc = -1;
                    break;
                }
            } else if (have_parent && indent <= parent_indent) {
                have_parent = 0;
            }
        } else if (state == IAR_STATE_PLACEMENT) {
            int pr = parse_placement_row(tline, name, sizeof(name),
                                         path, sizeof(path));
            if (pr < 0) { rc = -1; break; }
            if (pr > 0) {
                if (add_component(out, &n, cap, name, path) != 0) {
                    rc = -1;
                    break;
                }
            }
        }
    }
    if (ferror(f)) rc = -1;
    fclose(f);
    if (rc != 0) return -1;
    if (out_n) *out_n = n;
    return 0;
}
