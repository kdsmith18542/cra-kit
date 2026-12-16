// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "parsers.h"

#define MAP_SIZE_CAP (256u * 1024u * 1024u)
#define LINE_BUF 4096

static void basename_of(const char *path, const char *end, char *out, size_t out_sz) {
    // copy [path,end) then keep after last '/' or '\\'
    size_t n = (size_t)(end - path);
    if (n >= out_sz) n = out_sz - 1;
    char tmp[CRA_COMP_NAME_MAX];
    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    memcpy(tmp, path, n);
    tmp[n] = '\0';
    const char *b = tmp;
    for (const char *p = tmp; *p; p++) if (*p == '/' || *p == '\\') b = p + 1;
    snprintf(out, out_sz, "%s", b);
}

// Extract "lib.a(member.o)" from a line. Returns 1 if found, with name "lib.a(member.o)".
static int extract_archive_member(const char *line, char *out, size_t out_sz) {
    const char *dot_a = strstr(line, ".a(");
    if (!dot_a) return 0;
    // find start of archive basename (after space, '/', or start)
    const char *start = dot_a;
    while (start > line && *(start - 1) != ' ' && *(start - 1) != '\t' &&
           *(start - 1) != '/' && *(start - 1) != '\\' && *(start - 1) != '(') start--;
    // Actually include full "xxx.a" — walk back over [A-Za-z0-9_+.-]
    // start already at basename-ish; rewind a bit more for lib name chars
    // (keep it simple: rewind while valid filename char)
    // Note: start currently points inside; move left while alnum/_-+.
    // But don't cross space or '/'.
    const char *close = strchr(dot_a, ')');
    if (!close || close - start > 500 || close - start < 5) return 0;
    // member must end with .o (allow .obj)
    // find '('
    const char *open = strchr(start, '(');
    if (!open || open != dot_a + 2) {
        // start may be mid-name; find real basename start
        open = dot_a + 2; // points at member start
        // rewind archive name
        const char *aend = dot_a + 2; // ".a(" end -> points at member
        (void)aend;
        // find archive start: scan left from dot_a over name chars
        const char *s = dot_a;
        while (s > line && ((*(s-1) >= 'A' && *(s-1) <= 'Z') || (*(s-1) >= 'a' && *(s-1) <= 'z') ||
               (*(s-1) >= '0' && *(s-1) <= '9') || *(s-1) == '_' || *(s-1) == '-' || *(s-1) == '+' || *(s-1) == '.')) s--;
        start = s;
        open = dot_a + 2;
    }
    size_t total = (size_t)(close - start) + 1; // include ')'
    if (total >= out_sz) total = out_sz - 1;
    memcpy(out, start, total);
    out[total] = '\0';
    // sanity: must contain ".a(" and end with ')', member has '.o'
    if (!strstr(out, ".a(")) return 0;
    if (!strstr(out, ".o")) return 0;
    return 1;
}

// Extract trailing "xxx.o" object path from memory-map lines.
// e.g. " .text 0x... 0x... /path/main.o" or " /path/foo.o"
static int extract_object(const char *line, char *out, size_t out_sz) {
    size_t len = strlen(line);
    while (len && (line[len-1] == '\n' || line[len-1] == '\r' || line[len-1] == ' ' || line[len-1] == '\t')) len--;
    if (len < 3) return 0;
    // must end with .o / .obj (allow ")")
    int is_obj = 0;
    if (len >= 2 && line[len-2] == '.' && (line[len-1] == 'o' || line[len-1] == 'O')) is_obj = 1;
    if (!is_obj && len >= 4 && strncmp(line + len - 4, ".obj", 4) == 0) is_obj = 1;
    if (!is_obj) return 0;
    // token start: after last space/tab
    const char *end = line + len;
    const char *tok = end;
    while (tok > line && *(tok-1) != ' ' && *(tok-1) != '\t') tok--;
    if (*tok == '(') return 0; // archive case handled elsewhere
    char base[CRA_COMP_NAME_MAX];
    basename_of(tok, end, base, sizeof(base));
    if (!strstr(base, ".o") && !strstr(base, ".obj")) return 0;
    snprintf(out, out_sz, "%s", base);
    return 1;
}

static int already_have(cra_component_t *out, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++) if (strcmp(out[i].name, name) == 0) return 1;
    return 0;
}

int map_parse_gnu(const char *map_path, cra_component_t *out, size_t cap, size_t *out_n) {
    if (out_n) *out_n = 0;
    if (!map_path || !*map_path) return 0; // no map = 0 components, not error (skeleton UX)
    struct stat st;
    if (stat(map_path, &st) != 0) return -1;
    if (st.st_size < 0 || (unsigned long long)st.st_size > MAP_SIZE_CAP) return -1;
    FILE *f = fopen(map_path, "r");
    if (!f) return -1;
    char line[LINE_BUF];
    size_t n = 0;
    char name[CRA_COMP_NAME_MAX];
    while (fgets(line, sizeof(line), f)) {
        int found = 0;
        if (strstr(line, ".a(")) found = extract_archive_member(line, name, sizeof(name));
        else found = 0;
        if (!found) {
            // only consider .o lines to avoid noise (but archive lines already handled)
            if (strstr(line, ".o") || strstr(line, ".obj")) {
                // skip archive-table header lines without paths
                if (extract_object(line, name, sizeof(name))) found = 1;
            }
        }
        if (found && name[0]) {
            if (!already_have(out, n, name) && n < cap && n < CRA_MAP_MAX_COMPONENTS) {
                snprintf(out[n].name, sizeof(out[n].name), "%s", name);
                n++;
            }
        }
    }
    fclose(f);
    if (out_n) *out_n = n;
    return 0;
}

int map_gnu_count_components(const char *map_path) {
    cra_component_t buf[64];
    size_t n = 0;
    // bounded count: parse with small cap just for counting estimate
    // do full parse but cap at 64 for legacy wrapper
    if (map_parse_gnu(map_path, buf, 64, &n) != 0) return -1;
    // if more than 64, count is at least 64 — do full count cheaply
    if (n == 64) {
        cra_component_t *big = NULL;
        // avoid malloc in wrapper? use static full parse via second pass with big stack is risky;
        // return 64 as "64+" — callers should use map_parse_gnu for exact.
        (void)big;
    }
    return (int)n;
}
