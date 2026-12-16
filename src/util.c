// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include "util.h"

char *cra_read_file(const char *path, size_t cap, size_t *out_len) {
    struct stat st;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > cap) {
        fclose(f);
        return NULL;
    }
    size_t len = (size_t)st.st_size;
    char *buf = malloc(len + 1);
    if (!buf) { fclose(f); return NULL; }
    if (len && fread(buf, 1, len, f) != len) { free(buf); fclose(f); return NULL; }
    fclose(f); buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}
int cra_mkdir_p(const char *path) {
    char tmp[1024];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp)) return -1;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}
int cra_mkdir_parent(const char *filepath) {
    char tmp[1024];
    if (snprintf(tmp, sizeof(tmp), "%s", filepath) >= (int)sizeof(tmp)) return -1;
    char *slash = strrchr(tmp, '/');
    if (!slash) return 0;
    *slash = '\0';
    return cra_mkdir_p(tmp);
}
void cra_json_escape(FILE *f, const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"': fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default:
            if (c < 0x20) fprintf(f, "\\u%04x", c);
            else fputc(c, f);
        }
    }
}
int cra_json_get_string(const char *json, const char *key, char *out, size_t outsz) {
    char pat[128];
    if (snprintf(pat, sizeof(pat), "\"%s\"", key) >= (int)sizeof(pat)) return 0;
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return 0;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        char c = *p;
        if (c == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            default: c = *p; break;
            }
        }
        if (n + 1 < outsz) out[n++] = c;
        p++;
    }
    if (*p != '"') return 0;
    out[n] = '\0';
    return 1;
}
void cra_today(char out[11]) {
    time_t t;
    const char *sde = getenv("SOURCE_DATE_EPOCH");
    if (sde && *sde) t = (time_t)strtoll(sde, NULL, 10);
    else t = time(NULL);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, 11, "%Y-%m-%d", &tmv);
}
static long days_from_civil(long y, unsigned m, unsigned d) {
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long)doe;
}
long cra_days_between(const char *from, const char *to) {
    int fy, fm, fd, ty, tm, td;
    if (sscanf(from, "%d-%d-%d", &fy, &fm, &fd) != 3) return -1;
    if (sscanf(to, "%d-%d-%d", &ty, &tm, &td) != 3) return -1;
    if (fm < 1 || fm > 12 || tm < 1 || tm > 12 || fd < 1 || fd > 31 || td < 1 || td > 31) return -1;
    return days_from_civil(ty, (unsigned)tm, (unsigned)td) -
           days_from_civil(fy, (unsigned)fm, (unsigned)fd);
}
