// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_UTIL_H
#define CRA_UTIL_H
#include <stddef.h>
#include <stdio.h>
char *cra_read_file(const char *path, size_t cap, size_t *out_len);
int cra_mkdir_p(const char *path);
int cra_mkdir_parent(const char *filepath);
void cra_json_escape(FILE *f, const char *s);
/* Extract "key":"value" string field (simple, first match). Returns 1 ok. */
int cra_json_get_string(const char *json, const char *key, char *out, size_t outsz);
/* Today UTC as YYYY-MM-DD; honours SOURCE_DATE_EPOCH for reproducibility. */
void cra_today(char out[11]);
long cra_days_between(const char *from_ymd, const char *to_ymd); /* -1 on parse error */
#endif
