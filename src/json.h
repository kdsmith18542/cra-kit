// SPDX-License-Identifier: Apache-2.0
/*
 * json.h — strict, bounded JSON DOM parser shared by every JSON reader.
 *
 * Rejects (fails closed): trailing data, duplicate object keys, raw control
 * characters and embedded NULs, invalid escapes, lone UTF-16 surrogates,
 * "\u0000", non-RFC 8259 numbers, nesting deeper than CRA_JSON_MAX_DEPTH and
 * documents with more than max_nodes values. Strings are decoded to UTF-8.
 */
#ifndef CRA_JSON_H
#define CRA_JSON_H
#include <stddef.h>

enum { CRA_JNULL, CRA_JBOOL, CRA_JNUM, CRA_JSTR, CRA_JARR, CRA_JOBJ };

#define CRA_JSON_MAX_DEPTH 100
#define CRA_JSON_DEFAULT_NODES (4 * 1024 * 1024)

typedef struct {
    int type;
    int bval;      /* CRA_JBOOL value */
    char *s;       /* decoded string, or number text (owned) */
    size_t slen;   /* length of s */
    char *key;     /* member name when the value sits in an object (owned) */
    int first;     /* first child (arrays/objects), -1 if none */
    int next;      /* next sibling, -1 if none */
} cra_jnode_t;

typedef struct {
    cra_jnode_t *nodes;
    int n, cap, max;
    int root;
} cra_json_t;

/* Parses text[0..len). Returns 0 and fills doc, or -1 (doc left empty). */
int cra_json_parse(cra_json_t *doc, const char *text, size_t len, int max_nodes);
void cra_json_free(cra_json_t *doc);
/* 1 when text[0..len) is one valid JSON value under the rules above. */
int cra_json_valid(const char *text, size_t len);

int cra_json_type(const cra_json_t *d, int node);      /* -1 for node < 0 */
int cra_json_get(const cra_json_t *d, int obj, const char *key); /* member or -1 */
const char *cra_json_str(const cra_json_t *d, int node);  /* NULL unless string */
int cra_json_first(const cra_json_t *d, int node);
int cra_json_next(const cra_json_t *d, int node);
int cra_json_count(const cra_json_t *d, int node);
/* Integer number without fraction or exponent that fits a long. */
int cra_json_long(const cra_json_t *d, int node, long *out);

/* Copies string member "key" of obj: 1 copied, 0 absent, -1 present but
 * not a string or too long for outsz (callers should fail closed). */
int cra_json_copy(const cra_json_t *d, int obj, const char *key,
                  char *out, size_t outsz);

#endif
