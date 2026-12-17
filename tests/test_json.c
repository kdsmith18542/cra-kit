// SPDX-License-Identifier: Apache-2.0
/* Unit tests for the strict JSON parser (src/json.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "json.h"

static int fails;

#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

static int ok(const char *t) { return cra_json_valid(t, strlen(t)); }

int main(void) {
    cra_json_t d;
    long v;

    /* accepted */
    CHECK(ok("{}"));
    CHECK(ok(" [1, -0, 0.5, 1e3, -2.5E-7, true, false, null, \"x\"] "));
    CHECK(ok("{\"a\":{\"b\":[{}]}}"));

    /* rejected: trailing data, syntax, duplicates */
    CHECK(!ok(""));
    CHECK(!ok("{} {}"));
    CHECK(!ok("{\"a\":1,}"));
    CHECK(!ok("[1,]"));
    CHECK(!ok("{\"a\":1,\"a\":2}"));
    CHECK(!ok("{\"k1\":1,\"k2\":2,\"k3\":3,\"k4\":4,\"k5\":5,\"k6\":6,"
              "\"k7\":7,\"k8\":8,\"k9\":9,\"k2\":10}"));
    CHECK(!ok("{'a':1}"));
    CHECK(!ok("tru"));
    CHECK(!ok("nul"));

    /* rejected: numbers outside RFC 8259 */
    CHECK(!ok("01"));
    CHECK(!ok("1."));
    CHECK(!ok(".5"));
    CHECK(!ok("+1"));
    CHECK(!ok("1e"));
    CHECK(!ok("-"));

    /* rejected: string problems */
    CHECK(!ok("\"a\nb\""));         /* raw control character */
    CHECK(!ok("\"\\x\""));          /* bad escape */
    CHECK(!ok("\"\\u12\""));        /* short \u */
    CHECK(!ok("\"\\u0000\""));      /* NUL */
    CHECK(!ok("\"\\ud800\""));      /* lone high surrogate */
    CHECK(!ok("\"\\udc00\""));      /* lone low surrogate */
    CHECK(!ok("\"abc"));
    CHECK(!cra_json_valid("\"a\0b\"", 5)); /* embedded NUL byte */

    /* depth cap */
    {
        char deep[512];
        int n = CRA_JSON_MAX_DEPTH + 1;
        for (int i = 0; i < n; i++) deep[i] = '[';
        for (int i = 0; i < n; i++) deep[n + i] = ']';
        deep[2 * n] = '\0';
        CHECK(!ok(deep));
        deep[0] = ' ';
        deep[2 * n - 1] = ' ';
        CHECK(ok(deep));
    }

    /* node cap */
    CHECK(cra_json_parse(&d, "[1,2,3]", 7, 3) != 0);
    CHECK(cra_json_parse(&d, "[1,2,3]", 7, 4) == 0);
    cra_json_free(&d);

    /* decoding and lookup */
    {
        const char *t = "{\"s\":\"a\\\"b\\\\c\\/\\u00e9\\ud83d\\ude00\\t\","
                        "\"n\":42,\"f\":1.5,\"big\":99999999999999999999999,"
                        "\"arr\":[\"x\",\"y\"],\"o\":{\"s\":\"inner\"}}";
        CHECK(cra_json_parse(&d, t, strlen(t), 0) == 0);
        int s = cra_json_get(&d, d.root, "s");
        CHECK(cra_json_str(&d, s) &&
              strcmp(cra_json_str(&d, s), "a\"b\\c/\xc3\xa9\xf0\x9f\x98\x80\t") == 0);
        CHECK(cra_json_long(&d, cra_json_get(&d, d.root, "n"), &v) == 0 && v == 42);
        CHECK(cra_json_long(&d, cra_json_get(&d, d.root, "f"), &v) != 0);
        CHECK(cra_json_long(&d, cra_json_get(&d, d.root, "big"), &v) != 0);
        CHECK(cra_json_count(&d, cra_json_get(&d, d.root, "arr")) == 2);
        CHECK(cra_json_get(&d, d.root, "missing") < 0);
        /* lookups are by member, never by text match inside other values */
        CHECK(strcmp(cra_json_str(&d, cra_json_get(&d, cra_json_get(&d, d.root, "o"), "s")),
                     "inner") == 0);
        char small[4], big[64];
        CHECK(cra_json_copy(&d, d.root, "s", small, sizeof small) == -1);
        CHECK(cra_json_copy(&d, d.root, "n", big, sizeof big) == -1);
        CHECK(cra_json_copy(&d, d.root, "nope", big, sizeof big) == 0);
        CHECK(cra_json_copy(&d, cra_json_get(&d, d.root, "o"), "s", big, sizeof big) == 1 &&
              strcmp(big, "inner") == 0);
        cra_json_free(&d);
    }

    if (fails) { fprintf(stderr, "%d failure(s)\n", fails); return 1; }
    printf("json: all checks passed\n");
    return 0;
}
