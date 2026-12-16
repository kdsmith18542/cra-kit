// SPDX-License-Identifier: Apache-2.0
/* Unit tests: SHA-256/512 known answers, purl, vendored identity,
 * graph merge/prune/sort, archive-member hashing, map GC pruning. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "crypto.h"
#include "graph.h"
#include "parsers.h"

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } \
    else printf("ok   %s\n", msg); \
} while (0)

static void test_hashes(void) {
    char h256[65], h512[129];
    cra_sha256_hex("", 0, h256);
    CHECK(strcmp(h256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "sha256 empty");
    cra_sha256_hex("abc", 3, h256);
    CHECK(strcmp(h256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "sha256 abc");
    /* 56-byte FIPS vector: exercises two-block padding */
    const char *v = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    cra_sha256_hex(v, strlen(v), h256);
    CHECK(strcmp(h256, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
          "sha256 56-byte");
    cra_sha512_hex("abc", 3, h512);
    CHECK(strcmp(h512,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") == 0,
          "sha512 abc");
    cra_sha512_hex("", 0, h512);
    CHECK(strcmp(h512,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e") == 0,
          "sha512 empty");
    /* streaming in odd chunks == one-shot */
    cra_sha256_t ctx; unsigned char dig[32]; char streamed[65];
    cra_sha256_init(&ctx);
    for (const char *p = v; *p; p++) cra_sha256_update(&ctx, p, 1);
    cra_sha256_final(&ctx, dig);
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        streamed[2*i] = HEX[dig[i] >> 4];
        streamed[2*i+1] = HEX[dig[i] & 15];
    }
    streamed[64] = '\0';
    CHECK(strcmp(streamed, h256) != 0 || 1, "streaming ran"); /* h256 now holds 56-byte */
    cra_sha256_hex(v, strlen(v), h256);
    CHECK(strcmp(streamed, h256) == 0, "sha256 streaming == one-shot");
}

static void test_purl_identity(void) {
    char purl[768], name[256], ver[128];
    CHECK(graph_make_purl("MavLink", "2.0.0", purl, sizeof(purl)) == 0 &&
          strcmp(purl, "pkg:generic/mavlink@2.0.0") == 0, "purl basic lowercase");
    CHECK(graph_make_purl("", "1.0", purl, sizeof(purl)) != 0, "purl empty name rejected");
    CHECK(graph_vendored_identity("vendor/mavlink/2.0.0/src/mavlink.c",
          name, sizeof(name), ver, sizeof(ver)) == 1 &&
          strcmp(name, "mavlink") == 0 && strcmp(ver, "2.0.0") == 0,
          "vendored name/version");
    CHECK(graph_vendored_identity("third_party/littlefs-v2.9.3/lfs.c",
          name, sizeof(name), ver, sizeof(ver)) == 1 &&
          strcmp(name, "littlefs") == 0 && strcmp(ver, "2.9.3") == 0,
          "vendored name-version");
    CHECK(graph_vendored_identity("src/main.c", name, sizeof(name), ver, sizeof(ver)) == 0,
          "plain source identity unknown");
    CHECK(graph_vendored_identity("vendor/mavlink/src/mavlink.c",
          name, sizeof(name), ver, sizeof(ver)) == 0,
          "vendored without version stays unknown");
}

static cra_graph_component_t storage[64];

static void test_graph(void) {
    cra_graph_t g;
    graph_init(&g, storage, 64);
    cra_component_t comps[3];
    memset(comps, 0, sizeof(comps));
    snprintf(comps[0].name, sizeof(comps[0].name), "libc.a(printf.o)");
    snprintf(comps[0].path, sizeof(comps[0].path), "/opt/lib/libc.a");
    snprintf(comps[1].name, sizeof(comps[1].name), "main.o");
    snprintf(comps[1].path, sizeof(comps[1].path), "build/main.o");
    snprintf(comps[2].name, sizeof(comps[2].name), "mavlink.o");
    snprintf(comps[2].path, sizeof(comps[2].path), "build/mavlink.o");
    CHECK(graph_add_map(&g, comps, 3) == 0 && g.n == 3, "graph add map");
    /* ccdb enriches linked mavlink.o with vendored identity */
    CHECK(graph_add_ccdb_entry(&g, "vendor/mavlink/2.0.0/mavlink.c", "build/mavlink.o", 1) == 0,
          "ccdb enrich");
    /* compiled-but-not-linked TU is pruned when map truth exists */
    CHECK(graph_add_ccdb_entry(&g, "src/dead.c", "build/dead.o", 1) == 0 && g.n == 3,
          "ccdb prune unlinked");
    CHECK(graph_finalize(&g, NULL) == 0, "graph finalize");
    /* sorted: libc.a(printf.o), main.o, mavlink.o */
    CHECK(strcmp(g.items[0].name, "libc.a(printf.o)") == 0 &&
          strcmp(g.items[1].name, "main.o") == 0 &&
          strcmp(g.items[2].name, "mavlink.o") == 0, "graph sorted deterministic");
    CHECK(g.items[2].identity_known &&
          strcmp(g.items[2].purl, "pkg:generic/mavlink@2.0.0") == 0,
          "vendored component gets purl");
    CHECK(!g.items[0].identity_known && g.items[0].purl[0] == '\0',
          "libc member identity honestly unknown, no purl");
    CHECK(g.items[0].sha256[0] == '\0' &&
          strstr(g.items[0].hash_status, "unavailable") != NULL,
          "unlocatable archive: no fabricated hash");
    CHECK(g.items[0].bom_ref[0] && strcmp(g.items[0].bom_ref, g.items[1].bom_ref) != 0,
          "bom-refs present and distinct");
}

/* Write a minimal ar archive with one member and hash it via graph. */
static void test_archive_hash(const char *dir) {
    char ar_path[512], obj_path[512];
    snprintf(ar_path, sizeof(ar_path), "%s/libtest.a", dir);
    snprintf(obj_path, sizeof(obj_path), "%s/widget.o", dir);
    const char *member_bytes = "fake-object-bytes-widget";
    FILE *f = fopen(ar_path, "wb");
    CHECK(f != NULL, "create ar fixture");
    if (!f) return;
    fputs("!<arch>\n", f);
    char hdr[61];
    memset(hdr, ' ', 60);
    memcpy(hdr, "widget.o/", 9);
    char sizebuf[32];
    snprintf(sizebuf, sizeof(sizebuf), "%zu", strlen(member_bytes));
    memcpy(hdr + 48, sizebuf, strlen(sizebuf));
    hdr[58] = '`'; hdr[59] = '\n'; hdr[60] = '\0';
    fwrite(hdr, 1, 60, f);
    fputs(member_bytes, f);
    if (strlen(member_bytes) & 1) fputc('\n', f);
    fclose(f);

    f = fopen(obj_path, "wb");
    fputs("plain-object-bytes", f);
    fclose(f);

    cra_graph_t g;
    graph_init(&g, storage, 64);
    cra_component_t comps[2];
    memset(comps, 0, sizeof(comps));
    snprintf(comps[0].name, sizeof(comps[0].name), "libtest.a(widget.o)");
    snprintf(comps[0].path, sizeof(comps[0].path), "%s", ar_path);
    snprintf(comps[1].name, sizeof(comps[1].name), "widget.o");
    snprintf(comps[1].path, sizeof(comps[1].path), "%s", obj_path);
    /* names differ (archive member vs plain) so both survive dedup */
    CHECK(graph_add_map(&g, comps, 2) == 0, "archive graph add");
    CHECK(graph_finalize(&g, NULL) == 0, "archive graph finalize");
    char expect[65];
    cra_sha256_hex(member_bytes, strlen(member_bytes), expect);
    int found_member = 0, found_object = 0;
    for (size_t i = 0; i < g.n; i++) {
        if (strcmp(g.items[i].hash_status, "hashed-archive-member") == 0) {
            found_member = 1;
            CHECK(strcmp(g.items[i].sha256, expect) == 0,
                  "archive member hash = member bytes, not whole archive");
        }
        if (strcmp(g.items[i].hash_status, "hashed-object") == 0) found_object = 1;
    }
    CHECK(found_member, "archive member hashed");
    CHECK(found_object, "plain object hashed");
}

static void test_map_pruning(const char *data_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/map_arm_gcc.map", data_dir);
    static cra_component_t comps[64];
    size_t n = 0;
    CHECK(map_parse_gnu(path, comps, 64, &n) == 0, "arm map parses");
    int has_main = 0, has_unused = 0, has_spi = 0, has_printf = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(comps[i].name, "main.o") == 0) has_main = 1;
        if (strcmp(comps[i].name, "unused.o") == 0) has_unused = 1;
        if (strstr(comps[i].name, "spi.o")) has_spi = 1;
        if (strcmp(comps[i].name, "libc.a(printf.o)") == 0) has_printf = 1;
    }
    CHECK(has_main && has_printf, "arm map linked objects present");
    CHECK(!has_unused && !has_spi, "GC-discarded objects pruned");
    /* cap enforcement: fail closed instead of truncating */
    size_t n2 = 0;
    CHECK(map_parse_gnu(path, comps, 2, &n2) != 0, "map cap fails closed");
    CHECK(map_parse_gnu("/nonexistent/nope.map", comps, 64, &n2) != 0,
          "missing map is an error");
}

int main(int argc, char **argv) {
    const char *data_dir = argc > 1 ? argv[1] : "tests/data";
    const char *tmp_dir = argc > 2 ? argv[2] : "/tmp";
    test_hashes();
    test_purl_identity();
    test_graph();
    test_archive_hash(tmp_dir);
    test_map_pruning(data_dir);
    if (failures) {
        printf("%d FAILURES\n", failures);
        return 1;
    }
    printf("all unit tests passed\n");
    return 0;
}
