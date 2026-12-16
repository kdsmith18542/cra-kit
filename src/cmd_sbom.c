// SPDX-License-Identifier: Apache-2.0
/*
 * cra-kit sbom — build-truth CycloneDX 1.6 SBOM.
 *
 * Inputs: --map (GNU/LLD linker map), --ccdb (compile_commands.json),
 * --build-log (link tokens), --binary (ELF; hashed SHA-256+SHA-512,
 * Build-ID recorded as a property — never mislabelled as a hash).
 *
 * Determinism: components sorted, no timestamps, no absolute paths,
 * no serial number. Identical inputs -> identical bytes.
 * Identity: purl only when honestly known (vendored name+version);
 * otherwise supplier/license NOASSERTION and identity=unknown.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "cra.h"
#include "parsers.h"
#include "graph.h"
#include "ingest.h"
#include "crypto.h"
#include "ed25519.h"
#include "keys.h"
#include "util.h"

static void json_escape(FILE *f, const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c == '\n') fputs("\\n", f);
        else if (c == '\r') fputs("\\r", f);
        else if (c == '\t') fputs("\\t", f);
        else if (c < 0x20) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
}

static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    json_escape(f, s);
    fputc('"', f);
}

static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') b = p + 1;
    return b;
}

static void dir_of(const char *path, char *out, size_t out_sz) {
    const char *slash = strrchr(path, '/');
    if (!slash) { snprintf(out, out_sz, "."); return; }
    size_t n = (size_t)(slash - path);
    if (n == 0) n = 1;
    if (n >= out_sz) n = out_sz - 1;
    memcpy(out, path, n);
    out[n] = '\0';
}

static void origin_str(int origins, char *out, size_t out_sz) {
    out[0] = '\0';
    struct { int bit; const char *name; } tab[] = {
        {CRA_ORIGIN_MAP, "map"}, {CRA_ORIGIN_CCDB, "ccdb"},
        {CRA_ORIGIN_BUILD_LOG, "build-log"}, {0, NULL}};
    for (int i = 0; tab[i].name; i++) {
        if (origins & tab[i].bit) {
            if (out[0]) strncat(out, "+", out_sz - strlen(out) - 1);
            strncat(out, tab[i].name, out_sz - strlen(out) - 1);
        }
    }
    if (!out[0]) snprintf(out, out_sz, "unknown");
}

static int looks_gnu_map(const char *path) {
    FILE *f = fopen(path, "r");
    char buf[8192];
    size_t n;
    if (!f) return 1;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, "Linker script and memory map") != NULL ||
           strstr(buf, "Archive member included") != NULL ||
           strstr(buf, "Discarded input sections") != NULL ||
           strstr(buf, "Memory Configuration") != NULL;
}

static void property(FILE *f, const char *name, const char *value, int *first) {
    fprintf(f, "%s{\"name\": ", *first ? "" : ", ");
    json_str(f, name);
    fprintf(f, ", \"value\": ");
    json_str(f, value);
    fprintf(f, "}");
    *first = 0;
}

int cmd_sbom(int argc, char **argv) {
    const char *map = NULL, *binary = NULL, *cdx = "sbom.cdx.json";
    const char *ccdb = NULL, *buildlog = NULL, *key = NULL, *spdx = NULL;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        const char **dst = NULL;
        if (strcmp(a, "--map") == 0) dst = &map;
        else if (strcmp(a, "--binary") == 0) dst = &binary;
        else if (strcmp(a, "--cdx") == 0) dst = &cdx;
        else if (strcmp(a, "--spdx") == 0) dst = &spdx;
        else if (strcmp(a, "--ccdb") == 0) dst = &ccdb;
        else if (strcmp(a, "--build-log") == 0) dst = &buildlog;
        else if (strcmp(a, "--key") == 0) dst = &key;
        else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("usage: cra-kit sbom [--map FILE] [--binary FILE] [--ccdb FILE] "
                   "[--build-log FILE] [--key key.pem] [--cdx OUT] [--spdx OUT]\n");
            return 0;
        } else {
            fprintf(stderr, "sbom: unknown option %s\n", a);
            return CRA_EXIT_USAGE;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "sbom: %s requires a value\n", a);
            return CRA_EXIT_USAGE;
        }
        *dst = argv[++i];
    }
    if (!map && !ccdb && !buildlog && !binary) {
        fprintf(stderr, "sbom: at least one of --map/--ccdb/--build-log/--binary is required\n");
        return CRA_EXIT_USAGE;
    }

    static cra_component_t map_comps[CRA_MAP_MAX_COMPONENTS];
    static cra_graph_component_t storage[CRA_GRAPH_MAX];
    cra_graph_t graph;
    graph_init(&graph, storage, CRA_GRAPH_MAX);

    size_t map_n = 0;
    if (map) {
        if (map_parse_gnu(map, map_comps, CRA_MAP_MAX_COMPONENTS, &map_n) != 0) {
            fprintf(stderr, "sbom: cannot parse map %s (missing, over 256MB cap, "
                            "over-long line, or too many components)\n", map);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (!looks_gnu_map(map)) {
            /* Non-GNU toolchain map (ARM armlink/Keil, IAR, etc.): merge
             * the generic object/archive token scan with GNU heuristics. */
            static cra_component_t extra[CRA_MAP_MAX_COMPONENTS];
            size_t en = 0, i, k;
            if (map_parse_generic(map, extra, CRA_MAP_MAX_COMPONENTS, &en) != 0) {
                fprintf(stderr, "sbom: cannot parse map %s\n", map);
                return CRA_EXIT_POLICY_FAIL;
            }
            for (i = 0; i < en; i++) {
                int dup = 0;
                for (k = 0; k < map_n; k++)
                    if (strcmp(map_comps[k].name, extra[i].name) == 0) { dup = 1; break; }
                if (!dup && map_n < CRA_MAP_MAX_COMPONENTS)
                    map_comps[map_n++] = extra[i];
            }
        }
        if (graph_add_map(&graph, map_comps, map_n) != 0) {
            fprintf(stderr, "sbom: component graph cap exceeded\n");
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    size_t log_tokens = 0;
    if (buildlog) {
        if (ingest_build_log(buildlog, &graph, &log_tokens) != 0) {
            fprintf(stderr, "sbom: cannot ingest build log %s\n", buildlog);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    size_t ccdb_entries = 0;
    if (ccdb) {
        /* Link-trace pruning: with map/build-log truth present, ccdb
         * only enriches linked components. */
        int prune = (map != NULL || buildlog != NULL);
        if (ingest_ccdb(ccdb, &graph, prune, &ccdb_entries) != 0) {
            fprintf(stderr, "sbom: cannot parse compile_commands.json %s\n", ccdb);
            return CRA_EXIT_POLICY_FAIL;
        }
    }

    /* Binary: real file hashes + Build-ID property. Fail closed if a
     * binary was named but cannot be read/hashed. */
    char bin_sha256[65] = "", bin_sha512[129] = "", build_id[129] = "";
    if (binary) {
        if (cra_hash_file(binary, bin_sha256, bin_sha512) != 0) {
            fprintf(stderr, "sbom: cannot hash binary %s\n", binary);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (elf_get_build_id(binary, build_id, sizeof(build_id)) != 0)
            build_id[0] = '\0'; /* non-ELF binary: hashes still valid */
    }

    char search_dir[CRA_PATH_MAX] = "";
    if (map) dir_of(map, search_dir, sizeof(search_dir));
    else if (ccdb) dir_of(ccdb, search_dir, sizeof(search_dir));
    graph_finalize(&graph, search_dir[0] ? search_dir : NULL);

    FILE *f = fopen(cdx, "w");
    if (!f) {
        fprintf(stderr, "sbom: cannot write %s\n", cdx);
        return CRA_EXIT_POLICY_FAIL;
    }

    const char *root_name = binary ? base_name(binary) : "firmware";
    char root_ref[160];
    {
        char canon[600];
        snprintf(canon, sizeof(canon), "root|%s|%s", root_name,
                 bin_sha256[0] ? bin_sha256 : "no-binary");
        char hex[65];
        cra_sha256_hex(canon, strlen(canon), hex);
        snprintf(root_ref, sizeof(root_ref), "urn:cra-kit:root:%.16s", hex);
    }

    fprintf(f, "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"version\": 1,\n");
    fprintf(f, "  \"metadata\": {\n");
    fprintf(f, "    \"tools\": [{\"vendor\": \"cra-kit\", \"name\": \"cra-kit\", \"version\": \"%s\"}],\n",
            CRA_VERSION);
    fprintf(f, "    \"component\": {\"type\": \"firmware\", \"bom-ref\": ");
    json_str(f, root_ref);
    fprintf(f, ", \"name\": ");
    json_str(f, root_name);
    if (bin_sha256[0]) {
        fprintf(f, ", \"hashes\": [{\"alg\": \"SHA-256\", \"content\": \"%s\"}, "
                   "{\"alg\": \"SHA-512\", \"content\": \"%s\"}]",
                bin_sha256, bin_sha512);
    }
    fprintf(f, ", \"properties\": [");
    int first = 1;
    if (build_id[0]) property(f, "cra:elf-build-id", build_id, &first);
    if (map) property(f, "cra:source-map", base_name(map), &first);
    if (ccdb) property(f, "cra:source-ccdb", base_name(ccdb), &first);
    if (buildlog) property(f, "cra:source-build-log", base_name(buildlog), &first);
    if (first) fprintf(f, "{\"name\": \"cra:origin\", \"value\": \"binary-only\"}");
    fprintf(f, "]}\n  },\n");

    fprintf(f, "  \"components\": [");
    for (size_t i = 0; i < graph.n; i++) {
        cra_graph_component_t *c = &graph.items[i];
        fprintf(f, "%s\n    {\"type\": \"library\", \"bom-ref\": ", i ? "," : "");
        json_str(f, c->bom_ref);
        fprintf(f, ", \"name\": ");
        json_str(f, c->identity_known ? c->identity_name : c->name);
        if (c->identity_known && c->version[0]) {
            fprintf(f, ", \"version\": ");
            json_str(f, c->version);
        }
        fprintf(f, ", \"supplier\": {\"name\": \"NOASSERTION\"}");
        fprintf(f, ", \"licenses\": [{\"license\": {\"name\": \"NOASSERTION\"}}]");
        if (c->sha256[0])
            fprintf(f, ", \"hashes\": [{\"alg\": \"SHA-256\", \"content\": \"%s\"}]", c->sha256);
        if (c->purl[0]) {
            fprintf(f, ", \"purl\": ");
            json_str(f, c->purl);
        }
        fprintf(f, ", \"properties\": [");
        int pfirst = 1;
        char origin[64];
        origin_str(c->origins, origin, sizeof(origin));
        property(f, "cra:origin", origin, &pfirst);
        property(f, "cra:identity", c->identity_known ? "known-vendored" : "unknown", &pfirst);
        property(f, "cra:hash-status", c->hash_status, &pfirst);
        if (c->archive[0]) property(f, "cra:archive", c->archive, &pfirst);
        if (c->member[0]) property(f, "cra:archive-member", c->member, &pfirst);
        if (c->object[0]) property(f, "cra:object", c->object, &pfirst);
        if (c->source[0]) property(f, "cra:source", base_name(c->source), &pfirst);
        if (c->identity_known) property(f, "cra:component-file", c->name, &pfirst);
        fprintf(f, "]}");
    }
    fprintf(f, "%s],\n", graph.n ? "\n  " : "");

    fprintf(f, "  \"dependencies\": [{\"ref\": ");
    json_str(f, root_ref);
    fprintf(f, ", \"dependsOn\": [");
    for (size_t i = 0; i < graph.n; i++) {
        if (i) fprintf(f, ", ");
        json_str(f, graph.items[i].bom_ref);
    }
    fprintf(f, "]}]\n}\n");
    if (fclose(f) != 0) {
        fprintf(stderr, "sbom: failed writing %s\n", cdx);
        return CRA_EXIT_POLICY_FAIL;
    }

    size_t hashed = 0, known = 0;
    for (size_t i = 0; i < graph.n; i++) {
        if (graph.items[i].sha256[0]) hashed++;
        if (graph.items[i].identity_known) known++;
    }
    printf("cra-kit sbom: map=%zu ccdb=%zu build-log=%zu components=%zu "
           "(%zu hashed, %zu known-identity) binary=%s build-id=%s -> %s\n",
           map_n, ccdb_entries, log_tokens, graph.n, hashed, known,
           binary ? root_name : "(none)",
           build_id[0] ? build_id : "(none)", cdx);

    /* Optional SPDX 2.3 JSON output (deterministic; uses SOURCE_DATE_EPOCH). */
    if (spdx) {
        char ns_hex[65], canon[600], today[11];
        snprintf(canon, sizeof canon, "spdx|%s|%s", root_name,
                 bin_sha256[0] ? bin_sha256 : "no-binary");
        cra_sha256_hex(canon, strlen(canon), ns_hex);
        cra_today(today);
        FILE *sf = fopen(spdx, "w");
        if (!sf) { fprintf(stderr, "sbom: cannot write %s\n", spdx); return CRA_EXIT_POLICY_FAIL; }
        fprintf(sf, "{\n  \"spdxVersion\": \"SPDX-2.3\",\n  \"dataLicense\": \"CC0-1.0\",\n");
        fprintf(sf, "  \"SPDXID\": \"SPDXRef-DOCUMENT\",\n  \"name\": ");
        json_str(sf, root_name);
        fprintf(sf, ",\n  \"documentNamespace\": \"https://cra-kit.invalid/spdx/%s\",\n", ns_hex);
        fprintf(sf, "  \"creationInfo\": {\"created\": \"%sT00:00:00Z\", "
                    "\"creators\": [\"Tool: cra-kit-%s\"]},\n", today, CRA_VERSION);
        fprintf(sf, "  \"packages\": [\n");
        fprintf(sf, "    {\n      \"SPDXID\": \"SPDXRef-Package-root\",\n      \"name\": ");
        json_str(sf, root_name);
        fprintf(sf, ",\n      \"downloadLocation\": \"NOASSERTION\",\n      \"filesAnalyzed\": false,\n"
                    "      \"licenseConcluded\": \"NOASSERTION\",\n"
                    "      \"licenseDeclared\": \"NOASSERTION\",\n"
                    "      \"copyrightText\": \"NOASSERTION\",\n"
                    "      \"supplier\": \"NOASSERTION\"");
        if (bin_sha256[0])
            fprintf(sf, ",\n      \"checksums\": [{\"algorithm\": \"SHA256\", \"checksumValue\": \"%s\"}, "
                        "{\"algorithm\": \"SHA512\", \"checksumValue\": \"%s\"}]",
                    bin_sha256, bin_sha512);
        fprintf(sf, "\n    }");
        for (size_t i = 0; i < graph.n; i++) {
            cra_graph_component_t *c = &graph.items[i];
            fprintf(sf, ",\n    {\n      \"SPDXID\": \"SPDXRef-Package-%zu\",\n      \"name\": ", i);
            json_str(sf, c->identity_known ? c->identity_name : c->name);
            if (c->identity_known && c->version[0]) {
                fprintf(sf, ",\n      \"versionInfo\": ");
                json_str(sf, c->version);
            }
            fprintf(sf, ",\n      \"downloadLocation\": \"NOASSERTION\",\n      \"filesAnalyzed\": false,\n"
                        "      \"licenseConcluded\": \"NOASSERTION\",\n"
                        "      \"licenseDeclared\": \"NOASSERTION\",\n"
                        "      \"copyrightText\": \"NOASSERTION\",\n"
                        "      \"supplier\": \"NOASSERTION\"");
            if (c->sha256[0])
                fprintf(sf, ",\n      \"checksums\": [{\"algorithm\": \"SHA256\", \"checksumValue\": \"%s\"}]",
                        c->sha256);
            if (c->purl[0]) {
                fprintf(sf, ",\n      \"externalRefs\": [{\"referenceCategory\": \"PACKAGE-MANAGER\", "
                            "\"referenceType\": \"purl\", \"referenceLocator\": ");
                json_str(sf, c->purl);
                fprintf(sf, "}]");
            }
            fprintf(sf, "\n    }");
        }
        fprintf(sf, "\n  ],\n  \"relationships\": [\n"
                    "    {\"spdxElementId\": \"SPDXRef-DOCUMENT\", \"relationshipType\": \"DESCRIBES\", "
                    "\"relatedSpdxElement\": \"SPDXRef-Package-root\"}");
        for (size_t i = 0; i < graph.n; i++)
            fprintf(sf, ",\n    {\"spdxElementId\": \"SPDXRef-Package-root\", "
                        "\"relationshipType\": \"DEPENDS_ON\", \"relatedSpdxElement\": \"SPDXRef-Package-%zu\"}", i);
        fprintf(sf, "\n  ]\n}\n");
        if (fclose(sf) != 0) {
            fprintf(stderr, "sbom: failed writing %s\n", spdx);
            return CRA_EXIT_POLICY_FAIL;
        }
        printf("wrote %s (%zu packages, SPDX 2.3)\n", spdx, graph.n + 1);
    }

    /* Optional Ed25519 signatures when --key is given:
     *  - <cdx>.sig       detached (hex, deterministic)
     *  - <cdx>.dsse.json DSSE envelope over the same bytes
     * Both sign the exact bytes written above. */
    if (key) {
        size_t clen = 0;
        char *bytes = cra_read_file(cdx, 256u * 1024u * 1024u, &clen);
        if (!bytes) {
            fprintf(stderr, "sbom: cannot read back %s for signing\n", cdx);
            return CRA_EXIT_POLICY_FAIL;
        }
        uint8_t seed[32], pk[32], sk[64], sig[64];
        if (cra_key_load_private(key, seed) != 0) {
            fprintf(stderr, "sbom: cannot load Ed25519 private key %s\n", key);
            free(bytes);
            return CRA_EXIT_POLICY_FAIL;
        }
        cra_ed25519_keypair(seed, pk, sk);
        cra_ed25519_sign((const uint8_t *)bytes, clen, sk, sig);
        char sigpath[1024], dssepath[1024];
        int bad = 0;
        if (snprintf(sigpath, sizeof(sigpath), "%s.sig", cdx) >= (int)sizeof(sigpath) ||
            snprintf(dssepath, sizeof(dssepath), "%s.dsse.json", cdx) >= (int)sizeof(dssepath)) {
            fprintf(stderr, "sbom: signature path too long\n");
            bad = 1;
        }
        int sret = bad ? -1 : cra_sig_save(sigpath, sig);
        int dret = bad ? -1 : cra_dsse_write(dssepath, "application/vnd.cyclonedx+json",
                                             (const uint8_t *)bytes, clen, pk, sk);
        char keyid[17];
        cra_keyid_hex(pk, keyid);
        free(bytes);
        memset(seed, 0, sizeof seed); memset(sk, 0, sizeof sk);
        if (sret != 0) {
            fprintf(stderr, "sbom: cannot write signature %s\n", sigpath);
            return CRA_EXIT_POLICY_FAIL;
        }
        if (dret != 0) {
            fprintf(stderr, "sbom: cannot write DSSE envelope %s\n", dssepath);
            return CRA_EXIT_POLICY_FAIL;
        }
        printf("signed: %s (Ed25519 key %s)\n", sigpath, keyid);
        printf("dsse: %s (Ed25519 key %s)\n", dssepath, keyid);
    }
    return 0;
}
