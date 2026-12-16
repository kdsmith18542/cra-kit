// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "cra.h"
#include "parsers.h"

static void json_escape(FILE *f, const char *s) {
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') { fputc('\\', f); fputc(*s, f); }
        else if (*s == '\n') fputs("\\n", f);
        else if (*s == '\r') fputs("\\r", f);
        else if ((unsigned char)*s < 0x20) fprintf(f, "\\u%04x", *s);
        else fputc(*s, f);
    }
}

int cmd_sbom(int argc, char **argv) {
    const char *map = NULL, *binary = NULL, *cdx = "sbom.cdx.json";
    const char *ccdb = NULL, *buildlog = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--map") == 0 && i + 1 < argc) map = argv[++i];
        else if (strcmp(argv[i], "--binary") == 0 && i + 1 < argc) binary = argv[++i];
        else if (strcmp(argv[i], "--cdx") == 0 && i + 1 < argc) cdx = argv[++i];
        else if (strcmp(argv[i], "--ccdb") == 0 && i + 1 < argc) ccdb = argv[++i];
        else if (strcmp(argv[i], "--build-log") == 0 && i + 1 < argc) buildlog = argv[++i];
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit sbom [--map FILE] [--binary FILE] [--ccdb FILE] [--build-log FILE] [--cdx OUT]\n");
            return 0;
        }
    }
    static cra_component_t comps[CRA_MAP_MAX_COMPONENTS];
    size_t n = 0;
    int rc = 0;
    if (map) {
        rc = map_parse_gnu(map, comps, CRA_MAP_MAX_COMPONENTS, &n);
        if (rc != 0) {
            // try LLD explicitly (same heuristics, separate for reporting)
            rc = map_parse_lld(map, comps, CRA_MAP_MAX_COMPONENTS, &n);
        }
        if (rc != 0) { fprintf(stderr, "cannot parse map %s (cap 256MB?)\n", map); return 1; }
    }

    char build_id[129] = {0};
    if (binary) {
        if (elf_get_build_id(binary, build_id, sizeof(build_id)) != 0) {
            fprintf(stderr, "warning: cannot read ELF %s\n", binary);
            build_id[0] = '\0';
        }
    }
    printf("cra-kit sbom M1: map=%s (%zu comps) binary=%s build-id=%s -> %s\n",
        map ? map : "(none)", n, binary ? binary : "(none)",
        build_id[0] ? build_id : "(none)", cdx);

    FILE *f = fopen(cdx, "w");
    if (!f) { fprintf(stderr, "cannot write %s\n", cdx); return 1; }
    fprintf(f, "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"version\": 1,\n");
    fprintf(f, "  \"metadata\": {\n    \"component\": { \"type\": \"firmware\", \"name\": \"firmware\", \"version\": \"%s\"", CRA_VERSION);
    if (build_id[0]) { fprintf(f, ", \"hashes\": [{\"alg\": \"SHA-256\", \"content\": \""); json_escape(f, build_id); fprintf(f, "\"}]"); }
    fprintf(f, " }\n  },\n");
    fprintf(f, "  \"components\": [\n");
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "    {\"type\": \"library\", \"bom-ref\": \"");
        json_escape(f, comps[i].name);
        fprintf(f, "\", \"name\": \"");
        json_escape(f, comps[i].name);
        fprintf(f, "\", \"supplier\": {\"name\": \"NOASSERTION\"}}%s\n", i + 1 < n ? "," : "");
    }
    fprintf(f, "  ]\n}\n");
    fclose(f);
    printf("wrote %s (%zu components)\n", cdx, n);
    (void)ccdb; (void)buildlog;
    return 0;
}
