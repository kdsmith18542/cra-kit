// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "cra.h"
#include "parsers.h"

// Skeleton: validates args, calls stub parsers, emits minimal valid CycloneDX 1.6.
int cmd_sbom(int argc, char **argv) {
    const char *map = NULL, *binary = NULL, *cdx = "sbom.cdx.json";
    const char *ccdb = NULL, *buildlog = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--map") == 0 && i + 1 < argc) map = argv[++i];
        else if (strcmp(argv[i], "--binary") == 0 && i + 1 < argc) binary = argv[++i];
        else if (strcmp(argv[i], "--cdx") == 0 && i + 1 < argc) cdx = argv[++i];
        else if (strcmp(argv[i], "--ccdb") == 0 && i + 1 < argc) ccdb = argv[++i];
        else if (strcmp(argv[i], "--build-log") == 0 && i + 1 < argc) buildlog = argv[++i];
    }
    printf("cra-kit sbom (skeleton)\n");
    printf("  map=%s binary=%s ccdb=%s buildlog=%s -> %s\n",
        map ? map : "(none)", binary ? binary : "(none)",
        ccdb ? ccdb : "(none)", buildlog ? buildlog : "(none)", cdx);

    // M1: wire real parsers. For now count TODOs explicitly.
    int n = map_gnu_count_components(map ? map : "");
    (void)n;
    if (binary) {
        char build_id[128] = {0};
        if (elf_get_build_id(binary, build_id, sizeof(build_id)) == 0)
            printf("  ELF Build-ID: %s\n", build_id[0] ? build_id : "(none-skeleton)");
    }

    FILE *f = fopen(cdx, "w");
    if (!f) { fprintf(stderr, "cannot write %s\n", cdx); return 1; }
    fprintf(f,
        "{\n"
        "  \"bomFormat\": \"CycloneDX\",\n"
        "  \"specVersion\": \"1.6\",\n"
        "  \"version\": 1,\n"
        "  \"metadata\": { \"component\": { \"type\": \"firmware\", \"name\": \"skeleton\", \"version\": \"%s\" } },\n"
        "  \"components\": []\n"
        "}\n", CRA_VERSION);
    fclose(f);
    printf("wrote %s (skeleton, 0 components — M2 fills graph)\n", cdx);
    return 0;
}
