// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include "cra.h"

static int mkdir_p(const char *path) {
#ifdef _WIN32
    (void)path; return -1;
#else
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
#endif
}

static int write_file(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (!f) { fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno)); return -1; }
    fputs(content, f);
    fclose(f);
    return 0;
}

int cmd_init(int argc, char **argv) {
    int force = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--force") == 0) force = 1;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: cra-kit init [--force]\n");
            return 0;
        } else {
            fprintf(stderr, "init: unknown option %s\n", argv[i]);
            return CRA_EXIT_USAGE;
        }
    }
    if (!force && (access(".crakit/config.toml", F_OK) == 0 ||
                   access("docs/technical-file/README.md", F_OK) == 0)) {
        fprintf(stderr, "init: refusing to overwrite existing skeleton (use --force)\n");
        return CRA_EXIT_POLICY_FAIL;
    }
    if (mkdir_p(".crakit") != 0) { fprintf(stderr, "cannot create .crakit\n"); return 1; }
    if (mkdir_p("vex") != 0 || mkdir_p("docs/technical-file") != 0) return 1;
    if (write_file(".crakit/config.toml",
        "# cra-kit config (skeleton)\n"
        "support_period_start = \"2027-12-11\"\n"
        "support_period_end = \"2032-12-11\"\n"
        "sbom_format = \"cyclonedx-1.6\"\n"
        "offline = true\n") != 0) return 1;
    if (write_file("docs/technical-file/README.md",
        "# Technical File (skeleton)\n\n- Product description: TODO\n- Risk assessment: see docs/07-COMPLIANCE-MATRIX.md\n"
        "- Support period: TODO\n- SBOM: sbom.cdx.json\n- Disclosure: security.txt TODO\n") != 0) return 1;
    printf("initialized .crakit/, vex/, docs/technical-file/\n");
    return 0;
}
