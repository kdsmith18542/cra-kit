// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>
#include "cra.h"

void print_usage(void) {
    printf("cra-kit %s — CRA sidecar for C firmware\n", CRA_VERSION);
    printf("\nUsage:\n");
    printf("  cra-kit <command> [options]\n");
    printf("\nCommands:\n");
    printf("  init     Create .crakit/ skeleton\n");
    printf("  sbom     Build SBOM from map/binary/ccdb\n");
    printf("  vex      Triage (add/list/export) — stub\n");
    printf("  check    CI gate (structural SBOM/binary gate)\n");
    printf("  verify   Verify SBOM signature offline — not implemented yet\n");
    printf("  docs     Generate technical-file/ skeleton\n");
    printf("  cbom     Crypto inventory scan — stub\n");
    printf("  version  Print version\n");
    printf("\nGlobal:\n");
    printf("  -h, --help  Show this help\n");
    printf("\nExamples:\n");
    printf("  cra-kit init\n");
    printf("  cra-kit sbom --map build/firmware.map --binary build/firmware.elf --cdx sbom.cdx.json\n");
}

int main(int argc, char **argv) {
    if (argc < 2) { print_usage(); return CRA_EXIT_USAGE; }
    const char *cmd = argv[1];
    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "help") == 0) {
        print_usage(); return 0;
    }
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0) {
        printf("cra-kit %s\n", CRA_VERSION);
        return 0;
    }
    if (strcmp(cmd, "init") == 0) return cmd_init(argc - 2, argv + 2);
    if (strcmp(cmd, "sbom") == 0) return cmd_sbom(argc - 2, argv + 2);
    if (strcmp(cmd, "vex") == 0) return cmd_vex(argc - 2, argv + 2);
    if (strcmp(cmd, "check") == 0) return cmd_check(argc - 2, argv + 2);
    if (strcmp(cmd, "verify") == 0) return cmd_verify(argc - 2, argv + 2);
    if (strcmp(cmd, "docs") == 0) return cmd_docs(argc - 2, argv + 2);
    if (strcmp(cmd, "cbom") == 0) return cmd_cbom(argc - 2, argv + 2);
    fprintf(stderr, "unknown command: %s\n", cmd);
    print_usage();
    return CRA_EXIT_USAGE;
}
