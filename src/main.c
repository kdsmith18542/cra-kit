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
    printf("  sbom     Build SBOM from map/binary/ccdb/ownership inputs [--elf-deps] [--key] [--lms-key] [--xmss-key]\n");
    printf("  vex      Triage (add/list/export)\n");
    printf("  check    CI gate: structural + signature + KEV/VEX/OSV + policy\n");
    printf("  verify   Verify offline (detached Ed25519 or DSSE: Ed25519/ML-DSA-65/HSS-LMS/XMSS)\n");
    printf("  sign     Sign any file -> FILE.sig (Ed25519) + FILE.dsse.json\n");
    printf("  dsse     DSSE PAE export and attach externally produced Ed25519 signatures (HSM)\n");
    printf("  diff     Compare two CycloneDX SBOMs [--fail-on-findings]\n");
    printf("  keygen   Generate Ed25519/ML-DSA-65/HSS-LMS/XMSS keypairs\n");
    printf("  docs     Generate technical-file/ skeleton\n");
    printf("  cbom     Crypto inventory scan\n");
    printf("  version  Print version\n");
    printf("\nGlobal:\n");
    printf("  -h, --help  Show this help\n");
    printf("\nExamples:\n");
    printf("  cra-kit keygen --out key.pem --pub pub.pem [--pq-out pq.pem --pq-pub pqpub.pem]\n");
    printf("  cra-kit sbom --map build/firmware.map --binary build/firmware.elf --key key.pem --cdx sbom.cdx.json\n");
    printf("  cra-kit verify sbom.cdx.json --pub pub.pem --signature sbom.cdx.json.sig\n");
    printf("  cra-kit check --sbom sbom.cdx.json --binary build/firmware.elf --signature sbom.cdx.json.sig --pub pub.pem --kev kev.json\n");
    printf("  cra-kit check --sbom sbom.cdx.json --signature sbom.cdx.json.dsse.json --pub pub.pem --pq-pub pqpub.pem --min-signatures 2\n");
    printf("  cra-kit dsse pae sbom.cdx.json --out sbom.pae   # HSM signs sbom.pae\n");
    printf("  cra-kit dsse attach sbom.cdx.json --keyid <16hex> --sig sig.bin --pub pub.pem\n");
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
    if (strcmp(cmd, "sign") == 0) return cmd_sign(argc - 2, argv + 2);
    if (strcmp(cmd, "diff") == 0) return cmd_diff(argc - 2, argv + 2);
    if (strcmp(cmd, "keygen") == 0) return cmd_keygen(argc - 2, argv + 2);
    if (strcmp(cmd, "docs") == 0) return cmd_docs(argc - 2, argv + 2);
    if (strcmp(cmd, "cbom") == 0) return cmd_cbom(argc - 2, argv + 2);
    if (strcmp(cmd, "dsse") == 0) return cmd_dsse(argc - 2, argv + 2);
    fprintf(stderr, "unknown command: %s\n", cmd);
    print_usage();
    return CRA_EXIT_USAGE;
}
