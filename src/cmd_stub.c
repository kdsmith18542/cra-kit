// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include "cra.h"
int cmd_vex(int argc, char **argv) {
    (void)argc; (void)argv;
    printf("vex: skeleton — M3 implements add/list/export + SQLite store\n");
    printf("usage: cra-kit vex add --cve CVE-... --verdict not_affected --justification ...\n");
    return 0;
}
int cmd_check(int argc, char **argv) {
    (void)argc; (void)argv;
    printf("check: skeleton — M2/M3 implements CI gate (exit 2 on reachable critical without VEX)\n");
    return 0;
}
int cmd_verify(int argc, char **argv) {
    (void)argc; (void)argv;
    printf("verify: skeleton — M2 implements Ed25519+DSSE offline verify\n");
    printf("usage: cra-kit verify sbom.cdx.json --pub pubkey.pem --signature sbom.sig\n");
    return 0;
}
int cmd_docs(int argc, char **argv) {
    (void)argc; (void)argv;
    printf("docs: skeleton — M3 implements technical-file/ templates\n");
    printf("run `cra-kit init` for skeleton docs\n");
    return 0;
}
int cmd_cbom(int argc, char **argv) {
    (void)argc; (void)argv;
    printf("cbom: skeleton — M3 implements crypto token scan + quantum levels\n");
    return 0;
}
