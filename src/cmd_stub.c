// SPDX-License-Identifier: Apache-2.0
/*
 * Honest stubs. Unimplemented commands fail closed with a non-zero
 * exit code — never a fake success (docs/01: missing tool = skip/fail,
 * never "clean"). Signing stays Ed25519 in v1.0 with ML-DSA-65
 * dual-signature in v1.1 (docs/05-PQC-ASSESSMENT.md).
 */
#include <stdio.h>
#include "cra.h"

int cmd_vex(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "vex: not implemented yet — M3 implements add/list/export + store\n");
    fprintf(stderr, "usage (planned): cra-kit vex add --cve CVE-... --verdict not_affected --justification ...\n");
    return CRA_EXIT_POLICY_FAIL;
}
int cmd_verify(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "verify: not implemented yet — Ed25519+DSSE offline verify is a later "
                    "milestone; refusing to report an unverified signature as valid\n");
    fprintf(stderr, "usage (planned): cra-kit verify sbom.cdx.json --pub pubkey.pem --signature sbom.sig\n");
    return CRA_EXIT_VERIFY_FAIL;
}
int cmd_docs(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "docs: not implemented yet — M3 implements technical-file/ templates; "
                    "run `cra-kit init` for the skeleton\n");
    return CRA_EXIT_POLICY_FAIL;
}
int cmd_cbom(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "cbom: not implemented yet — M3 implements crypto token scan + quantum levels\n");
    return CRA_EXIT_POLICY_FAIL;
}
