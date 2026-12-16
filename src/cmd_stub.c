// SPDX-License-Identifier: Apache-2.0
/*
 * Honest stubs. Unimplemented commands fail closed with a non-zero
 * exit code — never a fake success (docs/01: missing tool = skip/fail,
 * never "clean"). Signing stays Ed25519 in v1.0 with ML-DSA-65
 * dual-signature in v1.1 (docs/05-PQC-ASSESSMENT.md).
 */
#include <stdio.h>
#include "cra.h"

int cmd_verify(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "verify: not implemented yet — Ed25519+DSSE offline verify is a later "
                    "milestone; refusing to report an unverified signature as valid\n");
    fprintf(stderr, "usage (planned): cra-kit verify sbom.cdx.json --pub pubkey.pem --signature sbom.sig\n");
    return CRA_EXIT_VERIFY_FAIL;
}
