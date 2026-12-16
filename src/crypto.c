// SPDX-License-Identifier: Apache-2.0
#include <stddef.h>
#include "parsers.h"

// Crypto agility stub. v1.0 signs with Ed25519; v1.1 adds ML-DSA-65 dual-sig.
// See docs/05-PQC-ASSESSMENT.md. Never hardcode sig lengths in real impl.
int crypto_verify_skeleton(const char *payload, const char *sig) {
    (void)payload; (void)sig;
    return -1; // not implemented in skeleton
}
