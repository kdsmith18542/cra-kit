// SPDX-License-Identifier: Apache-2.0
/* RFC 8032 Ed25519 known-answer vectors + negative tests. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "ed25519.h"

static int fails = 0;
static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int unhex(const char *s, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = hexval((unsigned char)s[2 * i]);
        int lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}
static void expect(int ok, const char *name) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", name);
    if (!ok) fails++;
}

static void vector(const char *label, const char *seed_hex, const char *pk_hex,
                   const char *msg_hex, const char *sig_hex) {
    uint8_t seed[32], pk[32], sk[64], exp_sig[64];
    uint8_t msg[256];
    size_t mlen = strlen(msg_hex) / 2;
    unhex(seed_hex, seed, 32);
    unhex(pk_hex, pk, 32);
    unhex(msg_hex, msg, mlen);
    unhex(sig_hex, exp_sig, 64);
    char name[128];

    uint8_t got_pk[32];
    cra_ed25519_pubkey(seed, got_pk);
    snprintf(name, sizeof name, "%s: pubkey", label);
    expect(memcmp(got_pk, pk, 32) == 0, name);

    cra_ed25519_keypair(seed, pk, sk);
    memset(pk, 0, sizeof pk);
    uint8_t out_sig[64];
    cra_ed25519_sign(msg, mlen, sk, out_sig);
    snprintf(name, sizeof name, "%s: signature", label);
    expect(memcmp(out_sig, exp_sig, 64) == 0, name);

    uint8_t pub[32];
    cra_ed25519_pubkey(seed, pub);
    snprintf(name, sizeof name, "%s: verify", label);
    expect(cra_ed25519_verify(msg, mlen, pub, out_sig) == 0, name);
}

#include <stdlib.h>
int main(void) {
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    vector("RFC8032-T1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    /* TEST 2 (one-byte message 0x72) */
    vector("RFC8032-T2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    /* TEST 3 (two-byte message 0xaf82) */
    vector("RFC8032-T3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

    /* Negative: tampered signature / message / wrong public key */
    uint8_t seed[32], pk[32], sk[64], sig[64], msg[16];
    memset(seed, 0x11, sizeof seed);
    memset(msg, 'a', sizeof msg);
    cra_ed25519_keypair(seed, pk, sk);
    cra_ed25519_sign(msg, sizeof msg, sk, sig);
    expect(cra_ed25519_verify(msg, sizeof msg, pk, sig) == 0, "roundtrip: verify");
    sig[0] ^= 1;
    expect(cra_ed25519_verify(msg, sizeof msg, pk, sig) != 0, "tampered sig rejected");
    sig[0] ^= 1;
    msg[0] ^= 1;
    expect(cra_ed25519_verify(msg, sizeof msg, pk, sig) != 0, "tampered msg rejected");
    msg[0] ^= 1;
    /* malleability: add L to S should be rejected (S >= L) */
    uint8_t sig2[64];
    memcpy(sig2, sig, 64);
    /* set S to L (little endian) -> must reject */
    static const uint8_t Lbytes[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
    memcpy(sig2 + 32, Lbytes, 32);
    expect(cra_ed25519_verify(msg, sizeof msg, pk, sig2) != 0, "non-canonical S rejected");

    /* wrong key */
    uint8_t seed2[32], pk2[32], sk2[64];
    memset(seed2, 0x22, sizeof seed2);
    cra_ed25519_keypair(seed2, pk2, sk2);
    expect(cra_ed25519_verify(msg, sizeof msg, pk2, sig) != 0, "wrong pubkey rejected");

    if (fails) { printf("%d ed25519 FAILURES\n", fails); return 1; }
    printf("ed25519: all vectors passed\n");
    return 0;
}
