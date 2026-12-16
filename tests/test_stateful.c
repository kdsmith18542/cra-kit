// SPDX-License-Identifier: Apache-2.0
/* Unit tests for stateful hash-based signatures: LMS/HSS (H5/H5, W8) and
 * XMSS-SHA2_10_256, including a deterministic XMSS known-answer vector.
 * The XMSS KAT was generated with the vendored reference implementation
 * (sha2 branches patched to cra-kit crypto.c) from seed bytes 00..5f for
 * message "cra-kit XMSS-SHA2_10_256 known-answer test"; first signature at
 * index 0. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "stateful.h"

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", (msg)); fails++; } \
} while (0)

static const char KAT_SEED_MSG[] = "cra-kit XMSS-SHA2_10_256 known-answer test";
static const char KAT_PUB_HEX[] =
    "000000019d898033e37af48e6a116f8b15651cc26773467007ad19375d38c23c"
    "690c3483404142434445464748494a4b4c4d4e4f505152535455565758595a5b"
    "5c5d5e5f";
static const char KAT_PRIV_HEX[] =
    "0000000100000000000102030405060708090a0b0c0d0e0f1011121314151617"
    "18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637"
    "38393a3b3c3d3e3f9d898033e37af48e6a116f8b15651cc26773467007ad1937"
    "5d38c23c690c3483404142434445464748494a4b4c4d4e4f5051525354555657"
    "58595a5b5c5d5e5f";
static const char KAT_SIG_HEX[] =
    "0000000011c3e8f92a6565812dad1b5e748d117a17f1f9f07336cf6c1eaa3a2b"
    "77071cb24e8aac8e563959886ed40de0ae0ba681fa8af0bf5983423baaab43cd"
    "2c7434f95c6a0a27e5125770c50dabd426348efce5f7c10154dfa7b5b84b99c8"
    "0beb550d29c4df3b69fc37481accd4a74dcaed9119e4bd56da66d4e731fad88f"
    "e69491d571d1b0ca83c3165ebc82b61281620f18b391e66c86716534e1828c33"
    "9aac67cf0119026e2a59548d29e5360d17daa166b42c9788d149e33fc30b8367"
    "a872a1efcb8d4600dea1fdda280b1b679b1f4f461e76761a542dffce5defe757"
    "9f55e8228738350c330dbd906228568b46b81cd0c31759f38ebe535cc2b07631"
    "a3e2405fab2335fa3895bfec2bab1210db412025036d636f85133feb2d01d611"
    "5229abd7e380c45b9cfc9b72a7ac911f27f7806421bc1ff8cba61539f97b6025"
    "726509c09375100da942ba4fe01728a89f4c4fe668a2eb9e182a43c3dec71da2"
    "816dbd6d29481cf26dedd8b135e518b7ff500cdda2fc874af333976ccd811fc5"
    "5b08db9249f1278708f41de82e13cc72967eadbf18878997654422f4d114bae4"
    "3d9a3b71a62d88ff37988da5dae6b33d607c90af67a7feb024869880661f7702"
    "52b72c584f9e1db93940fd7b68849159e60258a1fe0106ac35561a0f7a09afef"
    "cf69c4c109ea5759203b7f080aa8159b1924abf6d31b3ce16bd6457267cedb2d"
    "da993eb589c090abb248262e626144c2969ec9feff58efd505b727c3bb001f6f"
    "de7ab25357f9367bd0d4c67d8b6aa84eb93bd378e223fbdbc3cd0e5f7bd1393e"
    "a2ccf7e5b66622e375080350b201413340b2477a0b108b9c279d6e5e6a2e0533"
    "00436d9993776b03ab2614c98bcb0e76461901198db40a24261946ae86496e35"
    "2f5a8cc4555d70a316b628f0736e8dfb95f1b3521b3b85034e243edf28b292ed"
    "76f6c13a08248f8217934dcddc55f7d8c5bebb6519024e485408e8a47a6914b8"
    "016d686fd4a5a54d9ea3bc3a73c55b8bb5074c122b83b69048b887712f59ea3f"
    "3a821b6a3a946becc390a89f8bf0dc1448a786aee42c9b3f24d8ce5fd46d126d"
    "d41f3eb025fe21f22c8c824a05637a2dfffeab090a83c77fd3597c0adf860250"
    "b7f15fa8ddc052b662340189cc82dfaa9a84ddda1f5ad2a82d73a43d149d464c"
    "3bb1edfd3b0a1a6ade81a7b2c9703855436583ce0bfb479538975916449b1aba"
    "75ffca4ac4bc1320e00be08b7430f678b485d89153d590fefa93eb0dbe5a0ed8"
    "776e45abbc5e80833df5665b73d46ec33b1bcd4605070183975dcec906592ace"
    "9042d429cfd4f541734d19837f302d58b1be462bbede5faf940e15b5a2e46020"
    "ec2d72a51232035ea296b1e1b3def39715de46670d2c88fdd7e9e9b5f90e08f2"
    "dd2620325dcd1899a70c04526e5165650b77cca47a5c9beba774c30b7c0b85cc"
    "a12ec2b5ac49aea7478d019fb14a4115ac9f28c7886538b3f1d2dd479bd69c48"
    "cbf709d82e82c0e6e8bbfdccc3c8c264de59941a92fca2a53404d1d73a096d39"
    "b702d0636c6f5120028da7a41b3471a91fdb8d1ccb9c47b5ef92bd073c57d935"
    "577ee8c7338076794c7860e569cc5354754ae106bc526d0b459e289945bdbce0"
    "185a298b588c85d3aa97721ec40b16927263da194cf17b14fb28b6aeb52989fb"
    "4e037686d9a4462ab68a58f75e355a74d604d130046e0bb957dc109f412d984c"
    "793c8bbccedefefb60bc9f1484985b6eebaa31b37be0d3a8ad70478a94699613"
    "c0ce0753787d2730b0739e3ef83799dca4469f5be6fa79a8b1ab17f6ead57ee9"
    "b1db37c6c878d4d0f4ba2e5eaeff31e565a0def7ab79cfb177833c646ac1b8a5"
    "4ade6ce3f606ab638e823256da978ecee5472aa31a5e6de6e4036fe8be1b8bed"
    "a76793566c9c6302ea06a017b84b2c64714b96a7f78994c09135d54ab24f791f"
    "59267186ad986ba1d9fd2c49a3b01fd456a144f74e522a46042ee524d2f8ab9c"
    "22024e0971da21e7254b8fc7cf0befc93511dc52efd8930433cb288bacf8e951"
    "18e3be780e5e4a02a0616cefb4542d3a71fa78984d9ee90555f6739eddf729dd"
    "6fb5194bdd4b8a1066188a9108dae3eda4e114214d926973514a63120c898a61"
    "4c9edcf1505ea8433d83f96a9ce5395d03ce83df58ca66f8ea43b2f2a1168f91"
    "c9649a4e8c4de290f6e8adff30fddf4590f2f020f381bee1796cda54a2d83ad4"
    "767a5fc8550b0fb725c6c6c38bfcb3af4c48ab7b02c0924056af3f877c5dc860"
    "0a1505f4025f264da95650327dd6986cbeae110813a25014de58e3522b856a19"
    "671f05dc34dde6494b370507e5ea947b51c1424ff7fbd8140d3c8013d4129fe4"
    "b650dd2d0b45371c0e91510c4ca665c584a4169601eb116feb7d046bc2bddf0d"
    "e141066b657efcaad5dc7bc6576bb2322d48ae98d94300088e1ef6de8b67139b"
    "9f8a322e39890d4682e43982965d703ee65741b1961ee3b919df6ec1ba50c8e2"
    "dd95035b698bac95ac7bb679d92a87e3240642943f69cd13485048f9a6a8c043"
    "5884b13e86e5a02533e2516871a45d5436f861a6b8585c6cb4097153bb11bfd6"
    "ede4470754e5b63f7532acf1a28cae2d9d475382fb3234830ffe3725396f76c6"
    "88308dcdbe73e668c85775838f9fe43bf6a703052ba43714801d0825add9056a"
    "6b581b2a61a0664c32b5ee7872cce9e12ef580d492159b638f093f2ba4343fac"
    "ed2636ca4e521a93bfc7c7aa6b96304f580d4a682923cba87202f02711aa039a"
    "c3a10257ddae1a770fe543b97ee9f86514b0af27868422a5dead7a3df9ede3f1"
    "d0a934670021ae25de41f78ac948688a4818a395c9a2be6b25500c2e20d789ce"
    "3f4ac35f20c3645cfd8592c2a71c30d5d6b17ee2cdce7aede70be674dae1ea16"
    "cec5b37d94075e7e788308c25328a49db6225daea194e953785faf37df816af0"
    "1db81e596efefe17fcd92537848d43bd69f7097387605e9630698f663845382a"
    "69b1cb9c48fb24373c94807efdb8c508d1eaf66f01ef0627b300435afbb5482b"
    "0b7450ad401e724da9ef76cad97079f3bd45f94d28d2e7258c7341049dd0a739"
    "9308517c9221f8c38d423ba9d07078692d30d7ea3a8fd86bb7d79a8df17b1b27"
    "56c7b984cefe1c92752f4bfd78cd0def71f15478f8c74388d8a430a481f41378"
    "33110f66a402bbca623f6963d338a19ea4d42eb3e6c4b99a1a2993881979f8e8"
    "4304e80931445bb4276d1805b9aee42431509bc7d496734e306d605af485da02"
    "7c9249f25a6280768c352e9522ae97f2b5d5f608ba67a4429010741f6697c643"
    "3eb24d1a1d9f00c012cd5617962e7a32983aa8b5c78915183d2fe3b9d4841aa3"
    "07dd1fa8f798afba0ad5d11e9bed24dc3cb40a38a00a7b63ad3f3b8abe8830f1"
    "920d3065c2c9131eb5963d455c0daed1995401f5b3904372f813f9c433c953c0"
    "4bc14c05fc2052be72755274cbcaa8a7a52ed59a0a6601806efc2d83986aab2d"
    "f5327fa2b515570a0f867c2234e3d14706c95766b095cccd9f1a2b8bc42a5b96"
    "83d89b71";

static size_t unhex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex), i;
    if (n % 2 || n / 2 > cap) return 0;
    for (i = 0; i < n / 2; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            int c = (unsigned char)hex[2 * i + j];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
            else return 0;
        }
        out[i] = (uint8_t)v;
    }
    return n / 2;
}

static uint32_t get_u32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t get_u64be(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static void put_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void test_lms(void) {
    uint8_t *pub = NULL, *priv = NULL, *pub2 = NULL, *priv2 = NULL;
    size_t publ = 0, privl = 0, publ2 = 0, privl2 = 0;
    const char *msg1 = "cra-kit LMS test message";
    const char *msg2 = "cra-kit LMS test message tampered";
    uint8_t sig1[CRA_LMS_SIG_BYTES], sig2[CRA_LMS_SIG_BYTES];
    uint8_t bad[CRA_LMS_SIG_BYTES + 4];
    size_t sigl1 = 0, sigl2 = 0;
    uint8_t pub_extract[CRA_LMS_PUB_BYTES];

    CHECK(cra_lms_keygen(&pub, &publ, &priv, &privl) == 0, "LMS keygen");
    CHECK(publ == CRA_LMS_PUB_BYTES && privl == CRA_LMS_PRIV_BYTES,
          "LMS sizes");
    if (!pub || !priv) goto done;
    CHECK(cra_lms_public_valid(pub, publ) == 1, "LMS public valid");
    CHECK(cra_lms_private_valid(priv, privl) == 1, "LMS private valid");
    CHECK(cra_lms_private_public(priv, privl, pub_extract, sizeof pub_extract,
                                 NULL) == 0 &&
          memcmp(pub_extract, pub, CRA_LMS_PUB_BYTES) == 0,
          "LMS private->public");
    CHECK(get_u64be(priv + 24 + CRA_LMS_PUB_BYTES) == 0,
          "LMS initial index 0");

    CHECK(cra_lms_sign(priv, privl, (const uint8_t *)msg1, strlen(msg1),
                       sig1, sizeof sig1, &sigl1) == 0 && sigl1 == CRA_LMS_SIG_BYTES,
          "LMS sign #1");
    CHECK(get_u64be(priv + 24 + CRA_LMS_PUB_BYTES) == 1, "LMS index -> 1");
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         sig1, sigl1) == 0, "LMS verify #1");

    CHECK(cra_lms_sign(priv, privl, (const uint8_t *)msg1, strlen(msg1),
                       sig2, sizeof sig2, &sigl2) == 0 && sigl2 == CRA_LMS_SIG_BYTES,
          "LMS sign #2");
    CHECK(get_u64be(priv + 24 + CRA_LMS_PUB_BYTES) == 2, "LMS index -> 2");
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         sig2, sigl2) == 0, "LMS verify #2");
    CHECK(memcmp(sig1, sig2, CRA_LMS_SIG_BYTES) != 0,
          "LMS signatures differ across indices");
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         sig1, sigl1) == 0, "LMS earlier signature still valid");

    memcpy(bad, sig1, sizeof sig1);
    bad[0] ^= 1;
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         bad, CRA_LMS_SIG_BYTES) != 0, "LMS tampered sig rejected");
    memcpy(bad, sig1, sizeof sig1);
    bad[CRA_LMS_SIG_BYTES - 1] ^= 1;
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         bad, CRA_LMS_SIG_BYTES) != 0, "LMS tampered tail rejected");
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg2, strlen(msg2),
                         sig1, sigl1) != 0, "LMS tampered msg rejected");
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         sig1, sigl1 - 1) != 0, "LMS short sig rejected");
    memcpy(bad, sig1, sizeof sig1);
    bad[CRA_LMS_SIG_BYTES] = 0;
    CHECK(cra_lms_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                         bad, CRA_LMS_SIG_BYTES + 1) != 0, "LMS long sig rejected");
    CHECK(cra_lms_verify(pub, publ - 1, (const uint8_t *)msg1, strlen(msg1),
                         sig1, sigl1) != 0, "LMS short pub rejected");

    CHECK(cra_lms_keygen(&pub2, &publ2, &priv2, &privl2) == 0, "LMS keygen #2");
    if (pub2) {
        CHECK(cra_lms_verify(pub2, publ2, (const uint8_t *)msg1, strlen(msg1),
                             sig1, sigl1) != 0, "LMS wrong key rejected");
    }

    /* corrupt / truncated private blobs must fail closed and not mutate */
    {
        uint8_t copy[CRA_LMS_PRIV_BYTES];
        size_t out_len = 0;
        CHECK(cra_lms_sign(priv, privl - 1, (const uint8_t *)msg1, strlen(msg1),
                           sig2, sizeof sig2, &out_len) != 0, "LMS short priv rejected");
        memcpy(copy, priv, sizeof copy);
        copy[24 + 2] ^= 1; /* corrupt public key inside blob (checksum catches) */
        CHECK(cra_lms_private_valid(copy, sizeof copy) == 0,
              "LMS corrupt priv rejected");
        { uint8_t before[CRA_LMS_PRIV_BYTES]; memcpy(before, copy, sizeof copy);
          CHECK(cra_lms_sign(copy, sizeof copy, (const uint8_t *)msg1, strlen(msg1),
                             sig2, sizeof sig2, &out_len) != 0,
                "LMS sign with corrupt priv fails");
          CHECK(memcmp(before, copy, sizeof copy) == 0,
                "LMS failed sign leaves priv unchanged"); }
        copy[0] ^= 1; /* magic */
        CHECK(cra_lms_private_valid(copy, sizeof copy) == 0,
              "LMS bad magic rejected");
        CHECK(cra_lms_sign(priv, privl, (const uint8_t *)msg1, strlen(msg1),
                           sig2, CRA_LMS_SIG_BYTES - 1, &out_len) != 0,
              "LMS small sig buffer rejected");
    }

done:
    free(pub); free(priv); free(pub2); free(priv2);
}

static void test_xmss_kat_and_roundtrip(void) {
    uint8_t seed[96];
    uint8_t exp_pub[CRA_XMSS_PUB_BYTES], exp_priv[CRA_XMSS_PRIV_BYTES];
    uint8_t exp_sig[CRA_XMSS_SIG_BYTES];
    uint8_t *pub = NULL, *priv = NULL;
    size_t publ = 0, privl = 0;
    uint8_t sig1[CRA_XMSS_SIG_BYTES], sig2[CRA_XMSS_SIG_BYTES];
    uint8_t sig3[CRA_XMSS_SIG_BYTES];
    size_t sigl1 = 0, sigl2 = 0;
    const char *msg1 = KAT_SEED_MSG;
    const char *msg2 = "cra-kit XMSS second message";
    uint8_t pub_copy[CRA_XMSS_PUB_BYTES];
    uint8_t pub_extract[CRA_XMSS_PUB_BYTES];

    for (int i = 0; i < 96; i++) seed[i] = (uint8_t)i;
    CHECK(unhex(KAT_PUB_HEX, exp_pub, sizeof exp_pub) == CRA_XMSS_PUB_BYTES,
          "XMSS KAT pub hex");
    CHECK(unhex(KAT_PRIV_HEX, exp_priv, sizeof exp_priv) == CRA_XMSS_PRIV_BYTES,
          "XMSS KAT priv hex");
    CHECK(unhex(KAT_SIG_HEX, exp_sig, sizeof exp_sig) == CRA_XMSS_SIG_BYTES,
          "XMSS KAT sig hex");

    CHECK(cra_xmss_keygen_seed(&pub, &publ, &priv, &privl, seed) == 0,
          "XMSS seed keygen");
    CHECK(publ == CRA_XMSS_PUB_BYTES && privl == CRA_XMSS_PRIV_BYTES,
          "XMSS sizes");
    if (!pub || !priv) goto done;
    CHECK(memcmp(pub, exp_pub, CRA_XMSS_PUB_BYTES) == 0, "XMSS KAT public key");
    CHECK(memcmp(priv, exp_priv, CRA_XMSS_PRIV_BYTES) == 0, "XMSS KAT private key");
    CHECK(cra_xmss_public_valid(pub, publ) == 1, "XMSS public valid");
    CHECK(cra_xmss_private_valid(priv, privl) == 1, "XMSS private valid");
    CHECK(cra_xmss_private_public(priv, privl, pub_extract, sizeof pub_extract,
                                  NULL) == 0 &&
          memcmp(pub_extract, pub, CRA_XMSS_PUB_BYTES) == 0,
          "XMSS private->public");
    CHECK(get_u32be(priv + 4) == 0, "XMSS initial index 0");

    CHECK(cra_xmss_sign(priv, privl, (const uint8_t *)msg1, strlen(msg1),
                        sig1, sizeof sig1, &sigl1) == 0 &&
          sigl1 == CRA_XMSS_SIG_BYTES, "XMSS KAT sign");
    CHECK(get_u32be(priv + 4) == 1, "XMSS index -> 1");
    CHECK(memcmp(sig1, exp_sig, CRA_XMSS_SIG_BYTES) == 0, "XMSS KAT signature");
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                          sig1, sigl1) == 0, "XMSS KAT verify");

    CHECK(cra_xmss_sign(priv, privl, (const uint8_t *)msg2, strlen(msg2),
                        sig2, sizeof sig2, &sigl2) == 0, "XMSS sign #2");
    CHECK(get_u32be(priv + 4) == 2, "XMSS index -> 2");
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg2, strlen(msg2),
                          sig2, sigl2) == 0, "XMSS verify #2");
    CHECK(memcmp(sig1, sig2, CRA_XMSS_SIG_BYTES) != 0,
          "XMSS signatures differ");
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                          sig1, sigl1) == 0, "XMSS earlier signature valid");

    /* tamper message / signature / lengths / wrong key */
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg2, strlen(msg2),
                          sig1, sigl1) != 0, "XMSS tampered msg rejected");
    sig3[0] = 0;
    memcpy(sig3, sig1, CRA_XMSS_SIG_BYTES);
    sig3[10] ^= 1;
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                          sig3, sizeof sig3) != 0, "XMSS tampered sig rejected");
    memcpy(pub_copy, pub, sizeof pub_copy);
    pub_copy[10] ^= 1;
    CHECK(cra_xmss_verify(pub_copy, sizeof pub_copy, (const uint8_t *)msg1,
                          strlen(msg1), sig1, sigl1) != 0,
          "XMSS wrong public key rejected");
    CHECK(cra_xmss_verify(pub, publ - 1, (const uint8_t *)msg1, strlen(msg1),
                          sig1, sigl1) != 0, "XMSS short pub rejected");
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                          sig1, sigl1 - 1) != 0, "XMSS short sig rejected");
    sig3[0] = 0;
    memcpy(sig3, sig1, CRA_XMSS_SIG_BYTES);
    CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg1, strlen(msg1),
                          sig3, CRA_XMSS_SIG_BYTES + 1) != 0,
          "XMSS long sig rejected");

    /* malformed private blobs */
    {
        uint8_t bad[CRA_XMSS_PRIV_BYTES];
        size_t out_len = 0;
        memcpy(bad, priv, sizeof bad);
        bad[3] ^= 1; /* OID */
        CHECK(cra_xmss_private_valid(bad, sizeof bad) == 0,
              "XMSS bad OID rejected");
        memcpy(bad, priv, sizeof bad);
        put_u32be(bad + 4, 1024);
        CHECK(cra_xmss_private_valid(bad, sizeof bad) == 0,
              "XMSS out-of-range index rejected");
        CHECK(cra_xmss_sign(priv, privl - 1, (const uint8_t *)msg1, strlen(msg1),
                            sig3, sizeof sig3, &out_len) != 0,
              "XMSS short priv rejected");
        CHECK(cra_xmss_sign(priv, privl, (const uint8_t *)msg1, strlen(msg1),
                            sig3, CRA_XMSS_SIG_BYTES - 1, &out_len) != 0,
              "XMSS small sig buffer rejected");
    }

    /* capacity exhaustion: last usable index 1022 -> 1023, then refuse */
    {
        uint8_t ex[CRA_XMSS_PRIV_BYTES];
        uint8_t before[CRA_XMSS_PRIV_BYTES];
        size_t out_len = 0;
        memcpy(ex, priv, sizeof ex);
        put_u32be(ex + 4, 1022);
        CHECK(cra_xmss_sign(ex, sizeof ex, (const uint8_t *)msg2, strlen(msg2),
                            sig3, sizeof sig3, &out_len) == 0 &&
              out_len == CRA_XMSS_SIG_BYTES, "XMSS last usable signature");
        CHECK(get_u32be(ex + 4) == 1023, "XMSS exhausted marker index 1023");
        CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg2, strlen(msg2),
                              sig3, out_len) == 0, "XMSS last signature verifies");
        CHECK(cra_xmss_private_valid(ex, sizeof ex) == 1,
              "XMSS exhausted blob structurally valid");
        memcpy(before, ex, sizeof before);
        memset(sig3, 0, sizeof sig3);
        CHECK(cra_xmss_sign(ex, sizeof ex, (const uint8_t *)msg2, strlen(msg2),
                            sig3, sizeof sig3, &out_len) != 0,
              "XMSS exhausted sign fails");
        CHECK(memcmp(before, ex, sizeof before) == 0, "XMSS exhausted index unchanged");
        CHECK(out_len == 0, "XMSS exhausted sig_len cleared");
        CHECK(cra_xmss_verify(pub, publ, (const uint8_t *)msg2, strlen(msg2),
                              sig3, CRA_XMSS_SIG_BYTES) != 0,
              "XMSS failed exhausted sign produced no valid sig");
    }

done:
    free(pub); free(priv);
}

int main(void) {
    test_lms();
    test_xmss_kat_and_roundtrip();
    if (fails) {
        printf("%d stateful signature FAILURES\n", fails);
        return 1;
    }
    printf("stateful: LMS/HSS + XMSS KAT/roundtrip/tamper/exhaustion passed\n");
    return 0;
}
