# XMSS reference implementation (vendored)

Origin: https://github.com/XMSS/xmss-reference
Upstream commit: 171ccbd26f098542a67eb5d2b128281c80bd71a6 (2021-03-16)
License: CC0 1.0 Universal (see `LICENSE`)

Vendored sources: params, hash, hash_address, fips202, randombytes, wots,
xmss, xmss_core, xmss_commons, utils. Tests and UI programs are not
vendored. The reference `xmss_core.c` (not the BDS `xmss_core_fast.c`) is
used.

Local patch (cra-kit):
- `vendor/xmss/hash.c`: removed the `<openssl/sha.h>` dependency. The
  XMSS_SHA2 branches (n = 24/32/64) now call cra-kit's in-tree SHA-256 /
  SHA-512 implementation from `src/crypto.c` (`cra_sha256_*`,
  `cra_sha512_*`). SHAKE branches are dropped (cra-kit only uses
  XMSS-SHA2_10_256 and links PQClean's fips202 symbols; `fips202.c` is
  vendored but not compiled). No OpenSSL linkage is needed.
- `randombytes.c` is vendored unmodified; cra-kit key generation calls
  `xmssmt_core_seed_keypair` (the reference's shared seed-keypair routine,
  used with d=1 for XMSS) with a seed from `cra_random_bytes` and does not
  rely on `randombytes.c`.

Parameter set used by cra-kit: XMSS-SHA2_10_256 (OID 0x00000001).
