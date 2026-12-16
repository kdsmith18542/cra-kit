# PQClean ML-DSA-65 (vendored)

- Source: https://github.com/PQClean/PQClean `crypto_sign/ml-dsa-65/clean`
  and `common/fips202.{c,h}`, `common/randombytes.h` (fetched 2026-12-16)
- License: CC0 / public domain (see `ml-dsa-65/LICENSE`; Keccak code public domain)
- Implementation: FIPS 204 ML-DSA-65 (public key 1952 B, secret key 4032 B,
  signature 3309 B), clean portable C.
- `common/randombytes.c` is local (reads `/dev/urandom`) and is not from
  upstream PQClean.
- Used by `src/mldsa.c` only; unmodified upstream sources.
