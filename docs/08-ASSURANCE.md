# 08 — Assurance Notes (internal, no external-audit gate)

**Policy:** cra-kit ships without an external audit gate. Crypto is not
hand-rolled where a mature, audited, permissively licensed implementation
exists.

## Ed25519

* Source: vendored **Monocypher 4.0.2** (`vendor/monocypher/`,
  dual-licensed BSD-2-Clause OR CC0-1.0, upstream audited).
  `src/ed25519.c` is a thin wrapper; no in-tree field/group arithmetic.
* Strictness on top of `crypto_ed25519_check()`: canonical y encodings
  for R and A (wrapper), `S < L` (Monocypher). Signature malleability
  rejected.
* Keys: PKCS#8 / SPKI PEM (RFC 8410), unencrypted, private file 0600;
  `keyid = SHA-256(pub)[0:8]`. Signatures: detached 64-byte hex or
  base64. Interop verified against OpenSSL 3.
* Asymmetric crypto is not the only place an Ed25519 choice matters:
  see `docs/05-PQC-ASSESSMENT.md` (Ed25519 is Shor-vulnerable, flagged
  quantumLevel 0 in CBOM; crypto-agility + ML-DSA-65 dual-sig is v1.1).

## Hashes

* SHA-256 / SHA-512: in-tree FIPS 180-4 (`src/crypto.c`), pinned by
  known-answer vectors in `tests/test_graph.c`. Integrity hashes only.
* Randomness: `/dev/urandom` (`src/keys.c`), short-read loop, fail-closed.

## What CI checks (internal assurance, no external gate)

* `tests/test_ed25519.c` — RFC 8032 vectors T1–T3, tampered sig/msg,
  non-canonical S, wrong key.
* `tests/test_m4.py` — keygen perms/overwrite refusal, deterministic
  signature, wrong-key/tamper exit 4, OpenSSL both-direction interop,
  KEV fail/clear paths, base64 signature support.
* `tests/test_m2.py` / `test_m3.py` / `test_graph.c` — SBOM determinism,
  hash binding, VEX fail-closed, CBOM quantum levels.
* ASan + UBSan full ctest run; CodeQL workflow on push/PR.
* Release workflow: static musl build + self-SBOM + self-CBOM + SLSA
  provenance attestation.

## Residual risks (tracked, non-blocking)

* Parser heuristics (KEV product↔component word match; ELF LE-only;
  LLD maps reuse GNU heuristics).
* CISA KEV matching is name-heuristic; true package+version range
  resolution is available via `check --vuln` (OSV-style offline file).
* Fuzz targets + seeds run 60s each in CI; longer fuzz runs are
  continuous work, not a gate.
* Key revocation (`revoked.txt`) not implemented; key rotation works by
  passing a directory of PEM public keys via `--pub`. DSSE envelope
  signing/verification is supported.
