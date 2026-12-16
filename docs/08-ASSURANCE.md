# 08 — Assurance Notes

## Cryptography

- **Ed25519**: vendored Monocypher 4.0.2 (`vendor/monocypher/`, dual-licensed BSD-2-Clause OR CC0-1.0). `src/ed25519.c` is a thin wrapper; there is no in-tree Ed25519 field or group arithmetic.
- **ML-DSA-65 (FIPS 204)**: vendored PQClean clean sources (`vendor/pqclean/ml-dsa-65/`, CC0/public domain). `src/mldsa.c` is a thin wrapper; signing is hedged. Key files use CRA-KIT PEM labels and store secret+public key bytes for private keys.
- **Strict verification**: Ed25519 canonical y encodings for R and A are enforced by the wrapper; `S < L` is enforced by Monocypher and comparison is constant-time. ML-DSA-65 verification is delegated to the vendored implementation.
- **Keys**: Ed25519 PKCS#8/SPKI PEM (RFC 8410); ML-DSA-65 CRA-KIT PEM. Private keys are mode `0600`, unencrypted by default; `--passphrase-file` passphrase encryption uses Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305 from vendored Monocypher, with the passphrase read from `CRA_KIT_PASSPHRASE_FILE` or `CRA_KIT_PASSPHRASE`.
- **Signatures**: detached 64-byte Ed25519 signature (hex/base64) and DSSE envelopes with `DSSEv1` PAE. Each DSSE signature carries `keyid`, `alg` (`ed25519` or `ml-dsa-65`) and `sig`. Verification counts distinct valid non-revoked signatures and supports `--min-signatures`. Interoperability is verified against OpenSSL 3 for Ed25519; ML-DSA-65 has a static KAT generated with an independent implementation (Python `cryptography` / OpenSSL).
- **Revocation**: keyring directories support legacy `revoked.txt` and DSSE-signed `revoked.json.dsse.json` + `revocation.pub.pem`; an invalid signed revocation list fails closed.
- **Hashes**: SHA-256 and SHA-512 implemented in-tree (FIPS 180-4), pinned by known-answer vectors in `tests/test_graph.c`. Used for integrity only.
- **Randomness**: `/dev/urandom` with short-read loop and fail-closed behavior.
- **Post-quantum**: Ed25519 is Shor-vulnerable and labelled `quantumLevel: 0` in CBOM output; ML-DSA-65 dual signatures are implemented. See `docs/05-PQC-ASSESSMENT.md`.

## Verification performed in CI

| Check | Location |
|---|---|
| RFC 8032 Ed25519 vectors T1–T3; tampered signature/message; non-canonical S; wrong key | `tests/test_ed25519.c` |
| ML-DSA-65 static KAT (independent implementation), tampered signature/message, truncated signature, roundtrip, wrong key | `tests/test_mldsa.c` |
| Key generation permissions and overwrite refusal; deterministic signatures; tamper and wrong-key rejection; keyring and legacy revocation; OpenSSL interop both directions; KEV fail/clear paths | `tests/test_m4.py`, `tests/test_m7.py` |
| DSSE envelope structure, payload binding, tamper rejection; SPDX 2.3 structure and determinism | `tests/test_m5.py` |
| OSV-style version and range matching; wrapper shapes; malformed input; unknown-version fail-closed | `tests/test_m6.py` |
| Generic signing, keyring revocation, SBOM diff | `tests/test_m7.py` |
| Toolchain map fallback (ARM armlink/IAR) and ELF32/ELF64 big- and little-endian Build-ID | `tests/test_m8.py` |
| Multi-signature DSSE, signed SPDX output, `.crakit` auto-discovery | `tests/test_m9.py` |
| SARIF 2.1.0 output on pass/fail paths and escaping; `init` overwrite protection | `tests/test_m10.py` |
| ML-DSA-65 dual signatures via `--pq-key`/`--pq-pub`, encrypted keys (correct/wrong/missing passphrase), threshold 2 verification | `tests/test_m11.py` |
| `--min-signatures` threshold and replay deduplication; DSSE-signed revocation list (valid, tampered, missing key) and legacy `revoked.txt` | `tests/test_m12.py` |
| purl/ecosystem-aware OSV matching, purl version fallback, KEV resolved through OSV (and heuristic suppression), OpenVEX clearing and failure | `tests/test_m13.py` |
| ASan + UBSan over the full ctest suite | CI build configuration |
| CodeQL static analysis | `.github/workflows/codeql.yml` |
| CycloneDX 1.6 schema validation (`jsonschema`) and SPDX 2.3 validation (`spdx-tools`) | `tests/validate_formats.py`, CI and release workflows |
| Reproducibility: two clean builds compared by binary hash and generated SBOM/SPDX bytes | `.github/workflows/ci.yml` |
| libFuzzer map parser, vulnerability matcher, signature/DSSE parser: 60 s per target per CI run with seed corpus; 300 s per target nightly | `.github/workflows/fuzz.yml`, `.github/workflows/fuzz-nightly.yml` |
| 50kLOC synthetic workload performance (time and peak RSS) | `tests/bench_perf.py` |
| Static stripped release builds (x86_64-musl, aarch64, riscv64), qemu smoke test, self-SBOM/CBOM, schema validation, provenance | `.github/workflows/release.yml` |

## Known limitations

- Linker map parsing uses native GNU ld/LLD parsers; ARM armlink (Keil) and IAR-style maps are handled by a generic object/archive token fallback.
- ELF parsing extracts Build-ID and hashes only (no `DT_NEEDED`, RUNPATH or debug producer metadata).
- CISA KEV matching uses a product-name heuristic when no OSV file is supplied; with `--vuln`, KEV CVEs are resolved through OSV records by package/ecosystem/version.
- OSV parsing supports package name/ecosystem, explicit versions and `introduced`/`fixed`/`last_affected` ranges; other OSV fields (severity, withdrawn, database-specific) are ignored. Ecosystem mapping covers common ecosystems; unknown ecosystems fall back to name matching. purl parsing takes the last path segment without percent-decoding.
- `diff` compares component name, version and SHA-256 only.
- Fuzzing runs for 60 seconds per target per CI run and 300 seconds nightly; longer campaigns are not part of the gate.
- ML-DSA-65 signing is hedged (randomized per signature); DSSE outputs containing an ML-DSA-65 signature are not byte-identical across runs. Ed25519-only outputs remain deterministic.
- Key revocation is local to the trust directory (or its revocation list); there is no remote revocation distribution.
