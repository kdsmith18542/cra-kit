# 08 — Assurance Notes

## Cryptography

- **Ed25519**: vendored Monocypher 4.0.2 (`vendor/monocypher/`, dual-licensed BSD-2-Clause OR CC0-1.0; upstream audited). `src/ed25519.c` is a thin wrapper; there is no in-tree field or group arithmetic.
- **Strict verification**: canonical y encodings for R and A are enforced by the wrapper; `S < L` is enforced by Monocypher; comparison is constant-time.
- **Keys**: PKCS#8 and SPKI PEM (RFC 8410), unencrypted, private file mode `0600`; `keyid = SHA-256(pub)[0:8]`.
- **Signatures**: detached 64-byte hex or base64; DSSE envelope with `DSSEv1` PAE. Interoperability is verified against OpenSSL 3.
- **Revocation**: keyring directories may contain `revoked.txt`; signatures matching a revoked key fail verification.
- **Hashes**: SHA-256 and SHA-512 implemented in-tree (FIPS 180-4), pinned by known-answer vectors in `tests/test_graph.c`. Used for integrity only.
- **Randomness**: `/dev/urandom` with short-read loop and fail-closed behavior.
- **Post-quantum**: Ed25519 is Shor-vulnerable and labelled `quantumLevel: 0` in CBOM output; crypto agility and dual ML-DSA-65 signatures are planned. See `docs/05-PQC-ASSESSMENT.md`.

## Verification performed in CI

| Check | Location |
|---|---|
| RFC 8032 Ed25519 vectors T1–T3; tampered signature/message; non-canonical S; wrong key | `tests/test_ed25519.c` |
| Key generation permissions and overwrite refusal; deterministic signatures; tamper and wrong-key rejection; keyring and revocation; OpenSSL interop both directions; KEV fail/clear paths | `tests/test_m4.py`, `tests/test_m7.py` |
| DSSE envelope structure, payload binding, tamper rejection; SPDX 2.3 structure and determinism | `tests/test_m5.py` |
| OSV-style version and range matching; wrapper shapes; malformed input; unknown-version fail-closed | `tests/test_m6.py` |
| SBOM determinism, binary hash binding, VEX fail-closed, CBOM quantum levels | `tests/test_m2.py`, `tests/test_m3.py`, `tests/test_graph.c` |
| Generic signing, keyring revocation, SBOM diff | `tests/test_m7.py` |
| Multi-signature DSSE, signed SPDX output, `.crakit` auto-discovery | `tests/test_m9.py` |
| SARIF 2.1.0 output on pass/fail paths and escaping; `init` overwrite protection | `tests/test_m10.py` |
| ASan + UBSan over the full ctest suite | CI build configuration |
| CodeQL static analysis | `.github/workflows/codeql.yml` |
| libFuzzer map parser and vulnerability matcher, 60 s each with seed corpus | `.github/workflows/fuzz.yml` |
| Static release builds (x86_64-musl, aarch64, riscv64), qemu smoke test, self-SBOM/CBOM, provenance | `.github/workflows/release.yml` |

## Known limitations

- Linker map parsing uses native GNU ld/LLD parsers; ARM armlink (Keil) and IAR-style maps are handled by a generic object/archive token fallback.
- ELF Build-ID parsing supports ELF32 and ELF64 in little- and big-endian byte order.
- CISA KEV matching uses a product-name heuristic; precise matching is available through `--vuln` OSV-style records.
- OSV parsing supports the subset needed for package name, versions and ranges; other OSV fields are ignored.
- `diff` compares component name, version and SHA-256 only.
- Fuzzing runs for 60 seconds per target per CI run; longer campaigns are not part of the gate.
