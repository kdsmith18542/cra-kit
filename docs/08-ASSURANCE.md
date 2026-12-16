# 08 — Assurance Notes

## Cryptography

- **Ed25519**: vendored Monocypher 4.0.2 (`vendor/monocypher/`, dual-licensed BSD-2-Clause OR CC0-1.0; one cast-only overflow-clarity patch in Poly1305 partial reduction, see `vendor/monocypher/README.cra-kit.md`). `src/ed25519.c` is a thin wrapper; there is no in-tree Ed25519 field or group arithmetic.
- **ML-DSA-65 (FIPS 204)**: vendored PQClean clean sources (`vendor/pqclean/ml-dsa-65/`, CC0/public domain). `src/mldsa.c` is a thin wrapper; signing is hedged. Key files use CRA-KIT PEM labels and store secret+public key bytes for private keys.
- **HSS/LMS (RFC 8554)**: vendored Cisco hash-sigs (`vendor/hash-sigs/`, BSD-3-Clause, commit `7768828`), with the local SHA-256 configuration forced to the bundled implementation so no OpenSSL dependency is introduced, plus cast-only `size_t` widening patches in `hss_alloc.c`/`lm_verify.c` (see `vendor/hash-sigs/README.cra-kit.md`). Fixed parameter set: HSS levels=2, `LMS_SHA256_M32_H5` at both levels, `LMOTS_SHA256_N32_W8`; public key 60 bytes, signature 2644 bytes, private state blob 536 bytes (including aux data and a SHA-256 checksum), capacity 1024 signatures. `src/stateful.c` wraps the vendor API.
- **XMSS (RFC 8391)**: vendored XMSS reference implementation (`vendor/xmss/`, CC0 1.0, commit `171ccbd`), patched only in `hash.c` to use cra-kit's in-tree SHA-256/SHA-512 instead of OpenSSL; SHAKE paths are unused. Fixed parameter set: `XMSS-SHA2_10_256` (OID `0x00000001`); public key 68 bytes, private key 136 bytes, signature 2500 bytes, 1023 usable signatures (index 1023 reserved as exhausted marker). Reference `xmss_core.c` (not BDS/fast) is used.
- **Strict verification**: Ed25519 canonical y encodings for R and A are enforced by the wrapper; `S < L` is enforced by Monocypher and comparison is constant-time. ML-DSA-65, HSS/LMS and XMSS verification are delegated to the vendored implementations; length and parameter checks fail closed.
- **Keys**: Ed25519 PKCS#8/SPKI PEM (RFC 8410); ML-DSA-65, HSS/LMS and XMSS CRA-KIT PEM labels. Private keys are mode `0600`, unencrypted by default; `--passphrase-file` encryption uses Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305 from vendored Monocypher, with the passphrase read from `CRA_KIT_PASSPHRASE_FILE` or `CRA_KIT_PASSPHRASE`.
- **Stateful key safety**: signing with an HSS/LMS or XMSS private key acquires an exclusive advisory `flock` on `<keyfile>.lock`, loads the key, signs (advancing the index), and rewrites the private key atomically (temporary file in the same directory, `0600`, fsync, rename, fsync of directory) before producing output. Persistence or passphrase failure aborts without output. Exhausted keys fail closed. Advisory locking protects cooperating cra-kit processes sharing the lock file; cloned keys or restored backups can still reuse state.
- **Signatures**: detached 64-byte Ed25519 signature (hex/base64) and DSSE envelopes with `DSSEv1` PAE. Each DSSE signature carries `keyid`, `alg` (`ed25519`, `ml-dsa-65`, `hss-lms` or `xmss`) and `sig`. Verification counts distinct valid non-revoked signatures and supports `--min-signatures`. Interoperability is verified against OpenSSL 3 for Ed25519; ML-DSA-65 has a static KAT generated with an independent implementation (Python `cryptography` / OpenSSL); XMSS has a fixed-seed KAT embedded in `tests/test_stateful.c`.
- **Revocation**: keyring directories support legacy `revoked.txt` and DSSE-signed `revoked.json.dsse.json` + `revocation.pub.pem`; an invalid signed revocation list fails closed. Revoked keyids do not count toward thresholds for any algorithm.
- **Hashes**: SHA-256 and SHA-512 implemented in-tree (FIPS 180-4), pinned by known-answer vectors in `tests/test_graph.c`. Used for integrity only.
- **Randomness**: `/dev/urandom` with short-read loop and fail-closed behavior.
- **Post-quantum**: Ed25519 is Shor-vulnerable and labelled `quantumLevel: 0` in CBOM output; ML-DSA-65 dual signatures and stateful HSS/LMS/XMSS signatures are implemented. See `docs/05-PQC-ASSESSMENT.md`.

## Verification performed in CI

| Check | Location |
|---|---|
| RFC 8032 Ed25519 vectors T1–T3; tampered signature/message; non-canonical S; wrong key | `tests/test_ed25519.c` |
| ML-DSA-65 static KAT (independent implementation), tampered signature/message, truncated signature, roundtrip, wrong key | `tests/test_mldsa.c` |
| HSS/LMS and XMSS roundtrip, tamper/wrong-key/length checks, state index progression, XMSS exhaustion boundary, fixed-seed XMSS KAT | `tests/test_stateful.c` |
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
| Package ownership enrichment (dpkg/apk/rpm), Yocto SPDX import, deterministic matching, fail-closed inputs | `tests/test_m14.py` |
| Dedicated Keil/armlink and IAR map parsers, ELF metadata properties, `--elf-deps` dependency edges, fallback behavior, non-regular input rejection | `tests/test_m15.py` |
| Policy rule engine: evidence requirements, thresholds, `required_algorithms`, license allow/deny, KEV age, malformed/unknown policies, SARIF `CRA-POLICY` | `tests/test_m16.py` |
| HSS/LMS and XMSS keygen/sign/verify, encrypted stateful keys, atomic state updates, four-algorithm thresholds, revocation, SBOM signing, `check` integration | `tests/test_m17.py` |
| OSV withdrawn/severity/percent-decoded purls, diff SHA-512/purl/license changes | `tests/test_m18.py` |
| ASan + UBSan over the full ctest suite | CI build configuration |
| CodeQL static analysis (zero open alerts; TOCTOU check-then-open patterns eliminated via open + `fstat`, vendor widening casts explicit) | `.github/workflows/codeql.yml` |
| CycloneDX 1.6 schema validation (`jsonschema`) and SPDX 2.3 validation (`spdx-tools`), pinned in `requirements-ci.txt` | `tests/validate_formats.py`, CI and release workflows |
| Reproducibility: two clean builds compared by binary hash and generated SBOM/SPDX bytes | `.github/workflows/ci.yml` |
| Coverage: `gcovr` line coverage with `--fail-under-line 50` (measured about 84.5%) | `.github/workflows/ci.yml` |
| libFuzzer map parser (GNU/LLD, armlink, IAR, generic), vulnerability matcher, signature/DSSE parser: 60 s per target per CI run with seed corpus; 300 s per target nightly; 1800 s per target weekly | `.github/workflows/fuzz.yml`, `.github/workflows/fuzz-nightly.yml`, `.github/workflows/fuzz-weekly.yml` |
| 50kLOC synthetic workload performance (time and peak RSS) | `tests/bench_perf.py` |
| Static stripped release builds (x86_64-musl, aarch64, riscv64), qemu smoke test, self-SBOM/CBOM, schema validation, provenance | `.github/workflows/release.yml` |

## Known limitations

- **Linker maps**: armlink/Keil rows require decimal size columns and `.o`/`.obj` or `.a(member.o)` tokens; whitespace-delimited paths with spaces and `.lib(member)` archives are not handled. IAR parsing targets MODULE SUMMARY rows (plus a conservative PLACEMENT SUMMARY object-token pass); other IAR map sections are ignored. Unrecognized formats fall back to the generic object/archive token scan.
- **ELF metadata**: extracts `DT_NEEDED`, `RUNPATH`/`RPATH` and `.comment` (first section, printable strings) only; no symbol information or debug metadata. Non-ELF binaries produce hashes without metadata properties; `--elf-deps` adds DT_NEEDED sonames as unresolved external components (NOASSERTION supplier/license) with root dependency edges.
- **Package ownership**: matching is path/source based; Yocto SPDX uses path-segment suffix/basename matching and a conservative package-name path-segment heuristic. Ownership inputs are limited to 64 MiB per file, 8192-byte lines and 32768 entries; package version/purl formats follow the source database and are not resolved against repositories.
- **Policy**: strict TOML subset only (no tables/sections, multiline values, single-quoted strings or inline comments inside arrays); limits are 64 KiB file, 4096-byte line, 64 array entries and 255-character strings. License matching is exact and case-sensitive, expressions are matched as whole strings, and only top-level `components` are checked. `required_algorithms` checks that each listed algorithm has at least one valid non-revoked signature; it does not assert which key made which signature beyond algorithm counts.
- **CISA KEV** matching uses a product-name heuristic when no OSV file is supplied; with `--vuln`, KEV CVEs are resolved through OSV records by package/ecosystem/version.
- **OSV parsing** supports package name/ecosystem, explicit versions, `introduced`/`fixed`/`last_affected` ranges, `withdrawn` skipping and basic severity reporting; other fields are ignored. purl name/version segments are percent-decoded (`+` stays literal; malformed `%` escapes fall back to the raw segment), and qualifiers/subpaths are stripped before reading the version. Unknown ecosystems fall back to name matching.
- **`diff`** keys components by name and version and compares SHA-256, SHA-512, purl and license only.
- **Stateful keys**: advisory locking only protects cooperating processes sharing the same lock file/filesystem; cloned keys or restored backups can reuse signatures. HSS/LMS private state is 1024 signatures and XMSS is 1023. Unencrypted XMSS blobs contain raw key material without an internal checksum (structural validation and signing-time self-verification apply); encrypted keys are AEAD-authenticated and LMS blobs carry a SHA-256 checksum. In multi-key signing an earlier stateful key's persisted index advances even if a later key fails; no output files are written on failure.
- **Fuzzing** runs for 60 seconds per target per CI run, 300 seconds nightly and 1800 seconds weekly; continuous fuzzing is not part of the gate.
- **Determinism**: ML-DSA-65 uses hedged signing and HSS/LMS/XMSS signing advances stateful keys; DSSE outputs containing those algorithms are not byte-identical across runs. Ed25519-only outputs remain deterministic.
- **Revocation** is local to the trust directory (or its revocation list); there is no remote revocation distribution.
- **Input files** are opened once and validated with `fstat` on the descriptor (regular file, size cap) rather than a separate path check; callers remain responsible for the trustworthiness of the directories holding their evidence and keys.
