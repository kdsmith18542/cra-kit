# 06 — Roadmap and Quality Gates

## Current state (v1.6.0)

Implemented and tested:

- `init`: working skeleton and config with overwrite protection.
- `keygen`: Ed25519 key pairs (PKCS#8/SPKI PEM), optional ML-DSA-65 key pairs, optional stateful HSS/LMS and XMSS key pairs, optional passphrase-encrypted private keys (Argon2id + XChaCha20-Poly1305).
- `sbom`: build-truth SBOM from linker maps (native GNU ld/LLD, dedicated ARM armlink/Keil and IAR ILINK parsers, generic fallback), `compile_commands.json`, build log and ELF (ELF32/ELF64, little- and big-endian Build-ID plus `DT_NEEDED`, `RUNPATH`/`RPATH` and `.comment` metadata, and optional `--elf-deps` DT_NEEDED components/dependency edges); package ownership enrichment from dpkg/apk sysroot databases, rpm manifests and Yocto SPDX 2.2/2.3 JSON; deterministic CycloneDX 1.6 and SPDX 2.3 output; detached and multi-signature DSSE output with Ed25519, ML-DSA-65, HSS/LMS and XMSS.
- `sign`: sign any file with one or more Ed25519 keys and optional ML-DSA-65, HSS/LMS and XMSS keys (detached Ed25519 + DSSE).
- `verify`: offline verification of detached or DSSE signatures for all four algorithms; keyring directories with `revoked.txt` or DSSE-signed revocation lists; `--min-signatures` threshold; `--pq-pub`, `--lms-pub`, `--xmss-pub`; `pkcs11:LABEL` public-key paths.
- PKCS#11 key storage and signing: `pkcs11:LABEL` paths for private/public keys and HSS/LMS/XMSS state, and `pkcs11key:LABEL` non-extractable Ed25519 and ML-DSA-65 token key objects signed via `CKM_EDDSA` or the PKCS#11 3.2 `CKM_ML_DSA` mechanism, through a runtime-loaded provider (`CRA_KIT_PKCS11_MODULE`/`_TOKEN`/`_PIN`), with SoftHSM2 integration tests and a test ML-DSA-65 provider in CI.
- JSON input: every JSON reader uses one strict RFC 8259 parser (`src/json.c`) with depth, node and size caps; duplicate keys, trailing data and invalid escapes are rejected.
- `dsse`: external HSM/PKCS#11 signing workflow (`dsse pae` exports DSSE PAE bytes; `dsse attach` assembles a validated DSSE envelope from an externally produced Ed25519 signature).
- Snapshot helper: optional stdlib-only `scripts/refresh_snapshots.py` builds deterministic `.crakit/vuln.json` and `.crakit/kev.json` snapshots from OSV API queries for SBOM purls, local OSV/KEV JSON and the CISA KEV feed, with atomic writes and offline merge modes.
- `vex`: append-only triage store (`.crakit/vex.jsonl`), deterministic CycloneDX VEX export; `check` also accepts CycloneDX VEX and OpenVEX files.
- `check`: structural SBOM verification, binary hash binding, signature verification with thresholds and revocation, VEX triage, CISA KEV snapshot age/content evaluation, OSV-style package/ecosystem/version matching (`--vuln`, with withdrawn-record skipping, severity reporting and percent-decoded purls), KEV resolution through OSV records, automatic discovery of `.crakit/kev.json` and `.crakit/vuln.json`, optional policy rules (`.crakit/policy.toml`: required evidence, signature thresholds, required algorithms, license allow/deny lists, KEV age limit), optional SARIF 2.1.0 output (`--sarif`).
- `cbom`: crypto token scan with quantum-security levels.
- `docs`: Technical File templates.
- `diff`: component-level comparison of two CycloneDX SBOMs across SHA-256, SHA-512, purl and license.
- Packaging and installation: `cmake --install`, `cpack` TGZ/DEB, man page, bash/zsh completions, `CHANGELOG.md`.

## Quality gates

- Unit and integration tests: 33 ctest targets (Graph/SBOM parsing, Ed25519 RFC 8032 vectors, ML-DSA-65 KAT and roundtrip, HSS/LMS and XMSS KAT/state tests, SBOM/VEX/CBOM/DSSE/SPDX/OSV/revocation/diff/toolchain/multi-signature/SARIF/init/ML-DSA/encrypted keys/threshold/signed revocation/ecosystem/purl/KEV-through-OSV/OpenVEX/package ownership/Yocto import/Keil and IAR parsers/ELF metadata/policy rules/stateful signing/OSV maturity/diff enrichment, snapshot helper, external DSSE/HSM workflow, PKCS#11 token-backed key/state storage, token-resident ML-DSA-65 keys, strict JSON parsing, 50kLOC performance benchmark).
- Sanitizers: CI `sanitizers` job runs the full suite under ASan and UBSan, including the SoftHSM2 tests.
- Static analysis: CodeQL on every push and pull request; zero open alerts (input readers open once then `fstat` the descriptor; vendored widening multiplications cast explicitly).
- Format validation: emitted CycloneDX 1.6 and SPDX 2.3 outputs are validated in CI against the official CycloneDX 1.6 JSON schema (`jsonschema`) and `spdx-tools` with pinned dependencies (`requirements-ci.txt`).
- Reproducibility: CI performs two clean builds and compares binary SHA-256 and generated CycloneDX/SPDX bytes.
- Coverage: CI coverage job builds with `-DCRA_KIT_ENABLE_COVERAGE=ON` and enforces `gcovr --fail-under-line 50` (measured line coverage is about 84%).
- Fuzzing: clang libFuzzer targets for the linker map parser (GNU/LLD, armlink, IAR, generic), vulnerability matcher, signature/DSSE parser and strict JSON parser, 60 seconds per target per CI run with committed seed corpora; nightly scheduled runs use 300 seconds per target, a weekly scheduled run uses 1800 seconds per target, and OSS-Fuzz project files (`oss-fuzz/`) are validated by the CI fuzz workflow.
- Performance: 50kLOC synthetic workload benchmark (400 sources/objects + linker map) asserts under 60 s and under 50 MB peak RSS.
- Release: stripped static x86_64-linux-musl, aarch64-linux-gnu and riscv64-linux-gnu builds; qemu-user smoke test; per-target self-SBOM (CycloneDX + SPDX) and self-CBOM; schema validation; build provenance attestation; assets attached to the GitHub release on tags.

## Roadmap

- Upstream OSS-Fuzz submission (`https://github.com/google/oss-fuzz/pull/16828`) is open; header/check-changes pass and it is awaiting the maintainer's Google CLA signature and upstream review.
- Token-side HSS/LMS and XMSS signing (`CKM_HSS`, `CKM_XMSS`) once a PKCS#11 provider that implements them is available to test against. Token-side Ed25519 and ML-DSA-65 signing and token-backed storage/state for all key types are implemented.
- Test token-side ML-DSA-65 against a real PKCS#11 3.2 provider or HSM (current coverage uses a test provider).

## Success metrics

- Zero false `clean` reports: skipped or missing evidence is always reported.
- `check` on a typical firmware completes in under 60 seconds.
- `verify` and `diff` operate fully offline and produce deterministic output; stateful or hedged signature operations are randomized by design.
