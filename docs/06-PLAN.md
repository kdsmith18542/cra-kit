# 06 — Roadmap and Quality Gates

## Current state (v1.0.0)

Implemented and tested:

- `init`: working skeleton and config with overwrite protection.
- `keygen`: Ed25519 key pairs (PKCS#8/SPKI PEM), optional ML-DSA-65 key pairs, optional passphrase-encrypted private keys (Argon2id + XChaCha20-Poly1305).
- `sbom`: build-truth SBOM from linker maps (GNU ld/LLD plus ARM armlink/IAR token fallback), `compile_commands.json`, build log and ELF (ELF32/ELF64, little- and big-endian Build-ID); deterministic CycloneDX 1.6 and SPDX 2.3 output; detached and multi-signature DSSE output with Ed25519 and optional ML-DSA-65.
- `sign`: sign any file with one or more Ed25519 keys and an optional ML-DSA-65 key (detached + DSSE).
- `verify`: offline verification of detached or DSSE signatures; keyring directories with `revoked.txt` or DSSE-signed revocation lists; `--min-signatures` threshold; `--pq-pub` for ML-DSA-65.
- `vex`: append-only triage store (`.crakit/vex.jsonl`), deterministic CycloneDX VEX export; `check` also accepts CycloneDX VEX and OpenVEX files.
- `check`: structural SBOM verification, binary hash binding, signature verification with thresholds and revocation, VEX triage, CISA KEV snapshot age/content evaluation, OSV-style package/ecosystem/version matching (`--vuln`), KEV resolution through OSV records, automatic discovery of `.crakit/kev.json` and `.crakit/vuln.json`, optional SARIF 2.1.0 output (`--sarif`).
- `cbom`: crypto token scan with quantum-security levels.
- `docs`: Technical File templates.
- `diff`: component-level comparison of two CycloneDX SBOMs.

## Quality gates

- Unit and integration tests: 21 ctest targets (Graph, Ed25519 RFC 8032 vectors, ML-DSA-65 KAT and roundtrip, SBOM, VEX, CBOM, DSSE, SPDX, OSV matching, revocation, diff, toolchain map/ELF variants, multi-signature/auto-discovery, SARIF/init, ML-DSA dual signing and encrypted keys, threshold/signed revocation, ecosystem/purl/KEV-through-OSV/OpenVEX, 50kLOC performance benchmark).
- Sanitizers: full suite under ASan and UBSan.
- Static analysis: CodeQL on every push and pull request.
- Format validation: emitted CycloneDX 1.6 and SPDX 2.3 outputs are validated in CI against the official CycloneDX 1.6 JSON schema (`jsonschema`) and `spdx-tools`.
- Reproducibility: CI performs two clean builds and compares binary SHA-256 and generated CycloneDX/SPDX bytes.
- Fuzzing: clang libFuzzer targets for the linker map parser, vulnerability matcher and signature/DSSE parser, 60 seconds per target per CI run with committed seed corpora; nightly scheduled runs use 300 seconds per target.
- Performance: 50kLOC synthetic workload benchmark (400 sources/objects + linker map) asserts under 60 s and under 50 MB peak RSS.
- Release: stripped static x86_64-linux-musl, aarch64-linux-gnu and riscv64-linux-gnu builds; qemu-user smoke test; per-target self-SBOM (CycloneDX + SPDX) and self-CBOM; schema validation; build provenance attestation; assets attached to the GitHub release on tags.

## Roadmap

- Package ownership enrichment (dpkg/rpm/apk) and Yocto SPDX import.
- Dedicated Keil/IAR linker map parsers.
- Optional policy rule engine for CI gates.
- Extended or scheduled fuzzing campaigns beyond the nightly 300 s per target.
- LMS/XMSS firmware signing option (stateful hash-based signatures).

## Success metrics

- Zero false `clean` reports: skipped or missing evidence is always reported.
- `check` on a typical firmware completes in under 60 seconds.
- `verify` and `diff` operate fully offline and produce deterministic output (ML-DSA-65 signatures are hedged by design).
