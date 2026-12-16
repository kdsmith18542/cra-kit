# 06 — Roadmap and Quality Gates

## Current state (v0.5)

Implemented and tested:

- `init`: working skeleton and config.
- `keygen`: Ed25519 key pair as PKCS#8/SPKI PEM.
- `sbom`: build-truth SBOM from linker map (GNU ld/LLD, plus ARM armlink/IAR token fallback), `compile_commands.json`, build log and ELF (ELF32/ELF64, little- and big-endian); deterministic CycloneDX 1.6 and SPDX 2.3 output; detached and DSSE signatures.
- `sign`: sign any file with one or more Ed25519 keys (detached + multi-signature DSSE); `sbom --key` also signs SPDX output.
- `verify`: offline verification of detached or DSSE signatures; keyring directories with `revoked.txt`.
- `vex`: append-only triage store (`.crakit/vex.jsonl`), deterministic CycloneDX VEX export.
- `check`: structural SBOM verification, binary hash binding, signature verification, VEX triage, CISA KEV snapshot age/content evaluation, OSV-style version-aware matching (`--vuln`), automatic discovery of `.crakit/kev.json` and `.crakit/vuln.json`, optional SARIF 2.1.0 output (`--sarif`).
- `cbom`: crypto token scan with quantum-security levels.
- `docs`: Technical File templates.
- `diff`: component-level comparison of two CycloneDX SBOMs.

## Quality gates

- Unit and integration tests: 16 ctest targets (Graph, Ed25519 RFC 8032 vectors, SBOM, VEX, CBOM, DSSE, SPDX, OSV matching, revocation, diff, toolchain map/ELF variants, multi-signature/auto-discovery, SARIF/init).
- Sanitizers: full suite under ASan and UBSan.
- Static analysis: CodeQL on every push and pull request.
- Fuzzing: clang libFuzzer targets for the linker map parser and vulnerability matcher, 60 seconds per target per CI run with committed seed corpora; nightly scheduled runs use 300 seconds per target.
- Release: static x86_64-linux-musl, aarch64-linux-gnu and riscv64-linux-gnu builds; qemu-user smoke test; per-target self-SBOM and self-CBOM; build provenance attestation; assets attached to the GitHub release on tags.

## Roadmap

- Dual signatures (Ed25519 + ML-DSA-65) for post-quantum transition.
- Dedicated Keil/IAR map parsers; dpkg/rpm/apk ownership enrichment; Yocto SPDX import.
- Optional policy rule engine for CI gates.
- Extended or scheduled fuzzing campaigns.
- Additional package-ecosystem handling for OSV records.

## Success metrics

- Zero false `clean` reports: skipped or missing evidence is always reported.
- `check` on a typical firmware completes in under 60 seconds.
- `verify` and `diff` operate fully offline and produce deterministic output.
