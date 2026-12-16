# 01 — Product Requirements

## 1. Summary

`cra-kit` is a single-binary, offline-first compliance sidecar for teams shipping C firmware on MCU, Linux and RISC-V. It answers, for a given firmware artifact:

> What is inside it, which vulnerabilities affect it, was triage recorded, and can the result be verified offline?

Package-manifest scanners miss what the linker actually pulled into `firmware.elf` from static archives, vendored sources, picolibc/newlib and compiler runtime objects. `cra-kit` derives its SBOM from build artifacts (`compile_commands.json`, linker map, build log, ELF) and adds VEX triage, CBOM inventory, SBOM diffing and Technical File templates.

## 2. Regulatory context

- EU Cyber Resilience Act (Regulation (EU) 2024/2847): vulnerability and incident reporting obligations apply from 11 September 2026; the SBOM requirement (Annex I, Part II, Article 13) applies from 11 December 2027.
- Small and medium manufacturers frequently lack dedicated compliance tooling and documentation templates; lightweight, Git-friendly, offline tools are preferred.
- Offline CVE noise exceeds actionable findings without structured VEX triage and an inventory tying component, version and release together.

## 3. Users and jobs

| Persona | Job | Success metric |
|---|---|---|
| Firmware developer / small team | Produce an EU-compliant release with minimal extra work | `cra-kit check` completes in CI in under 60 s |
| Maintainer / PSIRT | Triage many CVEs down to actionable items | VEX store plus reproducible evidence |
| Customer / market-surveillance authority | Independently verify a release offline | `verify` with a public key, no network |

## 4. Product principles

1. Offline by default; no network egress.
2. Build truth over manifest guesses: components not linked into the artifact are not reported.
3. Single static binary with no runtime dependencies, running on x86_64, aarch64 and riscv64.
4. Machine-readable outputs first: CycloneDX 1.6, SPDX 2.3, CycloneDX VEX, CBOM, DSSE.
5. Fail closed: missing evidence is reported as `skip` or `fail`, never `clean`.
6. Crypto agility and honest quantum-risk classification.

## 5. Scope

### Implemented

- `init`, `keygen`, `sbom`, `sign`, `verify`, `vex`, `check`, `cbom`, `docs`, `diff`.
- Inputs: ELF artifact, GNU ld/LLD linker map, `compile_commands.json`, build log.
- Outputs: CycloneDX 1.6 JSON (`--cdx`), SPDX 2.3 JSON (`--spdx`), detached Ed25519 signature (`.sig`), DSSE envelope (`.dsse.json`), CycloneDX VEX export, CBOM, Technical File templates.
- Vulnerability evaluation: VEX triage store, CISA KEV snapshot content and staleness, OSV-style offline records with package + version/range matching (`--vuln`).
- CI gate: signature verification, SBOM-to-binary hash binding, age checks, KEV/VEX evaluation, explicit `--strict`.

### Future work

- Dedicated Keil/IAR linker map parsers; dpkg/rpm/apk ownership enrichment; Yocto SPDX import.
- Optional dual signatures (Ed25519 + ML-DSA-65).
- Policy/rule engine, CVE database refresh tooling.

### Out of scope

- Auto-patching, network vulnerability scanning, hosted dashboards, legal advice.

## 6. Acceptance criteria

- Builds are reproducible and deterministic: identical inputs produce byte-identical SBOM, SPDX and DSSE outputs.
- Offline `verify` succeeds with a public key only; any tampering fails with exit code 4.
- `check` exits non-zero when a vulnerability is matched and not cleared by VEX, when the signature is invalid or revoked, or when the SBOM is stale or inconsistent with the binary.
- Signed and unsigned workflows interoperate with OpenSSL for Ed25519 keys and signatures.
- Static release artifacts are produced for x86_64-linux-musl, aarch64-linux-gnu and riscv64-linux-gnu.

## 7. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Linker map format differences | GNU ld and LLD map parsing with fixtures and fuzzing; unsupported maps fail closed |
| Offline vulnerability data staleness | Snapshot age checked (warning, or failure with `--strict`); OSV-style file is user-supplied |
| Parser memory safety | Bounded streaming parsers, node/depth limits, ASan/UBSan and libFuzzer in CI |
| False confidence | `check` never claims clean when evidence is missing; skipped checks are named explicitly |
| Cryptographic implementation risk | Ed25519 delegated to vendored Monocypher; hashes pinned by known-answer tests; tamper vectors in tests |
