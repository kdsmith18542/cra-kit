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

- `init`, `keygen`, `sbom`, `sign`, `verify`, `vex`, `check`, `cbom`, `docs`, `diff`, `dsse`; PKCS#11-backed key/state paths (`pkcs11:LABEL`) across key commands.
- Inputs: ELF artifact (Build-ID and dynamic/producer metadata), GNU ld/LLD and dedicated ARM armlink/Keil and IAR ILINK linker maps, `compile_commands.json`, build log, dpkg/apk sysroot databases, rpm manifests and Yocto SPDX JSON.
- Outputs: CycloneDX 1.6 JSON (`--cdx`), SPDX 2.3 JSON (`--spdx`), detached Ed25519 signature (`.sig`), DSSE envelope (`.dsse.json`), CycloneDX VEX export, CBOM, Technical File templates, SARIF 2.1.0, deterministic offline OSV/KEV snapshots via the optional helper script.
- Signing: Ed25519, optional ML-DSA-65, optional stateful HSS/LMS and XMSS, encrypted private keys, threshold verification, algorithm-specific policy requirements, signed revocation lists, PKCS#11-backed key/state storage (`pkcs11:LABEL` paths), token-resident non-extractable Ed25519 and ML-DSA-65 keys (`pkcs11key:LABEL`) and an external HSM DSSE signing workflow (`dsse pae` / `dsse attach`).
- Vulnerability evaluation: VEX triage store, OpenVEX and CycloneDX VEX input, CISA KEV snapshot content and staleness, OSV-style offline records with ecosystem/package/version-range matching (`--vuln`), KEV resolution through OSV records.
- CI gate: signature verification, SBOM-to-binary hash binding, age checks, KEV/VEX evaluation, explicit `--strict`, and optional declarative policy rules (`.crakit/policy.toml`).

### Future work

- Upstream submission of the OSS-Fuzz project files in `oss-fuzz/` to google/oss-fuzz (PR open; pending Google CLA and review).
- Token-side ML-DSA/LMS/XMSS signing mechanisms where a PKCS#11 provider supports them (token-side Ed25519 signing and token-backed storage/state for all key types are implemented).

### Out of scope

- Auto-patching, network vulnerability scanning, hosted dashboards, legal advice.

## 6. Acceptance criteria

- Builds are reproducible and deterministic: identical inputs produce byte-identical SBOM and SPDX outputs; Ed25519-only DSSE output is deterministic (ML-DSA-65 uses hedged signing, and HSS/LMS and XMSS signatures advance stateful keys and are randomized).
- Offline `verify` succeeds with public key material only; any tampering fails with exit code 4.
- `check` exits non-zero when a vulnerability is matched and not cleared by VEX, when the signature is invalid or revoked, when a policy rule fails, or when the SBOM is stale or inconsistent with the binary.
- Signed and unsigned workflows interoperate with OpenSSL for Ed25519 keys and signatures.
- Static release artifacts are produced for x86_64-linux-musl, aarch64-linux-gnu and riscv64-linux-gnu.

## 7. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Linker map format differences | Native GNU ld/LLD, ARM armlink/Keil and IAR parsers with fixtures and fuzzing, plus generic fallback; unsupported maps fail closed |
| Offline vulnerability data staleness | Snapshot age checked (warning, failure with `--strict`, or a policy `max_kev_age_days` limit); OSV-style file is user-supplied |
| Parser memory safety | Bounded streaming parsers, node/depth limits, ASan/UBSan and libFuzzer in CI |
| False confidence | `check` never claims clean when evidence is missing; skipped checks are named explicitly |
| Cryptographic implementation risk | Signatures delegated to vendored Monocypher, PQClean ML-DSA-65, Cisco hash-sigs and the XMSS reference implementation; hashes pinned by known-answer tests; tamper vectors in tests |
| Stateful signing key reuse | HSS/LMS and XMSS private keys are updated atomically under an exclusive advisory lock; keys have fixed signature capacities and must be backed up with state |
