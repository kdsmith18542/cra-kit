# cra-kit — CRA Sidecar for Small C Firmware Teams
Version: 0.1.0-draft | Date: 2026-12-16 | Status: DRAFT for review
Owner: TBD | Classification: Public

## 1. Executive summary

`cra-kit` is a single-binary, offline-first compliance sidecar for teams shipping C firmware on MCU / Linux / RISC-V. It answers one question a market-surveillance authority or enterprise customer will ask from Dec 2027 onward:

> For firmware version X, what is inside, is it vulnerable, is it exploitable here, and can you prove it?

Existing tools (syft, cdxgen, grype) scan package manifests. They miss what the linker actually pulled into `firmware.elf` from static archives, vendored headers, picolibc/newlib, and compiler CRTs — precisely the case for bare-metal C. `cra-kit` builds its SBOM from build truth: `compile_commands.json` + `build.log` + linker map + ELF, then adds VEX triage, CBOM crypto inventory, and Technical File docs.

Non-goals for v1.0: cloud SaaS, network scanner, auto-fixer, legal advice.

## 2. Problem validation (Dec 2026)

- CRA Art.14 reporting (actively exploited + severe incidents) applies since 11 Sept 2026. SBOM duty (Annex I Part II) enforces from 11 Dec 2027.
- OCCTET 2025-2026 SME/FOSS survey: 0 respondents had done a CRA self-assessment. Blockers: unclear requirements, no SME-scale tooling, no staff, no docs templates. Explicit request: lightweight, Git-friendly, open-source/low-cost: SBOM generator + CVE dashboard + doc builder.
- Field pain: CVE noise >> reachable CVEs. Without VEX + inventory (serial → version → SBOM), 24h/72h notifications are guesses.
- Toolchain pain (RISC-V 2026): missing clang runtimes, newlib-nano `sscanf` gaps, `-fdelete-null-pointer-checks` miscompile at addr 0, no `libtsan` for cross, no WASI-SDK rv64 host, commercial runtimes (Atym) ship no rv64 binaries. A C tool must work cross without assuming host==target.

## 3. Users & jobs

| Persona | Job | Success metric |
|---|---|---|
| Solo firmware dev / 2-5 person SME | Ship EU-compliant release in <1 day extra work | `cra-kit check` passes in CI in <60s |
| PSIRT / maintainer | Triage 200 CVEs to 5 reachable in <1h | VEX file + audit log |
| Customer / authority | Verify release independently offline | `verify` with pubkey, no network |

## 4. Product principles

1. Offline by default. No egress. `--offline` is the default; network is opt-in for CVE DB refresh.
2. Build truth > manifest guess. If it wasn't linked, it's not in the SBOM.
3. Single static binary. <3 MB, musl, runs on x86_64/arm64/riscv64 host.
4. Machine-readable first. CycloneDX 1.6 JSON (CISA-2026 fields), VEX, CBOM; Markdown/PDF for humans.
5. Crypto-agile from day 1 (see 05-PQC-ASSESSMENT.md).

## 5. Scope

### v1.0 MVP (6-8 weeks)
- `init`, `sbom`, `vex`, `check`, `verify`, `docs`
- Inputs: ELF + `.map` (GNU ld + lld), `compile_commands.json`, `build.log`
- Outputs: `sbom.cdx.json`, `vex.json`, `cbom.json`, `technical-file/`
- Signing: Ed25519 detached + DSSE, SHA-256/512
- CI gate: fail on reachable critical without VEX

### v1.1 (post-MVP)
- Keil/IAR map parsers, `dpkg/rpm/apk` ownership, Yocto SPDX import
- `diff` vendor vs independent (SWFT pattern), `publish` queue
- Dual-signature (Ed25519 + ML-DSA-65) opt-in

### Out of scope v1.0
- Auto-patching, network vulnerability scanning, hosted dashboard, keyless Sigstore.

## 6. Acceptance criteria

- Two clean builds of same firmware → identical component hashes.
- `syft` misses vendored `mavlink_c_library_v2` case: `cra-kit` finds it via depfile/map.
- Offline `verify` succeeds with pubkey only; tampered SBOM fails.
- Full run on 50kLOC firmware: <60s on laptop, <50 MB RAM.
- All outputs validate: `cyclonedx validate` + `pyspdxtools`.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Linker map diversity | Start GNU/lld only, pluggable parser trait |
| CVE DB staleness offline | Bundle KEV snapshot + date-stamped warning; `refresh` explicit |
| Dev overload (crypto, parsers) | Reuse: sqlite amalgamation, mongoose only for `ui`, libtomcrypt / OpenSSL provider for ML-DSA verify |
| False confidence | Never report `clean`; missing tool = `skip`, failed tool = `fail` with reason |
