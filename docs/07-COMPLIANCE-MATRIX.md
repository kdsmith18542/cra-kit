# 07 — CRA Compliance Matrix

## A. How cra-kit supports manufacturer obligations

| CRA obligation | cra-kit feature | Evidence artifact |
|---|---|---|
| Annex I Part II: identify and document components in a machine-readable SBOM | `sbom` from build truth (GNU/LLD, ARM armlink/Keil and IAR maps, `compile_commands.json`, build log, ELF metadata including optional `--elf-deps` `DT_NEEDED` dependencies); CycloneDX 1.6 and SPDX 2.3 output | `sbom.cdx.json`, `sbom.spdx.json` |
| Art. 13(5) due diligence on components | version, hash, purl and supplier/license when vendored or owned by a package (dpkg/apk/rpm, Yocto SPDX); comparison via `diff`; license policy rules | SBOM, diff output, policy result |
| Art. 13(6) report fixes upstream | `vex export` provides triage and affected-product references | `vex.json` |
| Art. 14 reporting (24h/72h) | `check` with `--vuln` (OSV-style records) and `--kev` (CISA KEV) against component versions, with VEX triage; optional snapshot helper refreshes deterministic offline OSV/KEV snapshots | `check` output, VEX store, `.crakit/vuln.json`, `.crakit/kev.json` |
| Annex I Part I: signed artifacts, integrity verification | `sign` and `verify` (Ed25519, optional ML-DSA-65, stateful HSS/LMS and XMSS in detached/DSSE form); encrypted private keys; keyring with `revoked.txt` or signed revocation list; threshold policies (`--min-signatures`, `.crakit/policy.toml`); PKCS#11 token-backed key/state storage (`pkcs11:LABEL`), non-extractable Ed25519 and ML-DSA-65 token keys (`pkcs11key:LABEL`); external HSM signing via `dsse pae` / `dsse attach` | `.sig`, `.dsse.json`, `.dsse.pae`, token objects |
| Technical documentation and support period | `docs` templates with support period from `.crakit/config.toml` | `technical-file/` |
| Vulnerability handling without silent omissions | `check` never reports clean when evidence is missing; `skip`/`fail` are explicit; policy rules require evidence and license compliance | CI output, SARIF 2.1.0 |

## B. cra-kit as a product with digital elements

- SBOM and CBOM: each release publishes per-architecture `sbom.self-*.cdx.json`, `sbom.self-*.spdx.json` and `cbom.self-*.json`; the CBOM records Ed25519 as quantum-vulnerable (`level 0`) with a migration recommendation. ML-DSA-65 dual signatures and stateful HSS/LMS and XMSS signatures are available through the same DSSE format and documented in `docs/05-PQC-ASSESSMENT.md`.
- Support period and updates: declared in release notes; vulnerability data snapshots are supplied offline by the user and checked for age.
- Disclosure: `docs` generates a `security.txt` template and `SECURITY.md` describes the reporting process.
- PQC statement: see `docs/05-PQC-ASSESSMENT.md` section 5.6; suitable for inclusion in the Technical File.
- Tool supply chain: vendored crypto implementations pinned with licenses and notices; release artifacts validated against CycloneDX/SPDX schemas, reproducible builds checked, build provenance attested; SBOM/SPDX/CBOM self-artifacts published per architecture.
