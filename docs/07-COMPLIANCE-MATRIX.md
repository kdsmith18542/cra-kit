# 07 — CRA Compliance Matrix

## A. How cra-kit supports manufacturer obligations

| CRA obligation | cra-kit feature | Evidence artifact |
|---|---|---|
| Annex I Part II: identify and document components in a machine-readable SBOM | `sbom` from build truth; CycloneDX 1.6 and SPDX 2.3 output | `sbom.cdx.json`, `sbom.spdx.json` |
| Art. 13(5) due diligence on components | version, hash, purl (when known), vendor-vs-independent comparison via `diff` | SBOM, diff output |
| Art. 13(6) report fixes upstream | `vex export` provides triage and affected-product references | `vex.json` |
| Art. 14 reporting (24h/72h) | `check` with `--vuln` (OSV-style records) and `--kev` (CISA KEV) against component versions, with VEX triage | `check` output, VEX store |
| Annex I Part I: signed artifacts, integrity verification | `sign` and `verify` (Ed25519 and optional ML-DSA-65 in detached/DSSE form); encrypted private keys; keyring with `revoked.txt` or signed revocation list; threshold policies | `.sig`, `.dsse.json` |
| Technical documentation and support period | `docs` templates with support period from `.crakit/config.toml` | `technical-file/` |
| Vulnerability handling without silent omissions | `check` never reports clean when evidence is missing; `skip`/`fail` are explicit | CI output |

## B. cra-kit as a product with digital elements

- SBOM and CBOM: each release publishes per-architecture `sbom.self-*.cdx.json`, `sbom.self-*.spdx.json` and `cbom.self-*.json`; the CBOM records Ed25519 as quantum-vulnerable (`level 0`) with a migration recommendation. ML-DSA-65 dual signatures are available through the same DSSE format.
- Support period and updates: declared in release notes; vulnerability data snapshots are supplied offline by the user and checked for age.
- Disclosure: `docs` generates a `security.txt` template and `SECURITY.md` describes the reporting process.
- PQC statement: see `docs/05-PQC-ASSESSMENT.md` section 5.5; suitable for inclusion in the Technical File.
