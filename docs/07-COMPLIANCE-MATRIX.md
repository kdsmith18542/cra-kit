# 07 — CRA Compliance Matrix (how cra-kit helps YOU comply, + how IT complies)

## A. cra-kit helps manufacturer meet CRA

| CRA obligation | cra-kit feature | Evidence artifact |
|---|---|---|
| Annex I Part II: identify/document components incl. SBOM, machine-readable, top-level min | `sbom` from build truth, CycloneDX 1.6 / SPDX | `sbom.cdx.json` + validation log |
| Art.13(5) due diligence (maintained? vuln history? signed releases?) | Component record: version, supplier, license, hash, purl; `diff` vendor vs independent | `sbom` + `provenance` notes |
| Art.13(6) report fix upstream | `vex export` + patch bundle hook | `vex.json` + `fix/` |
| Art.14 reporting (24h/72h, since Sept 2026) | `check` reachable-CVE list + inventory (serial→version→SBOM) | SARIF + `inventory.csv` |
| Annex I Part I: secure updates, signed artifacts, audit log | `sign/verify` (Ed25519+DSSE), `vex.db` hash-chained log | `.sig`, DSSE, `audit.log` |
| Technical documentation, support period | `docs` templates | `technical-file/` |
| Vulnerability handling (no silent ignore) | `check` never `clean` on missing data; `skip/fail` explicit | CI log |

## B. cra-kit itself as product with digital elements

- SBOM: ships `sbom.self.cdx.json`. CBOM: ships `cbom.self.json` (flags own Ed25519 as QVULN, plan noted).
- Support period: declared in release (e.g. 5y). Updates: signed, TUF-style for DB.
- Disclosure: `security.txt` + CVD process (see Security Spec 4.5).
- PQC: see 05-PQC-ASSESSMENT.md §5.5 statement — include verbatim in Technical File.
