# Security Policy

## Supported
- `main` pre-1.0: best-effort fixes, no SLA.
- Post-1.0: security fixes for latest minor + declared support period in release notes.

## Reporting
- Private report via GitHub Security Advisories (preferred) or `security.txt` contact when published.
- Do NOT open public issues for vulns. Include: version (`cra-kit version`), OS/arch, repro (`--map`, `--binary` hashes, not binaries), expected vs actual.
- We aim to acknowledge in 72h, triage reachable vs not-reachable with VEX, in line with CRA Art.14 spirit.

## Scope
- In scope: parsers (`map_gnu`, `map_lld`, ELF), `verify` bypass, key handling, seccomp sandbox escape (policy engine).
- Out of scope: CVE DB content itself (upstream OSV/KEV), DoS via 2GB inputs without limits (we cap at 256MB — report bypass only).

## Provenance
Releases ship `sbom.self.cdx.json` + DSSE signatures. Verify before use.
