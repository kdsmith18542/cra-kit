# cra-kit — CRA sidecar for C firmware

Single-binary, offline-first compliance sidecar for small teams shipping C on MCU / Linux / RISC-V.

> `firmware.elf + .map + build.log` → `sbom.cdx.json + vex.json + cbom.json + sigs`

Status: **M3 (VEX + CBOM + docs)** — M2 build-truth SBOM (GNU/LLD map
parsing with GC-sections pruning, `compile_commands.json` + build-log
ingest, deterministic CycloneDX 1.6, SHA-256/512 hashing,
vendored-identity purls, unknown identity stays `NOASSERTION`) plus:
`vex add/list/export` (append-only JSONL store at `.crakit/vex.jsonl`,
CycloneDX VEX export, malformed store fails closed), `cbom` crypto
token scan with quantum levels (evidence of presence, not proof of
use/absence), `docs` Technical File skeleton (TODO templates, never
fabricated claims, no overwrite without `--force`), and `check`
consuming the VEX store + KEV snapshot staleness (>30d warn,
`--strict` fail). Still stubbed, failing closed: `verify`/signing.
See `docs/06-PLAN.md`.

## Quick start

```sh
cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build
./build/cra-kit --help
./build/cra-kit init
./build/cra-kit sbom --map build/firmware.map --ccdb build/compile_commands.json \
  --binary build/firmware.elf --cdx sbom.cdx.json
./build/cra-kit vex add --cve CVE-2026-1234 --verdict not_affected \
  --justification "code not in linked image" --component mavlink
./build/cra-kit vex export --out vex.json
./build/cra-kit cbom --project-root . --out cbom.json
./build/cra-kit docs
./build/cra-kit check --sbom sbom.cdx.json --binary build/firmware.elf --strict
# verify/signing not implemented yet (fails closed, exit 4)
```

## Docs

- `docs/01-PRD.md` — what/why
- `docs/02-ARCHITECTURE.md` — modules
- `docs/03-FUNCTIONAL-SPEC.md` — CLI contract
- `docs/04-SECURITY-SPEC.md` — threat model
- `docs/05-PQC-ASSESSMENT.md` — why Ed25519 now, agility for ML-DSA later
- `docs/07-COMPLIANCE-MATRIX.md` — CRA mapping

## License

Apache-2.0 — see `LICENSE`. Rationale in README below.

### Why not GPL-3 for this tool?

GPL-3 is a great license, but a poor fit here:
1. **Adoption killer for SMEs:** targets are commercial firmware vendors who must embed/link audit logic or ship the tool in their SDK. GPL-3 copyleft + anti-tivoization makes legal teams block it.
2. **CRA steward confusion:** a GPL-3 compliance tool used as a library can drag vendor firmware into copyleft discussions you don't want to have during an audit.
3. **Static binary + embedded:** cra-kit ships as a static musl binary and may link sqlite. Apache-2.0 keeps that clean + gives an explicit patent grant (GPL-3 has one too, but Apache's is more broadly accepted for procurement).

Use GPL-3 if your goal is to force open-sourcing of derivatives. Use Apache-2.0 (recommended) or MIT if your goal is maximum CRA adoption + enterprise procurement + EU Quantum Act Art.21 readiness. Dual-license (Apache-2.0 + commercial) is an option for v1.1.
