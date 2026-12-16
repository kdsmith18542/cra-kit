# 03 — Functional Spec (v1.0 CLI)

## `cra-kit init`
Creates `.crakit/config.toml`, `vex/`, `docs/` skeleton + disclosure policy template.
- Must not overwrite without `--force`.
- Writes `support-period` (e.g. `2027-12-11/2032-12-11`) — required for CRA.

## `cra-kit sbom [flags]`
Flags: `--ccdb`, `--map`, `--binary`, `--build-log`, `--firmware`, `--project-root`, `--cdx out.json`, `--spdx out.spdx.json`, `--key` (optional sign).

Behavior:
- If `--binary` given, only report components contributing to that artifact (link-trace pruning). Other TUs ignored.
- Hashes: `SHA-256` + `SHA-512` for binary; `SHA-256` per component.
- Supplier: `dpkg` lookup if present; else `supplier: NOASSERTION`. Licenses: SPDX ID or `NOASSERTION`, never inferred.
- Validates output against vendored CycloneDX 1.6 schema before writing. On fail → non-zero + diagnostics.

Example:
```sh
cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
ninja -C build -v > build.log
cra-kit sbom --ccdb build/compile_commands.json --map build/firmware.map \
  --binary build/firmware.elf --cdx sbom.cdx.json
```

## `cra-kit vex`
Subcommands: `add --cve CVE-... --verdict {affected,not_affected,fixed,under_investigation} --justification ... --product ...`, `list`, `export`.
- Stores SQLite `vex.db` + exports CycloneDX VEX.
- `not_affected` requires `--justification` + `--component` (evidence for authority).

## `cra-kit check`
Gate for CI:
- Loads SBOM + VEX + KEV snapshot date.
- Fails (exit 2) if: reachable critical/high without VEX, SBOM older than binary, signature invalid, KEV snapshot >30d old (warn, not fail unless `--strict`).
- Output: SARIF + human table. Never prints `clean` when inputs missing → prints `skip/fail`.

## `cra-kit verify`
`verify sbom.cdx.json --pub key.pub --signature sbom.sig` — offline, constant-time compare, JCS canonical check. Supports detached + DSSE.

## `cra-kit docs`
Generates `technical-file/` : product description, risk assessment checklist (STRIDE prompts), SBOM reference, support-period statement, disclosure `security.txt`, update procedure. Templates in `templates/` — user edits, tool never fabricates test results.

## `cra-kit cbom` (v1.0 minimal)
Scans `--project-root` for crypto API tokens (`RSA_*`, `ECDSA_*`, `Ed25519`, `X25519`, `AES_*`, `SHA*`, `ML-DSA`, `ML-KEM`) → `cbom.json` with `algorithm`, `keySize`, `nistQuantumSecurityLevel` (0=vulnerable, 3+=PQC). Used for PQC readiness + EU Quantum Act Art.21 evidence.
