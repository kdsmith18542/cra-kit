# 03 — Functional Specification (CLI)

## Global behavior

- Exit codes: `0` pass, `2` policy failure or invalid evidence, `3` usage error, `4` signature verification failure.
- All outputs are offline and deterministic for identical inputs (SPDX creation date honours `SOURCE_DATE_EPOCH`).
- Missing or unreadable evidence is reported as `FAIL` or `skip`; the tool does not print `clean` without evidence.

## `cra-kit init`

Creates the working skeleton: `.crakit/config.toml` (support period, SBOM format, offline flag), `vex/`, and `docs/technical-file/README.md`. Refuses to overwrite an existing config or README without `--force` (exit `2`).

## `cra-kit keygen [--out key.pem] [--pub pub.pem] [--force]`

- Generates an Ed25519 key pair from `/dev/urandom`.
- Private key: PKCS#8 PEM, file mode `0600`. Public key: SPKI PEM, mode `0644`.
- Prints `keyid = SHA-256(public key)[0:8]` as 16 hex characters.
- Refuses to overwrite existing files without `--force`. Prints a warning that the private key is unencrypted.

## `cra-kit sbom [options]`

Options: `--map FILE`, `--ccdb FILE`, `--build-log FILE`, `--binary FILE`, `--cdx OUT` (default `sbom.cdx.json`), `--spdx OUT`, `--key PRIVATE.pem` (repeatable, up to 8 keys). At least one input is required.

- Components come from the linker map, `compile_commands.json` and build-log link tokens. GNU ld/LLD maps use the native parsers; other map formats (ARM armlink/Keil, IAR) are scanned for object/archive tokens. When map or build-log data is present, `compile_commands.json` entries are pruned to linked translation units.
- Binary outputs include SHA-256 and SHA-512 of the artifact and the ELF Build-ID as a property.
- Component hashes cover locatable object files or archive members. A purl is emitted only for an explicitly vendored identity (`vendor/<name>/<version>/`, `third_party/<name>-<version>/`, etc.); otherwise supplier and license are `NOASSERTION`.
- `--cdx` emits CycloneDX 1.6 JSON. `--spdx` emits SPDX 2.3 JSON with packages, checksums, purl external references, and `DESCRIBES`/`DEPENDS_ON` relationships.
- With `--key` (one or more), signs the CycloneDX output and, when `--spdx` is given, the SPDX output. Each signed file gets `<file>.sig` (detached signature from the first key) and `<file>.dsse.json` (one signature per key; payload type `application/vnd.cyclonedx+json` or `application/spdx+json`).

## `cra-kit sign FILE --key PRIVATE.pem [--key PRIVATE2.pem ...] [--type MIME]`

Signs any file with one or more Ed25519 keys. Writes `FILE.sig` (detached signature from the first key) and `FILE.dsse.json` (DSSE envelope with one signature per key). The payload type defaults to `application/vnd.cyclonedx+json` for `*.cdx.json`, `application/spdx+json` for `*.spdx.json`, and `application/octet-stream` otherwise.

## `cra-kit verify FILE --pub KEY_OR_KEYRING [--signature FILE]`

- Default signature path is `FILE.sig`.
- Accepts a detached signature (hex or base64) or a DSSE envelope (auto-detected by a leading `{`). For DSSE, the envelope payload must match `FILE` byte-for-byte.
- `--pub` may be a PEM public key file or a directory of PEM keys. If the directory contains `revoked.txt` (one keyid per line, `#` comments allowed), matching keys are treated as revoked.
- Exit `0` on success and prints the verifying keyid. Exit `4` on invalid signature, key mismatch, or a signature that verifies only under a revoked key.

## `cra-kit vex add|list|export`

- `add --cve CVE-YYYY-NNNN+ --verdict {affected,not_affected,fixed,under_investigation} [--justification TEXT] [--component NAME] [--product NAME] [--store FILE]`
  - `not_affected` requires both `--justification` and `--component`.
  - Entries are appended to `.crakit/vex.jsonl` (or `--store`). A malformed existing store is rejected rather than ignored.
- `list`: prints the stored entries sorted by CVE, component and product.
- `export --out FILE`: writes a deterministic CycloneDX VEX document.

## `cra-kit check [options]`

Options: `--sbom FILE` (default `sbom.cdx.json`), `--binary FILE`, `--vex FILE`, `--vuln FILE`, `--kev FILE`, `--signature FILE --pub KEY_OR_KEYRING`, `--sarif OUT.sarif`, `--strict`. If `--kev` or `--vuln` is omitted, `.crakit/kev.json` and `.crakit/vuln.json` are used automatically when present.

Checks performed:

1. SBOM exists, is valid JSON, is CycloneDX 1.6, has unique `bom-ref` values, at least one component, and well-formed hashes for known algorithms.
2. With `--binary`: SBOM root SHA-256 and SHA-512 match the binary, and the SBOM is not older than the binary.
3. With `--signature` and `--pub`: Ed25519 signature over the SBOM bytes is valid and not revoked (exit `4` otherwise).
4. If VEX is supplied via `--vex` or discovered in `.crakit/vex.jsonl`, it must parse; malformed stores fail closed.
5. With `--vuln`: OSV-style records are evaluated against component name and version (explicit version lists and `introduced`/`fixed`/`last_affected` ranges). Each affected component must be cleared by a VEX entry matching the record id or one of its aliases, with a clearing verdict (`not_affected`, `fixed`, `resolved`). Otherwise exit `2`. A name match on a component with no version in the SBOM fails closed.
6. With `--kev`: the CISA KEV snapshot must have a parseable date; older than 30 days warns (fails with `--strict`). KEV entries whose product matches a component are evaluated against VEX; uncleared matches exit `2`.
7. `--strict` additionally requires VEX evidence to be present.

The final PASS line names which evidence was checked and which evaluations were skipped.

With `--sarif FILE`, the check also writes a SARIF 2.1.0 log (rule ids `CRA-SBOM`, `CRA-SIGNATURE`, `CRA-VEX`, `CRA-VULN`, `CRA-KEV`) on every exit path, including per-vulnerability error results. Skipped evaluations are recorded as `note` results.

## `cra-kit cbom --project-root DIR --out FILE`

Scans source files for crypto API tokens and writes a CycloneDX CBOM with `nistQuantumSecurityLevel`: `0` Shor-vulnerable, `1` Grover-weakened, `2` classical-ok, `3` post-quantum. The output states that token presence is evidence of presence only, not proof of runtime use.

## `cra-kit docs [--force]`

Generates `technical-file/` from templates: product description, STRIDE risk assessment, SBOM reference, support-period statement (from `.crakit/config.toml`), RFC 9116 `security.txt`, update procedure, PQC statement. Refuses to overwrite without `--force`.

## `cra-kit diff A.cdx.json B.cdx.json [--fail-on-findings]`

Compares component name, version and SHA-256 between two CycloneDX SBOMs. Prints sorted `added`, `removed` and `changed` lines and a summary count. With `--fail-on-findings`, exits `2` when differences exist. Unreadable or non-CycloneDX inputs exit `2`.
