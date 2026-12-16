# 03 — Functional Specification (CLI)

## Global behavior

- Exit codes: `0` pass, `2` policy failure or invalid evidence, `3` usage error, `4` signature verification failure.
- All outputs are offline and deterministic for identical inputs and keys (SPDX creation date honours `SOURCE_DATE_EPOCH`). ML-DSA-65 uses hedged signing, so DSSE output containing an ML-DSA-65 signature is randomized per run.
- Missing or unreadable evidence is reported as `FAIL` or `skip`; the tool does not print `clean` without evidence.

## `cra-kit init [--force]`

Creates the working skeleton: `.crakit/config.toml` (support period, SBOM format, offline flag), `vex/`, and `docs/technical-file/README.md`. Refuses to overwrite an existing config or README without `--force` (exit `2`).

## `cra-kit keygen [options]`

Options: `--out key.pem`, `--pub pub.pem`, `--pq-out pq.pem`, `--pq-pub pqpub.pem`, `--passphrase-file FILE`, `--force`.

- Generates an Ed25519 key pair from `/dev/urandom` (PKCS#8 private PEM, `0600`; SPKI public PEM, `0644`).
- With both `--pq-out` and `--pq-pub`, also generates an ML-DSA-65 key pair (FIPS 204): private file stores secret and public key bytes (`0600`), public file stores the public key (`0644`), both using CRA-KIT PEM labels.
- With `--passphrase-file FILE`, private keys (Ed25519 and ML-DSA-65) are encrypted using Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305; the passphrase is the first line of the file, trailing newline stripped. Loading encrypted keys reads `CRA_KIT_PASSPHRASE_FILE` or `CRA_KIT_PASSPHRASE` from the environment.
- Prints `keyid = SHA-256(public key)[0:8]` as 16 hex characters (and `pq keyid` for ML-DSA-65).
- Refuses to overwrite existing files without `--force`. Prints a warning when a private key is unencrypted.

## `cra-kit sbom [options]`

Options: `--map FILE`, `--ccdb FILE`, `--build-log FILE`, `--binary FILE`, `--pkg-db DIR`, `--rpm-manifest FILE`, `--yocto-spdx FILE` (repeatable, up to 8), `--cdx OUT` (default `sbom.cdx.json`), `--spdx OUT`, `--key PRIVATE.pem` (repeatable, up to 8 keys), `--pq-key PQ.pem`. At least one input is required; `--pq-key` requires at least one Ed25519 `--key`.

- Components come from the linker map, `compile_commands.json` and build-log link tokens. GNU ld/LLD maps use the native parsers; other map formats (ARM armlink/Keil, IAR) are scanned for object/archive tokens. When map or build-log data is present, `compile_commands.json` entries are pruned to linked translation units.
- Binary outputs include SHA-256 and SHA-512 of the artifact and the ELF Build-ID as a property (ELF32/ELF64, little- and big-endian).
- Component hashes cover locatable object files or archive members. A purl is emitted for an explicitly vendored identity (`vendor/<name>/<version>/`, `third_party/<name>-<version>/`, etc.) or a matched package ownership input; otherwise supplier and license are `NOASSERTION`.
- Package ownership enrichment: `--pkg-db DIR` loads dpkg (`DIR/var/lib/dpkg/status` + `DIR/var/lib/dpkg/info/<pkg>.list` or `<pkg>:<arch>.list`) and/or apk (`DIR/lib/apk/db/installed`, fallback `DIR/var/lib/apk/db/installed`); `--rpm-manifest FILE` loads rpm query header/file lines (`NAME<TAB>VERSION-RELEASE<TAB>ARCH<TAB>LICENSE<TAB>VENDOR` then `/...` paths); `--yocto-spdx FILE` imports Yocto create-spdx 2.2/2.3 JSON (repeatable). Malformed, unreadable, empty or over-cap inputs fail closed (exit `2`). Matched components get honest package name/version/purl/supplier/license (`cra:identity` = `known-package`, `cra:ownership` = source); Yocto SPDX files match component source/path by path-segment suffix or basename and package names may match a whole source/path segment optionally followed by `-<version>` or `/<version>`, with deterministic tie-break by longest matched suffix, then source/name/version.
- `--cdx` emits CycloneDX 1.6 JSON. `--spdx` emits SPDX 2.3 JSON with packages, checksums, purl external references, and `DESCRIBES`/`DEPENDS_ON` relationships.
- With `--key` / `--pq-key`, signs the CycloneDX output and, when `--spdx` is given, the SPDX output. Each signed file gets `<file>.sig` (detached Ed25519 signature from the first key) and `<file>.dsse.json` (one signature per key, with `alg` `ed25519` or `ml-dsa-65`).

## `cra-kit sign FILE --key PRIVATE.pem [--key PRIVATE2.pem ...] [--pq-key PQ.pem] [--type MIME]`

Signs any file with one or more Ed25519 keys and an optional ML-DSA-65 key. Writes `FILE.sig` (detached signature from the first Ed25519 key) and `FILE.dsse.json` (one signature per key with `alg`). The payload type defaults to `application/vnd.cyclonedx+json` for `*.cdx.json`, `application/spdx+json` for `*.spdx.json`, and `application/octet-stream` otherwise.

## `cra-kit verify FILE [options]`

Options: `--pub KEY_OR_KEYRING`, `--pq-pub PQ.pub.pem`, `--signature FILE`, `--min-signatures N` (1..64, default 1). At least one of `--pub` or `--pq-pub` is required.

- Default signature path is `FILE.sig`.
- Accepts a detached signature (hex or base64, Ed25519) or a DSSE envelope (auto-detected by a leading `{`). For DSSE, the envelope payload must match `FILE` byte-for-byte; each signature entry is verified according to its `alg` (`ed25519` against `--pub` keys, `ml-dsa-65` against `--pq-pub`).
- `--pub` may be a PEM public key file or a keyring directory of PEM keys. Keyring revocation sources:
  - `revoked.txt`: legacy plain keyid list (one per line, `#` comments allowed).
  - `revoked.json.dsse.json` + `revocation.pub.pem`: DSSE-signed revocation list (`payloadType` `application/vnd.cra-kit.revocation+json`, payload `{"revoked":["<keyid>",...]}`) verified with the Ed25519 key in `revocation.pub.pem`. If present but invalid, verification fails closed.
- Valid signatures are counted once per distinct signature value (duplicate replay does not raise the count). Revoked signatures do not count.
- Exit `0` when at least `--min-signatures` distinct valid non-revoked signatures verify, printing the count and first keyid. Exit `4` on invalid signature, threshold not met, or a signature that verifies only under revoked key(s).

## `cra-kit vex add|list|export`

- `add --cve CVE-YYYY-NNNN+ --verdict {affected,not_affected,fixed,under_investigation} [--justification TEXT] [--component NAME] [--product NAME] [--store FILE]`
  - `not_affected` requires both `--justification` and `--component`.
  - Entries are appended to `.crakit/vex.jsonl` (or `--store`). A malformed existing store is rejected rather than ignored.
- `list`: prints the stored entries sorted by CVE, component and product.
- `export --out FILE`: writes a deterministic CycloneDX VEX document.

## `cra-kit check [options]`

Options: `--sbom FILE` (default `sbom.cdx.json`), `--binary FILE`, `--vex FILE`, `--vuln FILE`, `--kev FILE`, `--signature FILE --pub KEY_OR_KEYRING [--pq-pub PQ.pub.pem] [--min-signatures N]`, `--sarif OUT.sarif`, `--strict`. If `--kev` or `--vuln` is omitted, `.crakit/kev.json` and `.crakit/vuln.json` are used automatically when present.

Checks performed:

1. SBOM exists, is valid JSON, is CycloneDX 1.6, has unique `bom-ref` values, at least one component, and well-formed hashes for known algorithms.
2. With `--binary`: SBOM root SHA-256 and SHA-512 match the binary, and the SBOM is not older than the binary.
3. With `--signature`: same verification and threshold rules as `verify` (exit `4` on failure).
4. VEX input (`--vex` or `.crakit/vex.jsonl`) must parse. `--vex` accepts CycloneDX VEX (`vulnerabilities[].id` + `analysis.state`) and OpenVEX (`statements[].vulnerability.name` + `status`). Malformed stores fail closed.
5. With `--vuln`: OSV-style records are evaluated against component name/purl name, optional version from the SBOM or purl, and explicit version lists or `introduced`/`fixed`/`last_affected` ranges. When the OSV package names an ecosystem with a known purl type (deb, apk, rpm, pypi, npm, cargo, golang, maven, nuget, gem, composer, github, generic), the component purl must have that type. Purl name and version segments are percent-decoded (`+` stays literal; malformed percent escapes fail open to the raw segment) and qualifiers/subpaths are stripped before reading the version. Records with a non-empty `withdrawn` timestamp are counted in the record total but never matched; matched report lines append severity from `severity[]` or `database_specific.severity` when present. Each affected component must be cleared by a VEX entry matching the record id or an alias with a clearing verdict (`not_affected`, `fixed`, `resolved`); otherwise exit `2`. A match with no component version fails closed.
6. With `--kev`: the snapshot must have a parseable date; older than 30 days warns (fails with `--strict`). If `--vuln` is also supplied, KEV CVEs are resolved through OSV records (only KEV CVEs matching an OSV record id/alias and a component are reported); otherwise a product-name heuristic is used. Uncleared matches exit `2`.
7. `--strict` additionally requires VEX evidence to be present.

The final PASS line names which evidence was checked and which evaluations were skipped.

With `--sarif FILE`, the check also writes a SARIF 2.1.0 log (rule ids `CRA-SBOM`, `CRA-SIGNATURE`, `CRA-VEX`, `CRA-VULN`, `CRA-KEV`) on every exit path, including per-vulnerability error results. Skipped evaluations are recorded as `note` results.

## `cra-kit cbom --project-root DIR --out FILE`

Scans source files for crypto API tokens and writes a CycloneDX CBOM with `nistQuantumSecurityLevel`: `0` Shor-vulnerable, `1` Grover-weakened, `2` classical-ok, `3` post-quantum. The output states that token presence is evidence of presence only, not proof of runtime use.

## `cra-kit docs [--out DIR] [--force]`

Generates `technical-file/` from templates: product description, STRIDE risk assessment, SBOM reference, support-period statement (from `.crakit/config.toml`), RFC 9116 `security.txt`, update procedure, PQC statement. Refuses to overwrite without `--force`.

## `cra-kit diff A.cdx.json B.cdx.json [--fail-on-findings]`

Compares component name, version, SHA-256, SHA-512, purl and license (first license expression, id or name, or `NOASSERTION`) between two CycloneDX SBOMs. Prints sorted `added`, `removed` and one deterministic `changed` line per differing field (`sha256`, `sha512`, `purl`, `license`) plus a summary count. With `--fail-on-findings`, exits `2` when differences exist. Unreadable or non-CycloneDX inputs exit `2`.
