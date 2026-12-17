# 03 — Functional Specification (CLI)

## Global behavior

- Exit codes: `0` pass, `2` policy failure or invalid evidence, `3` usage error, `4` signature verification failure.
- All outputs are offline and deterministic for identical inputs and Ed25519 keys (SPDX creation date honours `SOURCE_DATE_EPOCH`). ML-DSA-65 uses hedged signing, and HSS/LMS and XMSS signatures advance stateful keys, so DSSE output containing any of those algorithms is not byte-identical across runs.
- Missing or unreadable evidence is reported as `FAIL` or `skip`; the tool does not print `clean` without evidence.
- Key paths (`--out`, `--pub`, `--pq-out`, `--pq-pub`, `--lms-out`, `--lms-pub`, `--xmss-out`, `--xmss-pub`, `--key`, `--pq-key`, `--lms-key`, `--xmss-key`, `--pub`/`--pq-pub`/`--lms-pub`/`--xmss-pub` verification paths) may be files/directories or `pkcs11:LABEL` token data objects. Ed25519 key paths may additionally be `pkcs11key:LABEL` token key objects: `keygen --out pkcs11key:LABEL --pub OUT` generates an Ed25519 key pair inside the token (`keygen: wrote private key ... (PKCS#11 token key object, non-extractable)`; `CKM_EC_EDWARDS_KEY_PAIR_GEN`, private key `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, `CKA_SIGN=true`); `sign`/`sbom --key pkcs11key:LABEL` sign the DSSE PAE and detached `.sig` via `C_SignInit(CKM_EDDSA)`/`C_Sign` without key bytes entering process memory; `--pub pkcs11key:LABEL` reads the token public key (`CKA_EC_POINT`). `pkcs11key:` is Ed25519-only (rejected for other algorithms and as a `--pub` destination in `keygen`; `--passphrase-file` is rejected for token key objects). `keygen` refuses existing token key objects without `--force` (force destroys and regenerates both private and public objects). PKCS#11 provider settings: `CRA_KIT_PKCS11_MODULE` (shared library path; loaded with `dlopen`), `CRA_KIT_PKCS11_TOKEN` (optional token label; default first initialized token), and `CRA_KIT_PKCS11_PIN` or `CRA_KIT_PKCS11_PIN_FILE` (user PIN; `_PIN` wins when non-empty). Token objects are `CKO_DATA` with `CKA_PRIVATE=true`, `CKA_TOKEN=true`, label `LABEL`, and the same PEM/encrypted PEM bytes used for files. Keygen refuses to overwrite an existing object without `--force`. Stateful keys loaded/signed through a `pkcs11:` path update the stored state under an exclusive advisory lock by destroying the old object and creating the new one (fail-closed: a crash or creation failure can leave the key absent, never reuse old state); `cra-kit` then reads back and verifies the stored bytes. For `pkcs11:` data-object paths, signing loads key/state material into process memory after token login; for token-side Ed25519 signing use `pkcs11key:LABEL` paths (or `dsse pae`/`dsse attach` for an external HSM tool).
- The `cra-kit` binary makes no network requests. The optional separate helper `scripts/refresh_snapshots.py` (Python standard library only) explicitly accesses OSV/CISA KEV HTTP endpoints to build offline `.crakit/vuln.json` and `.crakit/kev.json` snapshots; see "Snapshot helper" below.
- File inputs are opened once and checked with `fstat` on the opened descriptor (regular file and size cap), avoiding check-then-use path races.

## `cra-kit init [--force]`

Creates the working skeleton: `.crakit/config.toml` (support period, SBOM format, offline flag), `vex/`, and `docs/technical-file/README.md`. Refuses to overwrite an existing config or README without `--force` (exit `2`).

## `cra-kit keygen [options]`

Options: `--out key.pem`, `--pub pub.pem`, `--pq-out pq.pem`, `--pq-pub pqpub.pem`, `--lms-out lms.pem`, `--lms-pub lms.pub.pem`, `--xmss-out xmss.pem`, `--xmss-pub xmss.pub.pem`, `--passphrase-file FILE`, `--force`.

- Generates an Ed25519 key pair from `/dev/urandom` (PKCS#8 private PEM, `0600`; SPKI public PEM, `0644`). If only stateful key flags are given, an Ed25519 pair is not generated.
- With both `--pq-out` and `--pq-pub`, also generates an ML-DSA-65 key pair (FIPS 204): private file stores secret and public key bytes (`0600`), public file stores the public key (`0644`), both using CRA-KIT PEM labels.
- With both `--lms-out` and `--lms-pub`, generates a stateful HSS/LMS key pair: HSS levels=2, LMS_SHA256_M32_H5 at both levels, LMOTS_SHA256_N32_W8; public key 60 bytes, signature 2644 bytes, capacity 1024 signatures. With both `--xmss-out` and `--xmss-pub`, generates an XMSS key pair (`XMSS-SHA2_10_256`, OID `0x00000001`): public key 68 bytes, private key 136 bytes, signature 2500 bytes, 1023 usable signatures (the final tree index is reserved as an exhausted marker). Stateful private keys must never be cloned or rolled back; each signature advances and persists state.
- With `--passphrase-file FILE`, private keys (Ed25519, ML-DSA-65, HSS/LMS and XMSS) are encrypted using Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305; the passphrase is the first line of the file, trailing newline stripped. Loading encrypted keys reads `CRA_KIT_PASSPHRASE_FILE` or `CRA_KIT_PASSPHRASE` from the environment. Encryption can be combined with `pkcs11:LABEL` private key paths (the encrypted blob is stored in the token and still requires the token PIN plus passphrase).
- Prints `keyid = SHA-256(public key)[0:8]` as 16 hex characters (and `pq`/`lms`/`xmss keyid` lines for the other algorithms).
- Refuses to overwrite existing files without `--force`. Prints a warning when a private key is unencrypted.

## `cra-kit sbom [options]`

Options: `--map FILE`, `--ccdb FILE`, `--build-log FILE`, `--binary FILE`, `--pkg-db DIR`, `--rpm-manifest FILE`, `--yocto-spdx FILE` (repeatable, up to 8), `--elf-deps`, `--cdx OUT` (default `sbom.cdx.json`), `--spdx OUT`, `--key PRIVATE.pem` (repeatable, up to 8 keys), `--pq-key PQ.pem`, `--lms-key LMS.pem`, `--xmss-key XMSS.pem`. At least one input is required; `--pq-key` requires at least one Ed25519 `--key`.

- Components come from the linker map, `compile_commands.json` and build-log link tokens. GNU ld/LLD maps use the native parsers; ARM armlink/Keil maps use a dedicated component-size table parser (excluding objects with no included row); IAR ILINK maps use a dedicated MODULE SUMMARY parser; other formats fall back to a generic object/archive token scan. When map or build-log data is present, `compile_commands.json` entries are pruned to linked translation units.
- Binary outputs include SHA-256 and SHA-512 of the artifact and the ELF Build-ID as a property (ELF32/ELF64, little- and big-endian). ELF metadata adds root properties `cra:elf-needed`, `cra:elf-runpath` (DT_RUNPATH, falling back to DT_RPATH) and `cra:elf-producer` (`.comment` strings) when present. With `--elf-deps` (requires `--binary` naming a valid ELF), each `DT_NEEDED` soname not already represented becomes a `library` component with `cra:origin=elf-needed` and `cra:identity=unknown`, NOASSERTION supplier/license, a deterministic `urn:cra-kit:elf-needed:` bom-ref, and a root `dependsOn` edge; SPDX output adds matching packages and `DEPENDS_ON` relationships. Non-ELF binaries with `--elf-deps` fail closed (exit `2`).
- Component hashes cover locatable object files or archive members. A purl is emitted for an explicitly vendored identity (`vendor/<name>/<version>/`, `third_party/<name>-<version>/`, etc.) or a matched package ownership input; otherwise supplier and license are `NOASSERTION`.
- Package ownership enrichment: `--pkg-db DIR` loads dpkg (`DIR/var/lib/dpkg/status` + `DIR/var/lib/dpkg/info/<pkg>.list` or `<pkg>:<arch>.list`) and/or apk (`DIR/lib/apk/db/installed`, fallback `DIR/var/lib/apk/db/installed`); `--rpm-manifest FILE` loads rpm query header/file lines (`NAME<TAB>VERSION-RELEASE<TAB>ARCH<TAB>LICENSE<TAB>VENDOR` then `/...` paths); `--yocto-spdx FILE` imports Yocto create-spdx 2.2/2.3 JSON (repeatable). Malformed, unreadable, empty or over-cap inputs fail closed (exit `2`). Matched components get honest package name/version/purl/supplier/license (`cra:identity` = `known-package`, `cra:ownership` = source); Yocto SPDX files match component source/path by path-segment suffix or basename and package names may match a whole source/path segment optionally followed by `-<version>` or `/<version>`, with deterministic tie-break by longest matched suffix, then source/name/version.
- `--cdx` emits CycloneDX 1.6 JSON. `--spdx` emits SPDX 2.3 JSON with packages, checksums, purl external references, and `DESCRIBES`/`DEPENDS_ON` relationships.
- With `--key`, `--pq-key`, `--lms-key` and/or `--xmss-key`, signs the CycloneDX output and, when `--spdx` is given, the SPDX output. Each signed file gets `<file>.sig` (detached Ed25519 signature from the first key, when `--key` is given) and `<file>.dsse.json` (one signature per key, with `alg` `ed25519`, `ml-dsa-65`, `hss-lms` or `xmss`). Stateful keys are signed and their updated state is persisted atomically before output is written.

## `cra-kit sign FILE [--key PRIVATE.pem]... [--pq-key PQ.pem] [--lms-key LMS.pem] [--xmss-key XMSS.pem] [--type MIME]`

Signs any file with up to 8 Ed25519 keys and optional ML-DSA-65, HSS/LMS and XMSS keys; at least one key is required. Writes `FILE.sig` (detached signature from the first Ed25519 key, only when `--key` is given) and `FILE.dsse.json` (one signature per key with `alg`). The payload type defaults to `application/vnd.cyclonedx+json` for `*.cdx.json`, `application/spdx+json` for `*.spdx.json`, and `application/octet-stream` otherwise.

## `cra-kit verify FILE [options]`

Options: `--pub KEY_OR_KEYRING`, `--pq-pub PQ.pub.pem`, `--lms-pub LMS.pub.pem`, `--xmss-pub XMSS.pub.pem`, `--signature FILE`, `--min-signatures N` (1..64, default 1), `--min-revocation-version N` (lowest accepted signed revocation list `version`). At least one of `--pub`, `--pq-pub`, `--lms-pub` or `--xmss-pub` is required.

- Default signature path is `FILE.sig`.
- Accepts a detached signature (hex or base64, Ed25519) or a DSSE envelope (auto-detected by a leading `{`). For DSSE, the envelope payload must match `FILE` byte-for-byte; each signature entry is verified according to its `alg` (`ed25519` against `--pub` keys, `ml-dsa-65` against `--pq-pub`, `hss-lms` against `--lms-pub`, `xmss` against `--xmss-pub`). Unknown algorithms and wrong signature lengths fail closed.
- `--pub` may be a PEM public key file or a keyring directory of PEM keys. Keyring revocation sources (revocation keyids apply to signatures from all algorithms):
  - `revoked.txt`: legacy plain keyid list (one per line, `#` comments allowed). Each entry must be a hex keyid of at least 16 characters; a malformed entry or an unreadable file fails closed.
  - `revoked.json.dsse.json` + `revocation.pub.pem`: DSSE-signed revocation list (`payloadType` `application/vnd.cra-kit.revocation+json`, payload `{"version":N,"expires":"YYYY-MM-DD","revoked":["<keyid>",...]}`) verified with the Ed25519 key in `revocation.pub.pem`. `version` must be a positive integer (at least `--min-revocation-version` when given) and `expires` a date that has not passed (today comes from `SOURCE_DATE_EPOCH` when set); this limits replay of an older signed list. If present but invalid, unversioned, expired, of another `payloadType`, or holding a malformed keyid, verification fails closed. Revocation lists have no fixed size cap; lists over 100000 entries fail closed.
- Valid signatures are counted once per distinct signing key: duplicate replay, or several different signatures from one key (ML-DSA-65 is hedged; HSS/LMS and XMSS signatures change with each state index), do not raise the count. Revoked signatures do not count.
- Exit `0` when at least `--min-signatures` distinct keys have a valid non-revoked signature, printing the count and first keyid. Exit `4` on invalid signature, threshold not met, or a signature that verifies only under revoked key(s).

## `cra-kit dsse pae|attach`

External HSM/PKCS#11 signing workflow (Ed25519). Private keys stay outside cra-kit; the HSM signs the DSSE PAE bytes.

- `dsse pae FILE [--type MIME] [--out FILE]`: writes the DSSE v1 pre-authentication encoding (`DSSEv1 <len(type)> <type> <len(payload)> <payload>`) for `FILE` to `FILE.dsse.pae` (or `--out`). Payload type defaults as for `sign`. `--type` must be printable ASCII without quotes/backslashes. Missing/unreadable input or write failure exits `2`; bad options exit `3`.
- `dsse attach FILE --keyid HEX --sig SIGFILE [--pub pub.pem] [--type MIME] [--out FILE]`: reads a 64-byte Ed25519 signature from `SIGFILE` (raw 64 bytes, 128 hex characters with optional whitespace, or base64), and writes `FILE.dsse.json` (or `--out`) with one `ed25519` signature and `alg`, matching the standard DSSE envelope format. `--keyid` must be 16 hex characters (normalized to lowercase). With `--pub`, cra-kit loads the Ed25519 SPKI public key, checks the keyid matches the public key, and verifies the signature over the DSSE PAE before writing anything; failure exits `2` and leaves no output file. Without `--pub`, the envelope is written unvalidated (the summary notes this; use `verify` or re-run with `--pub`).

## `cra-kit vex add|list|export`

- `add --cve CVE-YYYY-NNNN+ --verdict {affected,not_affected,fixed,under_investigation} [--justification TEXT] [--component NAME] [--product NAME] [--store FILE]`
  - `not_affected` requires both `--justification` and `--component`.
  - Entries are appended to `.crakit/vex.jsonl` (or `--store`). A malformed existing store is rejected rather than ignored.
- `list`: prints the stored entries sorted by CVE, component and product.
- `export --out FILE`: writes a deterministic CycloneDX VEX document.

## `cra-kit check [options]`

Options: `--sbom FILE` (default `sbom.cdx.json`), `--binary FILE`, `--vex FILE`, `--vuln FILE`, `--kev FILE`, `--signature FILE --pub KEY_OR_KEYRING [--pq-pub PQ.pub.pem] [--lms-pub LMS.pub.pem] [--xmss-pub XMSS.pub.pem] [--min-signatures N] [--min-revocation-version N]`, `--policy FILE`, `--sarif OUT.sarif`, `--strict`. If `--kev` or `--vuln` is omitted, `.crakit/kev.json` and `.crakit/vuln.json` are used automatically when present.

Checks performed:

1. SBOM exists, is valid JSON, is CycloneDX 1.6, has unique `bom-ref` values, at least one component, and well-formed hashes for known algorithms.
2. With `--binary`: SBOM root SHA-256 and SHA-512 match the binary, and the SBOM is not older than the binary.
3. With `--signature`: same verification, algorithm and threshold rules as `verify` (exit `4` on failure).
4. VEX input (`--vex` or `.crakit/vex.jsonl`) must parse. `--vex` accepts CycloneDX VEX (`vulnerabilities[].id` + `analysis.state`) and OpenVEX (`statements[].vulnerability.name` + `status`). Malformed stores fail closed.
5. With `--vuln`: OSV-style records are evaluated against component name/purl name, optional version from the SBOM or purl, and explicit version lists or `introduced`/`fixed`/`last_affected` ranges. When the OSV package names an ecosystem with a known purl type (deb, apk, rpm, pypi, npm, cargo, golang, maven, nuget, gem, composer, github, generic), the component purl must have that type. Purl name and version segments are percent-decoded (`+` stays literal; malformed percent escapes fail open to the raw segment) and qualifiers/subpaths are stripped before reading the version. Records with a non-empty `withdrawn` timestamp are counted in the record total but never matched; matched report lines append severity from `severity[]` or `database_specific.severity` when present. Each affected component must be cleared by a VEX entry matching the record id or an alias with a clearing verdict (`not_affected`, `fixed`, `resolved`); otherwise exit `2`. A match with no component version fails closed.
6. With `--kev`: the snapshot must have a parseable date; older than 30 days warns (fails with `--strict`). If `--vuln` is also supplied, KEV CVEs are resolved through OSV records (only KEV CVEs matching an OSV record id/alias and a component are reported); otherwise a product-name heuristic is used. Uncleared matches exit `2`.
7. `--strict` additionally requires VEX evidence to be present.
8. With `--policy FILE` (or an auto-discovered `.crakit/policy.toml`), a strict TOML-subset policy is enforced; missing explicit files and malformed policies fail closed (exit `2`). Supported keys: `require_signature`, `min_signatures` (1..64; effective threshold is the maximum of the CLI and policy values), `require_vex`, `require_vulnerability_scan`, `require_kev`, `require_binary`, `max_kev_age_days` (1..3650; older KEV snapshots fail with exit `2`), `allowed_licenses` and `denied_licenses` (arrays of exact, case-sensitive license strings; every top-level component license entry must be allowed / none may be denied; missing licenses count as `NOASSERTION`), and `required_algorithms` (array of `ed25519`, `ml-dsa-65`, `hss-lms`, `xmss`; each named algorithm must have at least one valid non-revoked signature and implies signature evidence is required; missing algorithms fail with exit `2` under `CRA-POLICY`). Unknown/duplicate keys, duplicate or unknown algorithm names, sections, type errors and out-of-range values fail closed. SARIF rule `CRA-POLICY` records policy failures.

The final PASS line names which evidence was checked, whether a policy was applied, and which evaluations were skipped.

With `--sarif FILE`, the check also writes a SARIF 2.1.0 log (rule ids `CRA-SBOM`, `CRA-SIGNATURE`, `CRA-VEX`, `CRA-VULN`, `CRA-KEV`, `CRA-POLICY`) on every exit path, including per-vulnerability error results. Skipped evaluations are recorded as `note` results.

## Snapshot helper: `scripts/refresh_snapshots.py`

Optional stdlib-only Python helper (not part of the offline binary; installed to `<datadir>/cra-kit/refresh_snapshots.py`). It produces deterministic snapshots for `check`:

- `--sbom FILE`: reads CycloneDX components; for each component with a `purl`, strips version/qualifiers/subpath to form the package purl, uses the component `version` (or purl version) as the query version, deduplicates queries, and POSTs to the OSV API (`--osv-url`, default `https://api.osv.dev/v1/query`). Handles `next_page_token` pagination, caps records/responses at 64 MiB, retries transient 429/5xx/network errors (`--retries`, default 2; `--timeout`, default 20 s). Components without a purl are skipped and counted. Merged OSV records are deduplicated by `id`, sorted by id, and written to `--osv-out` (default `.crakit/vuln.json`); conflicting duplicate ids fail closed.
- `--osv-json FILE` (repeatable): merges local OSV JSON inputs (single record, array, `{"vulns":[...]}` or `{"vulnerabilities":[...]}`) without network access; can be combined with `--sbom` querying.
- `--fetch-kev`: fetches the CISA KEV feed (`--kev-url`) and validates `dateReleased`/`date` and `vulnerabilities`, sorting entries by `cveID` before writing `--kev-out` (default `.crakit/kev.json`). `--kev-json FILE` normalizes a local KEV JSON instead.
- `--offline`: forbids network operations; cannot be combined with `--sbom` or `--fetch-kev` (use local `--osv-json`/`--kev-json` inputs).
- Outputs are written atomically (temp file + fsync + rename) only after all inputs succeed; any error exits nonzero and leaves existing snapshots untouched. The generated files are accepted directly by `cra-kit check --vuln` / `--kev`.

## `cra-kit cbom --project-root DIR --out FILE`

Scans source files for crypto API tokens and writes a CycloneDX CBOM with `nistQuantumSecurityLevel`: `0` Shor-vulnerable, `1` Grover-weakened, `2` classical-ok, `3` post-quantum. The output states that token presence is evidence of presence only, not proof of runtime use.

## `cra-kit docs [--out DIR] [--force]`

Generates `technical-file/` from templates: product description, STRIDE risk assessment, SBOM reference, support-period statement (from `.crakit/config.toml`), RFC 9116 `security.txt`, update procedure, PQC statement. Refuses to overwrite without `--force`.

## `cra-kit diff A.cdx.json B.cdx.json [--fail-on-findings]`

Compares components keyed by name and version across SHA-256, SHA-512, purl and license (first license expression, id or name, or `NOASSERTION`) between two CycloneDX SBOMs. Prints sorted `added`, `removed` and one deterministic `changed` line per differing field (`sha256`, `sha512`, `purl`, `license`) plus a summary count. With `--fail-on-findings`, exits `2` when differences exist. Unreadable or non-CycloneDX inputs exit `2`.
