# Changelog

All notable changes to cra-kit are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.6.0] - 2026-12-17

### Added

- ML-DSA-65 keys can be generated and used as non-extractable PKCS#11
  token key objects (`keygen --pq-out pkcs11key:LABEL`, `--pq-key
  pkcs11key:LABEL`) through the PKCS#11 3.2 mechanisms
  `CKM_ML_DSA_KEY_PAIR_GEN` and `CKM_ML_DSA`. Each token signature is
  verified against the token public key before it is written. Providers
  without these mechanisms (such as SoftHSM2 2.6) report an error.
- `fuzz_json` libFuzzer target for the strict JSON parser, run per push,
  nightly, weekly and in the OSS-Fuzz build script.
- CI `sanitizers` job runs the full ctest suite under ASan and UBSan,
  including the SoftHSM2 PKCS#11 tests.
- Test-only PKCS#11 provider (`tests/mock_pkcs11.c`) for ML-DSA-65 token key
  tests, and the `unit_json`, `m22_integration` and `m23_integration` tests.

### Security

- All JSON input (SBOMs, DSSE envelopes, revocation lists, VEX store and
  documents, OSV and KEV snapshots, `compile_commands.json`, diff inputs)
  is now read with one strict RFC 8259 parser with depth, node and size
  caps. Before, fields were found by text matching, so a key inside a
  string or a nested object could be read as a top-level field. Duplicate
  keys, trailing data, invalid escapes and embedded NUL now fail.
- `check --binary` compares the binary hash only against the root
  `metadata.component.hashes`, and `bomFormat`, `specVersion` and
  `components` are read only from the SBOM root.
- `check` reads nested components (up to 8192) and `diff` reads up to 2048
  components; going over either cap fails closed instead of truncating.
- A DSSE envelope with more than 256 signatures is rejected.
- `pkcs11key:` Ed25519 key use checks `CKA_KEY_TYPE`, so a token object of
  another key type under the same label is rejected.

- Signature thresholds (`--min-signatures`, policy `min_signatures`) now
  count distinct signing keys instead of distinct signature values. Before,
  one ML-DSA-65, HSS/LMS or XMSS key could meet a threshold alone by
  signing more than once, because those signatures differ each time.
- Revocation lists no longer stop at 64 keyids. Before, entries after the
  64th in `revoked.txt` or a signed revocation list were silently ignored,
  so those keys still verified. Lists over 100000 entries fail closed.
- A `revoked.txt` that cannot be read (for example over the old 64 KiB read
  limit) or holds a malformed keyid now fails closed instead of being
  ignored.
- Signed revocation lists must carry a positive integer `version` and an
  `expires` date (`YYYY-MM-DD`), and must use payloadType
  `application/vnd.cra-kit.revocation+json`. Expired lists fail closed, and
  the new `--min-revocation-version N` option on `verify` and `check`
  rejects lists older than a known version, limiting replay of an old list.
  The decoded payload is now NUL-terminated before it is parsed.

### Changed

- `vex add` rejects a CVE id of 32 bytes or more, a justification of 512
  bytes or more, and product or component names of 256 bytes or more.
- `compile_commands.json` `arguments` arrays are read element by element,
  so the object path is taken from the `-o` element itself rather than from
  the joined argument text.
- SECURITY.md rewritten: supported versions, private reporting through
  GitHub Security Advisories, scope, input size limits and release
  verification with `gh attestation verify`.
- Breaking: input that is not valid JSON, or has duplicate keys, is now
  rejected where it was accepted before. An SBOM used with `check --binary`
  must carry the binary hash in the root `metadata.component.hashes`.

- Breaking: existing signed revocation lists without `version` and
  `expires` must be re-signed with both fields.

### Fixed

- Nightly and weekly fuzz workflows listed `src/pkcs11_provider.c` twice in
  the signature target, so the sig fuzzer failed to link and did not run.

## [1.5.0] - 2026-12-17

### Added

- Token-resident non-extractable Ed25519 keys (`pkcs11key:LABEL`):
  - `keygen --out pkcs11key:LABEL --pub OUT` generates an Ed25519 key pair
    inside the PKCS#11 token using `CKM_EC_EDWARDS_KEY_PAIR_GEN` with
    `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false` and `CKA_SIGN=true`.
    `--passphrase-file` and non-Ed25519 `pkcs11key:` paths are rejected;
    existing token key objects are not overwritten without `--force`.
  - `sign`/`sbom --key pkcs11key:LABEL` sign DSSE PAE payloads and detached
    `.sig` signatures via `C_SignInit(CKM_EDDSA)`/`C_Sign`; private key
    bytes never enter process memory.
  - `verify`/`check --pub pkcs11key:LABEL` loads the token public key from
    `CKA_EC_POINT`; `keygen --pub` may also store the public key as a
    `pkcs11:LABEL` token data object.
  - SoftHSM2 integration tests extended to cover token key generation,
    overwrite/cross-algorithm/passphrase restrictions, in-token signing,
    verification via token public keys, SBOM/check integration, and
    combined token Ed25519 + stateful token keys.
- Upstream OSS-Fuzz project submission opened at
  https://github.com/google/oss-fuzz/pull/16828 (project files in
  `oss-fuzz/`); license header and change checks pass, CLA signature and
  upstream review remain.

### Changed

- Version bumped to 1.5.0; README, man page and architecture/functional/
  security/PQC/plan/assurance docs updated for `pkcs11key:` token keys.
- `keygen` suppresses the unencrypted-key warning when the Ed25519 private
  key is a non-extractable token key object.

## [1.4.0] - 2026-12-16

### Added

- In-process PKCS#11 key/state storage provider (`src/pkcs11_provider.c`,
  vendored p11-kit PKCS#11 header definitions in `vendor/pkcs11/`):
  - Any key path may be `pkcs11:LABEL`, including `keygen` outputs/public
    keys, `sign`/`sbom` private and stateful keys, and verification public
    keys. Key/state material is stored in a `CKO_DATA` token object with
    `CKA_PRIVATE=true` and `CKA_TOKEN=true`, using the same PEM/encrypted
    PEM payloads as files.
  - The PKCS#11 module is loaded at runtime with `dlopen()` from
    `CRA_KIT_PKCS11_MODULE` (no build-time provider dependency);
    `CRA_KIT_PKCS11_TOKEN` selects the token label (default: first
    initialized token) and `CRA_KIT_PKCS11_PIN` or
    `CRA_KIT_PKCS11_PIN_FILE` supplies the user PIN. Missing/wrong PIN,
    unknown token, missing object and provider errors fail closed with
    specific `pkcs11:` diagnostics.
  - `keygen --force` overwrite protection checks token object existence;
    `--passphrase-file` encryption composes with token storage.
  - Stateful HSS/LMS and XMSS state is loaded from and persisted to the
    token under the existing advisory lock discipline: the old object is
    destroyed, a new object is created, and the stored bytes are read back
    and compared before signing output is written. Persistence failure
    discards the signature; a crash between destroy and create is
    fail-closed (no state reuse; restore from backup).
- SoftHSM2 integration test `tests/test_m21.py` covering token keygen,
  overwrite protection, Ed25519/ML-DSA-65/HSS-LMS/XMSS signing and
  verification, public keys in tokens, PIN file/wrong/missing credentials,
  encrypted token keys, stateful state advancement across processes and
  SBOM signing; CI build and coverage jobs install `softhsm2` and require
  the test to run (30 ctest targets).

### Changed

- Version bumped to 1.4.0; README, man page, architecture/functional/
  security/PQC/assurance docs updated for the PKCS#11 provider.
- Fuzz targets link `src/pkcs11_provider.c` (CI, nightly, weekly and
  OSS-Fuzz build script updated).
- Roadmap updated: PKCS#11 token-backed storage is complete; remaining
  items are upstream OSS-Fuzz submission and optional token-side
  EdDSA/ML-DSA mechanisms.

## [1.3.0] - 2026-12-16

### Added

- Optional offline CVE snapshot helper `scripts/refresh_snapshots.py`
  (Python standard library only, installed to `<datadir>/cra-kit/`):
  - `--sbom FILE` queries OSV for CycloneDX components carrying a purl
    (package purl stripped of version/qualifiers, component or purl version
    supplied separately), deduplicates queries, follows `next_page_token`
    pagination, retries transient HTTP/network errors, caps inputs and
    responses at 64 MiB, and writes deduplicated records sorted by id.
  - `--osv-json FILE` (repeatable) merges local OSV JSON offline;
    conflicting duplicate record ids fail closed.
  - `--fetch-kev` fetches the CISA KEV feed and normalizes/sorts entries by
    `cveID`; `--kev-json FILE` normalizes a local KEV file instead.
  - `--offline` forbids network operations; deterministic outputs are
    written atomically (temp file, fsync, rename) only after all inputs
    succeed, so failures leave existing snapshots untouched.
- External HSM/PKCS#11 DSSE signing workflow:
  - `dsse pae FILE [--type MIME] [--out FILE]` exports the exact DSSE v1
    pre-authentication encoding for a file.
  - `dsse attach FILE --keyid HEX --sig SIGFILE [--pub pub.pem] [--type MIME]
    [--out FILE]` assembles a standard single-signature `ed25519` DSSE
    envelope from a raw 64-byte, hex or base64 signature. With `--pub` the
    keyid must match the SPKI public key and the signature is verified over
    the PAE before output is written; without `--pub` the summary notes the
    envelope is unvalidated.
- OSS-Fuzz project files under `oss-fuzz/` (`project.yaml`, `Dockerfile`,
  `build.sh`, `README.md`) building `fuzz_map`, `fuzz_vuln` and `fuzz_sig`
  with libFuzzer plus zipped seed corpora; the CI fuzz workflow builds and
  smoke-runs the targets through `oss-fuzz/build.sh`.

### Changed

- Version bumped to 1.3.0; docs, man page, shell completions and help text
  updated for `dsse`, the snapshot helper and OSS-Fuzz integration.
- Test suite extended with `m19_integration` (snapshot helper) and
  `m20_integration` (external DSSE/HSM workflow), now 29 ctest targets.

## [1.2.0] - 2026-12-16

### Security

- Eliminated all open CodeQL code-scanning alerts (22 → 0):
  - Replaced 14 `stat()`-then-`fopen()` check/use patterns across input readers
    (`util.c`, `crypto.c`, `ingest_cc.c`, `cmd_check.c`, `elfread.c`,
    `map_gnu.c`, `map_other.c`, `map_arm.c`, `map_iar.c`, `pkgown.c`,
    `policy.c`) with open-once-then-`fstat()` validation on the opened
    descriptor, rejecting non-regular files and applying size caps to the
    actual stream.
  - Made 8 widening multiplications explicit in vendored Monocypher and
    Cisco hash-sigs (`(u64)` / `(size_t)` casts before multiply; no behavior
    change), documented in the vendor notes.
- Hardened CI fuzz workflows with bounded apt retries and timeouts.

### Added

- Policy key `required_algorithms` (`.crakit/policy.toml`): array of
  `ed25519`, `ml-dsa-65`, `hss-lms` and/or `xmss`; each listed algorithm
  must have at least one valid non-revoked signature in DSSE verification.
  Unknown or duplicate algorithm names fail closed; missing algorithms fail
  `check` with exit `2` under `CRA-POLICY`. `required_algorithms` implies
  signature evidence is required.
- `sbom --elf-deps`: adds each `DT_NEEDED` shared-library soname from an ELF
  `--binary` as an external `library` component (deterministic
  `urn:cra-kit:elf-needed:` bom-ref, NOASSERTION supplier/license,
  `cra:origin=elf-needed`) with a root `dependsOn` edge, plus matching SPDX
  packages and `DEPENDS_ON` relationships. Requires `--binary` naming a valid
  ELF file.
- Weekly extended fuzzing workflow (`fuzz-weekly.yml`): 1800 seconds per
  target for map parser, vulnerability matcher and signature/DSSE parser.

### Changed

- `check` signature verification reports algorithm counts before applying
  `required_algorithms` policy checks, so policy failures are reported under
  `CRA-POLICY` with exit code `2` while invalid/threshold signature failures
  remain exit code `4`.
- Documentation, man page, completions and tests updated for required
  algorithms, ELF dependency components, security fixes and the fuzzing
  schedule.

## [1.1.0] - 2026-12-16

### Added

- Package ownership enrichment for `sbom`: dpkg and apk sysroot databases
  (`--pkg-db`), rpm manifests (`--rpm-manifest`) and repeatable Yocto SPDX
  2.2/2.3 JSON import (`--yocto-spdx`) add package name, version, purl,
  supplier and license to matched components (`cra:identity=known-package`,
  `cra:ownership=<source>`), with deterministic path/source matching and
  fail-closed parsing.
- Dedicated ARM armlink/Keil and IAR ILINK linker-map parsers, preserving
  paths for component hashing and retaining the generic token-scan fallback
  for other map formats.
- ELF metadata properties: `cra:elf-needed` (`DT_NEEDED`),
  `cra:elf-runpath` (`DT_RUNPATH`/`DT_RPATH`) and `cra:elf-producer`
  (`.comment`), for 32/64-bit little- and big-endian ELF.
- Optional policy rule engine for `check` (`.crakit/policy.toml` or
  `--policy FILE`): `require_signature`, `min_signatures`, `require_vex`,
  `require_vulnerability_scan`, `require_kev`, `require_binary`,
  `max_kev_age_days`, `allowed_licenses` and `denied_licenses`. Malformed or
  unknown policies fail closed; failures are reported under SARIF rule
  `CRA-POLICY`.
- Stateful hash-based firmware signing: HSS/LMS (vendored Cisco hash-sigs;
  HSS L=2, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8; 1024 signatures) and
  XMSS (vendored reference implementation; XMSS-SHA2_10_256; 1023 usable
  signatures). `keygen` adds `--lms-out/--lms-pub` and
  `--xmss-out/--xmss-pub`; `sign`/`sbom` add `--lms-key`/`--xmss-key`;
  `verify`/`check` add `--lms-pub`/`--xmss-pub`. DSSE signatures carry
  `alg` values `hss-lms` and `xmss`. Stateful private keys support
  passphrase encryption, exclusive advisory locking and atomic state
  persistence before output is written.
- OSV maturity: records with a non-empty `withdrawn` timestamp are skipped
  (including KEV-through-OSV resolution); severity from `severity[]` or
  `database_specific.severity` is appended to match reports; purl name and
  version segments are percent-decoded (keeping `+` literal and stripping
  qualifiers/subpaths).
- `diff` compares SHA-512, purl and license in addition to SHA-256, with
  deterministic per-field change lines.
- Packaging and installation: `cmake --install`, `cpack` TGZ/DEB packages,
  `cra-kit(1)` man page, bash and zsh completions, and `CHANGELOG.md`.
- CI: coverage job (`gcovr`, 50% line gate), pinned Python dependencies in
  `requirements-ci.txt`, and retry/timeout-hardened apt operations in CI and
  release workflows.

### Changed

- `keygen --passphrase-file` encrypts all private key types (Ed25519,
  ML-DSA-65, HSS/LMS, XMSS) with Argon2id + XChaCha20-Poly1305.
- `verify` and `check` accept any combination of Ed25519, ML-DSA-65,
  HSS/LMS and XMSS public keys for DSSE verification and threshold counting;
  revocation keyids apply across algorithms.
- `check` final PASS line names an applied policy; SARIF output gains the
  `CRA-POLICY` rule.

### Fixed

- `check` signature validation now reports per-algorithm counts when
  stateful or post-quantum public keys are supplied.

## [1.0.0] - 2026-12-16

### Added

- Build-truth SBOM generation (`cra-kit sbom`): GNU ld/LLD linker map
  parsing, ARM armlink/IAR generic object token fallback,
  `compile_commands.json` and build-log ingest with link-trace pruning.
- Deterministic CycloneDX 1.6 and SPDX 2.3 JSON output with SHA-256/SHA-512
  binary hashes, per-component SHA-256 hashes, ELF32/ELF64 little- and
  big-endian Build-ID properties, and purls only for known vendored
  identities (supplier/license otherwise `NOASSERTION`).
- Signing and verification (`keygen`, `sign`, `verify`, `sbom --key`):
  Ed25519 via vendored Monocypher, optional ML-DSA-65 dual signatures via
  vendored PQClean, PKCS#8/SPKI and CRA-KIT PEM keys, Argon2id +
  XChaCha20-Poly1305 encrypted private keys, detached `.sig` and
  multi-signature DSSE envelopes, signature thresholds
  (`--min-signatures`), and keyring revocation (`revoked.txt` or
  DSSE-signed revocation lists).
- VEX triage store and export (`cra-kit vex add|list|export`) with
  append-only JSONL storage in `.crakit/vex.jsonl` and CycloneDX VEX
  export; `check` accepts CycloneDX VEX, OpenVEX and the local store.
- Offline CI gate (`cra-kit check`): SBOM structure validation, binary
  hash binding and staleness, signature/revocation checks, VEX triage,
  CISA KEV snapshot age/content checks, and OSV-style vulnerability
  matching with ecosystem-aware purl matching, version ranges and KEV
  resolution through OSV records. Optional SARIF 2.1.0 output (`--sarif`)
  and strict mode (`--strict`).
- Cryptographic inventory token scan (`cra-kit cbom`) with quantum security
  levels and CycloneDX CBOM output.
- Technical File templates (`cra-kit docs`) and project skeleton
  (`cra-kit init`), including support-period configuration, STRIDE
  prompts, RFC 9116 `security.txt`, update procedure and PQC statement.
- SBOM comparison (`cra-kit diff`) covering added, removed and changed
  components by name, version and SHA-256.
- CI and release automation: format validation against CycloneDX/SPDX
  schemas, reproducibility checks, stripped static cross-architecture release
  builds with build-provenance attestations and self-SBOM/CBOM artifacts,
  libFuzzer targets with nightly fuzzing, and a 50kLOC performance
  benchmark.

[Unreleased]: https://github.com/kdsmith18542/cra-kit/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/kdsmith18542/cra-kit/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/kdsmith18542/cra-kit/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/kdsmith18542/cra-kit/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/kdsmith18542/cra-kit/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/kdsmith18542/cra-kit/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/kdsmith18542/cra-kit/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/kdsmith18542/cra-kit/releases/tag/v1.0.0
