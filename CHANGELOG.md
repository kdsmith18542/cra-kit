# Changelog

All notable changes to cra-kit are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_No changes yet._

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
  matching with ecosystem-aware purl matching, version ranges, KEV
  resolution through OSV records, withdrawn-record handling, severity
  reporting and percent-decoded purl parsing. Optional SARIF 2.1.0 output
  (`--sarif`) and strict mode (`--strict`).
- Cryptographic inventory token scan (`cra-kit cbom`) with quantum security
  levels and CycloneDX CBOM output.
- Technical File templates (`cra-kit docs`) and project skeleton
  (`cra-kit init`), including support-period configuration, STRIDE
  prompts, RFC 9116 `security.txt`, update procedure and PQC statement.
- SBOM comparison (`cra-kit diff`) covering added, removed and changed
  components across SHA-256, SHA-512, purl and license fields.
- Packaging and installation: `cmake --install`, `docs/cra-kit.1` man
  page, bash and zsh completions (`packaging/`), and CPack TGZ/DEB
  packages.
- CI and release automation: format validation against CycloneDX/SPDX
  schemas with pinned Python dependencies (`requirements-ci.txt`),
  reproducibility checks, stripped static cross-architecture release
  builds with build-provenance attestations and self-SBOM/CBOM artifacts,
  libFuzzer targets with nightly fuzzing, performance benchmark, and a
  coverage job with gcovr.

[Unreleased]: https://github.com/kdsmith18542/cra-kit/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/kdsmith18542/cra-kit/releases/tag/v1.0.0
