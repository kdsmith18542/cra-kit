# Security Policy

## Supported versions
- The latest 1.x minor release gets security fixes. Older minors are not
  patched; upgrade to the latest release.
- `main` may carry fixes before they are released.

## Reporting a vulnerability
- Report privately through GitHub Security Advisories on this repository
  ("Report a vulnerability" under the Security tab).
- Do not open public issues for vulnerabilities. Include the version
  (`cra-kit version`), OS and architecture, a reproduction (input files or
  their hashes, not proprietary binaries), and expected versus actual
  behaviour.
- We aim to acknowledge reports within 72 hours and to state whether the
  issue is reachable, in line with the spirit of CRA Article 14.

## Scope
In scope:
- Input parsers: linker maps (GNU ld, LLVM lld, armlink, IAR, others), ELF,
  `compile_commands.json` and build logs, SBOM, VEX, OSV and KEV JSON,
  ownership manifests and policy files.
- Signature handling: `verify` or `check` accepting something it should
  reject (bad or missing signatures, revoked or untrusted keys, threshold
  bypass, revocation-list rollback, DSSE envelope confusion), and key
  handling for Ed25519, ML-DSA-65, HSS/LMS, XMSS and PKCS#11.
- Memory-safety bugs reachable from any of the above.

Out of scope:
- The content of upstream vulnerability data (OSV, CISA KEV).
- Resource exhaustion within the documented limits. Inputs are capped
  (256 MB for map and ELF inputs, 64 MB for build logs, SBOM, VEX, OSV and
  KEV inputs, 64 KiB for policy files, plus per-document node, depth,
  component and statement limits; see `docs/02-ARCHITECTURE.md`). A way to
  exceed a cap, or to crash or hang inside it, is in scope.
- cra-kit does not run a sandbox; it is a short-lived CLI that reads files
  and writes outputs. Run it with the privileges your build already has.

## Release provenance
Each tagged release attaches per-platform binaries with their own
`sbom.self-*.cdx.json`, `sbom.self-*.spdx.json` and `cbom.self-*.json`, and
GitHub build-provenance attestations for every file. Check an attestation
with `gh attestation verify <file> --repo kdsmith18542/cra-kit` before use.
