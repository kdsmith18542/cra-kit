# 04 — Security Specification

## 4.1 Security goals

1. The tool must not become an attack path into the firmware supply chain.
2. Generated SBOM, VEX and signature evidence must be tamper-evident and verifiable offline.
3. Missing evidence produces an explicit `skip` or `fail`; never a silent pass.
4. Least privilege: no network access, no execution of untrusted content, reproducible builds.

## 4.2 Threat model (STRIDE)

| Threat | Example | Control |
|---|---|---|
| Spoofing (artifact) | Attacker substitutes `firmware.map` or binary | `check --binary` binds the SBOM root SHA-256/512 to the binary; stale SBOM rejected |
| Tampering (evidence in transit) | SBOM modified after release | Ed25519 detached and DSSE signatures; `verify` and `check` reject any modification |
| Repudiation | Maintainer denies triage decision | Append-only `.crakit/vex.jsonl` entries with CVE, verdict, justification, component, date |
| Information disclosure | SBOM reveals vulnerabilities | No publication by default; SBOMs are shared only with customers or authorities |
| Denial of service (parser) | Malformed or oversized map/log/JSON | Streaming parsers, 64–256 MB input caps, component/node/depth limits, fuzz testing |
| Elevation of privilege (tool) | Crafted input causes memory corruption | No `exec`, bounded buffers, ASan/UBSan and libFuzzer in CI |
| Supply chain (tool itself) | Compromised dependency | Zero runtime dependencies; vendored Monocypher pinned at 4.0.2; self-SBOM and build provenance on release |
| Key compromise | Signing key disclosed | Key file permissions `0600`; keyring directory with `revoked.txt`; warning to use HSM/KMS in production |

## 4.3 Secure coding rules (C11)

- Compiler flags: `-Wall -Wextra -Werror`, `-D_FORTIFY_SOURCE=2`, `-fstack-protector-strong`, `-fPIE`; linker: `-Wl,-z,relro,-z,now,-z,noexecstack -pie`.
- No `system()`, `popen()`, `gets()`, unbounded `strcpy`/`sprintf`; `snprintf` with explicit sizes.
- Parsers enforce size caps and fixed limits; recursive JSON parsing is depth-limited.
- ELF and map inputs are read without executing or mapping executable memory.
- Private keys are written with mode `0600`; key material buffers are wiped before release.
- Signature verification uses strict checks: canonical encodings, `S < L`, constant-time comparison.
- Fuzz targets: linker map parser and vulnerability matcher, each run for 60 seconds per CI run on a seed corpus.

## 4.4 Key management

- `keygen` reads 32 random bytes from `/dev/urandom`, derives an Ed25519 key pair, and writes PKCS#8 (private, `0600`) and SPKI (public, `0644`) PEM files.
- Key identifier: `keyid = SHA-256(public key)[0:8]`, 16 hex characters.
- Rotation: pass a directory of PEM public keys to `verify --pub` or `check --pub`; every PEM key is tried and the matching keyid is reported.
- Revocation: a `revoked.txt` in the keyring directory lists revoked keyids (one per line, `#` comments). A signature that verifies only under a revoked key fails with exit code `4`.
- Private keys are unencrypted; production deployments should use an HSM/KMS or encrypted storage.

## 4.5 Operational security

- Offline by default: no network calls in any command.
- Evidence files contain no absolute source paths, only base names and hashes.
- Release artifacts are built in CI from tagged commits with build provenance attestations.

## 4.6 Assurance

- Cryptography is delegated to vendored Monocypher for Ed25519; SHA-256/512 are implemented in-tree and covered by known-answer vectors.
- Test coverage includes RFC 8032 vectors, tamper vectors, OpenSSL interoperability, exit-code behavior, keyring revocation and deterministic output.
- ASan/UBSan runs the full test suite; CodeQL runs on pushes and pull requests; release builds are static and smoke-tested per architecture.
- See `docs/08-ASSURANCE.md` for details. CRA mapping is in `docs/07-COMPLIANCE-MATRIX.md`.
