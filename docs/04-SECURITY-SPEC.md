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
| Tampering (evidence in transit) | SBOM modified after release | Ed25519 detached signatures and DSSE envelopes (Ed25519, ML-DSA-65, HSS/LMS and/or XMSS per signature); `verify` and `check` reject any modification; threshold policies via `--min-signatures` and `.crakit/policy.toml` |
| Repudiation | Maintainer denies triage decision | Append-only `.crakit/vex.jsonl` entries with CVE, verdict, justification, component, date |
| Information disclosure | SBOM reveals vulnerabilities | No publication by default; SBOMs are shared only with customers or authorities |
| Denial of service (parser) | Malformed or oversized map/log/JSON | Streaming parsers, 64–256 MB input caps, component/node/depth limits, fuzz testing (60 s per push, 300 s nightly, 1800 s weekly) |
| Filesystem race | Evidence file replaced between size check and read, or non-regular file passed | Input readers open the file once, then `fstat` the opened descriptor and reject non-regular files and over-cap sizes; no `stat`-then-open check/use pairs |
| Elevation of privilege (tool) | Crafted input causes memory corruption | No `exec`, bounded buffers, ASan/UBSan and libFuzzer in CI |
| Supply chain (tool itself) | Compromised dependency | Zero runtime dependencies; vendored Monocypher 4.0.2, PQClean ML-DSA-65 (CC0), Cisco hash-sigs (BSD-3-Clause) and XMSS reference implementation (CC0) pinned; schema validation, reproducibility check, self-SBOM and build provenance on release |
| Key compromise | Signing key disclosed | Key file permissions `0600`; optional passphrase encryption (Argon2id + XChaCha20-Poly1305); PKCS#11 token-backed key/state storage (`pkcs11:LABEL`, PIN-protected private objects) and non-extractable token-resident Ed25519 and ML-DSA-65 keys (`pkcs11key:LABEL`, signed via `CKM_EDDSA` or `CKM_ML_DSA`); keyring revocation via `revoked.txt` or DSSE-signed `revoked.json.dsse.json`; external HSM/PKCS#11 Ed25519 signing via `dsse pae` / `dsse attach` keeps private keys outside the tool; warning to use HSM/KMS in production |
| Stateful signing key reuse | Backups rolled back, keys cloned, or concurrent signers reuse an HSS/LMS or XMSS index | Exclusive advisory `flock` on `<keyfile>.lock` held across load/sign/persist; updated state written atomically (fsync + rename + directory fsync) before output is written; fixed capacities (1024 HSS/LMS, 1023 XMSS); deployment warning to protect and back up state consistently |

## 4.3 Secure coding rules (C11)

- Compiler flags: `-Wall -Wextra -Werror`, `-D_FORTIFY_SOURCE=2`, `-fstack-protector-strong`, `-fPIE`; linker: `-Wl,-z,relro,-z,now,-z,noexecstack -pie`.
- No `system()`, `popen()`, `gets()`, unbounded `strcpy`/`sprintf`; `snprintf` with explicit sizes.
- Parsers enforce size caps and fixed limits; recursive JSON parsing is depth-limited.
- ELF and map inputs are read without executing or mapping executable memory.
- Private keys are written with mode `0600`; key material buffers are wiped before release.
- Signature verification uses strict checks: canonical encodings, `S < L`, constant-time comparison; ML-DSA-65 is verified by vendored PQClean, HSS/LMS by vendored hash-sigs and XMSS by the vendored XMSS reference implementation (no in-tree post-quantum or hash-based signature arithmetic).
- Fuzz targets: linker map parser (GNU/LLD, armlink, IAR, generic), strict JSON parser, vulnerability matcher and signature/DSSE parser, each run for 60 seconds per CI run on a seed corpus (300 seconds nightly, 1800 seconds weekly).
- Static analysis: CodeQL runs on every push; all alerts are resolved (TOCTOU check-then-open patterns replaced by open-then-fstat; vendored unsigned multiplications cast explicitly before widening).

## 4.4 Key management

- `keygen` reads random bytes from `/dev/urandom`, derives an Ed25519 key pair (and optional ML-DSA-65 key pair with `--pq-out/--pq-pub`, HSS/LMS key pair with `--lms-out/--lms-pub`, XMSS key pair with `--xmss-out/--xmss-pub`), and writes private keys (`0600`) and public keys (`0644`).
- Key identifier: `keyid = SHA-256(public key)[0:8]`, 16 hex characters.
- Private key encryption: `keygen --passphrase-file FILE` encrypts Ed25519, ML-DSA-65, HSS/LMS and XMSS private keys with Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305. Loading reads the passphrase from `CRA_KIT_PASSPHRASE_FILE` or `CRA_KIT_PASSPHRASE`; missing or wrong passphrases fail closed.
- PKCS#11-backed storage: any key path may be `pkcs11:LABEL`; the provider (`CRA_KIT_PKCS11_MODULE`) is loaded at runtime with `dlopen` only when a `pkcs11:` path is used. `CRA_KIT_PKCS11_TOKEN` selects the token label (default first initialized token) and the user PIN is read from `CRA_KIT_PKCS11_PIN` or the first line of `CRA_KIT_PKCS11_PIN_FILE` (the env var wins when non-empty; missing/wrong PIN fails closed). Objects are `CKO_DATA` with `CKA_PRIVATE=true`/`CKA_TOKEN=true`; the PIN is wiped after login. Stateful updates hold the same advisory lock discipline and replace the token object (destroy then create, with read-back verification) so a failure never reuses old state; stateful token operations are fail-closed (a crash between destroy and create can require restoring the key from backup). For `pkcs11:` data-object paths, signing loads key material into process memory; Ed25519 and ML-DSA-65 keys generated as `pkcs11key:LABEL` remain non-extractable in the token (`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`) and are signed in-token with `CKM_EDDSA` or `CKM_ML_DSA`; `dsse pae`/`dsse attach` remains available for external HSM tools.
- Stateful keys: HSS/LMS (HSS L=2, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8; 1024 signatures) and XMSS (`XMSS-SHA2_10_256`; 1023 usable signatures). Signing loads the key under an exclusive advisory lock on `<keyfile>.lock`, advances the index, and atomically rewrites the private key (temporary file, `0600`, fsync, rename, directory fsync) before emitting output; persistence failure aborts. Keys must not be cloned or restored from stale backups, and the lock file is left in place to avoid unlink/inode races. Capacity exhaustion fails closed. Unencrypted XMSS private blobs are raw key material; use `--passphrase-file` or protected storage.
- Rotation: pass a directory of PEM public keys to `verify --pub` or `check --pub`; every PEM key is tried and the matching keyid is reported. ML-DSA-65, HSS/LMS and XMSS public keys are supplied with `--pq-pub`, `--lms-pub` and `--xmss-pub`.
- Revocation: a keyring directory may contain legacy `revoked.txt`, or a DSSE-signed `revoked.json.dsse.json` verified with `revocation.pub.pem` (fail-closed if invalid, unversioned or past its `expires` date; `--min-revocation-version` rejects older signed lists). A malformed `revoked.txt` entry also fails closed, and revocation lists have no fixed 64-entry cap. Revocation keyids apply to all signature algorithms. A signature that verifies only under a revoked key fails with exit code `4`.
- Threshold: `--min-signatures N` requires valid non-revoked signatures from N distinct keys in a DSSE envelope (several signatures from one key count once), e.g. `--min-signatures 2` with Ed25519 and ML-DSA-65 public keys, or a policy `min_signatures` value. To require both classical and post-quantum signatures, also use the policy `required_algorithms` key.
- Private keys are unencrypted unless `--passphrase-file` is used; production deployments should use an HSM/KMS or encrypted storage.
- External HSM/PKCS#11 workflow (Ed25519): `dsse pae FILE` writes the DSSE pre-authentication encoding; an HSM or PKCS#11 tool signs those bytes; `dsse attach FILE --keyid HEX --sig SIGFILE --pub pub.pem` validates the keyid against the SPKI public key and verifies the signature over the PAE before writing the DSSE envelope. Without `--pub` the envelope is written unvalidated and the tool says so; `verify` should still be run. Stateful HSS/LMS and XMSS keys remain file-based (the stateful signing operation needs per-signature state persistence).

## 4.5 Operational security

- Offline by default: no network calls in any `cra-kit` command. The optional separate script `scripts/refresh_snapshots.py` (Python standard library only) is the only component that contacts OSV/CISA KEV endpoints; it uses HTTP timeouts, bounded retries, 64 MiB input/response caps, strict JSON validation and atomic output replacement, and the binary never invokes it.
- Evidence files contain no absolute source paths, only base names and hashes.
- Release artifacts are built in CI from tagged commits: stripped static binaries, schema-validated CycloneDX/SPDX output, build provenance attestations; CI verifies reproducible builds.

## 4.6 Assurance

- Cryptography is delegated to vendored Monocypher for Ed25519/AEAD/Argon2, vendored PQClean for ML-DSA-65, vendored Cisco hash-sigs for HSS/LMS, and the vendored XMSS reference implementation for XMSS; SHA-256/512 are implemented in-tree and covered by known-answer vectors. Vendor patches are limited to build configuration, cast-only overflow-clarity changes and the XMSS SHA-2 binding to in-tree code, documented beside each vendor tree.
- Test coverage includes RFC 8032 vectors, an ML-DSA-65 known-answer vector generated with an independent implementation, stateful HSS/LMS and XMSS roundtrip/tamper/state tests with an XMSS known-answer vector, tamper vectors, OpenSSL interoperability, encrypted keys, threshold and revocation policies, policy rules, package ownership/Yocto import, dedicated map parsers, external-signature DSSE workflows, snapshot helper network/failure/atomic-write behavior, exit-code behavior and deterministic output.
- ASan/UBSan runs the full test suite; CodeQL runs on pushes and pull requests; release builds are static, stripped and smoke-tested per architecture.
- See `docs/08-ASSURANCE.md` for details. CRA mapping is in `docs/07-COMPLIANCE-MATRIX.md`.
