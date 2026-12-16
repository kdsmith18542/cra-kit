# 04 — Security Spec

## 4.1 Security goals
1. Tool must not become attack vector into firmware supply chain.
2. SBOM/VEX it produces must be tamper-evident and independently verifiable offline.
3. No silent false negatives. Missing data = explicit `skip/fail`.
4. Least privilege, no network, reproducible.

## 4.2 Threat model (STRIDE)

| Threat | Example | Control |
|---|---|---|
| Spoofing (artifact) | Attacker swaps `firmware.map` | Require `--binary` hash pin; warn if map timestamp > binary; `check` binds SBOM → binary Build-ID |
| Tampering (SBOM in transit) | MITM modifies SBOM | Detached Ed25519 + DSSE; JCS canonical; `verify` mandatory in `check --strict` |
| Repudiation | Dev denies triage | `vex.db` append-only log: who/when/why + sig; export includes author |
| Info disclosure | SBOM leaks vulns | Never publish by default; `publish` is explicit one-way spool; docs warn: SBOM to authority/customer only, not public |
| DoS (parser) | Malicious map/log 2GB | Streaming parsers, 256MB cap, timeout, no recursion, fuzz-tested |
| EoP (policy engine) | Malicious `policy.c` escapes | libtcc runs in `fork()+chroot(empty)+seccomp-allowlist(read,write,exit,exit_group,sigreturn)` + `RLIMIT_AS/CPU/FDS`, no `open/openat/socket`; memfd JIT only, `W^X`; disabled by default |
| Supply-chain (tool itself) | Compromised dep | Zero runtime deps except libc; vendored sqlite (pinned + hash); reproducible builds; self-SBOM + SLSA provenance; `cargo`/`npm` not required |

## 4.3 Secure coding rules (C11)
- `-Wall -Wextra -Werror`, `-D_FORTIFY_SOURCE=2`, `-fstack-protector-strong`, `-Wl,-z,RelRO,-z,Now,-z,noexecstack`.
- No `system()`, no `gets()`, no unbounded `strcpy/sprintf`; `snprintf` + explicit lengths.
- All parsers: bounded buffers, reject NUL in JSON strings, UTF-8 validate, integer-overflow checks (`__builtin_add_overflow`).
- ELF/map/log parsers never `exec`; only `open(O_RDONLY)` + `mmap`.
- Secrets: private keys `0600`, `mlock` + `explicit_bzero`; never log key material.
- Fuzz: `afl++` + `libFuzzer` harnesses for `map_gnu`, `map_lld`, `cdx_json`, `cbom_scan` — 1M iters in CI.
- SAST: `CodeQL` + `clang-tidy`; DAST: `verify` tamper vectors (bit-flip, key-swap, alg-swap).

## 4.4 Key management
- `keygen`: `/dev/urandom` → Ed25519 keypair, PKCS#8/SPKI PEM unencrypted + warning to use HSM/KMS in prod. Prints `keyid = SHA256(pub)[0:8]`.
- Rotation/revocation (`pubkeys/` dir, `revoked.txt`) is post-1.0.
- No key escrow, no keyless by default in v1.0.

## 4.5 Operational security
- Default offline. `refresh` (CVE DB) is explicit, over HTTPS + pinned hash, TUF-style: snapshot signs DB.
- Logs: no SBOM contents in logs; audit log tamper-evident (hash chain).
- Update: tool checks own update only if `auto-check=false` default; update artifact cosign-verified.

## 4.6 Assurance plan
- Internal: threat model review, RFC 8032 + tamper vectors, sanitizer runs, fuzz harness in repo.
- Crypto: Ed25519 operations delegated to vendored Monocypher (upstream audited, BSD-2-Clause/CC0-1.0); no external review gate.
- CRA mapping: see 07-COMPLIANCE-MATRIX.md.
