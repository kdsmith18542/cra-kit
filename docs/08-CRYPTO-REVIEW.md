# 08 — External Crypto Review Checklist (1.0 final gate)

**Scope:** `src/crypto.c`, `src/crypto.h`, `src/cmd_verify.c` (verify), `src/elfread.c`, `src/map_gnu.c`/`map_lld.c`, `src/util.c` (`cra_json_*`), key lifecycle, DSSE/JCS handling.
**Method:** 3-5 day focused review. No network. All vectors reproducible offline.
**Entry criteria:** `main` @ `v1.0-rc1`, 8/8 ctest green, musl static green, self-SBOM+CBOM attached to release.

## 1. Signature & hash (must-pass for 1.0)

- [ ] R1. Ed25519 verify is constant-time, rejects malleated `S`, rejects small-order `R`, checks `sig_len==64` before parse (no OOB).
- [ ] R2. No alg-confusion: `ed25519` sig never accepted as `mldsa-*` and vice versa. Unknown `alg_id` → `unsupported`, not fallback.
- [ ] R3. JCS canonicalization byte-exact: tamper vectors (whitespace, key reorder, `0` vs `0.0`, unicode) all fail `verify`.
- [ ] R4. Detached + DSSE both verified in tests: bit-flip payload, bit-flip sig, key-swap, alg-swap → all `exit 4`.
- [ ] R5. Hashes: SHA-256 + SHA-512 only (no SHA-1/MD5 accept). `Build-ID` hex decode rejects odd length, non-hex.
- [ ] R6. `keygen` uses `getrandom()` (no `rand()`), `0600` files, `mlock`+`explicit_bzero`, never logs secrets. Rotation via `pubkeys/` dir tested.

## 2. Parser hardening (DoS / memory safety)

- [ ] R7. `map_gnu/lld`: 256MB cap enforced pre-read, 4KB streaming, no recursion, dedup bounded at 4096, `snprintf` only.
- [ ] R8. `elfread`: LE-only explicit, `e_phnum<100`, `off+filesz` overflow-checked with `__builtin_add_overflow` or equivalent, no `exec`/`mmap EXEC`.
- [ ] R9. `cra_json_get_string`: bounded, no `sprintf`, handles `\"` correctly, rejects unterminated strings.
- [ ] R10. Fuzz: `tests/fuzz_map.c` 1M iters clean (ASan+UBSan), corpus in `tests/corpus/` committed.

## 3. Crypto-agility + PQC (per docs/05)

- [ ] R11. `crypto.c` provider table: adding `mldsa-65` requires only new entry, no `if (len==64)` branches elsewhere (grep audit).
- [ ] R12. CBOM marks own Ed25519/X25519 as `quantumLevel:0` with `migrate: ML-DSA/ML-KEM`. No "Ed25519 trap".
- [ ] R13. `check --strict` warns if `support-period` extends beyond 2031 without PQC plan note.
- [ ] R14. TLS (refresh only): TLS 1.3 minimum, hybrid `X25519+ML-KEM-768` when OpenSSL 3.5+ available. No TLS 1.2 fallback for refresh.

## 4. Supply-chain for the tool itself

- [ ] R15. Reproducible: two clean builds → identical `sbom.self.cdx.json` component hashes (modulo timestamp, `SOURCE_DATE_EPOCH` pinned).
- [ ] R16. Release artifacts signed (Ed25519 detached + DSSE), `attest-build-provenance` present, `verify` offline with pubkey only.
- [ ] R17. No new runtime deps: `ldd build-musl/cra-kit` → `statically linked`. No `system()`/`popen()` in `src/` (grep audit).

## 5. Deliverables from auditor

1. Report: pass/fail per R1-R17 with PoCs.
2. Patches or precise diffs for fails.
3. Statement for Technical File: tool version, scope, date, residual risks.

## 6. Local evidence (already green, attach to issue)

- `8/8 ctest` on `main` + musl static: `ELF 64-bit LSB executable, x86-64, statically linked`
- `self-SBOM 16 comps`, `self-CBOM 24 algos, 10 Shor-broken`
- Artifact: `cra-kit-musl.zip` (84KB) + provenance attestation on run `49813356357`

**Next:** file as GitHub issue `1.0 crypto review`, assign auditor, block `v1.0-final` tag on all R1-R9 passing.
