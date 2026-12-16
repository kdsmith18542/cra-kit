# 06 — Plan: Milestones, Tasks, Risks

## Milestone M0 — Spec freeze (Week 0-1) [done]
- [x] PRD, Arch, Functional, Security, PQC assessment
- [ ] Review: threat model + PQC verdict sign-off
- [ ] Decide: license (Apache-2.0 recommended for CRA steward clarity), repo, CI

## M1 — Skeleton + parsers (Week 2-3) [done]
- [x] CLI skeleton (`main.c`, `--help`, `--version`)
- [x] `map_gnu.c`/`map_lld.c` + `elfread.c` (Build-ID) + JSON writer
- [x] Tests: 3 maps (ARM-GCC, RISC-V LLD, x86 musl) + fuzz harness stub
      (fixtures live in `tests/data/`; `.gitignore` carries an exception
      so `*.map` no longer swallows them)
- [x] Exit: `sbom --map --binary` emits valid CycloneDX

## M2 — Build truth SBOM (Week 4-5) [done — merged PR #1, f956001]
- [x] `ingest_cc` (compile_commands.json, link-trace pruning) +
      `ingest_log` (build-log link tokens) + `normalize/graph`
      (deterministic sort/dedup, archive-member + object hashing)
- [x] purl gen for honestly-known vendored identity
      (`vendor/<name>/<version>/`); unknown stays NOASSERTION, no purl
- [x] SHA-256/512 (in-tree FIPS 180-4, zero new deps; binary +
      component bytes, Build-ID as property, never as a hash)
- [x] `check` structural CI gate (CycloneDX validity, bom-ref
      uniqueness, hash format, SBOM↔binary hash binding, staleness;
      exit 0/2/3/4; never prints `clean`, CVE reachability = skip)
- [ ] `dpkg` owner lookup (optional, deferred)
- [x] `verify` + `keygen` — landed in M4: Ed25519 via vendored Monocypher,
      PKCS#8/SPKI PEM, detached signatures
- [x] Tests: vendored-lib case (mavlink), GC-sections pruning,
      repro output (identical bytes), check exit codes, ASan/UBSan
- [x] Exit: `check` passes on self-build (structural gate; see
      `tests/test_m2.py`)

## M3 — VEX + CBOM + docs (Week 6) [YOU ARE HERE — slice landed]
- [x] `vex add/list/export` — append-only JSONL store
      (`.crakit/vex.jsonl`) instead of docs/03's SQLite `vex.db`:
      zero-deps/static-binary constraint; diff-able, audit-friendly.
      CycloneDX VEX export, deterministic ordering, malformed store
      fails closed, `not_affected` requires justification+component
- [x] `cbom` token scan + quantum levels (docs/05: Shor=0,
      Grover-weakened=1, classical-OK=2, PQC=3; evidence of
      presence only, labelled as such)
- [x] `docs` templates (Technical File index, product description,
      STRIDE risk checklist, SBOM reference, support-period from
      `.crakit/config.toml`, RFC 9116 security.txt, update procedure,
      PQC statement; TODO placeholders, no overwrite without --force)
- [x] KEV snapshot staleness in `check --kev` (>30d warn, --strict
      fail; CISA dateReleased or {"date":...}; no network fetch —
      snapshot supplied by user, bundling deferred)
- [x] `check --strict` consumes `.crakit/vex.jsonl` store
- [x] Exit: self-scan fast; offline sign/verify working (Ed25519);
      KEV content matching + VEX clearing in `check`

## M4 — Hardening + release (Week 7-8) [done — v1.0-rc2]
- [x] CodeQL, ASan/UBSan, relro/now/PIE, self-SBOM script, provenance CI
- [x] musl static build in CI (x86_64; arm64/riscv64 host builds post-1.0)
- [x] Ed25519 sign/verify via vendored Monocypher (audited upstream,
      BSD-2-Clause/CC0-1.0) — no external audit gate
- [ ] Fuzz 1M iters + cross-arch release artifacts (post-1.0)

## RACI / effort
- 1 dev full-time: M1-M4 feasible. Add 0.5 for docs/templates.
- External: 1 pilot SME (private beta in M3).

## Success metrics (90 days post-1.0)
- 5 pilot firmware teams, 3 with passing CI gate
- 0 false `clean` reports (track skip/fail rate)
- Median run <30s, verify interop with `cosign` + `cyclonedx validate`
