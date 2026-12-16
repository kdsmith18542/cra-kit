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

## M2 — Build truth SBOM (Week 4-5) [YOU ARE HERE — slice landed]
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
- [ ] `verify` + `keygen` (Ed25519 via ref impl, audited) — deferred
      out of the M2 slice; stubs fail closed (verify → exit 4)
- [x] Tests: vendored-lib case (mavlink), GC-sections pruning,
      repro output (identical bytes), check exit codes, ASan/UBSan
- [x] Exit: `check` passes on self-build (structural gate; see
      `tests/test_m2.py`)

## M3 — VEX + CBOM + docs (Week 6)
- `vex add/list/export`, `cbom` token scan + quantum levels
- `docs` templates (Technical File, security.txt, support-period)
- KEV snapshot bundling + staleness warning
- Exit: demo on 50kLOC firmware <60s, offline verify by 3rd party

## M4 — Hardening + release (Week 7-8)
- Fuzz 1M iters, CodeQL, seccomp sandbox for policy engine (disabled by default)
- Reproducible musl static builds x3 arches, self-SBOM + provenance
- External crypto review (3-5d), fix, 1.0-rc1
- Exit: 1.0 + audit note published

## RACI / effort
- 1 dev full-time: M1-M4 feasible. Add 0.5 for docs/templates.
- External: 1 auditor (crypto/parsers), 1 pilot SME (private beta in M3).

## Success metrics (90 days post-1.0)
- 5 pilot firmware teams, 3 with passing CI gate
- 0 false `clean` reports (track skip/fail rate)
- Median run <30s, verify interop with `cosign` + `cyclonedx validate`
