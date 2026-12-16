# 06 — Plan: Milestones, Tasks, Risks

## Milestone M0 — Spec freeze (Week 0-1) [YOU ARE HERE]
- [x] PRD, Arch, Functional, Security, PQC assessment
- [ ] Review: threat model + PQC verdict sign-off
- [ ] Decide: license (Apache-2.0 recommended for CRA steward clarity), repo, CI

## M1 — Skeleton + parsers (Week 2-3)
- CLI skeleton (`main.c`, `--help`, `--version` with Build-ID)
- `map_gnu.c` + `elf.c` (read-only mmap) + streaming JSON writer
- Tests: 3 real maps (ARM-GCC, RISC-V LLVM, x86 musl) + fuzz harness stub
- Exit: `sbom --map --binary` emits valid empty-graph CycloneDX that validates

## M2 — Build truth SBOM (Week 4-5)
- `ingest_cc` + `ingest_log` + `normalize/graph`
- `dpkg` owner lookup (optional), purl gen, SHA-256/512
- `verify` + `keygen` (Ed25519 via ref impl, audited)
- Tests: vendored-lib case (mavlink), GC-sections pruning, repro builds (identical hash)
- Exit: `check` passes on self-build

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
