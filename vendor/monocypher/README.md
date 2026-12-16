# Monocypher (vendored)

- Version: 4.0.2 (fetched 2026-12-16 from
  https://github.com/LoupVaillant/Monocypher/tree/4.0.2)
- Files: `monocypher.{c,h}`, `monocypher-ed25519.{c,h}` (optional
  RFC 8032 Ed25519 + SHA-512 module), `LICENSE.md`
- License: dual-licensed **BSD-2-Clause OR CC0-1.0** (see `LICENSE.md`
  and file headers). CC0 chosen for redistribution compatibility with
  cra-kit's Apache-2.0.
- Used for: Ed25519 keygen/sign/verify only (`src/ed25519.c` wrapper).
  Upstream audited; cra-kit does not modify these files.
