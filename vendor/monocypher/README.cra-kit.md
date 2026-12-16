# Monocypher (vendored)

Origin: https://github.com/LoupVaillant/Monocypher
Version: 4.0.2
License: dual-licensed BSD-2-Clause OR CC0-1.0 (see `LICENSE.md`; copyright
Loup Vaillant and contributed code as listed in `README.md`).

cra-kit vendors the upstream 4.0.2 sources used for Ed25519, X25519, AEAD
and Argon2. Local patches: in `monocypher.c` the Poly1305 partial-reduction
expression `(u5 >> 2) * 5` and the four `s4*rr0..3` limb products cast the
narrower operand to `u64` before multiplication, so each multiply is
explicitly 64-bit (no behavior change; removes static-analysis overflow
warnings). All other vendor sources are unmodified.
