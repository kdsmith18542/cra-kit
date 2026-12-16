#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""SBOM gate: valid CycloneDX 1.6, >= min components, deterministic
ordering, unique bom-refs, honest identity (purl only when known),
and no GC-discarded objects. Extra args are forbidden substrings
(e.g. discarded object names that must not appear)."""
import json, sys

path, min_n = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1
forbidden = sys.argv[3:]
with open(path) as f:
    raw = f.read()
    d = json.loads(raw)
assert d.get("bomFormat") == "CycloneDX", d
assert d.get("specVersion") == "1.6", d
comps = d.get("components", [])
assert len(comps) >= min_n, f"expected >={min_n}, got {len(comps)}"
names = [c["name"] for c in comps]
assert any(".a(" in x or x.endswith(".o") for x in names), names
# deterministic ordering by component identity properties
keys = []
for c in comps:
    props = {p["name"]: p["value"] for p in c.get("properties", [])}
    keys.append(props.get("cra:component-file", c["name"]))
assert keys == sorted(keys), f"components not sorted: {keys}"
refs = [c["bom-ref"] for c in comps]
assert len(refs) == len(set(refs)), f"duplicate bom-refs: {refs}"
for c in comps:
    props = {p["name"]: p["value"] for p in c.get("properties", [])}
    assert props.get("cra:identity") in ("known-vendored", "known-package",
                                         "unknown"), c
    if props["cra:identity"] == "unknown":
        assert "purl" not in c, f"unknown identity must not carry a purl: {c}"
        assert c["supplier"]["name"] == "NOASSERTION", c
    elif props["cra:identity"] == "known-vendored":
        assert c.get("purl", "").startswith("pkg:generic/"), c
    else:
        assert c.get("purl", "").startswith("pkg:"), c
        assert props.get("cra:ownership"), c
    for h in c.get("hashes", []):
        assert h["alg"] == "SHA-256" and len(h["content"]) == 64, h
        int(h["content"], 16)
for bad in forbidden:
    assert bad not in raw, f"forbidden (discarded?) entry present: {bad}"
print(f"OK {path}: {len(comps)} components")
