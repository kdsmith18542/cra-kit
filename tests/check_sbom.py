#!/usr/bin/env python3
"""M1 gate: sbom JSON must be valid CycloneDX 1.6 with >= min components."""
import json, sys
path, min_n = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1
with open(path) as f:
    d = json.load(f)
assert d.get("bomFormat") == "CycloneDX", d
assert d.get("specVersion") == "1.6", d
comps = d.get("components", [])
assert len(comps) >= min_n, f"expected >={min_n}, got {len(comps)}"
names = [c["name"] for c in comps]
assert any(".a(" in x or x.endswith(".o") for x in names), names
print(f"OK {path}: {len(comps)} components")
