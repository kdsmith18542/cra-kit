#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M5: DSSE envelope sign/verify + SPDX 2.3 JSON output."""
import base64, hashlib, json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
ARM = f"{SRC}/tests/data/map_arm_gcc.map"

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

with tempfile.TemporaryDirectory() as td:
    run(["keygen", "--out", "key.pem", "--pub", "pub.pem"], td, 0)
    r = run(["sbom", "--map", ARM, "--binary", BIN, "--key", "key.pem",
             "--cdx", "sbom.cdx.json", "--spdx", "sbom.spdx.json"], td, 0)
    assert "dsse" in r.stdout and "SPDX 2.3" in r.stdout, r.stdout

    # --- DSSE envelope structure ---
    dsse_path = pathlib.Path(td, "sbom.cdx.json.dsse.json")
    dsse = json.loads(dsse_path.read_text())
    assert dsse["payloadType"] == "application/vnd.cyclonedx+json"
    payload = base64.b64decode(dsse["payload"])
    assert payload == pathlib.Path(td, "sbom.cdx.json").read_bytes()
    assert len(dsse["signatures"]) == 1
    assert len(base64.b64decode(dsse["signatures"][0]["sig"])) == 64
    assert dsse["signatures"][0]["keyid"]

    # verify + check accept DSSE
    r = run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
             "--signature", "sbom.cdx.json.dsse.json"], td, 0)
    assert "OK" in r.stdout, r.stdout
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--signature", "sbom.cdx.json.dsse.json", "--pub", "pub.pem"], td, 0)
    assert "signature verified" in r.stdout, r.stdout

    # tampered payload inside DSSE -> 4
    bad = dict(dsse)
    bad["payload"] = base64.b64encode(payload + b" ").decode()
    pathlib.Path(td, "bad.dsse.json").write_text(json.dumps(bad))
    run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
         "--signature", "bad.dsse.json"], td, 4)

    # file changed while DSSE payload unchanged -> 4
    pathlib.Path(td, "copy.json").write_bytes(payload + b" ")
    run(["verify", "copy.json", "--pub", "pub.pem",
         "--signature", "sbom.cdx.json.dsse.json"], td, 4)

    # tampered signature bytes -> 4
    sig = bytearray(base64.b64decode(dsse["signatures"][0]["sig"]))
    sig[0] ^= 1
    bad2 = dict(dsse)
    bad2["signatures"] = [{"keyid": dsse["signatures"][0]["keyid"],
                           "sig": base64.b64encode(bytes(sig)).decode()}]
    pathlib.Path(td, "bad2.dsse.json").write_text(json.dumps(bad2))
    run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
         "--signature", "bad2.dsse.json"], td, 4)

    # wrong key -> 4
    run(["keygen", "--out", "k2.pem", "--pub", "p2.pem"], td, 0)
    run(["verify", "sbom.cdx.json", "--pub", "p2.pem",
         "--signature", "sbom.cdx.json.dsse.json"], td, 4)

    # deterministic DSSE for same key + inputs
    d1 = dsse_path.read_bytes()
    run(["sbom", "--map", ARM, "--binary", BIN, "--key", "key.pem",
         "--cdx", "sbom.cdx.json"], td, 0)
    assert d1 == dsse_path.read_bytes()

    # --- SPDX 2.3 JSON ---
    spdx = json.loads(pathlib.Path(td, "sbom.spdx.json").read_text())
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert spdx["dataLicense"] == "CC0-1.0"
    assert spdx["SPDXID"] == "SPDXRef-DOCUMENT"
    assert spdx["creationInfo"]["created"] == "2026-12-11T00:00:00Z", spdx["creationInfo"]
    pkgs = spdx["packages"]
    root = pkgs[0]
    assert root["SPDXID"] == "SPDXRef-Package-root"
    data = open(BIN, "rb").read()
    cks = {c["algorithm"]: c["checksumValue"] for c in root["checksums"]}
    assert cks["SHA256"] == hashlib.sha256(data).hexdigest()
    assert cks["SHA512"] == hashlib.sha512(data).hexdigest()
    ids = {p["SPDXID"] for p in pkgs}
    rels = spdx["relationships"]
    assert rels[0]["spdxElementId"] == "SPDXRef-DOCUMENT"
    assert rels[0]["relationshipType"] == "DESCRIBES"
    assert all(r["relatedSpdxElement"] in ids for r in rels)
    assert any(r["relationshipType"] == "DEPENDS_ON" for r in rels)
    # deterministic SPDX bytes
    s1 = pathlib.Path(td, "sbom.spdx.json").read_bytes()
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "sbom.cdx.json",
         "--spdx", "sbom.spdx.json"], td, 0)
    assert s1 == pathlib.Path(td, "sbom.spdx.json").read_bytes()

# SPDX carries purl for known vendored identity
with tempfile.TemporaryDirectory() as td:
    ccdb = pathlib.Path(td, "compile_commands.json")
    ccdb.write_text(json.dumps([
        {"directory": td, "file": "vendor/mavlink/2.0.0/mavlink.c",
         "command": "cc -c vendor/mavlink/2.0.0/mavlink.c -o build/mavlink.o"}]))
    vmap = pathlib.Path(td, "fw.map")
    vmap.write_text("Linker script and memory map\n\n .text.mav 0x08000090 0x90 build/mavlink.o\n")
    run(["sbom", "--map", str(vmap), "--ccdb", str(ccdb),
         "--spdx", "sbom.spdx.json"], td, 0)
    spdx = json.loads(pathlib.Path(td, "sbom.spdx.json").read_text())
    mav = [p for p in spdx["packages"] if p["name"] == "mavlink"]
    assert mav and mav[0]["versionInfo"] == "2.0.0"
    assert mav[0]["externalRefs"][0]["referenceLocator"] == "pkg:generic/mavlink@2.0.0"

print("m5 integration: all assertions passed")
