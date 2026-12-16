#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M9: multi-signature DSSE, signed SPDX output, .crakit auto-discovery."""
import json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
ARM = f"{SRC}/tests/data/map_arm_gcc.map"
MUSL = f"{SRC}/tests/data/map_x86_musl.map"

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

with tempfile.TemporaryDirectory() as td:
    r = run(["keygen", "--out", "k1.pem", "--pub", "p1.pem"], td, 0)
    kid1 = r.stdout.split("keyid ")[1].split(" ")[0]
    r = run(["keygen", "--out", "k2.pem", "--pub", "p2.pem"], td, 0)
    kid2 = r.stdout.split("keyid ")[1].split(" ")[0]
    assert kid1 != kid2

    # --- generic sign with two keys ---
    pathlib.Path(td, "notes.txt").write_text("dual signed\n")
    run(["sign", "notes.txt", "--key", "k1.pem", "--key", "k2.pem"], td, 0)
    dsse = json.loads(pathlib.Path(td, "notes.txt.dsse.json").read_text())
    assert len(dsse["signatures"]) == 2, dsse
    assert {s["keyid"] for s in dsse["signatures"]} == {kid1, kid2}
    r = run(["verify", "notes.txt", "--pub", "p1.pem"], td, 0)
    assert kid1 in r.stdout
    r = run(["verify", "notes.txt", "--pub", "p2.pem",
             "--signature", "notes.txt.dsse.json"], td, 0)
    assert kid2 in r.stdout
    # detached .sig carries the first key only
    run(["verify", "notes.txt", "--pub", "p1.pem",
         "--signature", "notes.txt.sig"], td, 0)
    run(["verify", "notes.txt", "--pub", "p2.pem",
         "--signature", "notes.txt.sig"], td, 4)
    # tampering breaks all signatures
    pathlib.Path(td, "notes.txt").write_text("dual signed!\n")
    run(["verify", "notes.txt", "--pub", "p2.pem",
         "--signature", "notes.txt.dsse.json"], td, 4)
    pathlib.Path(td, "notes.txt").write_text("dual signed\n")

    # --- sbom + spdx both signed, both verified ---
    run(["sbom", "--map", ARM, "--binary", BIN, "--key", "k1.pem", "--key", "k2.pem",
         "--cdx", "sbom.cdx.json", "--spdx", "sbom.spdx.json"], td, 0)
    for f in ["sbom.cdx.json", "sbom.spdx.json"]:
        dsse = json.loads(pathlib.Path(td, f + ".dsse.json").read_text())
        assert len(dsse["signatures"]) == 2, (f, dsse)
        assert pathlib.Path(td, f + ".sig").exists()
    dsse = json.loads(pathlib.Path(td, "sbom.spdx.json.dsse.json").read_text())
    assert dsse["payloadType"] == "application/spdx+json"
    run(["verify", "sbom.spdx.json", "--pub", "p2.pem",
         "--signature", "sbom.spdx.json.dsse.json"], td, 0)
    r = run(["verify", "sbom.spdx.json", "--pub", "p1.pem",
             "--signature", "sbom.spdx.json.dsse.json"], td, 0)
    assert kid1 in r.stdout
    # check accepts the multi-signature DSSE envelope
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--signature", "sbom.cdx.json.dsse.json", "--pub", "p1.pem"], td, 0)
    assert "signature verified" in r.stdout

# ---------- .crakit auto-discovery ----------
with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", MUSL, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    os.mkdir(os.path.join(td, ".crakit"))
    pathlib.Path(td, ".crakit", "kev.json").write_text(json.dumps(
        {"dateReleased": "2020-01-01T00:00:00", "vulnerabilities": []}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN], td, 0)
    assert "WARN" in r.stdout and "KEV snapshot is" in r.stdout, r.stdout
    run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN, "--strict"], td, 2)

    pathlib.Path(td, ".crakit", "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-auto-1",
          "affected": [{"package": {"name": "libc"},
                        "ranges": [{"type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "9.0"}]}]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN], td, 2)
    assert "GHSA-auto-1" in r.stdout and "no version in SBOM" in r.stdout, r.stdout

    # explicit --vuln overrides auto-discovery
    pathlib.Path(td, "empty.json").write_text("[]")
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--vuln", "empty.json", "--kev", "missing.json"], td, 2)
    assert "KEV snapshot" in r.stdout, r.stdout

print("m9 integration: all assertions passed")
