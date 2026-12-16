#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M7: generic sign command, keyring revocation, SBOM diff."""
import json, os, pathlib, shutil, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
ARM = f"{SRC}/tests/data/map_arm_gcc.map"
MUSL = f"{SRC}/tests/data/map_x86_musl.map"

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

# ---------- sign any file (detached + DSSE) ----------
with tempfile.TemporaryDirectory() as td:
    r = run(["keygen", "--out", "key.pem", "--pub", "pub.pem"], td, 0)
    keyid = r.stdout.split("keyid ")[1].split(" ")[0]
    pathlib.Path(td, "notes.txt").write_text("release notes\n")
    r = run(["sign", "notes.txt", "--key", "key.pem"], td, 0)
    assert "signed:" in r.stdout and "dsse:" in r.stdout, r.stdout
    assert pathlib.Path(td, "notes.txt.sig").exists()
    assert pathlib.Path(td, "notes.txt.dsse.json").exists()
    run(["verify", "notes.txt", "--pub", "pub.pem"], td, 0)
    run(["verify", "notes.txt", "--pub", "pub.pem",
         "--signature", "notes.txt.dsse.json"], td, 0)
    # SPDX suffix picks application/spdx+json payload type
    pathlib.Path(td, "out.spdx.json").write_text('{"spdxVersion":"SPDX-2.3"}\n')
    run(["sign", "out.spdx.json", "--key", "key.pem"], td, 0)
    dsse = json.loads(pathlib.Path(td, "out.spdx.json.dsse.json").read_text())
    assert dsse["payloadType"] == "application/spdx+json", dsse["payloadType"]
    run(["verify", "out.spdx.json", "--pub", "pub.pem",
         "--signature", "out.spdx.json.dsse.json"], td, 0)
    # tampered file fails
    pathlib.Path(td, "notes.txt").write_text("tampered\n")
    run(["verify", "notes.txt", "--pub", "pub.pem"], td, 4)

    # ---------- keyring + revocation ----------
    kr = pathlib.Path(td, "keyring"); kr.mkdir()
    shutil.copy(pathlib.Path(td, "pub.pem"), kr / "current.pem")
    (kr / "revoked.txt").write_text(f"# revoked keys\n{keyid}\n")
    pathlib.Path(td, "notes.txt").write_text("release notes\n")
    r = run(["verify", "notes.txt", "--pub", "keyring"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    r = run(["verify", "notes.txt", "--pub", "keyring",
             "--signature", "notes.txt.dsse.json"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    # a second, non-revoked key in the keyring lets its own signatures pass
    run(["keygen", "--out", "k2.pem", "--pub", "p2.pem"], td, 0)
    shutil.copy(pathlib.Path(td, "p2.pem"), kr / "next.pem")
    run(["sign", "notes.txt", "--key", "k2.pem"], td, 0)
    run(["verify", "notes.txt", "--pub", "keyring"], td, 0)
    # original (revoked) signature still fails even with next key present
    pathlib.Path(td, "orig.txt").write_text("release notes\n")
    run(["sign", "orig.txt", "--key", "key.pem"], td, 0)
    r = run(["verify", "orig.txt", "--pub", "keyring"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    # check gate also rejects revoked-key signature
    run(["sbom", "--map", ARM, "--binary", BIN, "--key", "key.pem",
         "--cdx", "sbom.cdx.json"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--signature", "sbom.cdx.json.sig", "--pub", "keyring"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout

# ---------- diff ----------
with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "a.cdx.json"], td, 0)
    run(["sbom", "--map", MUSL, "--binary", BIN, "--cdx", "b.cdx.json"], td, 0)
    r = run(["diff", "a.cdx.json", "b.cdx.json"], td, 0)
    assert "diff: added " in r.stdout and "diff: removed " in r.stdout, r.stdout
    assert "0 changed" in r.stdout, r.stdout
    run(["diff", "a.cdx.json", "b.cdx.json", "--fail-on-findings"], td, 2)
    r = run(["diff", "a.cdx.json", "a.cdx.json", "--fail-on-findings"], td, 0)
    assert "0 added, 0 removed, 0 changed" in r.stdout, r.stdout
    run(["diff", "a.cdx.json"], td, 3)
    run(["diff", "missing.json", "a.cdx.json"], td, 2)

    h1 = "a" * 64
    h2 = "b" * 64
    def sb(comp):
        return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                           "components": [comp]})
    pathlib.Path(td, "x.json").write_text(sb(
        {"type": "library", "bom-ref": "x", "name": "foo", "version": "1.0",
         "hashes": [{"alg": "SHA-256", "content": h1}]}))
    pathlib.Path(td, "y.json").write_text(sb(
        {"type": "library", "bom-ref": "x", "name": "foo", "version": "1.0",
         "hashes": [{"alg": "SHA-256", "content": h2}]}))
    r = run(["diff", "x.json", "y.json", "--fail-on-findings"], td, 2)
    assert "diff: changed foo 1.0" in r.stdout, r.stdout
    assert "1 changed" in r.stdout, r.stdout

print("m7 integration: all assertions passed")
