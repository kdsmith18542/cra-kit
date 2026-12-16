#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M12: DSSE threshold policy + signed revocation list + legacy revoked.txt."""
import base64, json, os, pathlib, shutil, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def get_kid(stdout):
    for line in stdout.splitlines():
        if line.startswith("keygen: keyid "):
            return line.split()[2]
    raise AssertionError(stdout)

with tempfile.TemporaryDirectory() as td:
    kids = []
    for i in ("1", "2", "3"):
        r = run(["keygen", "--out", f"k{i}.pem", "--pub", f"p{i}.pem"], td, 0)
        kids.append(get_kid(r.stdout))
    run(["keygen", "--out", "admin.pem", "--pub", "admin.pub.pem"], td, 0)

    pathlib.Path(td, "notes.txt").write_text("threshold test\n")
    run(["sign", "notes.txt", "--key", "k1.pem", "--key", "k2.pem"], td, 0)

    ring = os.path.join(td, "ring")
    os.mkdir(ring)
    for i in ("1", "2", "3"):
        shutil.copy(pathlib.Path(td, f"p{i}.pem"), pathlib.Path(ring, f"p{i}.pem"))

    # single trusted key cannot meet threshold 2
    r = run(["verify", "notes.txt", "--pub", "p1.pem",
             "--signature", "notes.txt.dsse.json", "--min-signatures", "2"], td, 4)
    assert "only 1 valid" in r.stdout, r.stdout
    # keyring meets threshold 2, not 3
    r = run(["verify", "notes.txt", "--pub", "ring",
             "--signature", "notes.txt.dsse.json", "--min-signatures", "2"], td, 0)
    assert "2 valid" in r.stdout and "first key" in r.stdout, r.stdout
    run(["verify", "notes.txt", "--pub", "ring",
         "--signature", "notes.txt.dsse.json", "--min-signatures", "3"], td, 4)
    # detached signature can only ever count as 1
    run(["verify", "notes.txt", "--pub", "ring", "--min-signatures", "2"], td, 4)

    # duplicate signature replay cannot inflate the count
    dsse = json.loads(pathlib.Path(td, "notes.txt.dsse.json").read_text())
    dup = dict(dsse)
    dup["signatures"] = [dsse["signatures"][0], dsse["signatures"][0]]
    pathlib.Path(td, "dup.dsse.json").write_text(json.dumps(dup))
    r = run(["verify", "notes.txt", "--pub", "ring",
             "--signature", "dup.dsse.json", "--min-signatures", "2"], td, 4)
    assert "only 1 valid" in r.stdout, r.stdout

    # --- signed revocation list ---
    shutil.copy(pathlib.Path(td, "admin.pub.pem"), pathlib.Path(ring, "revocation.pub.pem"))
    pathlib.Path(td, "revoked.json").write_text(json.dumps({"revoked": [kids[0]]}))
    run(["sign", "revoked.json", "--key", "admin.pem",
         "--type", "application/vnd.cra-kit.revocation+json"], td, 0)
    shutil.copy(pathlib.Path(td, "revoked.json.dsse.json"),
                pathlib.Path(ring, "revoked.json.dsse.json"))

    # k1 revoked, k2 still valid: threshold 1 passes (key2), threshold 2 fails
    r = run(["verify", "notes.txt", "--pub", "ring",
             "--signature", "notes.txt.dsse.json"], td, 0)
    assert "OK" in r.stdout and kids[1] in r.stdout, r.stdout
    r = run(["verify", "notes.txt", "--pub", "ring",
             "--signature", "notes.txt.dsse.json", "--min-signatures", "2"], td, 4)
    assert "only 1 valid" in r.stdout, r.stdout

    # signature made only by a revoked key -> REVOKED failure
    pathlib.Path(td, "only1.txt").write_text("only key1\n")
    run(["sign", "only1.txt", "--key", "k1.pem"], td, 0)
    r = run(["verify", "only1.txt", "--pub", "ring"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    run(["verify", "only1.txt", "--pub", "ring",
         "--signature", "only1.txt.dsse.json"], td, 4)

    # valid signature by non-revoked k2 passes with signed revocation present
    pathlib.Path(td, "only2.txt").write_text("only key2\n")
    run(["sign", "only2.txt", "--key", "k2.pem"], td, 0)
    run(["verify", "only2.txt", "--pub", "ring"], td, 0)

    # tampering with the signed revocation list fails closed for valid signatures
    revpath = pathlib.Path(ring, "revoked.json.dsse.json")
    orig = revpath.read_text()
    rev = json.loads(orig)
    rev["payload"] = base64.b64encode(
        ('{"revoked":["' + kids[1] + '"]}').encode()).decode()
    revpath.write_text(json.dumps(rev))
    run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    # missing revocation.pub.pem with a signed list also fails closed
    revpath.write_text(orig)
    os.remove(pathlib.Path(ring, "revocation.pub.pem"))
    run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    shutil.copy(pathlib.Path(td, "admin.pub.pem"), pathlib.Path(ring, "revocation.pub.pem"))
    run(["verify", "only2.txt", "--pub", "ring"], td, 0)

    # legacy revoked.txt still supported (no signed list present)
    legacy = os.path.join(td, "legacy")
    os.mkdir(legacy)
    shutil.copy(pathlib.Path(td, "p2.pem"), pathlib.Path(legacy, "p2.pem"))
    pathlib.Path(legacy, "revoked.txt").write_text(
        "# revoked keys\n" + kids[1] + "\n")
    r = run(["verify", "only2.txt", "--pub", "legacy"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout

print("m12 integration: all assertions passed")
