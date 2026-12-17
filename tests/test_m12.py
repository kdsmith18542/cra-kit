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
    pathlib.Path(td, "revoked.json").write_text(json.dumps(
        {"version": 3, "expires": "2099-12-31", "revoked": [kids[0]]}))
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
        ('{"version":3,"expires":"2099-12-31","revoked":["' + kids[1] +
         '"]}').encode()).decode()
    revpath.write_text(json.dumps(rev))
    run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    # missing revocation.pub.pem with a signed list also fails closed
    revpath.write_text(orig)
    os.remove(pathlib.Path(ring, "revocation.pub.pem"))
    run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    shutil.copy(pathlib.Path(td, "admin.pub.pem"), pathlib.Path(ring, "revocation.pub.pem"))
    run(["verify", "only2.txt", "--pub", "ring"], td, 0)

    # minimum revocation list version: list is version 3
    run(["verify", "only2.txt", "--pub", "ring",
         "--min-revocation-version", "3"], td, 0)
    r = run(["verify", "only2.txt", "--pub", "ring",
             "--min-revocation-version", "4"], td, 4)
    assert "older than the required minimum" in r.stderr, r.stderr
    run(["verify", "only2.txt", "--pub", "ring",
         "--min-revocation-version", "0"], td, 4)

    def signed_list(payload, ptype="application/vnd.cra-kit.revocation+json"):
        pathlib.Path(td, "rl.json").write_text(payload)
        run(["sign", "rl.json", "--key", "admin.pem", "--type", ptype], td, 0)
        shutil.copy(pathlib.Path(td, "rl.json.dsse.json"), revpath)

    # expired, unversioned, malformed or wrongly typed signed lists fail closed
    signed_list(json.dumps({"version": 4, "expires": "2020-01-01",
                            "revoked": [kids[0]]}))
    r = run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    assert "expired on 2020-01-01" in r.stderr, r.stderr
    signed_list(json.dumps({"revoked": [kids[0]]}))
    r = run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    assert "\"version\"" in r.stderr, r.stderr
    signed_list(json.dumps({"version": 4, "revoked": [kids[0]]}))
    run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    signed_list(json.dumps({"version": 4, "expires": "2099-12-31",
                            "revoked": ["not-a-keyid-at-all"]}))
    run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    signed_list(json.dumps({"version": 4, "expires": "2099-12-31",
                            "revoked": [kids[0]]}), "application/json")
    r = run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    assert "payloadType" in r.stderr, r.stderr
    # more than 64 revoked keyids: the last one still revokes
    many = ["%016x" % (0x1000 + n) for n in range(200)] + [kids[1]]
    signed_list(json.dumps({"version": 5, "expires": "2099-12-31",
                            "revoked": many}))
    r = run(["verify", "only2.txt", "--pub", "ring"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    signed_list(json.dumps({"version": 5, "expires": "2099-12-31",
                            "revoked": [kids[0]]}))
    run(["verify", "only2.txt", "--pub", "ring"], td, 0)

    # legacy revoked.txt still supported (no signed list present)
    legacy = os.path.join(td, "legacy")
    os.mkdir(legacy)
    shutil.copy(pathlib.Path(td, "p2.pem"), pathlib.Path(legacy, "p2.pem"))
    pathlib.Path(legacy, "revoked.txt").write_text(
        "# revoked keys\n" + kids[1] + "\n")
    r = run(["verify", "only2.txt", "--pub", "legacy"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    # revoked.txt with more than 64 entries: the last one still revokes
    pathlib.Path(legacy, "revoked.txt").write_text(
        "".join("%016x\n" % (0x1000 + n) for n in range(500)) + kids[1] + "\n")
    r = run(["verify", "only2.txt", "--pub", "legacy"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    # a malformed revoked.txt entry fails closed instead of being ignored
    pathlib.Path(legacy, "revoked.txt").write_text("# typo\nnot-a-keyid\n")
    r = run(["verify", "only2.txt", "--pub", "legacy"], td, 4)
    assert "invalid keyid" in r.stderr, r.stderr
    pathlib.Path(legacy, "revoked.txt").write_text("# none\n")
    run(["verify", "only2.txt", "--pub", "legacy"], td, 0)

    # one key cannot meet a threshold alone, even with several distinct
    # signatures (ML-DSA-65 signing is hedged, so each signature differs)
    # (own directory: td holds a signed revocation list without its key)
    pqd = os.path.join(td, "pqdir")
    os.mkdir(pqd)
    run(["keygen", "--out", "pqed.pem", "--pub", "pqed.pub.pem",
         "--pq-out", "pq.pem", "--pq-pub", "pqdir/pq.pub.pem"], td, 0)
    pathlib.Path(td, "pq.txt").write_text("pq threshold\n")
    sigs = []
    for _ in range(2):
        run(["sign", "pq.txt", "--key", "pqed.pem", "--pq-key", "pq.pem"], td, 0)
        d = json.loads(pathlib.Path(td, "pq.txt.dsse.json").read_text())
        sigs += [s for s in d["signatures"] if s.get("alg") == "ml-dsa-65"]
    assert len(sigs) == 2 and sigs[0]["sig"] != sigs[1]["sig"]
    d["signatures"] = sigs
    pathlib.Path(td, "pq2.dsse.json").write_text(json.dumps(d))
    r = run(["verify", "pq.txt", "--pq-pub", "pqdir/pq.pub.pem",
             "--signature", "pq2.dsse.json", "--min-signatures", "2"], td, 4)
    assert "only 1 valid" in r.stdout, r.stdout
    run(["verify", "pq.txt", "--pq-pub", "pqdir/pq.pub.pem",
         "--signature", "pq2.dsse.json"], td, 0)

print("m12 integration: all assertions passed")
