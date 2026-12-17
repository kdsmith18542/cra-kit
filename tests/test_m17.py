#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M17: stateful hash-based signatures (LMS/HSS + XMSS) end-to-end."""
import base64
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
base_env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
for k in ("CRA_KIT_PASSPHRASE", "CRA_KIT_PASSPHRASE_FILE"):
    base_env.pop(k, None)

def run(args, cwd, expect=None, extra_env=None):
    e = dict(base_env)
    if extra_env:
        e.update(extra_env)
    r = subprocess.run([BIN] + args, cwd=cwd, env=e,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def get_kid(stdout, prefix):
    for line in stdout.splitlines():
        if line.startswith(prefix):
            return line.split()[len(prefix.split())]
    raise AssertionError(f"no line {prefix!r} in:\n{stdout}")

def mode(path):
    return pathlib.Path(path).stat().st_mode & 0o777

def pem_label(text):
    for line in text.splitlines():
        if line.startswith("-----BEGIN ") and line.endswith("-----"):
            return line[len("-----BEGIN "):-len("-----")]
    raise AssertionError("no PEM label")

def pem_decode(path):
    txt = pathlib.Path(path).read_text()
    body = "".join(l for l in txt.splitlines() if not l.startswith("-----"))
    return pem_label(txt), base64.b64decode(body)

def pem_encode(label, der):
    b64 = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n"

def mutate_pem(src, dst, label, offset):
    _, der = pem_decode(src)
    der = bytearray(der)
    der[offset] ^= 1
    pathlib.Path(dst).write_text(pem_encode(label, bytes(der)))

with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    # ---- keygen: all algorithms, unencrypted ----
    r = run(["keygen", "--out", "key.pem", "--pub", "pub.pem",
             "--pq-out", "pq.pem", "--pq-pub", "pqpub.pem",
             "--lms-out", "lms.pem", "--lms-pub", "lmspub.pem",
             "--xmss-out", "xmss.pem", "--xmss-pub", "xmsspub.pem"], td, 0)
    kid_ed = get_kid(r.stdout, "keygen: keyid ")
    kid_pq = get_kid(r.stdout, "keygen: pq keyid ")
    kid_lms = get_kid(r.stdout, "keygen: lms keyid ")
    kid_xmss = get_kid(r.stdout, "keygen: xmss keyid ")
    assert "1024" in r.stdout and "1023" in r.stdout, r.stdout
    assert "unencrypted" in r.stdout, r.stdout
    for f in ("key.pem", "pq.pem", "lms.pem", "xmss.pem"):
        assert mode(td / f) == 0o600, (f, oct(mode(td / f)))
    for f in ("pub.pem", "pqpub.pem", "lmspub.pem", "xmsspub.pem"):
        assert mode(td / f) == 0o644, (f, oct(mode(td / f)))
    assert b"ENCRYPTED" not in (td / "lms.pem").read_bytes()
    assert b"CRA-KIT HSS-LMS PRIVATE KEY" in (td / "lms.pem").read_bytes()
    assert b"CRA-KIT HSS-LMS PUBLIC KEY" in (td / "lmspub.pem").read_bytes()
    assert b"CRA-KIT XMSS PRIVATE KEY" in (td / "xmss.pem").read_bytes()
    assert b"CRA-KIT XMSS PUBLIC KEY" in (td / "xmsspub.pem").read_bytes()
    # keyid = SHA-256(public key blob)[0:8]
    import hashlib
    _, lms_pub_der = pem_decode(td / "lmspub.pem")
    _, xmss_pub_der = pem_decode(td / "xmsspub.pem")
    assert len(lms_pub_der) == 60 and len(xmss_pub_der) == 68
    assert hashlib.sha256(lms_pub_der).hexdigest()[:16] == kid_lms
    assert hashlib.sha256(xmss_pub_der).hexdigest()[:16] == kid_xmss

    # ---- sign file A with all four algorithms ----
    notes1 = td / "notes1.txt"
    notes1.write_text("stateful firmware image v1\n")
    lms0 = (td / "lms.pem").read_bytes()
    xmss0 = (td / "xmss.pem").read_bytes()
    r = run(["sign", "notes1.txt", "--key", "key.pem", "--pq-key", "pq.pem",
             "--lms-key", "lms.pem", "--xmss-key", "xmss.pem"], td, 0)
    assert "Ed25519" in r.stdout and "ML-DSA-65" in r.stdout, r.stdout
    assert "HSS-LMS" in r.stdout and "XMSS" in r.stdout, r.stdout
    assert (td / "notes1.txt.sig").exists()
    assert (td / "lms.pem").read_bytes() != lms0, "LMS private state must change"
    assert (td / "xmss.pem").read_bytes() != xmss0, "XMSS private state must change"
    assert mode(td / "lms.pem") == 0o600 and mode(td / "xmss.pem") == 0o600

    dsse1 = json.loads((td / "notes1.txt.dsse.json").read_text())
    sigs = dsse1["signatures"]
    assert len(sigs) == 4, dsse1
    assert {s["alg"] for s in sigs} == {"ed25519", "ml-dsa-65", "hss-lms", "xmss"}
    assert {s["keyid"] for s in sigs} == {kid_ed, kid_pq, kid_lms, kid_xmss}
    expect_lens = {"ed25519": 64, "ml-dsa-65": 3309, "hss-lms": 2644, "xmss": 2500}
    for s in sigs:
        raw = base64.b64decode(s["sig"])
        assert len(raw) == expect_lens[s["alg"]], (s["alg"], len(raw))

    all_pubs = ["--pub", "pub.pem", "--pq-pub", "pqpub.pem",
                "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem"]
    r = run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json"]
            + all_pubs + ["--min-signatures", "4"], td, 0)
    assert "4 valid" in r.stdout and kid_ed in r.stdout, r.stdout
    assert "hss-lms=1" in r.stdout and "xmss=1" in r.stdout, r.stdout
    # only Ed25519 pub + detached FILE.sig
    r = run(["verify", "notes1.txt", "--pub", "pub.pem"], td, 0)
    assert "OK" in r.stdout and kid_ed in r.stdout, r.stdout
    # Ed25519-only also verifies the DSSE envelope (threshold 1)
    r = run(["verify", "notes1.txt", "--pub", "pub.pem",
             "--signature", "notes1.txt.dsse.json"], td, 0)
    assert "OK" in r.stdout and kid_ed in r.stdout, r.stdout
    # each stateful algorithm can verify alone
    for pubflag, pubfile, kid in (("--lms-pub", "lmspub.pem", kid_lms),
                                  ("--xmss-pub", "xmsspub.pem", kid_xmss)):
        r = run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json",
                 pubflag, pubfile], td, 0)
        assert "OK" in r.stdout and kid in r.stdout, r.stdout

    # ---- wrong pub for each algorithm fails exit 4 ----
    run(["keygen", "--out", "wkey.pem", "--pub", "wpub.pem",
         "--pq-out", "wpq.pem", "--pq-pub", "wpqpub.pem"], td, 0)
    lms_label = pem_label((td / "lmspub.pem").read_text())
    xmss_label = pem_label((td / "xmsspub.pem").read_text())
    mutate_pem(td / "lmspub.pem", td / "wrong_lmspub.pem", lms_label, 40)
    mutate_pem(td / "xmsspub.pem", td / "wrong_xmsspub.pem", xmss_label, 12)
    for args in (
        ["--pub", "wpub.pem"],
        ["--pq-pub", "wpqpub.pem"],
        ["--lms-pub", "wrong_lmspub.pem"],
        ["--xmss-pub", "wrong_xmsspub.pem"],
    ):
        run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json"]
            + args, td, 4)
    for args in (
        ["--pub", "wpub.pem", "--pq-pub", "pqpub.pem",
         "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem"],
        ["--pub", "pub.pem", "--pq-pub", "wpqpub.pem",
         "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem"],
        ["--pub", "pub.pem", "--pq-pub", "pqpub.pem",
         "--lms-pub", "wrong_lmspub.pem", "--xmss-pub", "xmsspub.pem"],
        ["--pub", "pub.pem", "--pq-pub", "pqpub.pem",
         "--lms-pub", "lmspub.pem", "--xmss-pub", "wrong_xmsspub.pem"],
    ):
        run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json"]
            + args + ["--min-signatures", "4"], td, 4)

    # ---- tampering payload and signature bytes ----
    orig = notes1.read_bytes()
    notes1.write_bytes(orig + b" ")
    run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json"]
        + all_pubs + ["--min-signatures", "4"], td, 4)
    notes1.write_bytes(orig)
    for alg in ("ed25519", "ml-dsa-65", "hss-lms", "xmss"):
        bad = json.loads(json.dumps(dsse1))
        for s in bad["signatures"]:
            if s["alg"] == alg:
                raw = bytearray(base64.b64decode(s["sig"]))
                raw[-1] ^= 1
                s["sig"] = base64.b64encode(bytes(raw)).decode()
        (td / "bad_sig.dsse.json").write_text(json.dumps(bad))
        run(["verify", "notes1.txt", "--signature", "bad_sig.dsse.json"]
            + all_pubs + ["--min-signatures", "4"], td, 4)

    # ---- unknown/removed alg handling ----
    unk = json.loads(json.dumps(dsse1))
    for s in unk["signatures"]:
        s["alg"] = "unknown-alg"
    (td / "unknown.dsse.json").write_text(json.dumps(unk))
    run(["verify", "notes1.txt", "--signature", "unknown.dsse.json"]
        + all_pubs, td, 4)
    # one unknown alg + 3 valid signatures cannot meet threshold 4
    unk1 = json.loads(json.dumps(dsse1))
    for s in unk1["signatures"]:
        if s["alg"] == "xmss":
            s["alg"] = "unknown-alg"
    (td / "unknown1.dsse.json").write_text(json.dumps(unk1))
    run(["verify", "notes1.txt", "--signature", "unknown1.dsse.json"]
        + all_pubs + ["--min-signatures", "4"], td, 4)
    run(["verify", "notes1.txt", "--signature", "unknown1.dsse.json"]
        + all_pubs + ["--min-signatures", "3"], td, 0)
    # removing an entry lowers the valid count
    rem = json.loads(json.dumps(dsse1))
    rem["signatures"] = [s for s in rem["signatures"] if s["alg"] != "xmss"]
    (td / "removed.dsse.json").write_text(json.dumps(rem))
    run(["verify", "notes1.txt", "--signature", "removed.dsse.json"]
        + all_pubs + ["--min-signatures", "4"], td, 4)
    run(["verify", "notes1.txt", "--signature", "removed.dsse.json"]
        + all_pubs + ["--min-signatures", "3"], td, 0)
    # legacy entry without alg defaults to ed25519
    legacy = json.loads(json.dumps(dsse1))
    for s in legacy["signatures"]:
        if s["alg"] == "ed25519":
            del s["alg"]
    (td / "legacy.dsse.json").write_text(json.dumps(legacy))
    run(["verify", "notes1.txt", "--signature", "legacy.dsse.json",
         "--pub", "pub.pem"], td, 0)

    # ---- stateful state update: two more signs, both files verify ----
    lms1 = (td / "lms.pem").read_bytes()
    xmss1 = (td / "xmss.pem").read_bytes()
    (td / "notes2.txt").write_text("stateful firmware image v2\n")
    r = run(["sign", "notes2.txt", "--lms-key", "lms.pem",
             "--xmss-key", "xmss.pem"], td, 0)
    assert not (td / "notes2.txt.sig").exists(), "no detached sig without Ed key"
    assert "HSS-LMS" in r.stdout and "XMSS" in r.stdout, r.stdout
    assert (td / "lms.pem").read_bytes() != lms1
    assert (td / "xmss.pem").read_bytes() != xmss1
    dsse2 = json.loads((td / "notes2.txt.dsse.json").read_text())
    assert len(dsse2["signatures"]) == 2
    assert {s["alg"] for s in dsse2["signatures"]} == {"hss-lms", "xmss"}
    r = run(["verify", "notes2.txt", "--signature", "notes2.txt.dsse.json",
             "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem",
             "--min-signatures", "2"], td, 0)
    assert "2 valid" in r.stdout and "hss-lms=1" in r.stdout and "xmss=1" in r.stdout

    # ---- encrypted keygen and passphrase handling ----
    (td / "pass.txt").write_text("correct horse battery staple\n")
    r = run(["keygen", "--out", "ekey.pem", "--pub", "epub.pem",
             "--pq-out", "epq.pem", "--pq-pub", "epqpub.pem",
             "--lms-out", "elms.pem", "--lms-pub", "elmspub.pem",
             "--xmss-out", "exmss.pem", "--xmss-pub", "exmsspub.pem",
             "--passphrase-file", "pass.txt"], td, 0)
    kid_elms = get_kid(r.stdout, "keygen: lms keyid ")
    kid_exmss = get_kid(r.stdout, "keygen: xmss keyid ")
    assert "encrypted" in r.stdout, r.stdout
    for f in ("ekey.pem", "epq.pem", "elms.pem", "exmss.pem"):
        assert mode(td / f) == 0o600, (f, oct(mode(td / f)))
        assert b"ENCRYPTED PRIVATE KEY" in (td / f).read_bytes(), f
    assert b"HSS-LMS ENCRYPTED PRIVATE KEY" in (td / "elms.pem").read_bytes()
    assert b"XMSS ENCRYPTED PRIVATE KEY" in (td / "exmss.pem").read_bytes()
    for f in ("epub.pem", "elmspub.pem", "exmsspub.pem"):
        assert mode(td / f) == 0o644, (f, oct(mode(td / f)))

    (td / "enc.txt").write_text("encrypted stateful signing\n")
    elms0 = (td / "elms.pem").read_bytes()
    exmss0 = (td / "exmss.pem").read_bytes()
    run(["sign", "enc.txt", "--lms-key", "elms.pem",
         "--xmss-key", "exmss.pem"], td, 2)
    run(["sign", "enc.txt", "--lms-key", "elms.pem",
         "--xmss-key", "exmss.pem"], td, 2, {"CRA_KIT_PASSPHRASE": "wrong"})
    assert (td / "elms.pem").read_bytes() == elms0
    assert (td / "exmss.pem").read_bytes() == exmss0
    assert not (td / "enc.txt.dsse.json").exists(), "failed sign left output"
    passenv = {"CRA_KIT_PASSPHRASE_FILE": str(td / "pass.txt")}
    run(["sign", "enc.txt", "--key", "ekey.pem", "--pq-key", "epq.pem",
         "--lms-key", "elms.pem", "--xmss-key", "exmss.pem"], td, 0, passenv)
    assert (td / "elms.pem").read_bytes() != elms0
    assert (td / "exmss.pem").read_bytes() != exmss0
    assert b"HSS-LMS ENCRYPTED PRIVATE KEY" in (td / "elms.pem").read_bytes()
    assert b"XMSS ENCRYPTED PRIVATE KEY" in (td / "exmss.pem").read_bytes()
    assert mode(td / "elms.pem") == 0o600 and mode(td / "exmss.pem") == 0o600
    r = run(["verify", "enc.txt", "--signature", "enc.txt.dsse.json",
             "--pub", "epub.pem", "--pq-pub", "epqpub.pem",
             "--lms-pub", "elmspub.pem", "--xmss-pub", "exmsspub.pem",
             "--min-signatures", "4"], td, 0)
    assert "4 valid" in r.stdout, r.stdout
    # direct CRA_KIT_PASSPHRASE also works for encrypted stateful keys
    run(["sign", "enc.txt", "--lms-key", "elms.pem"], td, 0,
        {"CRA_KIT_PASSPHRASE": "correct horse battery staple"})
    run(["verify", "enc.txt", "--signature", "enc.txt.dsse.json",
         "--lms-pub", "elmspub.pem"], td, 0)

    # ---- revocation applies to stateful keyids ----
    (td / "lmsonly.txt").write_text("lms only signed file\n")
    run(["sign", "lmsonly.txt", "--lms-key", "lms.pem"], td, 0)
    ring = td / "ring"
    ring.mkdir()
    (ring / "revoked.txt").write_text(f"# revoked\n{kid_lms}\n")
    r = run(["verify", "lmsonly.txt", "--signature", "lmsonly.txt.dsse.json",
             "--pub", "ring", "--lms-pub", "lmspub.pem"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout
    # revoked LMS does not count toward threshold for notes2 (LMS+XMSS)
    r = run(["verify", "notes2.txt", "--signature", "notes2.txt.dsse.json",
             "--pub", "ring", "--lms-pub", "lmspub.pem",
             "--xmss-pub", "xmsspub.pem", "--min-signatures", "2"], td, 4)
    assert "only 1 valid" in r.stdout, r.stdout
    r = run(["verify", "notes2.txt", "--signature", "notes2.txt.dsse.json",
             "--pub", "ring", "--lms-pub", "lmspub.pem",
             "--xmss-pub", "xmsspub.pem"], td, 0)
    assert "OK" in r.stdout and kid_xmss in r.stdout, r.stdout
    # signed revocation list (Ed25519 admin key) also revokes stateful keyid
    (ring / "revoked.txt").unlink()
    (td / "revoked.json").write_text(json.dumps({"version": 1, "expires": "2099-12-31", "revoked": [kid_lms]}))
    run(["sign", "revoked.json", "--key", "key.pem",
         "--type", "application/vnd.cra-kit.revocation+json"], td, 0)
    shutil.copy(td / "revoked.json.dsse.json", ring / "revoked.json.dsse.json")
    shutil.copy(td / "pub.pem", ring / "revocation.pub.pem")
    (td / "revoked.json.dsse.json").unlink()
    r = run(["verify", "lmsonly.txt", "--signature", "lmsonly.txt.dsse.json",
             "--pub", "ring", "--lms-pub", "lmspub.pem"], td, 4)
    assert "REVOKED" in r.stdout, r.stdout

    # ---- sbom signing with Ed25519 + LMS + XMSS ----
    arm = f"{SRC}/tests/data/map_arm_gcc.map"
    r = run(["sbom", "--map", arm, "--binary", BIN, "--key", "key.pem",
             "--lms-key", "lms.pem", "--xmss-key", "xmss.pem",
             "--cdx", "sbom.cdx.json", "--spdx", "sbom.spdx.json"], td, 0)
    assert "signed:" in r.stdout and "dsse:" in r.stdout, r.stdout
    assert "HSS-LMS" in r.stdout and "XMSS" in r.stdout, r.stdout
    for f in ("sbom.cdx.json", "sbom.spdx.json"):
        d = json.loads((td / (f + ".dsse.json")).read_text())
        assert len(d["signatures"]) == 3, (f, d)
        assert {s["alg"] for s in d["signatures"]} == {"ed25519", "hss-lms", "xmss"}, (f, d)
        r = run(["verify", f, "--signature", f + ".dsse.json",
                 "--pub", "pub.pem", "--lms-pub", "lmspub.pem",
                 "--xmss-pub", "xmsspub.pem", "--min-signatures", "3"], td, 0)
        assert "3 valid" in r.stdout, (f, r.stdout)

    # check gate accepts DSSE signatures from Ed25519 + HSS-LMS + XMSS
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.dsse.json", "--pub", "pub.pem",
             "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem",
             "--min-signatures", "3"], td, 0)
    assert "3 valid" in r.stdout and "hss-lms=1" in r.stdout and "xmss=1" in r.stdout, r.stdout
    run(["check", "--sbom", "sbom.cdx.json",
         "--signature", "sbom.cdx.json.dsse.json", "--pub", "pub.pem",
         "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem",
         "--min-signatures", "4"], td, 4)
    # policy min_signatures combines with stateful algorithms
    (td / ".crakit").mkdir(exist_ok=True)
    (td / ".crakit" / "policy.toml").write_text("min_signatures = 4\n")
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.dsse.json", "--pub", "pub.pem",
             "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem"], td, 4)
    (td / ".crakit" / "policy.toml").write_text("min_signatures = 3\n")
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.dsse.json", "--pub", "pub.pem",
             "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout
    shutil.rmtree(td / ".crakit")
    # encrypted keys sign those SBOMs? no - public/private sanity done above

    # malformed/truncated private and public copies fail closed
    for src, dst in (("lms.pem", "bad_lms.pem"), ("xmss.pem", "bad_xmss.pem")):
        pem_decode(td / src)
        (td / dst).write_text((td / src).read_text()[: (td / src).stat().st_size // 2])
    for badkey in ("bad_lms.pem", "bad_xmss.pem"):
        before = (td / badkey).read_bytes()
        (td / "mal.txt").write_text("malformed key test\n")
        run(["sign", "mal.txt", "--lms-key" if "lms" in badkey else "--xmss-key",
             badkey], td, 2)
        assert (td / badkey).read_bytes() == before
        assert not (td / "mal.txt.dsse.json").exists()
    # valid PEM label with truncated raw blob (length check)
    label, der = pem_decode(td / "lms.pem")
    (td / "bad_blob_lms.pem").write_text(pem_encode(label, der[:-16]))
    run(["sign", "mal.txt", "--lms-key", "bad_blob_lms.pem"], td, 2)
    # corrupt byte in private blob (checksum/OID validation)
    labelx, derx = pem_decode(td / "xmss.pem")
    dx = bytearray(derx)
    dx[10] ^= 1
    (td / "corrupt_xmss.pem").write_text(pem_encode(labelx, bytes(dx)))
    run(["sign", "mal.txt", "--xmss-key", "corrupt_xmss.pem"], td, 2)
    # malformed public keys fail verification
    lmlabel, lmder = pem_decode(td / "lmspub.pem")
    (td / "bad_lmspub.pem").write_text(pem_encode(lmlabel, lmder[:-8]))
    xlabel, xder = pem_decode(td / "xmsspub.pem")
    (td / "bad_xmsspub.pem").write_text(pem_encode(xlabel, xder[:-8]))
    run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json",
         "--lms-pub", "bad_lmspub.pem"], td, 4)
    run(["verify", "notes1.txt", "--signature", "notes1.txt.dsse.json",
         "--xmss-pub", "bad_xmsspub.pem"], td, 4)
    # wrong/missing passphrase on encrypted Ed/PQ keys also fail unchanged
    ekey0 = (td / "ekey.pem").read_bytes()
    run(["sign", "mal.txt", "--key", "ekey.pem"], td, 2)
    assert (td / "ekey.pem").read_bytes() == ekey0

# ---- standalone keygen, pair checks, --force, malformed files ----
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    r = run(["keygen", "--lms-out", "l.pem", "--lms-pub", "lp.pem",
             "--xmss-out", "x.pem", "--xmss-pub", "xp.pem"], td, 0)
    kid_l1 = get_kid(r.stdout, "keygen: lms keyid ")
    kid_x1 = get_kid(r.stdout, "keygen: xmss keyid ")
    assert not (td / "key.pem").exists() and not (td / "pub.pem").exists()
    assert mode(td / "l.pem") == 0o600 and mode(td / "x.pem") == 0o600
    assert mode(td / "lp.pem") == 0o644 and mode(td / "xp.pem") == 0o644
    l0 = (td / "l.pem").read_bytes()
    x0 = (td / "x.pem").read_bytes()

    # pair flags must be supplied together
    run(["keygen", "--lms-out", "solo.pem"], td, 3)
    run(["keygen", "--lms-pub", "solopub.pem"], td, 3)
    run(["keygen", "--xmss-out", "solox.pem"], td, 3)
    run(["keygen", "--xmss-pub", "soloxpub.pem"], td, 3)

    # overwrite refused without --force, allowed with --force
    run(["keygen", "--lms-out", "l.pem", "--lms-pub", "lp.pem"], td, 2)
    run(["keygen", "--xmss-out", "x.pem", "--xmss-pub", "xp.pem"], td, 2)
    assert (td / "l.pem").read_bytes() == l0 and (td / "x.pem").read_bytes() == x0
    r = run(["keygen", "--lms-out", "l.pem", "--lms-pub", "lp.pem", "--force"], td, 0)
    kid_l2 = get_kid(r.stdout, "keygen: lms keyid ")
    assert kid_l2 != kid_l1 and (td / "l.pem").read_bytes() != l0
    assert mode(td / "l.pem") == 0o600 and mode(td / "lp.pem") == 0o644
    r = run(["keygen", "--xmss-out", "x.pem", "--xmss-pub", "xp.pem", "--force"], td, 0)
    kid_x2 = get_kid(r.stdout, "keygen: xmss keyid ")
    assert kid_x2 != kid_x1 and (td / "x.pem").read_bytes() != x0
    assert mode(td / "x.pem") == 0o600 and mode(td / "xp.pem") == 0o644

    # sign a file with valid LMS key for malformed-public verify tests
    (td / "data.txt").write_text("force/malformed test\n")
    run(["sign", "data.txt", "--lms-key", "l.pem"], td, 0)
    # malformed public PEM variants fail closed
    (td / "trunc_lp.pem").write_text((td / "lp.pem").read_text()[:40])
    run(["verify", "data.txt", "--signature", "data.txt.dsse.json",
         "--lms-pub", "trunc_lp.pem"], td, 4)
    (td / "trunc_xp.pem").write_text((td / "xp.pem").read_text()[:40])
    run(["verify", "data.txt", "--signature", "data.txt.dsse.json",
         "--lms-pub", "lp.pem", "--xmss-pub", "trunc_xp.pem"], td, 4)
    # malformed/truncated private blob variants fail closed
    label, der = pem_decode(td / "l.pem")
    (td / "trunc_blob.pem").write_text(pem_encode(label, der[:-8]))
    before = (td / "trunc_blob.pem").read_bytes()
    run(["sign", "data.txt", "--lms-key", "trunc_blob.pem"], td, 2)
    assert (td / "trunc_blob.pem").read_bytes() == before
    label, der = pem_decode(td / "x.pem")
    dx = bytearray(der)
    dx[4] ^= 1  # index region / corrupt key state
    (td / "corrupt_x.pem").write_text(pem_encode(label, bytes(dx)))
    before = (td / "corrupt_x.pem").read_bytes()
    run(["sign", "data.txt", "--xmss-key", "corrupt_x.pem"], td, 2)
    assert (td / "corrupt_x.pem").read_bytes() == before

print("m17 integration: all assertions passed")
