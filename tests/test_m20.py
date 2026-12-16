#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M20: DSSE PAE export + external HSM signature attach workflow."""
import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")


def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r


def expected_pae(ptype, payload):
    return (b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype.encode() +
            b" " + str(len(payload)).encode() + b" " + payload)


with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    run(["keygen", "--out", "key.pem", "--pub", "pub.pem"], td, 0)
    run(["keygen", "--out", "key2.pem", "--pub", "pub2.pem"], td, 0)

    payload = b"cyclonedx-ish payload\x00with bytes\n" * 4
    (td / "sbom.cdx.json").write_bytes(payload)
    run(["sign", "sbom.cdx.json", "--key", "key.pem"], td, 0)
    ref = json.loads((td / "sbom.cdx.json.dsse.json").read_text())
    ptype = ref["payloadType"]
    assert ptype == "application/vnd.cyclonedx+json", ref
    kid = ref["signatures"][0]["keyid"]
    sig = base64.b64decode(ref["signatures"][0]["sig"])
    assert len(sig) == 64, len(sig)
    (td / "sig.raw").write_bytes(sig)
    (td / "sig.hex").write_text("  " + sig.hex()[:64].upper() + "\n" +
                                sig.hex()[64:] + "\n")
    (td / "sig.b64").write_text(base64.b64encode(sig).decode() + "\n")

    # ---- dsse pae: exact PAE bytes + default output path ----
    run(["dsse", "pae", "sbom.cdx.json", "--out", "sbom.pae"], td, 0)
    pae = (td / "sbom.pae").read_bytes()
    assert pae == expected_pae(ptype, payload), (len(pae), pae[:80])
    r = run(["dsse", "pae", "sbom.cdx.json"], td, 0)
    assert (td / "sbom.cdx.json.dsse.pae").read_bytes() == pae, r.stdout

    # ---- attach raw / hex / base64 signature ----
    for sigfile, out in (("sig.raw", "att_raw.json"),
                         ("sig.hex", "att_hex.json"),
                         ("sig.b64", "att_b64.json")):
        r = run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid,
                 "--sig", sigfile, "--pub", "pub.pem", "--out", out], td, 0)
        assert "validated" in r.stdout and kid in r.stdout, r.stdout
        assert (td / out).read_bytes() == \
            (td / "sbom.cdx.json.dsse.json").read_bytes(), out
        run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
             "--signature", out], td, 0)

    # default output path, uppercase keyid normalized (overwrites with same bytes)
    ref_bytes = (td / "sbom.cdx.json.dsse.json").read_bytes()
    run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid.upper(),
         "--sig", "sig.raw", "--pub", "pub.pem"], td, 0)
    assert (td / "sbom.cdx.json.dsse.json").read_bytes() == ref_bytes
    run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
         "--signature", "sbom.cdx.json.dsse.json"], td, 0)

    # ---- custom payload type ----
    (td / "blob.bin").write_bytes(b"\x01\x02\x03")
    run(["sign", "blob.bin", "--key", "key.pem",
         "--type", "application/vnd.test+json"], td, 0)
    bref = json.loads((td / "blob.bin.dsse.json").read_text())
    btype = "application/vnd.test+json"
    assert bref["payloadType"] == btype
    bkid = bref["signatures"][0]["keyid"]
    bsig = base64.b64decode(bref["signatures"][0]["sig"])
    (td / "bsig.raw").write_bytes(bsig)
    run(["dsse", "pae", "blob.bin", "--type", btype, "--out", "blob.pae"], td, 0)
    assert (td / "blob.pae").read_bytes() == expected_pae(btype, b"\x01\x02\x03")
    run(["dsse", "attach", "blob.bin", "--keyid", bkid, "--sig", "bsig.raw",
         "--pub", "pub.pem", "--type", btype, "--out", "blob.out.json"], td, 0)
    assert (td / "blob.out.json").read_bytes() == \
        (td / "blob.bin.dsse.json").read_bytes()
    run(["verify", "blob.bin", "--pub", "pub.pem",
         "--signature", "blob.out.json"], td, 0)

    # empty file PAE
    (td / "empty.bin").write_bytes(b"")
    run(["dsse", "pae", "empty.bin", "--out", "empty.pae"], td, 0)
    assert (td / "empty.pae").read_bytes() == \
        b"DSSEv1 24 application/octet-stream 0 "

    # no --pub: writes envelope but warns; verification still works/fails properly
    r = run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid,
             "--sig", "sig.raw", "--out", "nopub.json"], td, 0)
    assert "not pre-validated" in r.stdout, r.stdout
    run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
         "--signature", "nopub.json"], td, 0)
    run(["verify", "sbom.cdx.json", "--pub", "pub2.pem",
         "--signature", "nopub.json"], td, 4)

    # ---- validation failures ----
    r = run(["dsse", "attach", "sbom.cdx.json", "--keyid", "0" * 16,
             "--sig", "sig.raw", "--pub", "pub.pem", "--out", "bad1.json"], td, 2)
    assert "does not match public key" in r.stderr, r.stderr
    assert not (td / "bad1.json").exists()
    badsig = bytearray(sig)
    badsig[0] ^= 1
    (td / "badsig.raw").write_bytes(bytes(badsig))
    r = run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid,
             "--sig", "badsig.raw", "--pub", "pub.pem", "--out", "bad2.json"], td, 2)
    assert "does not verify" in r.stderr, r.stderr
    assert not (td / "bad2.json").exists()
    (td / "short.sig").write_text("abcd")
    run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid, "--sig", "short.sig",
         "--pub", "pub.pem", "--out", "bad3.json"], td, 2)
    run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid, "--sig", "missing.sig",
         "--pub", "pub.pem", "--out", "bad4.json"], td, 2)
    run(["dsse", "attach", "missing.json", "--keyid", kid, "--sig", "sig.raw",
         "--pub", "pub.pem", "--out", "bad5.json"], td, 2)
    run(["dsse", "attach", "sbom.cdx.json", "--keyid", "xyz", "--sig", "sig.raw"],
        td, 3)
    run(["dsse", "attach", "sbom.cdx.json", "--keyid", kid], td, 3)
    run(["dsse", "pae", "sbom.cdx.json", "--type", 'bad"type'], td, 3)
    run(["dsse", "pae", "missing.bin", "--out", "x.pae"], td, 2)
    run(["dsse", "nope"], td, 3)
    run(["dsse"], td, 3)
    run(["dsse", "--help"], td, 0)

    # pae --type for spdx filename inference
    (td / "x.spdx.json").write_text("{}")
    run(["dsse", "pae", "x.spdx.json", "--out", "x.pae"], td, 0)
    assert (td / "x.pae").read_bytes() == \
        expected_pae("application/spdx+json", b"{}")

print("m20 integration: all assertions passed")
