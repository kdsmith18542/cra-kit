#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M4 integration: keygen, Ed25519 sign/verify, check signature + KEV matching."""
import base64, datetime, json, os, pathlib, shutil, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
today = datetime.datetime.fromtimestamp(1797000000, datetime.timezone.utc).date()
fresh = (today - datetime.timedelta(days=5)).isoformat()

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

ARM = f"{SRC}/tests/data/map_arm_gcc.map"
MUSL = f"{SRC}/tests/data/map_x86_musl.map"

# ---------- keygen + sign + verify ----------
with tempfile.TemporaryDirectory() as td:
    r = run(["keygen", "--out", "key.pem", "--pub", "pub.pem"], td, 0)
    assert "keyid" in r.stdout, r.stdout
    keyid = r.stdout.split("keyid ")[1].split(" ")[0]
    mode = os.stat(pathlib.Path(td, "key.pem")).st_mode & 0o777
    assert mode == 0o600, oct(mode)
    run(["keygen", "--out", "key.pem", "--pub", "pub.pem"], td, 2)  # refuse overwrite
    r = run(["keygen", "--out", "key.pem", "--pub", "pub.pem", "--force"], td, 0)
    keyid = r.stdout.split("keyid ")[1].split(" ")[0]
    run(["keygen", "--out", "k2.pem", "--pub", "p2.pem"], td, 0)

    # signed SBOM
    run(["sbom", "--map", ARM, "--binary", BIN, "--key", "key.pem",
         "--cdx", "sbom.cdx.json"], td, 0)
    assert pathlib.Path(td, "sbom.cdx.json.sig").exists()
    r = run(["verify", "sbom.cdx.json", "--pub", "pub.pem"], td, 0)
    assert "OK" in r.stdout and keyid in r.stdout, (r.stdout, r.stderr)

    # deterministic signature for identical inputs+key
    sig1 = pathlib.Path(td, "sbom.cdx.json.sig").read_bytes()
    run(["sbom", "--map", ARM, "--binary", BIN, "--key", "key.pem",
         "--cdx", "sbom.cdx.json"], td, 0)
    assert sig1 == pathlib.Path(td, "sbom.cdx.json.sig").read_bytes()

    # wrong key -> fail closed exit 4
    run(["verify", "sbom.cdx.json", "--pub", "p2.pem"], td, 4)
    # keyring directory (key rotation): old + current pubkeys, verification succeeds
    os.mkdir(os.path.join(td, "keys"))
    shutil.copy(os.path.join(td, "pub.pem"), os.path.join(td, "keys", "current.pem"))
    shutil.copy(os.path.join(td, "p2.pem"), os.path.join(td, "keys", "old.pem"))
    r = run(["verify", "sbom.cdx.json", "--pub", "keys"], td, 0)
    assert keyid in r.stdout, r.stdout
    # tampered payload -> exit 4
    data = pathlib.Path(td, "sbom.cdx.json").read_bytes()
    pathlib.Path(td, "sbom.cdx.json").write_bytes(data + b" ")
    run(["verify", "sbom.cdx.json", "--pub", "pub.pem"], td, 4)
    pathlib.Path(td, "sbom.cdx.json").write_bytes(data)
    # missing args still fail closed (4)
    run(["verify", "sbom.cdx.json"], td, 4)
    # base64 signature accepted too
    sig = bytes.fromhex(pathlib.Path(td, "sbom.cdx.json.sig").read_text().strip())
    pathlib.Path(td, "sbom.cdx.json.b64.sig").write_text(base64.b64encode(sig).decode())
    run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
         "--signature", "sbom.cdx.json.b64.sig"], td, 0)

    # check gate with signature: valid passes, tampered fails 4
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--signature", "sbom.cdx.json.sig", "--pub", "pub.pem"], td, 0)
    assert "signature verified" in r.stdout and keyid in r.stdout, r.stdout
    pathlib.Path(td, "sbom.cdx.json").write_bytes(data + b" ")
    run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
         "--signature", "sbom.cdx.json.sig", "--pub", "pub.pem"], td, 4)
    pathlib.Path(td, "sbom.cdx.json").write_bytes(data)

    # openssl interop (if available): openssl verifies our sig, we verify openssl's
    if shutil.which("openssl"):
        bin_sig = bytes.fromhex(pathlib.Path(td, "sbom.cdx.json.sig").read_text().strip())
        pathlib.Path(td, "sig.bin").write_bytes(bin_sig)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey",
                            "pub.pem", "-rawin", "-in", "sbom.cdx.json",
                            "-sigfile", "sig.bin"], cwd=td, capture_output=True, text=True)
        assert r.returncode == 0, (r.stdout, r.stderr)
        # openssl signs -> our verify accepts
        r = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", "key.pem",
                            "-rawin", "-in", "sbom.cdx.json", "-out", "ossl.bin"],
                           cwd=td, capture_output=True, text=True)
        assert r.returncode == 0, (r.stdout, r.stderr)
        ossl = pathlib.Path(td, "ossl.bin").read_bytes()
        assert len(ossl) == 64
        pathlib.Path(td, "ossl.sig").write_bytes(ossl.hex().encode())
        run(["verify", "sbom.cdx.json", "--pub", "pub.pem",
             "--signature", "ossl.sig"], td, 0)

# ---------- KEV matching ----------
def kev_file(td, vulns):
    pathlib.Path(td, "kev.json").write_text(json.dumps(
        {"dateReleased": fresh, "vulnerabilities": vulns}))

with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", MUSL, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    kev_file(td, [{"cveID": "CVE-2026-1111", "vendorProject": "OpenSSL",
                   "product": "libc", "shortDescription": "test"}])
    # matches libc.a(printf.o)/libc.a(malloc.o); no VEX -> exit 2
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--kev", "kev.json"], td, 2)
    assert "CVE-2026-1111" in r.stdout and "libc" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", MUSL, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    kev_file(td, [{"cveID": "CVE-2026-1111", "vendorProject": "OpenSSL",
                   "product": "libc"}])
    run(["vex", "add", "--cve", "CVE-2026-1111", "--verdict", "not_affected",
         "--justification", "sha256.o not linked into reachable path",
         "--component", "libc"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--kev", "kev.json", "--strict"], td, 0)
    assert "cleared by VEX" in r.stdout, r.stdout

    # CycloneDX VEX file (not the store) also clears it
    pathlib.Path(td, "vexfile.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "vulnerabilities": [{"id": "CVE-2026-1111",
                             "analysis": {"state": "not_affected"}}]}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--kev", "kev.json", "--vex", "vexfile.json"], td, 0)
    assert "cleared by VEX" in r.stdout, r.stdout

    # under_investigation does NOT clear a KEV match
    pathlib.Path(td, "vexfile2.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "vulnerabilities": [{"id": "CVE-2026-1111",
                             "analysis": {"state": "in_triage"}}]}))
    run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
         "--kev", "kev.json", "--vex", "vexfile2.json"], td, 2)

with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", MUSL, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    kev_file(td, [{"cveID": "CVE-2026-2222", "vendorProject": "Someone",
                   "product": "totally-unrelated-product"}])
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--kev", "kev.json", "--strict"], td, 2)  # no VEX + strict -> 2
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--kev", "kev.json"], td, 0)
    assert "0 matched" in r.stdout, r.stdout

print("m4 integration: all assertions passed")
