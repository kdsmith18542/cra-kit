#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M3 integration: vex round-trip/fail-closed, cbom levels, docs, KEV."""
import json, os, subprocess, sys, tempfile, pathlib

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")  # deterministic dates
def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

with tempfile.TemporaryDirectory() as td:
    # --- vex: validation ---
    run(["vex", "add", "--cve", "CVE-2026-1234", "--verdict", "bogus"], td, 3)
    run(["vex", "add", "--cve", "not-a-cve", "--verdict", "affected"], td, 3)
    # not_affected needs justification + component
    run(["vex", "add", "--cve", "CVE-2026-1234", "--verdict", "not_affected"], td, 3)
    run(["vex", "add", "--cve", "CVE-2026-1234", "--verdict", "not_affected",
         "--justification", "code not present in linked image",
         "--component", "mavlink", "--product", "fw"], td, 0)
    run(["vex", "add", "--cve", "CVE-2025-99999", "--verdict", "affected",
         "--component", "openssl"], td, 0)
    out = run(["vex", "list"], td, 0).stdout
    assert "CVE-2026-1234" in out and "2 entries" in out, out
    # export deterministic + CycloneDX VEX shape
    run(["vex", "export", "--out", "vex.json"], td, 0)
    run(["vex", "export", "--out", "vex2.json"], td, 0)
    b1 = pathlib.Path(td, "vex.json").read_bytes()
    assert b1 == pathlib.Path(td, "vex2.json").read_bytes(), "export not deterministic"
    vex = json.loads(b1)
    assert vex["bomFormat"] == "CycloneDX"
    states = {v["id"]: v["analysis"]["state"] for v in vex["vulnerabilities"]}
    assert states == {"CVE-2026-1234": "not_affected",
                      "CVE-2025-99999": "exploitable"}, states
    # sorted by CVE
    ids = [v["id"] for v in vex["vulnerabilities"]]
    assert ids == sorted(ids), ids
    # malformed store fails closed, never drops
    pathlib.Path(td, ".crakit/vex.jsonl").write_text(
        pathlib.Path(td, ".crakit/vex.jsonl").read_text() + "garbage line\n")
    run(["vex", "list"], td, 2)
    run(["vex", "export", "--out", "x.json"], td, 2)
    run(["vex", "add", "--cve", "CVE-2026-0001", "--verdict", "fixed"], td, 2)

with tempfile.TemporaryDirectory() as td:
    # --- cbom: known tokens + quantum levels ---
    src = pathlib.Path(td, "src"); src.mkdir()
    (src / "crypto.c").write_text(
        "void f(void){ RSA_sign(); ECDSA_do_sign(); AES_128_encrypt();\n"
        "  SHA256_Init(); EVP_PKEY_new(); ML-DSA_sign(); Ed25519_keypair(); }\n")
    (src / "plain.c").write_text("int add(int a,int b){return a+b;}\n")
    run(["cbom", "--project-root", td, "--out", "cbom.json"], td, 0)
    cbom = json.loads(pathlib.Path(td, "cbom.json").read_text())
    by = {c["name"]: c for c in cbom["components"]}
    assert by["RSA"]["cryptoProperties"]["nistQuantumSecurityLevel"] == 0
    assert by["ECDSA"]["cryptoProperties"]["nistQuantumSecurityLevel"] == 0
    assert by["Ed25519"]["cryptoProperties"]["nistQuantumSecurityLevel"] == 0
    assert by["ML-DSA"]["cryptoProperties"]["nistQuantumSecurityLevel"] == 3
    assert by["AES-128"]["cryptoProperties"]["nistQuantumSecurityLevel"] == 1
    props = {p["name"]: p["value"] for p in by["RSA"]["properties"]}
    assert props["cra:quantum-assessment"] == "shor-broken"
    assert any("crypto.c:1" in e for e in by["RSA"]["evidence"]), by["RSA"]
    # deterministic
    run(["cbom", "--project-root", td, "--out", "cbom2.json"], td, 0)
    assert pathlib.Path(td, "cbom.json").read_bytes() == \
           pathlib.Path(td, "cbom2.json").read_bytes()
    # empty tree: zero components, still honest method note, no crash
    empty = pathlib.Path(td, "empty"); empty.mkdir()
    r = run(["cbom", "--project-root", str(empty), "--out", "e.json"], td, 0)
    assert "not proof" in r.stdout
    assert json.loads(pathlib.Path(td, "e.json").read_text())["components"] == []

with tempfile.TemporaryDirectory() as td:
    # --- docs: generation, support period from config, no-overwrite ---
    run(["init"], td, 0)
    run(["docs"], td, 0)
    tf = pathlib.Path(td, "technical-file")
    for name in ["README.md", "product-description.md", "risk-assessment.md",
                 "sbom-reference.md", "support-period.md", "security.txt",
                 "update-procedure.md", "pqc-statement.md"]:
        assert (tf / name).exists(), name
    assert "2027-12-11" in (tf / "support-period.md").read_text()
    assert "Contact:" in (tf / "security.txt").read_text()
    assert "TODO" in (tf / "product-description.md").read_text()
    run(["docs"], td, 2)            # refuse overwrite
    run(["docs", "--force"], td, 0) # explicit force ok

with tempfile.TemporaryDirectory() as td:
    # --- check: strict consumes VEX store; KEV staleness ---
    run(["sbom", "--map", f"{SRC}/tests/data/map_x86_musl.map",
         "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    run(["check", "--sbom", "sbom.cdx.json", "--strict"], td, 2)  # no VEX yet
    run(["vex", "add", "--cve", "CVE-2026-1234", "--verdict", "under_investigation"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json", "--strict"], td, 0)
    assert "vex.jsonl" in r.stdout, r.stdout
    # fresh KEV ok, stale KEV warns / strict-fails
    pathlib.Path(td, "kev.json").write_text(json.dumps(
        {"dateReleased": "2026-12-10T00:00:00", "vulnerabilities": []}))
    # SOURCE_DATE_EPOCH=1797000000 -> 2026-12-11 approx; compute in-test
    import datetime
    today = datetime.datetime.utcfromtimestamp(1797000000).date()
    fresh = (today - datetime.timedelta(days=5)).isoformat()
    stale = (today - datetime.timedelta(days=90)).isoformat()
    pathlib.Path(td, "kev.json").write_text(json.dumps({"dateReleased": fresh}))
    run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json", "--strict"], td, 0)
    pathlib.Path(td, "kev.json").write_text(json.dumps({"dateReleased": stale}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json"], td, 0)
    assert "WARN" in r.stdout and "days old" in r.stdout, r.stdout
    run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json", "--strict"], td, 2)
    pathlib.Path(td, "kev.json").write_text(json.dumps({"vulnerabilities": []}))
    run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json"], td, 2)  # no date

print("m3 integration: all assertions passed")
