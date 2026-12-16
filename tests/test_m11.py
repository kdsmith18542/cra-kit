#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M11: ML-DSA-65 dual signatures (DSSE) + encrypted private keys."""
import base64, json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
base_env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
for k in ("CRA_KIT_PASSPHRASE", "CRA_KIT_PASSPHRASE_FILE"):
    base_env.pop(k, None)

def run(args, cwd, expect=None, extra_env=None):
    e = dict(base_env)
    if extra_env:
        e.update(extra_env)
    r = subprocess.run([BIN] + args, cwd=cwd, env=e, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def get_kid(stdout, prefix="keygen: keyid "):
    for line in stdout.splitlines():
        if line.startswith(prefix):
            return line.split()[len(prefix.split())]
    raise AssertionError(f"no line {prefix!r} in:\n{stdout}")

with tempfile.TemporaryDirectory() as td:
    passpath = os.path.join(td, "pass.txt")
    pathlib.Path(passpath).write_text("correct horse battery staple\n")
    r = run(["keygen", "--out", "key.pem", "--pub", "pub.pem",
             "--pq-out", "pq.pem", "--pq-pub", "pqpub.pem",
             "--passphrase-file", "pass.txt"], td, 0)
    kid = get_kid(r.stdout)
    pqkid = get_kid(r.stdout, "keygen: pq keyid ")
    assert "encrypted" in r.stdout, r.stdout
    assert os.stat(pathlib.Path(td, "key.pem")).st_mode & 0o777 == 0o600
    assert os.stat(pathlib.Path(td, "pq.pem")).st_mode & 0o777 == 0o600
    assert b"ENCRYPTED PRIVATE KEY" in pathlib.Path(td, "key.pem").read_bytes()
    assert b"ML-DSA-65 ENCRYPTED PRIVATE KEY" in pathlib.Path(td, "pq.pem").read_bytes()

    pathlib.Path(td, "notes.txt").write_text("dual pq test\n")
    # encrypted keys require a passphrase
    run(["sign", "notes.txt", "--key", "key.pem"], td, 2)
    run(["sign", "notes.txt", "--key", "key.pem", "--pq-key", "pq.pem"], td, 2)
    # wrong passphrase fails
    run(["sign", "notes.txt", "--key", "key.pem"], td, 2,
        {"CRA_KIT_PASSPHRASE": "wrong"})
    # passphrase file via env
    penv = {"CRA_KIT_PASSPHRASE_FILE": passpath}
    r = run(["sign", "notes.txt", "--key", "key.pem", "--pq-key", "pq.pem"], td, 0, penv)
    assert "ML-DSA-65" in r.stdout, r.stdout
    dsse = json.loads(pathlib.Path(td, "notes.txt.dsse.json").read_text())
    assert len(dsse["signatures"]) == 2, dsse
    assert {s.get("alg") for s in dsse["signatures"]} == {"ed25519", "ml-dsa-65"}
    assert {s["keyid"] for s in dsse["signatures"]} == {kid, pqkid}
    # direct passphrase env works too
    run(["sign", "notes.txt", "--key", "key.pem", "--pq-key", "pq.pem"], td, 0,
        {"CRA_KIT_PASSPHRASE": "correct horse battery staple"})

    # --- verification combinations ---
    r = run(["verify", "notes.txt", "--pub", "pub.pem",
             "--signature", "notes.txt.dsse.json"], td, 0)
    assert "OK" in r.stdout and kid in r.stdout, r.stdout
    r = run(["verify", "notes.txt", "--pub", "pub.pem", "--pq-pub", "pqpub.pem",
             "--signature", "notes.txt.dsse.json", "--min-signatures", "2"], td, 0)
    assert "2 valid" in r.stdout, r.stdout
    # PQ-only trust anchor
    r = run(["verify", "notes.txt", "--pq-pub", "pqpub.pem",
             "--signature", "notes.txt.dsse.json"], td, 0)
    assert "OK" in r.stdout and pqkid in r.stdout, r.stdout
    # both keys, threshold 3 impossible
    run(["verify", "notes.txt", "--pub", "pub.pem", "--pq-pub", "pqpub.pem",
         "--signature", "notes.txt.dsse.json", "--min-signatures", "3"], td, 4)

    # tampering breaks all signatures
    pathlib.Path(td, "notes.txt").write_text("dual pq test!\n")
    run(["verify", "notes.txt", "--pub", "pub.pem", "--pq-pub", "pqpub.pem",
         "--signature", "notes.txt.dsse.json", "--min-signatures", "2"], td, 4)
    pathlib.Path(td, "notes.txt").write_text("dual pq test\n")

    # corrupt only the ML-DSA signature: threshold 2 fails, threshold 1 passes
    dsse2 = json.loads(pathlib.Path(td, "notes.txt.dsse.json").read_text())
    for s in dsse2["signatures"]:
        if s["alg"] == "ml-dsa-65":
            raw = bytearray(base64.b64decode(s["sig"]))
            raw[0] ^= 1
            s["sig"] = base64.b64encode(bytes(raw)).decode()
    pathlib.Path(td, "corrupt.dsse.json").write_text(json.dumps(dsse2))
    run(["verify", "notes.txt", "--pub", "pub.pem", "--pq-pub", "pqpub.pem",
         "--signature", "corrupt.dsse.json", "--min-signatures", "2"], td, 4)
    run(["verify", "notes.txt", "--pub", "pub.pem", "--pq-pub", "pqpub.pem",
         "--signature", "corrupt.dsse.json"], td, 0)

    # unencrypted keys work without any passphrase env
    r = run(["keygen", "--out", "k2.pem", "--pub", "p2.pem",
             "--pq-out", "pq2.pem", "--pq-pub", "pq2pub.pem"], td, 0)
    assert "pq keyid" in r.stdout
    assert b"ENCRYPTED" not in pathlib.Path(td, "pq2.pem").read_bytes()
    r = run(["sign", "notes.txt", "--key", "k2.pem", "--pq-key", "pq2.pem"], td, 0)
    assert "ML-DSA-65" in r.stdout

    # sbom --pq-key + --key signs cdx and spdx with both algorithms
    run(["sbom", "--map", f"{SRC}/tests/data/map_arm_gcc.map", "--binary", BIN,
         "--key", "k2.pem", "--pq-key", "pq2.pem",
         "--cdx", "sbom.cdx.json", "--spdx", "sbom.spdx.json"], td, 0)
    for f in ("sbom.cdx.json", "sbom.spdx.json"):
        d = json.loads(pathlib.Path(td, f + ".dsse.json").read_text())
        assert len(d["signatures"]) == 2 and {s["alg"] for s in d["signatures"]} == {
            "ed25519", "ml-dsa-65"}, (f, d)
    run(["verify", "sbom.spdx.json", "--pub", "p2.pem", "--pq-pub", "pq2pub.pem",
         "--signature", "sbom.spdx.json.dsse.json", "--min-signatures", "2"], td, 0)

print("m11 integration: all assertions passed")
