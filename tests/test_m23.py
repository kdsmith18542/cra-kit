#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M23: token-side ML-DSA-65 keys (pkcs11key:LABEL, PKCS#11 3.2 CKM_ML_DSA)
against the test provider built from tests/mock_pkcs11.c."""
import os
import pathlib
import subprocess
import sys
import tempfile

BIN, SRC, MODULE = sys.argv[1], sys.argv[2], sys.argv[3]

with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000",
               CRA_KIT_PKCS11_MODULE=MODULE, CRA_KIT_PKCS11_PIN="1234",
               MOCK_PKCS11_STORE=str(td / "token.bin"))
    for k in ("CRA_KIT_PKCS11_TOKEN", "CRA_KIT_PKCS11_PIN_FILE",
              "CRA_KIT_PASSPHRASE", "CRA_KIT_PASSPHRASE_FILE"):
        env.pop(k, None)

    def run(args, expect=None, extra=None):
        e = dict(env)
        if extra:
            e.update(extra)
        r = subprocess.run([BIN] + args, cwd=td, env=e,
                           capture_output=True, text=True)
        if expect is not None:
            assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
        return r

    (td / "f.txt").write_bytes(b"firmware image\n")

    # Generate in the token; the private key never leaves it.
    r = run(["keygen", "--out", "ed.pem", "--pub", "ed.pub.pem",
             "--pq-out", "pkcs11key:pq", "--pq-pub", "pq.pub.pem"], expect=0)
    assert "PKCS#11 token key object, non-extractable" in r.stdout, r.stdout
    assert (td / "pq.pub.pem").is_file()
    # Refuses to replace without --force, replaces with it.
    run(["keygen", "--out", "ed2.pem", "--pub", "ed2.pub.pem",
         "--pq-out", "pkcs11key:pq", "--pq-pub", "pq2.pub.pem"], expect=2)

    # Sign with the token key and verify with the exported public key file
    # and with the token public key directly.
    run(["sign", "f.txt", "--key", "ed.pem", "--pq-key", "pkcs11key:pq"], expect=0)
    run(["verify", "f.txt", "--pub", "ed.pub.pem", "--pq-pub", "pq.pub.pem",
         "--signature", "f.txt.dsse.json", "--min-signatures", "2"], expect=0)
    r = run(["verify", "f.txt", "--pub", "ed.pub.pem", "--pq-pub", "pkcs11key:pq",
             "--signature", "f.txt.dsse.json", "--min-signatures", "2"], expect=0)
    assert "ml-dsa-65=1" in r.stdout, r.stdout

    # The signature is bound to the file.
    (td / "f.txt").write_bytes(b"tampered\n")
    run(["verify", "f.txt", "--pub", "ed.pub.pem", "--pq-pub", "pq.pub.pem",
         "--signature", "f.txt.dsse.json", "--min-signatures", "2"], expect=4)
    (td / "f.txt").write_bytes(b"firmware image\n")

    # A replaced token key no longer verifies old public keys.
    run(["keygen", "--out", "ed3.pem", "--pub", "ed3.pub.pem",
         "--pq-out", "pkcs11key:pq", "--pq-pub", "pq3.pub.pem", "--force"], expect=0)
    run(["sign", "f.txt", "--key", "ed.pem", "--pq-key", "pkcs11key:pq"], expect=0)
    run(["verify", "f.txt", "--pub", "ed.pub.pem", "--pq-pub", "pq.pub.pem",
         "--signature", "f.txt.dsse.json", "--min-signatures", "2"], expect=4)
    run(["verify", "f.txt", "--pub", "ed.pub.pem", "--pq-pub", "pq3.pub.pem",
         "--signature", "f.txt.dsse.json", "--min-signatures", "2"], expect=0)

    # SBOM signing through the token, checked by check.
    run(["sbom", "--map", f"{SRC}/tests/data/map_arm_gcc.map", "--binary", BIN,
         "--key", "ed.pem", "--pq-key", "pkcs11key:pq", "--cdx", "s.cdx.json"],
        expect=0)
    run(["check", "--sbom", "s.cdx.json", "--binary", BIN,
         "--signature", "s.cdx.json.dsse.json", "--pub", "ed.pub.pem",
         "--pq-pub", "pq3.pub.pem", "--min-signatures", "2"], expect=0)

    # Wrong key type, missing key and wrong PIN fail cleanly.
    r = run(["sign", "f.txt", "--key", "pkcs11key:pq"], expect=2)
    assert "not an Ed25519 token key" in r.stderr, r.stderr
    r = run(["sign", "f.txt", "--key", "ed.pem", "--pq-key", "pkcs11key:nope"],
            expect=2)
    assert "not found" in r.stderr, r.stderr
    r = run(["sign", "f.txt", "--key", "ed.pem", "--pq-key", "pkcs11key:pq"],
            expect=2, extra={"CRA_KIT_PKCS11_PIN": "0000"})
    assert "C_Login" in r.stderr, r.stderr
    run(["keygen", "--out", "e4.pem", "--pub", "e4.pub.pem",
         "--pq-out", "pkcs11key:pq4", "--pq-pub", "pkcs11key:pq4pub"], expect=3)
    (td / "pass.txt").write_text("correct horse battery\n")
    r = run(["keygen", "--out", "e5.pem", "--pub", "e5.pub.pem",
             "--pq-out", "pkcs11key:pq5", "--pq-pub", "p5.pem",
             "--passphrase-file", "pass.txt"], expect=2)
    assert "not applicable to pkcs11key" in r.stderr, r.stderr

print("m23: token-side ML-DSA-65 checks passed")
