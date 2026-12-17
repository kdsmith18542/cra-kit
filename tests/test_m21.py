#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M21: PKCS#11-backed key storage (pkcs11:LABEL) via SoftHSM2."""
import glob
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]


def find_softhsm():
    util = os.environ.get("CRA_KIT_SOFTHSM2_UTIL") or shutil.which("softhsm2-util")
    mod = os.environ.get("CRA_KIT_PKCS11_TEST_MODULE")
    candidates = []
    if mod:
        candidates.append(mod)
    candidates += [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
    ]
    candidates += sorted(glob.glob("/usr/lib/*/softhsm/libsofthsm2.so"))
    module = next((c for c in candidates if c and pathlib.Path(c).is_file()), None)
    return util, module


UTIL, MODULE = find_softhsm()
if not UTIL or not pathlib.Path(UTIL).is_file() or not MODULE:
    if os.environ.get("CRA_KIT_REQUIRE_PKCS11_TEST") == "1":
        raise SystemExit("m21: SoftHSM2 util/module missing but "
                         "CRA_KIT_REQUIRE_PKCS11_TEST=1")
    print("m21: skip (softhsm2-util or PKCS#11 module not available)")
    sys.exit(0)

base_env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
for k in ("CRA_KIT_PASSPHRASE", "CRA_KIT_PASSPHRASE_FILE",
          "CRA_KIT_PKCS11_MODULE", "CRA_KIT_PKCS11_TOKEN",
          "CRA_KIT_PKCS11_PIN", "CRA_KIT_PKCS11_PIN_FILE"):
    base_env.pop(k, None)

with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    tokens = td / "tokens"
    tokens.mkdir()
    conf = td / "softhsm2.conf"
    conf.write_text(f"directories.tokendir = {tokens}\n"
                    "objectstore.backend = file\n"
                    "log.level = ERROR\n"
                    "slots.removable = false\n")
    so_env = dict(base_env, SOFTHSM2_CONF=str(conf))
    r = subprocess.run([UTIL, "--init-token", "--free", "--label", "cra-kit-test",
                        "--pin", "1234", "--so-pin", "5678",
                        "--module", MODULE],
                       env=so_env, capture_output=True, text=True)
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)

    env = dict(so_env, XDG_RUNTIME_DIR=str(td),
               CRA_KIT_PKCS11_MODULE=MODULE,
               CRA_KIT_PKCS11_TOKEN="cra-kit-test",
               CRA_KIT_PKCS11_PIN="1234")

    def run(args, cwd=td, expect=None, extra_env=None, remove=()):
        e = dict(env)
        if extra_env:
            e.update(extra_env)
        for k in remove:
            e.pop(k, None)
        res = subprocess.run([BIN] + args, cwd=cwd, env=e,
                             capture_output=True, text=True)
        if expect is not None:
            assert res.returncode == expect, (args, res.returncode, res.stdout, res.stderr)
        return res

    # ---- Ed25519 private key in token, overwrite protection ----
    r = run(["keygen", "--out", "pkcs11:ed", "--pub", "edpub.pem"], expect=0)
    assert "PKCS#11 token" in r.stdout and "keyid" in r.stdout, r.stdout
    assert not (td / "pkcs11:ed").exists()
    assert (td / "edpub.pem").read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----")
    r = run(["keygen", "--out", "pkcs11:ed", "--pub", "otherpub.pem"], expect=2)
    assert "refusing to overwrite" in r.stderr, r.stderr
    run(["keygen", "--out", "pkcs11:ed", "--pub", "edpub.pem", "--force"], expect=0)
    # public token overwrite preflight also detects existing object
    run(["keygen", "--out", "pkcs11:edp", "--pub", "pkcs11:edp-pub"], expect=0)
    r = run(["keygen", "--out", "pkcs11:edp2", "--pub", "pkcs11:edp-pub"], expect=2)
    assert "refusing to overwrite" in r.stderr, r.stderr

    payload = td / "data.txt"
    payload.write_text("pkcs11 token signing test\n")
    r = run(["sign", "data.txt", "--key", "pkcs11:ed"], expect=0)
    assert "PKCS#11" not in r.stderr, r.stderr
    run(["verify", "data.txt", "--pub", "edpub.pem"], expect=0)
    run(["verify", "data.txt", "--pub", "edpub.pem",
         "--signature", "data.txt.dsse.json"], expect=0)

    # ---- public key in token ----
    run(["sign", "data.txt", "--key", "pkcs11:edp"], expect=0)
    run(["verify", "data.txt", "--pub", "pkcs11:edp-pub",
         "--signature", "data.txt.dsse.json"], expect=0)
    assert not (td / "pkcs11:edp-pub").exists()

    # ---- PIN file, missing/wrong credentials, missing object/module/token ----
    (td / "pin.txt").write_text("1234\n")
    run(["verify", "data.txt", "--pub", "pkcs11:edp-pub"], expect=0,
        extra_env={"CRA_KIT_PKCS11_PIN_FILE": "pin.txt"},
        remove=("CRA_KIT_PKCS11_PIN",))
    r = run(["sign", "data.txt", "--key", "pkcs11:ed"], expect=2,
            extra_env={"CRA_KIT_PKCS11_PIN": "9999"})
    assert "P11" in r.stderr or "pkcs11" in r.stderr, r.stderr
    r = run(["sign", "data.txt", "--key", "pkcs11:ed"], expect=2,
            remove=("CRA_KIT_PKCS11_PIN",))
    assert "CRA_KIT_PKCS11_PIN" in r.stderr, r.stderr
    r = run(["sign", "data.txt", "--key", "pkcs11:ed"], expect=2,
            remove=("CRA_KIT_PKCS11_MODULE",))
    assert "CRA_KIT_PKCS11_MODULE" in r.stderr, r.stderr
    r = run(["sign", "data.txt", "--key", "pkcs11:ed"], expect=2,
            extra_env={"CRA_KIT_PKCS11_TOKEN": "nope"})
    assert "token" in r.stderr, r.stderr
    r = run(["sign", "data.txt", "--key", "pkcs11:nope"], expect=2)
    assert "not found" in r.stderr, r.stderr
    r = run(["keygen", "--out", "pkcs11:", "--pub", "badpub.pem"], expect=2)
    assert "pkcs11" in r.stderr, r.stderr

    # ---- encrypted private key stored in token ----
    (td / "pass.txt").write_text("token-passphrase\n")
    run(["keygen", "--out", "pkcs11:edenc", "--pub", "edencpub.pem",
         "--passphrase-file", "pass.txt"], expect=0)
    (td / "enc.txt").write_text("encrypted token key\n")
    run(["sign", "enc.txt", "--key", "pkcs11:edenc"], expect=2)
    r = run(["sign", "enc.txt", "--key", "pkcs11:edenc"], expect=2,
            extra_env={"CRA_KIT_PASSPHRASE": "wrong"})
    assert "decrypt" in r.stderr or "passphrase" in r.stderr, r.stderr
    run(["sign", "enc.txt", "--key", "pkcs11:edenc"], expect=0,
        extra_env={"CRA_KIT_PASSPHRASE_FILE": "pass.txt"})
    run(["verify", "enc.txt", "--pub", "edencpub.pem"], expect=0)

    # ---- ML-DSA-65 + Ed25519 both in token ----
    run(["keygen", "--out", "pkcs11:edpq", "--pub", "edpqpub.pem",
         "--pq-out", "pkcs11:pq", "--pq-pub", "pqpub.pem"], expect=0)
    run(["sign", "data.txt", "--key", "pkcs11:edpq",
         "--pq-key", "pkcs11:pq"], expect=0)
    r = run(["verify", "data.txt", "--pub", "edpqpub.pem",
             "--pq-pub", "pqpub.pem", "--signature", "data.txt.dsse.json",
             "--min-signatures", "2"], expect=0)
    assert "2 valid" in r.stdout and "ed25519=1" in r.stdout and "ml-dsa-65=1" in r.stdout, r.stdout

    # ---- stateful HSS/LMS and XMSS keys stored/updated in token ----
    r = run(["keygen", "--lms-out", "pkcs11:lms", "--lms-pub", "lmspub.pem"], expect=0)
    assert "PKCS#11 token" in r.stdout and not (td / "key.pem").exists(), r.stdout
    run(["keygen", "--xmss-out", "pkcs11:xmss", "--xmss-pub", "xmsspub.pem"], expect=0)

    (td / "s1.txt").write_text("stateful token test one\n")
    (td / "s2.txt").write_text("stateful token test two\n")
    run(["sign", "s1.txt", "--lms-key", "pkcs11:lms",
         "--xmss-key", "pkcs11:xmss"], expect=0)
    run(["verify", "s1.txt", "--lms-pub", "lmspub.pem",
         "--xmss-pub", "xmsspub.pem",
         "--signature", "s1.txt.dsse.json", "--min-signatures", "2"], expect=0)
    # second process loads advanced state from the token and signs again
    run(["sign", "s2.txt", "--lms-key", "pkcs11:lms",
         "--xmss-key", "pkcs11:xmss"], expect=0)
    run(["verify", "s2.txt", "--lms-pub", "lmspub.pem",
         "--xmss-pub", "xmsspub.pem",
         "--signature", "s2.txt.dsse.json", "--min-signatures", "2"], expect=0)
    d1 = json.loads((td / "s1.txt.dsse.json").read_text())
    d2 = json.loads((td / "s2.txt.dsse.json").read_text())
    for alg in ("hss-lms", "xmss"):
        a = [s["sig"] for s in d1["signatures"] if s["alg"] == alg][0]
        b = [s["sig"] for s in d2["signatures"] if s["alg"] == alg][0]
        assert a != b, (alg, "stateful signature did not advance/randomize")

    # wrong PIN on stateful sign fails without corrupting token state
    run(["sign", "s2.txt", "--xmss-key", "pkcs11:xmss"], expect=2,
        extra_env={"CRA_KIT_PKCS11_PIN": "0000"})
    run(["sign", "s2.txt", "--xmss-key", "pkcs11:xmss"], expect=0)

    # encrypted stateful key in token works end to end
    run(["keygen", "--lms-out", "pkcs11:lmsenc", "--lms-pub", "lmsencpub.pem",
         "--passphrase-file", "pass.txt"], expect=0)
    run(["sign", "s2.txt", "--lms-key", "pkcs11:lmsenc"], expect=2)
    run(["sign", "s2.txt", "--lms-key", "pkcs11:lmsenc"], expect=0,
        extra_env={"CRA_KIT_PASSPHRASE_FILE": "pass.txt"})
    run(["verify", "s2.txt", "--lms-pub", "lmsencpub.pem",
         "--signature", "s2.txt.dsse.json"], expect=0)

    # ---- sbom signing with token-backed keys ----
    arm = f"{SRC}/tests/data/map_arm_gcc.map"
    run(["sbom", "--map", arm, "--binary", BIN, "--key", "pkcs11:ed",
         "--lms-key", "pkcs11:lms", "--xmss-key", "pkcs11:xmss",
         "--cdx", "sbom.cdx.json"], expect=0)
    run(["verify", "sbom.cdx.json", "--pub", "edpub.pem",
         "--lms-pub", "lmspub.pem", "--xmss-pub", "xmsspub.pem",
         "--signature", "sbom.cdx.json.dsse.json",
         "--min-signatures", "3"], expect=0)

print("m21 integration: all assertions passed")
