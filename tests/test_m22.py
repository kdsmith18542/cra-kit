#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M22: every JSON input is parsed strictly; lookups are by member, not by
text match, and malformed or ambiguous input fails closed."""
import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
ARM = f"{SRC}/tests/data/map_arm_gcc.map"


def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r


with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    run(["keygen", "--out", "key.pem", "--pub", "pub.pem"], td, 0)
    (td / "f.txt").write_bytes(b"payload\n")
    run(["sign", "f.txt", "--key", "key.pem"], td, 0)
    envp = td / "f.txt.dsse.json"
    good = json.loads(envp.read_text())
    run(["verify", "f.txt", "--pub", "pub.pem", "--signature", str(envp)], td, 0)

    # Reformatted and reordered envelope still verifies.
    reordered = {"signatures": good["signatures"], "payload": good["payload"],
                 "payloadType": good["payloadType"]}
    envp.write_text(json.dumps(reordered, indent=4))
    run(["verify", "f.txt", "--pub", "pub.pem", "--signature", str(envp)], td, 0)

    def bad_env(text, why):
        envp.write_text(text)
        r = run(["verify", "f.txt", "--pub", "pub.pem", "--signature", str(envp)], td)
        assert r.returncode == 4, (why, r.returncode, r.stdout, r.stderr)

    raw = json.dumps(good)
    bad_env(raw + " {}", "trailing data")
    bad_env(raw[:-1] + ', "payload": "' + good["payload"] + '"}', "duplicate payload key")
    bad_env(raw.replace('"signatures": [', '"signatures": [{"keyid": "x"}, '),
            "signature without sig")
    bad_env(json.dumps(dict(good, signatures=[])), "no signatures")
    bad_env(json.dumps(dict(good, signatures={"sig": "x"})), "signatures not an array")
    bad_env(raw.replace('"payloadType"', '"payloadtype"'), "no payloadType")
    many = dict(good, signatures=good["signatures"] * 300)
    bad_env(json.dumps(many), "too many signatures")
    # A "sig" string hidden inside another field is not a signature.
    hidden = dict(good)
    hidden["signatures"] = [{"keyid": "k", "alg": "ed25519",
                             "note": {"sig": good["signatures"][0]["sig"]},
                             "sig": "AAAA"}]
    bad_env(json.dumps(hidden), "sig nested in another member")
    envp.write_text(raw)
    run(["verify", "f.txt", "--pub", "pub.pem", "--signature", str(envp)], td, 0)

    # ---- check: SBOM structure, root hash binding, VEX, KEV ----
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    sb = json.loads((td / "sbom.cdx.json").read_text())
    run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN], td, 0)

    def sbom_case(doc, why, text=None):
        (td / "x.cdx.json").write_text(text if text is not None else json.dumps(doc))
        r = run(["check", "--sbom", "x.cdx.json", "--binary", BIN], td)
        assert r.returncode == 2, (why, r.returncode, r.stdout, r.stderr)
        return r

    # Binary hash present only on a component, not on the root component.
    moved = json.loads(json.dumps(sb))
    root_hashes = moved["metadata"]["component"].pop("hashes")
    moved["components"][0]["hashes"] = root_hashes
    r = sbom_case(moved, "hash not on root component")
    assert "does not match binary" in r.stdout, r.stdout
    # Hash text placed in a free-text property is not a binding either.
    prop = json.loads(json.dumps(sb))
    prop["metadata"]["component"]["hashes"] = []
    prop["metadata"]["component"]["properties"].append(
        {"name": "note", "value": " ".join(h["content"] for h in root_hashes)})
    sbom_case(prop, "hash only in a property")
    # bomFormat must be the top-level member.
    nested = json.loads(json.dumps(sb))
    nested["bomFormat"] = "SPDX"
    nested["metadata"]["component"]["properties"].append(
        {"name": "bomFormat", "value": "CycloneDX"})
    sbom_case(nested, "bomFormat only nested")
    sbom_case(None, "duplicate key",
              json.dumps(sb)[:-1] + ', "specVersion": "1.6"}')
    sbom_case(None, "trailing comma", json.dumps(sb)[:-1] + ",}")
    longname = json.loads(json.dumps(sb))
    longname["components"][0]["name"] = "n" * 300
    sbom_case(longname, "over-long component name")
    badhash = json.loads(json.dumps(sb))
    badhash["components"][0]["hashes"] = [{"alg": "SHA-256"}]
    sbom_case(badhash, "hash without content")
    # Uppercase hex in the root hash still binds.
    upper = json.loads(json.dumps(sb))
    for h in upper["metadata"]["component"]["hashes"]:
        h["content"] = h["content"].upper()
    (td / "u.cdx.json").write_text(json.dumps(upper))
    os.utime(td / "u.cdx.json", (4102444800, 4102444800))
    run(["check", "--sbom", "u.cdx.json", "--binary", BIN], td, 0)

    # CycloneDX VEX: over-long id fails closed; OpenVEX string form works.
    (td / "v.json").write_text(json.dumps(
        {"vulnerabilities": [{"id": "CVE-" + "1" * 80,
                              "analysis": {"state": "not_affected"}}]}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vex", "v.json"], td, 2)
    assert "malformed" in r.stdout, r.stdout
    (td / "ov.json").write_text(json.dumps(
        {"statements": [{"vulnerability": "CVE-2024-1111", "status": "not_affected"},
                        {"vulnerability": {"name": "CVE-2024-2222"}, "status": "fixed"}]}))
    run(["check", "--sbom", "sbom.cdx.json", "--vex", "ov.json"], td, 0)

    # VEX store: a line with a duplicated member or trailing data is malformed.
    (td / ".crakit").mkdir()
    store = td / ".crakit" / "vex.jsonl"
    store.write_text('{"cve":"CVE-2024-1111","verdict":"fixed","verdict":"affected"}\n')
    run(["check", "--sbom", "sbom.cdx.json"], td, 2)
    store.write_text('{"cve":"CVE-2024-1111","verdict":"fixed"} x\n')
    run(["check", "--sbom", "sbom.cdx.json"], td, 2)
    store.write_text('{"cve":"CVE-2024-1111","verdict":"fixed"}\n')
    run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    r = run(["vex", "add", "--cve", "CVE-2024-3333", "--verdict", "affected",
             "--product", "p" * 300], td)
    assert r.returncode != 0, r.stdout
    store.unlink()

    # KEV: date and entries are read from their own members.
    (td / "kev.json").write_text(json.dumps(
        {"title": "dateReleased", "dateReleased": "2026-12-10T00:00:00Z",
         "vulnerabilities": [{"cveID": "CVE-2024-9999", "product": "zzznomatch"}]}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json"], td, 0)
    assert "KEV: 1 entries" in r.stdout, r.stdout
    (td / "kev.json").write_text('{"dateReleased":"2026-12-10","dateReleased":"2000-01-01",'
                                 '"vulnerabilities":[]}')
    run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json"], td, 2)

    # diff reads nested components and fails on malformed input.
    a = {"bomFormat": "CycloneDX", "specVersion": "1.6",
         "components": [{"bom-ref": "a", "name": "liba", "version": "1",
                         "components": [{"bom-ref": "b", "name": "libb",
                                         "version": "2"}]}]}
    b = json.loads(json.dumps(a))
    b["components"][0]["components"][0]["version"] = "3"
    (td / "a.json").write_text(json.dumps(a))
    (td / "b.json").write_text(json.dumps(b))
    r = run(["diff", "a.json", "b.json"], td, 0)
    assert "libb" in r.stdout, r.stdout
    (td / "b.json").write_text(json.dumps(b) + "]")
    run(["diff", "a.json", "b.json"], td, 2)

print("m22: strict JSON input checks passed")
