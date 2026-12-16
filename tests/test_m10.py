#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M10: SARIF output for check; init overwrite protection."""
import json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
ARM = f"{SRC}/tests/data/map_arm_gcc.map"
MUSL = f"{SRC}/tests/data/map_x86_musl.map"

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def load_sarif(path):
    d = json.loads(pathlib.Path(path).read_text())
    assert d["version"] == "2.1.0", d
    assert d["$schema"].endswith("sarif-2.1.0.json")
    run0 = d["runs"][0]
    assert run0["tool"]["driver"]["name"] == "cra-kit"
    for r in run0["results"]:
        assert r["level"] in ("error", "warning", "note"), r
        assert r["ruleId"].startswith("CRA-"), r
        assert r["message"]["text"]
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    return run0["results"]

with tempfile.TemporaryDirectory() as td:
    # init: creates once, refuses overwrite, --force overwrites
    run(["init"], td, 0)
    run(["init"], td, 2)
    run(["init", "--force"], td, 0)
    run(["init", "--bogus"], td, 3)

    # passing check with skipped vuln evaluation -> SARIF note only
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--sarif", "ok.sarif"], td, 0)
    results = load_sarif(pathlib.Path(td, "ok.sarif"))
    assert len(results) >= 1, results
    assert all(x["level"] == "note" for x in results), results
    assert any(x["ruleId"] == "CRA-VULN" for x in results), results

    # missing SBOM -> error result, exit 2
    run(["check", "--sbom", "missing.json", "--sarif", "missing.sarif"], td, 2)
    results = load_sarif(pathlib.Path(td, "missing.sarif"))
    errs = [x for x in results if x["level"] == "error"]
    assert errs and errs[0]["ruleId"] == "CRA-SBOM", results
    assert "missing or unreadable" in errs[0]["message"]["text"]

    # vulnerability match not cleared -> error result
    ccdb = pathlib.Path(td, "compile_commands.json")
    ccdb.write_text(json.dumps([
        {"directory": td, "file": "vendor/mavlink/2.0.0/mavlink.c",
         "command": "cc -c vendor/mavlink/2.0.0/mavlink.c -o build/mavlink.o"}]))
    vmap = pathlib.Path(td, "fw.map")
    vmap.write_text("Linker script and memory map\n\n"
                    " .text.mav 0x08000090 0x90 build/mavlink.o\n")
    run(["sbom", "--map", str(vmap), "--ccdb", str(ccdb),
         "--cdx", "mav.cdx.json"], td, 0)
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-sarif-1", "aliases": ["CVE-2026-31337"],
          "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]))
    run(["check", "--sbom", "mav.cdx.json", "--vuln", "vuln.json",
         "--sarif", "vuln.sarif"], td, 2)
    results = load_sarif(pathlib.Path(td, "vuln.sarif"))
    errs = [x for x in results if x["level"] == "error"]
    assert errs and errs[0]["ruleId"] == "CRA-VULN", results
    assert "CVE-2026-31337" in errs[0]["message"]["text"], errs[0]

    # signature failure -> CRA-SIGNATURE error result, exit 4
    run(["keygen", "--out", "k.pem", "--pub", "p.pem"], td, 0)
    pathlib.Path(td, "bad.sig").write_text("00" * 64)
    run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
         "--signature", "bad.sig", "--pub", "p.pem",
         "--sarif", "sig.sarif"], td, 4)
    results = load_sarif(pathlib.Path(td, "sig.sarif"))
    errs = [x for x in results if x["level"] == "error"]
    assert errs and errs[0]["ruleId"] == "CRA-SIGNATURE", results

    # SARIF string escaping is valid JSON even with quotes in paths
    weird = 'sbom "q".json'
    run(["check", "--sbom", weird, "--sarif", "esc.sarif"], td, 2)
    results = load_sarif(pathlib.Path(td, "esc.sarif"))
    assert results and "q" in results[0]["message"]["text"], results

print("m10 integration: all assertions passed")
