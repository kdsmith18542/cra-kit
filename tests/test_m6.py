#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M6: OSV-style offline vulnerability matching with version ranges."""
import json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def make_mavlink_sbom(td):
    ccdb = pathlib.Path(td, "compile_commands.json")
    ccdb.write_text(json.dumps([
        {"directory": td, "file": "vendor/mavlink/2.0.0/mavlink.c",
         "command": "cc -c vendor/mavlink/2.0.0/mavlink.c -o build/mavlink.o"}]))
    vmap = pathlib.Path(td, "fw.map")
    vmap.write_text("Linker script and memory map\n\n"
                    " .text.mav 0x08000090 0x90 build/mavlink.o\n")
    run(["sbom", "--map", str(vmap), "--ccdb", str(ccdb), "--cdx", "sbom.cdx.json"], td, 0)
    return vmap

VULNS = [
    {"id": "GHSA-test-1", "aliases": ["CVE-2026-4242"],
     "affected": [{"package": {"ecosystem": "generic", "name": "mavlink"},
                   "ranges": [{"type": "ECOSYSTEM",
                               "events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}]}]},
    {"id": "GHSA-test-2",
     "affected": [{"package": {"name": "mavlink"},
                   "ranges": [{"type": "ECOSYSTEM",
                               "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]}]},
    {"id": "GHSA-test-3", "aliases": ["CVE-2026-9999"],
     "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]},
    {"id": "GHSA-test-4", "aliases": ["CVE-2026-5555"],
     "affected": [{"package": {"name": "libc"}, "versions": ["2.0.0"]}]},
    {"id": "GHSA-test-5", "aliases": ["CVE-2026-7777"],
     "affected": [{"package": {"name": "mavlink"},
                   "ranges": [{"type": "ECOSYSTEM",
                               "events": [{"introduced": "2.0.1"}, {"fixed": "2.0.5"}]}]}]},
]

with tempfile.TemporaryDirectory() as td:
    make_mavlink_sbom(td)
    pathlib.Path(td, "vuln.json").write_text(json.dumps(VULNS))
    # untriaged matches -> exit 2; non-matching records absent
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-4242" in r.stdout and "CVE-2026-9999" in r.stdout, r.stdout
    assert "mavlink' 2.0.0" in r.stdout, r.stdout
    assert "CVE-2026-5555" not in r.stdout and "CVE-2026-7777" not in r.stdout, r.stdout
    assert "GHSA-test-2" not in r.stdout, r.stdout
    # triage both with clearing VEX verdicts -> pass
    run(["vex", "add", "--cve", "CVE-2026-4242", "--verdict", "not_affected",
         "--justification", "not reachable in this firmware",
         "--component", "mavlink"], td, 0)
    run(["vex", "add", "--cve", "CVE-2026-9999", "--verdict", "fixed",
         "--component", "mavlink"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json", "--strict"], td, 0)
    assert r.stdout.count("— cleared by VEX") == 2, r.stdout
    assert "vuln-db: 5 records, 2 matched" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    make_mavlink_sbom(td)
    pathlib.Path(td, "vuln.json").write_text(json.dumps({
        "vulns": [{"id": "GHSA-wrap-1", "aliases": ["CVE-2026-4242"],
                   "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]}))
    # under_investigation does NOT clear
    run(["vex", "add", "--cve", "CVE-2026-4242", "--verdict", "under_investigation",
         "--component", "mavlink"], td, 0)
    run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    # malformed file -> exit 2
    pathlib.Path(td, "bad.json").write_text("{not json")
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "bad.json"], td, 2)
    assert "invalid" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    make_mavlink_sbom(td)
    # explicit versions not containing 2.0.0 -> no match (not affected)
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-other", "affected": [{"package": {"name": "mavlink"},
                                            "versions": ["1.9.9", "3.0.0"]}]}]))
    run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 0)
    # no version constraints at all -> affects all matching packages
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-all", "affected": [{"package": {"name": "mavlink"}}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "GHSA-all" in r.stdout, r.stdout

# component with no version matching a package -> fail closed (cannot rule out)
with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", f"{SRC}/tests/data/map_arm_gcc.map", "--cdx", "sbom.cdx.json"], td, 0)
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-nover", "affected": [{"package": {"name": "main"},
                                            "versions": ["1.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "no version in SBOM" in r.stdout, r.stdout

print("m6 integration: all assertions passed")
