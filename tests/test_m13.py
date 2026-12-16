#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M13: purl/ecosystem-aware OSV matching, KEV resolved through OSV, OpenVEX."""
import json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def make_mavlink_sbom(td, cdx="sbom.cdx.json"):
    ccdb = pathlib.Path(td, "compile_commands.json")
    ccdb.write_text(json.dumps([
        {"directory": td, "file": "vendor/mavlink/2.0.0/mavlink.c",
         "command": "cc -c vendor/mavlink/2.0.0/mavlink.c -o build/mavlink.o"}]))
    vmap = pathlib.Path(td, "fw.map")
    vmap.write_text("Linker script and memory map\n\n"
                    " .text.mav 0x08000090 0x90 build/mavlink.o\n")
    run(["sbom", "--map", str(vmap), "--ccdb", str(ccdb), "--cdx", cdx], td, 0)

# ---------- ecosystem + purl matching ----------
with tempfile.TemporaryDirectory() as td:
    make_mavlink_sbom(td)
    # Debian-specific advisory must not match a pkg:generic component
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-deb-1", "aliases": ["CVE-2026-2001"],
          "affected": [{"package": {"ecosystem": "Debian:12", "name": "mavlink"},
                        "versions": ["2.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 0)
    assert "0 matched" in r.stdout, r.stdout
    # generic ecosystem matches pkg:generic/mavlink
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-gen-1", "aliases": ["CVE-2026-2002"],
          "affected": [{"package": {"ecosystem": "generic", "name": "mavlink"},
                        "versions": ["2.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-2002" in r.stdout and "mavlink' 2.0.0" in r.stdout, r.stdout

# synthetic SBOM: component has no version field, only purl with @version;
# component name differs from purl name -> purl name + purl version used
with tempfile.TemporaryDirectory() as td:
    pathlib.Path(td, "sbom.cdx.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "firmware", "bom-ref": "root", "name": "fw"}},
        "components": [{"type": "library", "bom-ref": "c1", "name": "weirdname.o",
                        "purl": "pkg:generic/foo@1.2.3"}]}))
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-purl-1", "aliases": ["CVE-2026-1212"],
          "affected": [{"package": {"name": "foo"}, "versions": ["1.2.3"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-1212" in r.stdout and "'weirdname.o' 1.2.3" in r.stdout, r.stdout
    # purl version 1.2.3 not in explicit list -> no match
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-purl-2", "affected": [{"package": {"name": "foo"},
                                             "versions": ["9.9.9"]}]}]))
    run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 0)

# ---------- KEV resolved through OSV ----------
with tempfile.TemporaryDirectory() as td:
    make_mavlink_sbom(td)
    pathlib.Path(td, "kev.json").write_text(json.dumps({
        "dateReleased": "2026-12-08T00:00:00",
        "vulnerabilities": [
            {"cveID": "CVE-2026-7777", "vendorProject": "X", "product": "mavlink"},
            {"cveID": "CVE-2026-8888", "vendorProject": "X", "product": "mavlink"}]}))
    pathlib.Path(td, "osv.json").write_text(json.dumps(
        [{"id": "GHSA-mav-1", "aliases": ["CVE-2026-7777"],
          "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "osv.json",
             "--kev", "kev.json"], td, 2)
    assert "KEV CVE-2026-7777 (OSV GHSA-mav-1) affects component 'mavlink' 2.0.0" in r.stdout, r.stdout
    # CVE-2026-8888 has no OSV record: name heuristic must NOT flag it
    assert "CVE-2026-8888" not in r.stdout, r.stdout

    run(["vex", "add", "--cve", "CVE-2026-7777", "--verdict", "not_affected",
         "--justification", "not reachable in this firmware",
         "--component", "mavlink"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "osv.json",
             "--kev", "kev.json", "--strict"], td, 0)
    assert "KEV CVE-2026-7777" in r.stdout and "cleared by VEX" in r.stdout, r.stdout
    assert "CVE-2026-8888" not in r.stdout, r.stdout

# ---------- OpenVEX ----------
with tempfile.TemporaryDirectory() as td:
    make_mavlink_sbom(td)
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-ov-1", "aliases": ["CVE-2026-3333"],
          "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]))
    openvex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/1", "author": "test",
        "timestamp": "2026-12-10T00:00:00Z", "version": 1,
        "statements": [{
            "vulnerability": {"name": "CVE-2026-3333"},
            "products": [{"@id": "pkg:generic/mavlink@2.0.0"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path"}]}
    pathlib.Path(td, "openvex.json").write_text(json.dumps(openvex))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json",
             "--vex", "openvex.json", "--strict"], td, 0)
    assert "cleared by VEX" in r.stdout, r.stdout
    openvex["statements"][0]["status"] = "under_investigation"
    pathlib.Path(td, "openvex.json").write_text(json.dumps(openvex))
    run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json",
         "--vex", "openvex.json"], td, 2)

    # OpenVEX also clears KEV name-heuristic matches (when no --vuln supplied)
    pathlib.Path(td, "kev.json").write_text(json.dumps({
        "dateReleased": "2026-12-08T00:00:00",
        "vulnerabilities": [{"cveID": "CVE-2026-4444",
                             "vendorProject": "X", "product": "mavlink"}]}))
    pathlib.Path(td, "kev_vex.json").write_text(json.dumps({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{"vulnerability": {"name": "CVE-2026-4444"},
                        "status": "fixed"}]}))
    run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json"], td, 2)
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "kev.json",
             "--vex", "kev_vex.json"], td, 0)
    assert "CVE-2026-4444" in r.stdout and "cleared by VEX" in r.stdout, r.stdout

print("m13 integration: all assertions passed")
