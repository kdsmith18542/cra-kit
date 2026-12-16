#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M18: OSV withdrawn/severity/purl decoding and diff field enrichment."""
import json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def write_sbom(td, components, name="sbom.cdx.json"):
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "firmware", "bom-ref": "root", "name": "fw"}},
        "components": components,
    }
    pathlib.Path(td, name).write_text(json.dumps(doc))

def comp(name, version=None, purl=None, **extra):
    c = {"type": "library", "bom-ref": "c1", "name": name}
    if version is not None:
        c["version"] = version
    if purl is not None:
        c["purl"] = purl
    c.update(extra)
    return c

# ---------- OSV: withdrawn records, severity in report lines ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("mavlink", "2.0.0")])
    cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    osv = [
        {"id": "GHSA-withdrawn", "aliases": ["CVE-2026-9001"],
         "withdrawn": "2026-12-01T00:00:00Z",
         "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]},
        {"id": "GHSA-cvss", "aliases": ["CVE-2026-9002"],
         "severity": [{"type": "CVSS_V3", "score": cvss}],
         "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]},
        {"id": "GHSA-dbsev", "aliases": ["CVE-2026-9003"],
         "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]},
        {"id": "GHSA-plain", "aliases": ["CVE-2026-9004"],
         "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]},
    ]
    pathlib.Path(td, "vuln.json").write_text(json.dumps(osv))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-9001" not in r.stdout and "GHSA-withdrawn" not in r.stdout, r.stdout
    assert "CVE-2026-9002" in r.stdout and "CVE-2026-9003" in r.stdout, r.stdout
    assert "CVE-2026-9004" in r.stdout, r.stdout
    assert f"[severity: CVSS_V3:{cvss}]" in r.stdout, r.stdout
    assert "[severity: HIGH]" in r.stdout, r.stdout
    plain = [ln for ln in r.stdout.splitlines() if "CVE-2026-9004" in ln]
    assert plain and "[severity:" not in plain[0], plain
    assert "(4 records, 3 component match(es))" in r.stdout, r.stdout

    # Clearing VEX shows the summary count (withdrawn record still counted).
    pathlib.Path(td, "vex.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "vulnerabilities": [
            {"id": "CVE-2026-9002", "analysis": {"state": "not_affected"}},
            {"id": "CVE-2026-9003", "analysis": {"state": "resolved"}},
            {"id": "CVE-2026-9004", "analysis": {"state": "fixed"}}]}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json",
             "--vex", "vex.json", "--strict"], td, 0)
    assert "vuln-db: 4 records, 3 matched" in r.stdout, r.stdout
    assert f"— cleared by VEX [severity: CVSS_V3:{cvss}]" in r.stdout, r.stdout
    assert "— cleared by VEX [severity: HIGH]" in r.stdout, r.stdout

# Withdrawn-only database matches nothing but is counted in entries.
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("mavlink", "2.0.0")])
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-only-withdrawn", "aliases": ["CVE-2026-9005"],
          "withdrawn": "2026-11-01T00:00:00Z",
          "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 0)
    assert "CVE-2026-9005" not in r.stdout, r.stdout
    assert "vuln-db: 1 records, 0 matched" in r.stdout, r.stdout

# ---------- OSV: purl percent decoding, qualifiers/subpath, '+' literal ----------
with tempfile.TemporaryDirectory() as td:
    # Encoded '@' in npm name, qualifiers/subpath stripped before version.
    write_sbom(td, [comp("weird.o", purl="pkg:npm/foo%40bar@1.0.0?arch=x86_64#src/sub")])
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-npm-1", "aliases": ["CVE-2026-9101"],
          "affected": [{"package": {"ecosystem": "npm", "name": "foo@bar"},
                        "versions": ["1.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-9101" in r.stdout and "'weird.o' 1.0.0" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    # Encoded scope slash and encoded '+' in version (leading '@' scope marker).
    write_sbom(td, [comp("scoped.o", purl="pkg:npm/@scope%2Fname@1.0%2B2")])
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-npm-2", "aliases": ["CVE-2026-9102"],
          "affected": [{"package": {"ecosystem": "npm", "name": "@scope/name"},
                        "versions": ["1.0+2"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-9102" in r.stdout and "'scoped.o' 1.0+2" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    # Literal '+' is not treated as a space.
    write_sbom(td, [comp("plus.o", purl="pkg:npm/pluspkg@1.0+2")])
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-npm-3", "aliases": ["CVE-2026-9103"],
          "affected": [{"package": {"ecosystem": "npm", "name": "pluspkg"},
                        "versions": ["1.0+2"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-9103" in r.stdout and "'plus.o' 1.0+2" in r.stdout, r.stdout
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-npm-4", "affected": [{"package": {"ecosystem": "npm", "name": "pluspkg"},
                                             "versions": ["1.0 2"]}]}]))
    run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 0)

with tempfile.TemporaryDirectory() as td:
    # Malformed percent escape fails open to the raw name segment.
    write_sbom(td, [comp("bad.o", purl="pkg:npm/foo%4@1.0.0")])
    pathlib.Path(td, "vuln.json").write_text(json.dumps(
        [{"id": "GHSA-npm-bad", "aliases": ["CVE-2026-9105"],
          "affected": [{"package": {"ecosystem": "npm", "name": "foo%4"},
                        "versions": ["1.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "vuln.json"], td, 2)
    assert "CVE-2026-9105" in r.stdout, r.stdout

# ---------- OSV: KEV resolved through OSV ignores withdrawn record ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("mavlink", "2.0.0")])
    pathlib.Path(td, "kev.json").write_text(json.dumps({
        "dateReleased": "2026-12-08T00:00:00",
        "vulnerabilities": [
            {"cveID": "CVE-2026-7777", "vendorProject": "X", "product": "mavlink"}]}))
    pathlib.Path(td, "osv.json").write_text(json.dumps(
        [{"id": "GHSA-kev-withdrawn", "aliases": ["CVE-2026-7777"],
          "withdrawn": "2026-12-02T00:00:00Z",
          "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "osv.json",
             "--kev", "kev.json"], td, 0)
    assert "CVE-2026-7777" not in r.stdout, r.stdout
    assert "KEV: 1 entries, 0 matched" in r.stdout, r.stdout
    assert "vuln-db: 1 records, 0 matched" in r.stdout, r.stdout

    # Non-withdrawn record still flags the KEV CVE.
    pathlib.Path(td, "osv.json").write_text(json.dumps(
        [{"id": "GHSA-kev-live", "aliases": ["CVE-2026-7777"],
          "affected": [{"package": {"name": "mavlink"}, "versions": ["2.0.0"]}]}]))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vuln", "osv.json",
             "--kev", "kev.json"], td, 2)
    assert "KEV CVE-2026-7777 (OSV GHSA-kev-live) affects component 'mavlink' 2.0.0" in r.stdout, r.stdout

# ---------- diff: SHA-256 / SHA-512 / purl / license enrichment ----------
h256a, h256b = "a" * 64, "b" * 64
h512a, h512b = "c" * 128, "d" * 128

def diff_doc(extra):
    c = {"type": "library", "bom-ref": "foo-ref", "name": "foo", "version": "1.0"}
    c.update(extra)
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                       "components": [c]})

def diff_pair(td, a_extra, b_extra):
    pathlib.Path(td, "a.json").write_text(diff_doc(a_extra))
    pathlib.Path(td, "b.json").write_text(diff_doc(b_extra))

with tempfile.TemporaryDirectory() as td:
    # SHA-256-only change preserves the existing line style.
    diff_pair(td,
              {"hashes": [{"alg": "SHA-256", "content": h256a}]},
              {"hashes": [{"alg": "SHA-256", "content": h256b}]})
    r = run(["diff", "a.json", "b.json", "--fail-on-findings"], td, 2)
    assert f"diff: changed foo 1.0 (sha256 {h256a} -> {h256b})" in r.stdout, r.stdout
    assert "1 changed" in r.stdout and "sha512" not in r.stdout, r.stdout

    # SHA-512 change with identical SHA-256.
    hashes_a = [{"alg": "SHA-512", "content": h512a}, {"alg": "SHA-256", "content": h256a}]
    hashes_b = [{"alg": "SHA-512", "content": h512b}, {"alg": "SHA-256", "content": h256a}]
    diff_pair(td, {"hashes": hashes_a}, {"hashes": hashes_b})
    r = run(["diff", "a.json", "b.json", "--fail-on-findings"], td, 2)
    assert f"diff: changed foo 1.0 (sha512 {h512a} -> {h512b})" in r.stdout, r.stdout
    assert "sha256" not in r.stdout and "1 changed" in r.stdout, r.stdout

    # purl change.
    diff_pair(td,
              {"purl": "pkg:generic/foo@1.0", "hashes": [{"alg": "SHA-256", "content": h256a}]},
              {"purl": "pkg:generic/foo@1.0.1", "hashes": [{"alg": "SHA-256", "content": h256a}]})
    r = run(["diff", "a.json", "b.json", "--fail-on-findings"], td, 2)
    assert "diff: changed foo 1.0 (purl pkg:generic/foo@1.0 -> pkg:generic/foo@1.0.1)" in r.stdout, r.stdout
    assert "1 changed" in r.stdout, r.stdout

    # license defaults to NOASSERTION when absent; id vs expression parsed.
    diff_pair(td,
              {"hashes": [{"alg": "SHA-256", "content": h256a}]},
              {"hashes": [{"alg": "SHA-256", "content": h256a}],
               "licenses": [{"license": {"id": "MIT"}}]})
    r = run(["diff", "a.json", "b.json", "--fail-on-findings"], td, 2)
    assert "diff: changed foo 1.0 (license NOASSERTION -> MIT)" in r.stdout, r.stdout
    assert "1 changed" in r.stdout, r.stdout

    diff_pair(td,
              {"hashes": [{"alg": "SHA-256", "content": h256a}],
               "licenses": [{"license": {"name": "MIT"}}]},
              {"hashes": [{"alg": "SHA-256", "content": h256a}],
               "licenses": [{"expression": "Apache-2.0 OR MIT"}]})
    r = run(["diff", "a.json", "b.json"], td, 0)
    assert "diff: changed foo 1.0 (license MIT -> Apache-2.0 OR MIT)" in r.stdout, r.stdout

    # Multiple differing fields print one deterministic line each.
    diff_pair(td,
              {"hashes": [{"alg": "SHA-256", "content": h256a},
                          {"alg": "SHA-512", "content": h512a}],
               "purl": "pkg:generic/foo@1.0",
               "licenses": [{"license": {"id": "MIT"}}]},
              {"hashes": [{"alg": "SHA-256", "content": h256b},
                          {"alg": "SHA-512", "content": h512b}],
               "purl": "pkg:generic/bar@1.0",
               "licenses": [{"expression": "Apache-2.0"}]})
    r = run(["diff", "a.json", "b.json", "--fail-on-findings"], td, 2)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("diff: changed foo 1.0")]
    assert len(lines) == 4, r.stdout
    assert "(sha256 " in lines[0] and "(sha512 " in lines[1], lines
    assert "(purl pkg:generic/foo@1.0 -> pkg:generic/bar@1.0)" in lines[2], lines
    assert "(license MIT -> Apache-2.0)" in lines[3], lines
    assert "0 added, 0 removed, 1 changed, 0 unchanged" in r.stdout, r.stdout

    # Identical SBOMs remain unchanged.
    pathlib.Path(td, "b.json").write_text(diff_doc(
        {"hashes": [{"alg": "SHA-256", "content": h256a},
                    {"alg": "SHA-512", "content": h512a}],
         "purl": "pkg:generic/foo@1.0",
         "licenses": [{"license": {"id": "MIT"}}]}))
    r = run(["diff", "a.json", "b.json", "--fail-on-findings"], td, 0)
    assert "0 added, 0 removed, 0 changed, 1 unchanged" in r.stdout, r.stdout

print("m18 integration: all assertions passed")
