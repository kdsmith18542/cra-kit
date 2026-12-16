#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M16: optional policy rule engine (.crakit/policy.toml) for check."""
import datetime, json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
mock_today = datetime.datetime.fromtimestamp(
    1797000000, datetime.timezone.utc).date()
fresh = (mock_today - datetime.timedelta(days=5)).isoformat()

ARM = f"{SRC}/tests/data/map_arm_gcc.map"

def run(args, cwd, expect=None, extra_env=None):
    e = dict(env)
    if extra_env:
        e.update(extra_env)
    r = subprocess.run([BIN] + args, cwd=cwd, env=e,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def load_sarif(path):
    d = json.loads(pathlib.Path(path).read_text())
    assert d["version"] == "2.1.0", d
    return d["runs"][0]["results"]

def sarif_errors(path):
    return [x for x in load_sarif(path) if x["level"] == "error"]

def write_sbom(td, components):
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {
            "type": "firmware", "bom-ref": "root", "name": "fw"}},
        "components": components,
    }
    pathlib.Path(td, "sbom.cdx.json").write_text(json.dumps(doc))

def comp(name, licenses=None):
    c = {"type": "library", "bom-ref": name, "name": name}
    if licenses is not None:
        c["licenses"] = licenses
    return c

def write_policy(td, text, rel=".crakit/policy.toml"):
    p = pathlib.Path(td, rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)

# ---------- baseline: no policy -> existing behavior ----------
with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", ARM, "--cdx", "sbom.cdx.json"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    assert "PASS" in r.stdout and "policy" not in r.stdout, r.stdout
    # auto-discovery absent: .crakit/policy.toml does not exist
    assert not pathlib.Path(td, ".crakit/policy.toml").exists()

# ---------- allowed_licenses ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [
        comp("alpha", [{"license": {"id": "MIT"}}]),
        comp("beta", [{"license": {"name": "Apache-2.0"}}]),
        comp("gamma", [{"expression": "MIT OR Apache-2.0"}]),
    ])
    write_policy(td, 'allowed_licenses = ["MIT", "Apache-2.0", '
                     '"MIT OR Apache-2.0"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [
        comp("good", [{"license": {"id": "MIT"}}]),
        comp("gpl", [{"license": {"id": "GPL-3.0-only"}}]),
        comp("nolic"),
        comp("noassert", [{"license": {"name": "NOASSERTION"}}]),
        comp("multi", [{"license": {"id": "MIT"}},
                       {"license": {"id": "GPL-3.0-only"}}]),
    ])
    write_policy(td, 'allowed_licenses = ["MIT"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json", "--sarif", "lic.sarif"], td, 2)
    assert "component 'gpl' license 'GPL-3.0-only' is not allowed" in r.stdout, r.stdout
    assert "component 'nolic' license 'NOASSERTION' is not allowed" in r.stdout, r.stdout
    assert "component 'noassert' license 'NOASSERTION' is not allowed" in r.stdout, r.stdout
    assert "component 'multi' license 'GPL-3.0-only' is not allowed" in r.stdout, r.stdout
    assert "component 'good'" not in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "lic.sarif"))
    assert errs and all(x["ruleId"] == "CRA-POLICY" for x in errs), errs
    assert len(errs) >= 4, errs
    # NOASSERTION explicitly listed is allowed
    write_policy(td, 'allowed_licenses = ["NOASSERTION"]\n')
    write_sbom(td, [comp("nolic"), comp("noassert")])
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout

# ---------- denied_licenses, combined allowed+denied ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [
        comp("mit", [{"license": {"id": "MIT"}}]),
        comp("gpl", [{"license": {"id": "GPL-3.0-only"}}]),
    ])
    write_policy(td, 'denied_licenses = ["GPL-3.0-only"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json", "--sarif", "deny.sarif"], td, 2)
    assert "component 'gpl' license 'GPL-3.0-only' is denied" in r.stdout, r.stdout
    assert "component 'mit'" not in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "deny.sarif"))
    assert errs and all(x["ruleId"] == "CRA-POLICY" for x in errs), errs
    # MIT-only SBOM passes with same denied policy
    write_sbom(td, [comp("mit", [{"license": {"id": "MIT"}}])])
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout
    # both allowed and denied rules apply
    write_sbom(td, [comp("gpl", [{"license": {"id": "GPL-3.0-only"}}])])
    write_policy(td, 'allowed_licenses = ["MIT"]\n'
                     'denied_licenses = ["GPL-3.0-only"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 2)
    assert "is not allowed" in r.stdout and "is denied" in r.stdout, r.stdout

# ---------- require_signature + min_signatures ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("alpha", [{"license": {"id": "MIT"}}])])
    write_policy(td, "require_signature = true\n")
    r = run(["check", "--sbom", "sbom.cdx.json", "--sarif", "sig.sarif"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "signature" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "sig.sarif"))
    assert errs and errs[0]["ruleId"] == "CRA-POLICY", errs
    run(["keygen", "--out", "k.pem", "--pub", "p.pem"], td, 0)
    run(["sign", "sbom.cdx.json", "--key", "k.pem"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.sig", "--pub", "p.pem"], td, 0)
    assert "signature verified" in r.stdout, r.stdout
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("alpha", [{"license": {"id": "MIT"}}])])
    write_policy(td, "min_signatures = 2\n")
    # min_signatures > 1 implies signature required -> policy fail, not usage
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "signature" in r.stdout, r.stdout
    run(["keygen", "--out", "k1.pem", "--pub", "p1.pem",
         "--pq-out", "pq1.pem", "--pq-pub", "pq1pub.pem"], td, 0)
    run(["sign", "sbom.cdx.json", "--key", "k1.pem"], td, 0)
    # single detached signature cannot meet policy threshold 2 -> verify fail
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.sig", "--pub", "p1.pem"], td, 4)
    assert "only 1 valid signature" in r.stdout, r.stdout
    # dual Ed25519 + ML-DSA-65 DSSE meets threshold 2
    run(["sign", "sbom.cdx.json", "--key", "k1.pem", "--pq-key", "pq1.pem"], td, 0)
    dsse = json.loads(pathlib.Path(td, "sbom.cdx.json.dsse.json").read_text())
    assert len(dsse["signatures"]) == 2, dsse
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.dsse.json",
             "--pub", "p1.pem", "--pq-pub", "pq1pub.pem"], td, 0)
    assert "2 valid" in r.stdout and "policy" in r.stdout, r.stdout

# ---------- required_algorithms ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("alpha", [{"license": {"id": "MIT"}}])])
    run(["keygen", "--out", "k.pem", "--pub", "p.pem",
         "--pq-out", "pq.pem", "--pq-pub", "pqpub.pem"], td, 0)
    run(["sign", "sbom.cdx.json", "--key", "k.pem"], td, 0)
    write_policy(td, 'required_algorithms = ["ed25519"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.sig", "--pub", "p.pem"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout
    # required algorithms imply signature evidence is required
    write_policy(td, 'required_algorithms = ["ml-dsa-65"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "signature" in r.stdout, r.stdout
    # detached Ed25519 cannot satisfy an ML-DSA-65 algorithm requirement
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.sig", "--pub", "p.pem"], td, 2)
    assert "requires a valid signature with algorithm 'ml-dsa-65'" in r.stdout, r.stdout
    # dual DSSE satisfies both required algorithms
    run(["sign", "sbom.cdx.json", "--key", "k.pem", "--pq-key", "pq.pem"], td, 0)
    write_policy(td, 'required_algorithms = ["ed25519", "ml-dsa-65"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.dsse.json",
             "--pub", "p.pem", "--pq-pub", "pqpub.pem"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout
    # missing stateful algorithms reported under CRA-POLICY, exit 2
    write_policy(td, 'required_algorithms = ["ed25519", "hss-lms", "xmss"]\n')
    r = run(["check", "--sbom", "sbom.cdx.json",
             "--signature", "sbom.cdx.json.dsse.json",
             "--pub", "p.pem", "--pq-pub", "pqpub.pem",
             "--sarif", "alg.sarif"], td, 2)
    assert "algorithm 'hss-lms'" in r.stdout, r.stdout
    assert "algorithm 'xmss'" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "alg.sarif"))
    assert errs and all(e["ruleId"] == "CRA-POLICY" for e in errs), errs

# ---------- require_vex ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("alpha", [{"license": {"id": "MIT"}}])])
    write_policy(td, "require_vex = true\n")
    r = run(["check", "--sbom", "sbom.cdx.json", "--sarif", "vex.sarif"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "VEX" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "vex.sarif"))
    assert errs and errs[0]["ruleId"] == "CRA-POLICY", errs
    pathlib.Path(td, "vex.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "vulnerabilities": [{"id": "CVE-2026-1234",
                             "analysis": {"state": "not_affected"}}]}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--vex", "vex.json"], td, 0)
    assert "VEX parses" in r.stdout, r.stdout
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout
    # malformed VEX still fails as before (CRA-VEX)
    pathlib.Path(td, "badvex.json").write_text("{not json")
    r = run(["check", "--sbom", "sbom.cdx.json", "--vex", "badvex.json",
             "--sarif", "badv.sarif"], td, 2)
    errs = sarif_errors(pathlib.Path(td, "badv.sarif"))
    assert errs and errs[0]["ruleId"] == "CRA-VEX", errs
    # non-empty .crakit/vex.jsonl counts as VEX evidence
    run(["vex", "add", "--cve", "CVE-2026-1234",
         "--verdict", "under_investigation"], td, 0)
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    assert "VEX from .crakit/vex.jsonl" in r.stdout, r.stdout

# ---------- require_vulnerability_scan / require_kev / require_binary ----------
with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    write_policy(td, "require_vulnerability_scan = true\n", "vulnpol.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--policy", "vulnpol.toml", "--sarif", "rv.sarif"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "vulnerab" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "rv.sarif"))
    assert errs and errs[0]["ruleId"] == "CRA-POLICY", errs
    pathlib.Path(td, "vuln.json").write_text("[]")
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--policy", "vulnpol.toml", "--vuln", "vuln.json"], td, 0)
    assert "vuln-db: 0 records" in r.stdout, r.stdout
    pathlib.Path(td, ".crakit").mkdir(exist_ok=True)
    pathlib.Path(td, ".crakit/vuln.json").write_text("[]")
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--policy", "vulnpol.toml"], td, 0)
    assert "vuln-db: 0 records" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    write_policy(td, "require_kev = true\n", "kevpol.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--policy", "kevpol.toml", "--sarif", "rk.sarif"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "KEV" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "rk.sarif"))
    assert errs and errs[0]["ruleId"] == "CRA-POLICY", errs
    pathlib.Path(td, "kev.json").write_text(json.dumps(
        {"dateReleased": fresh, "vulnerabilities": []}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--policy", "kevpol.toml", "--kev", "kev.json"], td, 0)
    assert "KEV: 0 entries" in r.stdout, r.stdout
    pathlib.Path(td, ".crakit").mkdir(exist_ok=True)
    pathlib.Path(td, ".crakit/kev.json").write_text(json.dumps(
        {"dateReleased": fresh, "vulnerabilities": []}))
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN,
             "--policy", "kevpol.toml"], td, 0)
    assert "KEV: 0 entries" in r.stdout, r.stdout

with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", ARM, "--binary", BIN, "--cdx", "sbom.cdx.json"], td, 0)
    write_policy(td, "require_binary = true\n")
    r = run(["check", "--sbom", "sbom.cdx.json", "--sarif", "rb.sarif"], td, 2)
    assert "check: FAIL — policy" in r.stdout and "--binary" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "rb.sarif"))
    assert errs and errs[0]["ruleId"] == "CRA-POLICY", errs
    r = run(["check", "--sbom", "sbom.cdx.json", "--binary", BIN], td, 0)
    assert "binary hash bound" in r.stdout, r.stdout
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout

# ---------- max_kev_age_days ----------
with tempfile.TemporaryDirectory() as td:
    run(["sbom", "--map", ARM, "--cdx", "sbom.cdx.json"], td, 0)
    pathlib.Path(td, "old.json").write_text(json.dumps(
        {"dateReleased": "2020-01-01", "vulnerabilities": []}))
    # no policy: old KEV warns and passes non-strict; strict still fails
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "old.json"], td, 0)
    assert "WARN" in r.stdout and "days old" in r.stdout, r.stdout
    run(["check", "--sbom", "sbom.cdx.json", "--kev", "old.json",
         "--strict"], td, 2)
    # policy max 30: old snapshot fails even without --strict, CRA-POLICY
    write_policy(td, "max_kev_age_days = 30\n", "pol30.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "old.json",
             "--policy", "pol30.toml", "--sarif", "age.sarif"], td, 2)
    assert "KEV snapshot is" in r.stdout and "(policy max 30 days)" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "age.sarif"))
    assert errs and all(x["ruleId"] == "CRA-POLICY" for x in errs), errs
    # policy max 3650: old snapshot within policy limit -> existing warning + pass
    write_policy(td, "max_kev_age_days = 3650\n", "pol3650.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "old.json",
             "--policy", "pol3650.toml"], td, 0)
    assert "WARN" in r.stdout and "policy pol3650.toml passed" in r.stdout, r.stdout
    # strict (30d) + policy max 3650: fails at min threshold (strict/CRA-KEV)
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "old.json",
             "--policy", "pol3650.toml", "--strict", "--sarif", "sp.sarif"], td, 2)
    errs = sarif_errors(pathlib.Path(td, "sp.sarif"))
    assert any(x["ruleId"] == "CRA-KEV" for x in errs), errs
    # strict + policy max 10: policy threshold lower -> CRA-POLICY failure
    write_policy(td, "max_kev_age_days = 10\n", "pol10.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--kev", "old.json",
             "--policy", "pol10.toml", "--strict", "--sarif", "sp10.sarif"], td, 2)
    assert "(policy max 10 days)" in r.stdout, r.stdout
    errs = sarif_errors(pathlib.Path(td, "sp10.sarif"))
    assert any(x["ruleId"] == "CRA-POLICY" for x in errs), errs
    # fresh date (real UTC today, without SOURCE_DATE_EPOCH override) passes
    real_today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    pathlib.Path(td, "fresh.json").write_text(json.dumps(
        {"dateReleased": real_today, "vulnerabilities": []}))
    e = {k: v for k, v in env.items() if k != "SOURCE_DATE_EPOCH"}
    r = subprocess.run([BIN, "check", "--sbom", "sbom.cdx.json",
                        "--kev", "fresh.json", "--policy", "pol30.toml"],
                       cwd=td, env=e, capture_output=True, text=True)
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
    assert "policy pol30.toml passed" in r.stdout, r.stdout

# ---------- malformed policy: fail closed with CRA-POLICY ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("alpha", [{"license": {"id": "MIT"}}])])
    cases = [
        ("syntax error", "require_vex =\n"),
        ("unknown key", "bogus_key = true\n"),
        ("wrong type bool", 'require_vex = "yes"\n'),
        ("wrong type int", "min_signatures = true\n"),
        ("wrong type array", 'allowed_licenses = "MIT"\n'),
        ("out of range low", "min_signatures = 0\n"),
        ("out of range high", "min_signatures = 65\n"),
        ("kev age range", "max_kev_age_days = 3651\n"),
        ("duplicate", "require_vex = true\nrequire_vex = false\n"),
        ("section", "[policy]\nrequire_vex = true\n"),
        ("trailing", "require_vex = true garbage\n"),
        ("bad escape", 'allowed_licenses = ["M\\x"]\n'),
        ("unknown required algorithm",
         'required_algorithms = ["ed25519", "rsa"]\n'),
        ("duplicate required algorithm",
         'required_algorithms = ["ed25519", "ed25519"]\n'),
        ("required_algorithms wrong type", 'required_algorithms = "ed25519"\n'),
        ("leading zero", "min_signatures = 02\n"),
        ("negative", "min_signatures = -1\n"),
        ("overlong line", "# " + "x" * 5000 + "\n"),
    ]
    for i, (label, text) in enumerate(cases):
        p = f"bad{i}.toml"
        s = f"bad{i}.sarif"
        pathlib.Path(td, p).write_text(text)
        r = run(["check", "--sbom", "sbom.cdx.json", "--policy", p,
                 "--sarif", s], td, 2)
        assert "check: FAIL — policy" in r.stdout, (label, r.stdout, r.stderr)
        errs = sarif_errors(pathlib.Path(td, s))
        assert any(x["ruleId"] == "CRA-POLICY" for x in errs), (label, errs)
    # over-long file
    pathlib.Path(td, "huge.toml").write_text("#" + "x" * 70000 + "\n")
    r = run(["check", "--sbom", "sbom.cdx.json", "--policy", "huge.toml",
             "--sarif", "huge.sarif"], td, 2)
    assert "check: FAIL — policy" in r.stdout, r.stdout
    assert any(x["ruleId"] == "CRA-POLICY"
               for x in sarif_errors(pathlib.Path(td, "huge.sarif")))
    # missing explicit policy file
    r = run(["check", "--sbom", "sbom.cdx.json", "--policy", "missing.toml",
             "--sarif", "miss.sarif"], td, 2)
    assert "check: FAIL — policy missing.toml" in r.stdout, r.stdout
    assert any(x["ruleId"] == "CRA-POLICY"
               for x in sarif_errors(pathlib.Path(td, "miss.sarif")))
    # malformed auto-discovered policy
    write_policy(td, "unknown = true\n", ".crakit/policy.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--sarif", "auto.sarif"], td, 2)
    assert "check: FAIL — policy .crakit/policy.toml" in r.stdout, r.stdout
    assert any(x["ruleId"] == "CRA-POLICY"
               for x in sarif_errors(pathlib.Path(td, "auto.sarif")))

# ---------- auto-discovery + explicit --policy override ----------
with tempfile.TemporaryDirectory() as td:
    write_sbom(td, [comp("alpha", [{"license": {"id": "MIT"}}])])
    write_policy(td, 'allowed_licenses = ["MIT"]\n', ".crakit/policy.toml")
    r = run(["check", "--sbom", "sbom.cdx.json"], td, 0)
    assert "policy .crakit/policy.toml passed" in r.stdout, r.stdout
    # explicit other.toml overrides failing auto-discovered policy
    write_policy(td, "require_binary = true\n", ".crakit/policy.toml")
    write_policy(td, 'allowed_licenses = ["MIT"]\n', "other.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--policy", "other.toml"], td, 0)
    assert "policy other.toml passed" in r.stdout, r.stdout
    assert ".crakit/policy.toml passed" not in r.stdout, r.stdout
    # explicit failing policy overrides passing auto-discovered policy
    write_policy(td, 'allowed_licenses = ["MIT"]\n', ".crakit/policy.toml")
    write_policy(td, 'allowed_licenses = ["Apache-2.0"]\n', "strict.toml")
    r = run(["check", "--sbom", "sbom.cdx.json", "--policy", "strict.toml"], td, 2)
    assert "component 'alpha' license 'MIT' is not allowed" in r.stdout, r.stdout

print("m16 integration: all assertions passed")
