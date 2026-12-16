#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M19: offline CVE snapshot refresh tooling (OSV + CISA KEV snapshots)."""
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
SCRIPT = f"{SRC}/scripts/refresh_snapshots.py"
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")


def run(args, cwd, expect=None):
    r = subprocess.run([sys.executable, SCRIPT] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r


def run_bin(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r


def osv_record(rid, name, versions=("9.9.9",), aliases=None):
    rec = {"id": rid, "affected": [{"package": {"name": name,
                                                 "purl": f"pkg:generic/{name}"},
                                    "versions": list(versions)}]}
    if aliases:
        rec["aliases"] = list(aliases)
    return rec


class MockServer:
    def __init__(self, kev):
        self.requests = []
        self.kev = kev
        self.fail_osv = False
        self.fail_kev = False
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                try:
                    q = json.loads(body.decode())
                except Exception:
                    self._send(400, {"error": "bad json"})
                    return
                outer.requests.append(q)
                if outer.fail_osv or self.path != "/osv":
                    self._send(500, {"error": "boom"})
                    return
                purl = q.get("package", {}).get("purl")
                ver = q.get("version")
                token = q.get("page_token")
                if purl == "pkg:generic/foo" and ver == "1.2.3" and not token:
                    self._send(200, {"vulns": [osv_record("OSV-2026-0002", "foo",
                                                          aliases=["CVE-2026-0002"])]})
                elif purl == "pkg:generic/bar" and ver == "2.0.0":
                    if not token:
                        self._send(200, {"vulns": [osv_record("OSV-2026-0010", "bar")],
                                         "next_page_token": "p2"})
                    elif token == "p2":
                        self._send(200, {"vulns": [osv_record("OSV-2026-0001", "bar",
                                                              aliases=["CVE-2026-0001"])]})
                    else:
                        self._send(400, {"error": "bad token"})
                elif purl == "pkg:generic/baz" and ver == "3.0" and not token:
                    # same id as bar page 2: must dedupe cleanly
                    self._send(200, {"vulns": [osv_record("OSV-2026-0001", "bar",
                                                          aliases=["CVE-2026-0001"])]})
                elif purl == "pkg:npm/%40scope/pkg" and ver == "1.0.0" and not token:
                    self._send(200, {"vulns": []})
                else:
                    self._send(404, {"error": f"unexpected query {q}"})

            def do_GET(self):
                if outer.fail_kev or self.path != "/kev":
                    self._send(500, {"error": "boom"})
                    return
                self._send(200, outer.kev)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


KEV_SRC = {
    "title": "CISA KEV",
    "dateReleased": "2026-12-10T00:00:00Z",
    "vulnerabilities": [
        {"cveID": "CVE-2026-0002", "vendorProject": "Acme",
         "product": "Widget", "vulnerabilityName": "B"},
        {"cveID": "CVE-2026-0001", "vendorProject": "Acme",
         "product": "Gadget", "vulnerabilityName": "A"},
    ],
}

with MockServer(KEV_SRC) as srv:
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        # ---------- network refresh from SBOM + KEV feed ----------
        sbom = {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "firmware", "bom-ref": "root",
                                         "name": "fw"}},
            "components": [
                {"type": "library", "bom-ref": "a", "name": "foo",
                 "version": "1.2.3", "purl": "pkg:generic/foo@1.2.3"},
                {"type": "library", "bom-ref": "b", "name": "bar",
                 "version": "2.0.0", "purl": "pkg:generic/bar"},
                {"type": "library", "bom-ref": "c", "name": "baz",
                 "purl": "pkg:generic/baz@3.0"},
                {"type": "library", "bom-ref": "dup", "name": "foo",
                 "version": "1.2.3", "purl": "pkg:generic/foo@1.2.3"},
                {"type": "library", "bom-ref": "d", "name": "scoped",
                 "purl": "pkg:npm/%40scope/pkg@1.0.0?arch=x"},
                {"type": "library", "bom-ref": "e", "name": "nopurl"},
            ],
        }
        (td / "sbom.json").write_text(json.dumps(sbom))
        base = f"http://127.0.0.1:{srv.port}"
        args = ["--sbom", "sbom.json",
                "--osv-url", base + "/osv", "--fetch-kev",
                "--kev-url", base + "/kev",
                "--osv-out", "snapshots/vuln.json",
                "--kev-out", "snapshots/kev.json",
                "--timeout", "5", "--retries", "0"]
        r = run(args, td, 0)
        assert "3 record(s)" in r.stdout, r.stdout
        assert "2 entries" in r.stdout, r.stdout
        vulns = json.loads((td / "snapshots/vuln.json").read_text())
        assert [v["id"] for v in vulns] == [
            "OSV-2026-0001", "OSV-2026-0002", "OSV-2026-0010"], vulns
        kev = json.loads((td / "snapshots/kev.json").read_text())
        assert kev["dateReleased"] == "2026-12-10T00:00:00Z", kev
        assert [v["cveID"] for v in kev["vulnerabilities"]] == [
            "CVE-2026-0001", "CVE-2026-0002"], kev

        # request shape checks: base purl without version, version separate,
        # qualifiers stripped, duplicate query deduped, pagination token sent.
        qs = list(srv.requests)
        assert len(qs) == 5, qs
        bases = [q for q in qs if "page_token" not in q]
        assert len(bases) == 4, bases
        by_purl = {q["package"]["purl"]: q for q in bases}
        assert by_purl["pkg:generic/foo"] == {
            "package": {"purl": "pkg:generic/foo"}, "version": "1.2.3"}
        assert by_purl["pkg:generic/bar"]["version"] == "2.0.0"
        assert by_purl["pkg:generic/baz"]["version"] == "3.0"
        assert by_purl["pkg:npm/%40scope/pkg"]["version"] == "1.0.0"
        paged = [q for q in qs if q.get("page_token") == "p2"]
        assert len(paged) == 1 and paged[0]["package"]["purl"] == "pkg:generic/bar", paged

        # deterministic across runs
        v1 = (td / "snapshots/vuln.json").read_bytes()
        k1 = (td / "snapshots/kev.json").read_bytes()
        run(["--sbom", "sbom.json", "--osv-url", base + "/osv",
             "--fetch-kev", "--kev-url", base + "/kev",
             "--osv-out", "snap2/vuln.json", "--kev-out", "snap2/kev.json",
             "--timeout", "5", "--retries", "0"], td, 0)
        assert (td / "snap2/vuln.json").read_bytes() == v1
        assert (td / "snap2/kev.json").read_bytes() == k1

        # generated snapshots are valid input for cra-kit check
        run_bin(["check", "--sbom", "sbom.json",
                 "--vuln", "snapshots/vuln.json",
                 "--kev", "snapshots/kev.json", "--strict"], td, 2)  # no VEX
        (td / "vex.json").write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "vulnerabilities": [{"id": "CVE-2026-0002",
                                 "analysis": {"state": "not_affected"}}]}))
        r = run_bin(["check", "--sbom", "sbom.json",
                     "--vuln", "snapshots/vuln.json",
                     "--kev", "snapshots/kev.json", "--vex", "vex.json"], td, 0)
        assert "vuln-db: 3 records" in r.stdout, r.stdout

        # ---------- network failure: fail closed, leave existing files ----------
        before = (td / "snapshots/vuln.json").read_bytes()
        srv.fail_osv = True
        r = run(["--sbom", "sbom.json", "--osv-url", base + "/osv",
                 "--osv-out", "snapshots/vuln.json",
                 "--timeout", "5", "--retries", "0"], td)
        assert r.returncode != 0 and "FAIL" in r.stderr, (r.returncode, r.stderr)
        assert (td / "snapshots/vuln.json").read_bytes() == before
        srv.fail_osv = False
        srv.fail_kev = True
        r = run(["--fetch-kev", "--kev-url", base + "/kev",
                 "--kev-out", "snapshots/kev.json",
                 "--timeout", "5", "--retries", "0"], td)
        assert r.returncode != 0, r.stderr
        assert (td / "snapshots/kev.json").read_bytes() == k1
        srv.fail_kev = False

# ---------- local/offline merge + validation ----------
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    rec = osv_record("OSV-2026-0100", "alpha")
    (td / "one.json").write_text(json.dumps(rec))
    (td / "wrapper.json").write_text(json.dumps({"vulns": [
        osv_record("OSV-2026-0050", "beta"),
        rec,  # duplicate identical record is fine
    ]}))
    (td / "arr.json").write_text(json.dumps([
        osv_record("OSV-2026-0001", "gamma")]))
    r = run(["--osv-json", "one.json", "--osv-json", "wrapper.json",
             "--osv-json", "arr.json", "--offline", "--osv-out", "merged.json"],
            td, 0)
    assert "3 record(s)" in r.stdout, r.stdout
    ids = [v["id"] for v in json.loads((td / "merged.json").read_text())]
    assert ids == ["OSV-2026-0001", "OSV-2026-0050", "OSV-2026-0100"], ids

    # conflicting duplicate fails closed, output untouched
    conflict = osv_record("OSV-2026-0100", "alpha", versions=("8.8.8",))
    (td / "conflict.json").write_text(json.dumps(conflict))
    before = (td / "merged.json").read_bytes()
    r = run(["--osv-json", "one.json", "--osv-json", "conflict.json",
             "--offline", "--osv-out", "merged.json"], td)
    assert r.returncode != 0 and "conflicting duplicate" in r.stderr, r.stderr
    assert (td / "merged.json").read_bytes() == before

    # malformed inputs fail closed
    (td / "bad.json").write_text("{nope")
    assert run(["--osv-json", "bad.json", "--offline", "--osv-out", "x.json"],
               td).returncode != 0
    (td / "badsbom.json").write_text(json.dumps({"components": "no"}))
    assert run(["--sbom", "badsbom.json", "--offline", "--osv-out", "x.json"],
               td).returncode == 2  # argparse rejects offline + sbom
    (td / "badkev.json").write_text(json.dumps({"vulnerabilities": []}))
    r = run(["--kev-json", "badkev.json", "--kev-out", "x.json"], td)
    assert r.returncode != 0 and "dateReleased" in r.stderr, r.stderr
    (td / "badkev2.json").write_text(json.dumps(
        {"dateReleased": "2026-12-10", "vulnerabilities": "no"}))
    assert run(["--kev-json", "badkev2.json", "--kev-out", "x.json"], td).returncode != 0

    # KEK normalization of local file incl. date alias
    (td / "localkev.json").write_text(json.dumps(
        {"date": "2026-12-10", "vulnerabilities": [
            {"cveID": "CVE-2026-0002"}, {"cveID": "CVE-2026-0001"}]}))
    run(["--kev-json", "localkev.json", "--kev-out", "localkev.out.json"], td, 0)
    lk = json.loads((td / "localkev.out.json").read_text())
    assert [v["cveID"] for v in lk["vulnerabilities"]] == [
        "CVE-2026-0001", "CVE-2026-0002"], lk
    assert run([], td).returncode == 2
    assert run(["--offline", "--fetch-kev"], td).returncode == 2

print("m19 integration: all assertions passed")
