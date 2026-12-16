#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build offline OSV and CISA KEV snapshots for `cra-kit check`.

This optional helper is separate from the offline cra-kit binary. It can
query the OSV API for components in a CycloneDX SBOM, merge local OSV JSON
records, and normalize a CISA KEV feed into deterministic snapshot files
(.crakit/vuln.json and .crakit/kev.json by default). Only the Python
standard library is used.

Outputs are written atomically and deterministically (sorted records,
canonical JSON). On any error, existing output files are left untouched.
"""
import argparse
import json
import os
import pathlib
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_OSV_URL = "https://api.osv.dev/v1/query"
DEFAULT_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_PAGES = 1000
USER_AGENT = "cra-kit-refresh-snapshots/1"


class SnapshotError(Exception):
    pass


def read_bounded(path, cap=MAX_INPUT_BYTES):
    p = pathlib.Path(path)
    try:
        st = p.stat()
    except OSError as e:
        raise SnapshotError(f"cannot read {path}: {e}") from e
    if not p.is_file():
        raise SnapshotError(f"not a regular file: {path}")
    if st.st_size > cap:
        raise SnapshotError(f"file too large (max {cap} bytes): {path}")
    try:
        with open(p, "rb") as f:
            data = f.read(cap + 1)
    except OSError as e:
        raise SnapshotError(f"cannot read {path}: {e}") from e
    if len(data) > cap:
        raise SnapshotError(f"file too large (max {cap} bytes): {path}")
    return data


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def pretty(obj):
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def write_atomic(path, text):
    target = pathlib.Path(path)
    parent = target.parent if str(target.parent) else pathlib.Path(".")
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise SnapshotError(f"cannot create directory {parent}: {e}") from e
    fd = None
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".cra-kit-snapshot-",
                                   dir=str(parent))
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            fd = None
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
        tmp = None
        try:
            dfd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            dfd = None
        if dfd is not None:
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except OSError as e:
        raise SnapshotError(f"cannot write {path}: {e}") from e
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def http_post_json(url, body, timeout, retries):
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise SnapshotError(f"unsupported URL scheme: {url}")
    payload = json.dumps(body, sort_keys=True).encode("utf-8")
    last_err = "request failed"
    for attempt in range(retries + 1):
        req = urllib.request.Request(
            url, data=payload, method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json",
                     "User-Agent": USER_AGENT})
        retryable = False
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise SnapshotError("OSV response too large")
                try:
                    return json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as e:
                    raise SnapshotError(f"invalid JSON from {url}: {e}") from e
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code} from {url}"
            retryable = e.code == 429 or 500 <= e.code <= 599
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = f"network error for {url}: {e}"
            retryable = True
        if not retryable or attempt == retries:
            break
        time.sleep(min(8.0, 0.25 * (2 ** attempt)))
    raise SnapshotError(last_err)


def http_get_json(url, timeout, retries):
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise SnapshotError(f"unsupported URL scheme: {url}")
    last_err = "request failed"
    for attempt in range(retries + 1):
        req = urllib.request.Request(
            url, headers={"Accept": "application/json",
                          "User-Agent": USER_AGENT})
        retryable = False
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise SnapshotError("KEV response too large")
                try:
                    return json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as e:
                    raise SnapshotError(f"invalid JSON from {url}: {e}") from e
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code} from {url}"
            retryable = e.code == 429 or 500 <= e.code <= 599
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = f"network error for {url}: {e}"
            retryable = True
        if not retryable or attempt == retries:
            break
        time.sleep(min(8.0, 0.25 * (2 ** attempt)))
    raise SnapshotError(last_err)


def split_purl(purl):
    """Return (base_purl_without_version, version_or_None)."""
    if not isinstance(purl, str):
        return None, None
    p = purl.strip()
    if not p.startswith("pkg:") or len(p) <= 4:
        return None, None
    body = p[4:].split("#", 1)[0].split("?", 1)[0]
    slash = body.rfind("/")
    at = body.rfind("@")
    version = None
    if at > slash:
        version = body[at + 1:] or None
        body = body[:at]
    if not body or "/" not in body:
        return None, None
    return "pkg:" + body, version


def osv_records_from_data(data, source):
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        if "vulns" in data and isinstance(data["vulns"], list):
            records = data["vulns"]
        elif "vulnerabilities" in data and isinstance(data["vulnerabilities"], list):
            records = data["vulnerabilities"]
        elif "id" in data:
            records = [data]
        else:
            raise SnapshotError(f"{source}: no OSV records found")
    else:
        raise SnapshotError(f"{source}: expected OSV JSON object or array")
    out = []
    for r in records:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not r["id"]:
            raise SnapshotError(f"{source}: OSV record missing string 'id'")
        out.append(r)
    return out


def merge_records(store, records, source):
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("id"), str) \
                or not record["id"]:
            raise SnapshotError(f"{source}: OSV record missing string 'id'")
        rid = record["id"]
        key = canonical(record)
        if rid in store and store[rid] != key:
            raise SnapshotError(
                f"{source}: conflicting duplicate OSV record id {rid}")
        store[rid] = key


def sbom_queries(path):
    data = json.loads(read_bounded(path).decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("components"), list):
        raise SnapshotError(f"{path}: not a CycloneDX SBOM with components")
    queries = {}
    skipped = 0
    for comp in data["components"]:
        if not isinstance(comp, dict):
            skipped += 1
            continue
        purl = comp.get("purl")
        base, purl_version = split_purl(purl)
        if not base:
            skipped += 1
            continue
        version = comp.get("version")
        if not isinstance(version, str) or not version:
            version = purl_version
        q = {"package": {"purl": base}}
        if version:
            q["version"] = version
        queries.setdefault(canonical(q), q)
    return list(queries.values()), skipped


def query_osv_all(url, queries, timeout, retries):
    records = {}
    for q in queries:
        query = dict(q)
        seen_tokens = set()
        for _ in range(MAX_PAGES):
            resp = http_post_json(url, query, timeout, retries)
            if not isinstance(resp, dict):
                raise SnapshotError("OSV response is not a JSON object")
            vulns = resp.get("vulns", [])
            if not isinstance(vulns, list):
                raise SnapshotError("OSV response 'vulns' is not an array")
            merge_records(records, vulns, "OSV response")
            token = resp.get("next_page_token")
            if not token:
                break
            if not isinstance(token, str) or token in seen_tokens:
                raise SnapshotError("OSV pagination token missing or repeated")
            seen_tokens.add(token)
            query = dict(q)
            query["page_token"] = token
        else:
            raise SnapshotError("OSV pagination limit exceeded")
    return records


def normalize_kev(data, source):
    if not isinstance(data, dict):
        raise SnapshotError(f"{source}: KEV snapshot must be a JSON object")
    date = data.get("dateReleased")
    if not isinstance(date, str) or not date:
        date = data.get("date")
    if not isinstance(date, str) or not date.strip():
        raise SnapshotError(f"{source}: KEV snapshot missing dateReleased/date")
    out = dict(data)
    vulns = out.get("vulnerabilities")
    if vulns is not None:
        if not isinstance(vulns, list):
            raise SnapshotError(f"{source}: KEV vulnerabilities must be an array")
        if all(isinstance(v, dict) for v in vulns):
            try:
                out["vulnerabilities"] = sorted(
                    vulns, key=lambda v: (str(v.get("cveID", "")),
                                          canonical(v)))
            except TypeError as e:
                raise SnapshotError(f"{source}: invalid KEV entries") from e
        else:
            raise SnapshotError(f"{source}: KEV vulnerabilities must be objects")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Build deterministic offline OSV/KEV snapshots for "
                    "cra-kit check (optional helper; the cra-kit binary "
                    "itself makes no network requests).")
    ap.add_argument("--sbom", metavar="FILE",
                    help="CycloneDX SBOM whose component purls are queried "
                         "against the OSV API")
    ap.add_argument("--osv-json", action="append", default=[], metavar="FILE",
                    help="merge an existing OSV JSON file (repeatable)")
    ap.add_argument("--osv-out", default=".crakit/vuln.json", metavar="FILE",
                    help="OSV snapshot output path (default: .crakit/vuln.json)")
    ap.add_argument("--fetch-kev", action="store_true",
                    help="fetch the CISA KEV feed and write --kev-out")
    ap.add_argument("--kev-json", metavar="FILE",
                    help="normalize a local CISA KEV JSON file instead of fetching")
    ap.add_argument("--kev-out", default=".crakit/kev.json", metavar="FILE",
                    help="KEV snapshot output path (default: .crakit/kev.json)")
    ap.add_argument("--offline", action="store_true",
                    help="forbid network access (only merge/normalize local inputs)")
    ap.add_argument("--osv-url", default=DEFAULT_OSV_URL, metavar="URL",
                    help="OSV query endpoint (default: %(default)s)")
    ap.add_argument("--kev-url", default=DEFAULT_KEV_URL, metavar="URL",
                    help="CISA KEV feed URL (default: %(default)s)")
    ap.add_argument("--timeout", type=float, default=20.0, metavar="SEC",
                    help="per-request timeout in seconds (default: 20)")
    ap.add_argument("--retries", type=int, default=2, metavar="N",
                    help="retries for transient network errors (default: 2)")
    args = ap.parse_args(argv)

    if args.timeout <= 0:
        ap.error("--timeout must be positive")
    if args.retries < 0:
        ap.error("--retries must be >= 0")
    if args.kev_json and args.fetch_kev:
        ap.error("use either --kev-json or --fetch-kev, not both")
    if args.offline and (args.sbom or args.fetch_kev):
        ap.error("--offline cannot be combined with --sbom or --fetch-kev")
    do_osv = bool(args.sbom or args.osv_json)
    do_kev = bool(args.kev_json or args.fetch_kev)
    if not do_osv and not do_kev:
        ap.error("nothing to do: provide --sbom/--osv-json and/or "
                 "--kev-json/--fetch-kev")

    try:
        osv_store = {}
        queries = []
        skipped = 0
        for path in args.osv_json:
            try:
                data = json.loads(read_bounded(path).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                raise SnapshotError(f"{path}: invalid JSON: {e}") from e
            merge_records(osv_store, osv_records_from_data(data, path), path)
        if args.sbom:
            queries, skipped = sbom_queries(args.sbom)
            if not args.offline:
                fetched = query_osv_all(args.osv_url, queries,
                                        args.timeout, args.retries)
                for rid, key in fetched.items():
                    if rid in osv_store and osv_store[rid] != key:
                        raise SnapshotError(
                            "OSV API/local input: conflicting duplicate "
                            f"OSV record id {rid}")
                    osv_store[rid] = key
        osv_text = None
        if do_osv:
            records = [json.loads(v) for _, v in sorted(osv_store.items())]
            osv_text = pretty(records)

        kev_text = None
        kev_count = 0
        kev_date = ""
        if do_kev:
            if args.kev_json:
                try:
                    kdata = json.loads(read_bounded(args.kev_json).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as e:
                    raise SnapshotError(f"{args.kev_json}: invalid JSON: {e}") from e
                kev = normalize_kev(kdata, args.kev_json)
            else:
                kev = normalize_kev(http_get_json(args.kev_url, args.timeout,
                                                  args.retries), args.kev_url)
            kev_text = pretty(kev)
            kev_date = kev.get("dateReleased") or kev.get("date") or ""
            kev_count = len(kev.get("vulnerabilities", []) or [])

        if osv_text is not None:
            write_atomic(args.osv_out, osv_text)
            nrec = len(json.loads(osv_text))
            print(f"osv: {nrec} record(s) from {len(queries)} queried "
                  f"component(s), {skipped} without purl skipped -> {args.osv_out}")
        if kev_text is not None:
            write_atomic(args.kev_out, kev_text)
            print(f"kev: {kev_count} entries (date {kev_date}) -> {args.kev_out}")
    except SnapshotError as e:
        print(f"refresh_snapshots: FAIL — {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
