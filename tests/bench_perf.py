#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Performance benchmark: ~50k LOC firmware SBOM generation.

Invocation: python3 tests/bench_perf.py BIN SRC BLD
  BIN  path to the built cra-kit binary
  SRC  repository source directory
  BLD  build directory

Generates a temporary 400-file / 50,000-line firmware workload with a GNU
ld-style linker map, compile_commands.json, and object files, then runs
`cra-kit sbom` and checks wall time, peak RSS, and component count.
"""
import json
import os
import subprocess
import sys
import tempfile
import time

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    resource = None

N_FILES = 400
LINES_PER_FILE = 125
N_ARCHIVE_MEMBERS = 5

MIN_COMPONENTS = 400
MAX_ELAPSED_S = 60.0
MAX_RSS_MB = 50.0


def fail(msg):
    print(f"bench_perf: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_gnu_time(text):
    """Parse GNU time -v output. Returns (elapsed_seconds, rss_kb) or Nones."""
    elapsed = None
    rss_kb = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Maximum resident set size (kbytes):"):
            try:
                rss_kb = float(s.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif s.startswith("Elapsed (wall clock) time"):
            try:
                val = s.rsplit("):", 1)[1].strip()
            except IndexError:
                continue
            parts = val.split(":")
            try:
                if len(parts) == 3:
                    elapsed = (float(parts[0]) * 3600.0 +
                               float(parts[1]) * 60.0 + float(parts[2]))
                elif len(parts) == 2:
                    elapsed = float(parts[0]) * 60.0 + float(parts[1])
                else:
                    elapsed = float(parts[0])
            except ValueError:
                elapsed = None
    return elapsed, rss_kb


def run_measured(cmd, cwd, env, td):
    """Run cmd, returning (CompletedProcess, elapsed_s, peak_rss_kb)."""
    gnu_time = "/usr/bin/time"
    if os.path.exists(gnu_time):
        tfile = os.path.join(td, ".time.txt")
        try:
            with open(tfile, "wb") as tf:
                proc = subprocess.run([gnu_time, "-v", "-o", tfile] + cmd,
                                      cwd=cwd, env=env, capture_output=True,
                                      text=True)
            with open(tfile, "r", encoding="utf-8", errors="replace") as f:
                elapsed, rss_kb = parse_gnu_time(f.read())
            if elapsed is not None and rss_kb is not None:
                return proc, elapsed, rss_kb
        except OSError:
            pass

    start = time.monotonic()
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    elapsed = time.monotonic() - start
    rss_kb = None
    if resource is not None:
        try:
            rss_kb = float(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
        except (AttributeError, OSError):
            rss_kb = None
    return proc, elapsed, rss_kb


def main():
    if len(sys.argv) != 4:
        print("usage: python3 tests/bench_perf.py BIN SRC BLD", file=sys.stderr)
        sys.exit(2)
    bin_path, src_dir_arg, bld_dir_arg = sys.argv[1], sys.argv[2], sys.argv[3]
    bin_path = os.path.abspath(bin_path)
    _ = (os.path.abspath(src_dir_arg), os.path.abspath(bld_dir_arg))
    if not os.path.isfile(bin_path):
        fail(f"binary not found: {bin_path}")

    env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")

    with tempfile.TemporaryDirectory(prefix="cra-bench-") as td:
        src_dir = os.path.join(td, "src")
        build_dir = os.path.join(td, "build")
        lib_dir = os.path.join(td, "lib")
        os.makedirs(src_dir)
        os.makedirs(build_dir)
        os.makedirs(lib_dir)

        map_lines = [
            "Archive member included to satisfy reference by file (symbol)",
            "",
        ]
        for k in range(N_ARCHIVE_MEMBERS):
            map_lines.append(f" {lib_dir}/libfoo.a(member{k}.o)")
        map_lines += [
            "",
            "Memory Configuration",
            "",
            "Linker script and memory map",
            "",
        ]

        ccdb_entries = []
        for i in range(N_FILES):
            c_name = f"mod_{i:03d}.c"
            obj_name = f"obj{i}.o"

            body = [
                f"/* benchmark firmware module {i:03d} */",
                f"int mod_{i:03d}_counter = {i};",
            ]
            for j in range(LINES_PER_FILE - len(body)):
                body.append(f"int mod_{i:03d}_fn_{j:03d}(int x) {{ return x + {j}; }}")
            with open(os.path.join(src_dir, c_name), "w", encoding="ascii") as f:
                f.write("\n".join(body) + "\n")

            obj_blob = (f"BENCH-OBJ-{i} ".encode("ascii") * 512)[:4096]
            obj_path = os.path.join(build_dir, obj_name)
            with open(obj_path, "wb") as f:
                f.write(obj_blob)

            ccdb_entries.append({
                "directory": td,
                "file": f"src/{c_name}",
                "command": f"cc -c src/{c_name} -o build/{obj_name}",
            })
            map_lines.append(
                f" .text 0x0000000000001000 0x0000000000000040 {obj_path}")

        map_path = os.path.join(td, "firmware.map")
        with open(map_path, "w", encoding="ascii") as f:
            f.write("\n".join(map_lines) + "\n")

        ccdb_path = os.path.join(td, "compile_commands.json")
        with open(ccdb_path, "w", encoding="ascii") as f:
            json.dump(ccdb_entries, f, indent=1)
            f.write("\n")

        out_path = os.path.join(td, "sbom.cdx.json")
        cmd = [bin_path, "sbom", "--map", map_path,
               "--ccdb", ccdb_path, "--cdx", out_path]
        proc, elapsed, rss_kb = run_measured(cmd, td, env, td)

        if proc.returncode != 0:
            fail(f"cra-kit sbom exited {proc.returncode}: "
                 f"{proc.stderr.strip() or proc.stdout.strip()}")
        try:
            with open(out_path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as exc:
            fail(f"cannot read CycloneDX output {out_path}: {exc}")
        components = doc.get("components")
        if not isinstance(components, list):
            fail("CycloneDX output has no components array")
        n_components = len(components)
        if n_components < MIN_COMPONENTS:
            fail(f"only {n_components} components, expected >= {MIN_COMPONENTS}")

        rss_mb = None
        if rss_kb is None:
            print(f"perf: 50kLOC workload: {n_components} components "
                  f"in {elapsed:.2f} s, peak RSS n/a")
            print("bench_perf: warning: peak RSS unavailable; skipping RSS assertion",
                  file=sys.stderr)
        else:
            rss_mb = rss_kb / 1024.0
            print(f"perf: 50kLOC workload: {n_components} components "
                  f"in {elapsed:.2f} s, peak RSS {rss_mb:.1f} MB")

        if elapsed >= MAX_ELAPSED_S:
            fail(f"elapsed {elapsed:.2f} s is not < {MAX_ELAPSED_S:.0f} s")
        if rss_mb is not None and rss_mb >= MAX_RSS_MB:
            fail(f"peak RSS {rss_mb:.1f} MB is not < {MAX_RSS_MB:.0f} MB")


if __name__ == "__main__":
    main()
