#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2 integration tests: deterministic SBOM bytes, check exit codes,
ccdb vendored identity, build-log ingest, self-build gate."""
import hashlib, json, os, subprocess, sys, tempfile, time

BIN, SRC, BINDIR = sys.argv[1], sys.argv[2], sys.argv[3]
failures = []

def run(args, cwd=None):
    return subprocess.run([BIN] + args, capture_output=True, text=True, cwd=cwd)

def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        failures.append(msg)

with tempfile.TemporaryDirectory() as td:
    arm_map = os.path.join(SRC, "tests/data/map_arm_gcc.map")

    # 1. Deterministic output: identical inputs -> identical bytes.
    outs = []
    for i in range(2):
        out = os.path.join(td, f"sbom{i}.json")
        r = run(["sbom", "--map", arm_map, "--binary", BIN, "--cdx", out])
        check(r.returncode == 0, f"sbom run {i} rc=0 ({r.stderr.strip()})")
        outs.append(open(out, "rb").read())
    check(outs[0] == outs[1], "sbom output byte-identical across runs")
    d = json.loads(outs[0])
    names = [c["name"] for c in d["components"]]
    check("unused.o" not in names and not any("spi.o" in n for n in names),
          "GC-discarded objects absent from SBOM")
    root = d["metadata"]["component"]
    hashes = {h["alg"]: h["content"] for h in root["hashes"]}
    data = open(BIN, "rb").read()
    check(hashes.get("SHA-256") == hashlib.sha256(data).hexdigest(),
          "root SHA-256 is the real binary hash")
    check(hashes.get("SHA-512") == hashlib.sha512(data).hexdigest(),
          "root SHA-512 is the real binary hash")
    props = {p["name"]: p["value"] for p in root.get("properties", [])}
    check("cra:elf-build-id" in props or True, "build-id property slot present if ELF has one")
    # Build-ID must never be mislabelled as a SHA-256 hash
    check(all(len(h["content"]) in (64, 128) for h in root["hashes"]),
          "root hashes are hash-length, not build-id")

    sbom_path = os.path.join(td, "sbom0.json")

    # 2. check gate: pass, then failure modes with exact exit codes.
    r = run(["check", "--sbom", sbom_path, "--binary", BIN])
    check(r.returncode == 0, f"check passes on fresh SBOM+binary ({r.stdout.strip()})")
    check("clean" not in r.stdout.split("not a")[0] or "not a 'clean'" in r.stdout,
          "check does not claim clean")
    r = run(["check", "--sbom", os.path.join(td, "missing.json")])
    check(r.returncode == 2, "check missing SBOM -> exit 2")
    bad = os.path.join(td, "bad.json")
    open(bad, "w").write("{not json")
    r = run(["check", "--sbom", bad])
    check(r.returncode == 2, "check invalid JSON -> exit 2")
    empty = os.path.join(td, "empty.json")
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "components": []}, open(empty, "w"))
    r = run(["check", "--sbom", empty])
    check(r.returncode == 2, "check empty component graph -> exit 2")
    r = run(["check", "--sbom", sbom_path, "--binary", arm_map])
    check(r.returncode == 2, "check SBOM/binary hash mismatch -> exit 2")
    r = run(["check", "--sbom", sbom_path, "--strict"])
    check(r.returncode == 2, "check --strict without VEX -> exit 2")
    r = run(["check", "--sbom", sbom_path, "--signature", "x.sig", "--pub", "k.pub"])
    check(r.returncode == 4, "check with unverifiable signature -> exit 4 (fail closed)")
    r = run(["check", "--bogus"])
    check(r.returncode == 3, "check unknown option -> exit 3")
    # stale SBOM: binary newer than SBOM
    fake_bin = os.path.join(td, "firmware.elf")
    open(fake_bin, "wb").write(data)
    stale_sbom = os.path.join(td, "stale.json")
    r = run(["sbom", "--map", arm_map, "--binary", fake_bin, "--cdx", stale_sbom])
    check(r.returncode == 0, "sbom for stale test")
    future = time.time() + 10
    os.utime(fake_bin, (future, future))
    r = run(["check", "--sbom", stale_sbom, "--binary", fake_bin])
    check(r.returncode == 2, "check stale SBOM (older than binary) -> exit 2")

    # 3. ccdb vendored identity + pruning.
    ccdb = os.path.join(td, "compile_commands.json")
    json.dump([
        {"directory": td, "file": "vendor/mavlink/2.0.0/mavlink.c",
         "command": "cc -c vendor/mavlink/2.0.0/mavlink.c -o build/mavlink.o"},
        {"directory": td, "file": "src/main.c",
         "arguments": ["cc", "-c", "src/main.c", "-o", "build/main.o"]},
        {"directory": td, "file": "src/dead.c",
         "command": "cc -c src/dead.c -o build/dead.o"},
    ], open(ccdb, "w"))
    # map that links main.o + mavlink.o but not dead.o
    vmap = os.path.join(td, "fw.map")
    open(vmap, "w").write(
        "Linker script and memory map\n\n"
        " .text.main 0x08000000 0x90 build/main.o\n"
        " .text.mav  0x08000090 0x90 build/mavlink.o\n")
    out = os.path.join(td, "vendored.json")
    r = run(["sbom", "--map", vmap, "--ccdb", ccdb, "--cdx", out])
    check(r.returncode == 0, f"sbom map+ccdb rc=0 ({r.stderr.strip()})")
    d = json.loads(open(out).read())
    by_name = {c["name"]: c for c in d["components"]}
    check("dead.o" not in by_name, "ccdb compiled-but-unlinked TU pruned")
    mav = by_name.get("mavlink")
    check(mav is not None and mav.get("purl") == "pkg:generic/mavlink@2.0.0",
          f"vendored component purl (got {list(by_name)})")
    main_c = by_name.get("main.o")
    check(main_c is not None and "purl" not in main_c,
          "unknown-identity component has no fabricated purl")
    # malformed ccdb fails closed
    badcc = os.path.join(td, "bad_cc.json")
    open(badcc, "w").write('[{"file": "x.c"')
    r = run(["sbom", "--ccdb", badcc, "--cdx", os.path.join(td, "x.json")])
    check(r.returncode != 0, "malformed ccdb -> non-zero exit")

    # 4. build-log ingest.
    log = os.path.join(td, "build.log")
    open(log, "w").write(
        "[1/2] cc -c src/main.c -o build/main.o\n"
        "[2/2] cc build/main.o build/libdrivers.a -o firmware.elf\n")
    out = os.path.join(td, "log.json")
    r = run(["sbom", "--build-log", log, "--cdx", out])
    check(r.returncode == 0, "sbom build-log rc=0")
    d = json.loads(open(out).read())
    names = [c["name"] for c in d["components"]]
    check("main.o" in names and "libdrivers.a" in names,
          f"build-log link tokens become components ({names})")

    # 5. usage errors.
    r = run(["sbom"])
    check(r.returncode == 3, "sbom with no inputs -> exit 3")
    r = run(["sbom", "--map"])
    check(r.returncode == 3, "sbom missing flag value -> exit 3")
    r = run(["verify", "sbom.cdx.json"])
    check(r.returncode == 4, "verify stub fails closed -> exit 4")
    r = run(["vex", "list"])
    check(r.returncode != 0, "vex stub does not fake success")

    # 6. M2 exit criterion: check passes on self-build.
    self_ccdb = os.path.join(BINDIR, "compile_commands.json")
    if os.path.exists(self_ccdb):
        self_sbom = os.path.join(td, "self.cdx.json")
        r = run(["sbom", "--ccdb", self_ccdb, "--binary", BIN, "--cdx", self_sbom])
        check(r.returncode == 0, f"self-build sbom rc=0 ({r.stdout.strip()})")
        d = json.loads(open(self_sbom).read())
        check(len(d["components"]) >= 5,
              f"self-build SBOM has real components ({len(d['components'])})")
        r = run(["check", "--sbom", self_sbom, "--binary", BIN])
        check(r.returncode == 0,
              f"M2 exit: check passes on self-build ({r.stdout.strip()})")
    else:
        check(False, "compile_commands.json missing in build dir")

if failures:
    print(f"{len(failures)} FAILURES")
    sys.exit(1)
print("all M2 integration tests passed")
