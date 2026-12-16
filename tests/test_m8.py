#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M8: non-GNU map fallback (ARM armlink/Keil, IAR) + ELF32/big-endian Build-ID."""
import json, os, pathlib, struct, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")
ARM = f"{SRC}/tests/data/map_arm_gcc.map"

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env, capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def note(desc, e):
    pad = b"\x00" * ((4 - len(desc) % 4) % 4)
    return struct.pack(e + "III", 4, len(desc), 3) + b"GNU\x00" + desc + pad

def elf64(desc, endian):
    e = ">" if endian == "be" else "<"
    ident = b"\x7fELF" + bytes([2, 2 if e == ">" else 1, 1, 0]) + b"\x00" * 8
    nt = note(desc, e)
    phoff, phentsize = 64, 56
    noff = phoff + phentsize
    eh = ident + struct.pack(e + "HHIQQQIHHHHHH", 2, 183, 1, 0, phoff, 0, 0, 64,
                             phentsize, 1, 0, 0, 0)
    ph = struct.pack(e + "IIQQQQQQ", 4, 4, noff, 0, 0, len(nt), len(nt), 4)
    return eh + ph + nt

def elf32(desc, endian):
    e = ">" if endian == "be" else "<"
    ident = b"\x7fELF" + bytes([1, 2 if e == ">" else 1, 1, 0]) + b"\x00" * 8
    nt = note(desc, e)
    phoff, phentsize = 52, 32
    noff = phoff + phentsize
    eh = ident + struct.pack(e + "HHIIIIIHHHHHH", 2, 40, 1, 0, phoff, 0, 0, 52,
                             phentsize, 1, 0, 0, 0)
    ph = struct.pack(e + "IIIIIIII", 4, noff, 0, 0, len(nt), len(nt), 4, 4)
    return eh + ph + nt

def build_id_prop(path):
    d = json.loads(pathlib.Path(path).read_text())
    props = {p["name"]: p["value"] for p in d["metadata"]["component"].get("properties", [])}
    return props.get("cra:elf-build-id")

with tempfile.TemporaryDirectory() as td:
    # --- big-endian ELF64, little-endian ELF32, big-endian ELF32 ---
    cases = [
        ("be64.elf", elf64(bytes.fromhex("deadbeef"), "be"), "deadbeef"),
        ("le32.elf", elf32(bytes.fromhex("cafebabe"), "le"), "cafebabe"),
        ("be32.elf", elf32(bytes.fromhex("01020304"), "be"), "01020304"),
    ]
    for name, blob, expect_id in cases:
        pathlib.Path(td, name).write_bytes(blob)
        out = name + ".cdx.json"
        r = run(["sbom", "--map", ARM, "--binary", name, "--cdx", out], td, 0)
        got = build_id_prop(pathlib.Path(td, out))
        assert got == expect_id, (name, got, r.stdout, r.stderr)

    # --- ARM armlink (Keil) map fallback ---
    run(["sbom", "--map", f"{SRC}/tests/data/map_keil_armlink.map",
         "--cdx", "keil.json"], td, 0)
    d = json.loads(pathlib.Path(td, "keil.json").read_text())
    names = {c["name"] for c in d["components"]}
    assert names == {"startup.o", "main.o", "libc_nano.a(printf.o)",
                     "libc_nano.a(malloc.o)", "driver.o"}, names

    # --- IAR-style generic map fallback ---
    run(["sbom", "--map", f"{SRC}/tests/data/map_iar_generic.map",
         "--cdx", "iar.json"], td, 0)
    d = json.loads(pathlib.Path(td, "iar.json").read_text())
    names = {c["name"] for c in d["components"]}
    assert names == {"startup.o", "main.o", "dl7M_tln.a(printf.o)", "driver.o"}, names

    # GNU maps still parsed by the GNU parser (regression)
    run(["sbom", "--map", ARM, "--cdx", "arm.json"], td, 0)
    d = json.loads(pathlib.Path(td, "arm.json").read_text())
    assert len(d["components"]) >= 4

print("m8 integration: all assertions passed")
