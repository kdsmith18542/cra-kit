#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M15: dedicated Keil/armlink + IAR linker-map parsers and ELF metadata."""
import hashlib, json, os, pathlib, platform, struct, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")

def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r

def props_of(cdx_path):
    d = json.loads(pathlib.Path(cdx_path).read_text())
    return {p["name"]: p["value"]
            for p in d["metadata"]["component"].get("properties", [])}

def components_of(cdx_path):
    d = json.loads(pathlib.Path(cdx_path).read_text())
    return d.get("components", [])

def make_ar(path, members):
    """members: list of (name, bytes). Minimal GNU ar archive."""
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        hdr = bytearray(b" " * 60)
        nm = (name + "/").encode()
        hdr[0:len(nm)] = nm
        size = str(len(data)).encode()
        hdr[48:48 + len(size)] = size
        hdr[58:60] = b"`\n"
        out += hdr + data
        if len(data) & 1:
            out += b"\n"
    pathlib.Path(path).write_bytes(bytes(out))

def has_pt_dynamic(path):
    data = pathlib.Path(path).read_bytes()
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return False
    cls, enc = data[4], data[5]
    e = "<" if enc == 1 else ">"
    if cls == 2:
        if len(data) < 64:
            return False
        phoff = struct.unpack_from(e + "Q", data, 32)[0]
        phentsize = struct.unpack_from(e + "H", data, 54)[0]
        phnum = struct.unpack_from(e + "H", data, 56)[0]
    elif cls == 1:
        phoff = struct.unpack_from(e + "I", data, 28)[0]
        phentsize = struct.unpack_from(e + "H", data, 42)[0]
        phnum = struct.unpack_from(e + "H", data, 44)[0]
    else:
        return False
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + 4 > len(data):
            break
        if struct.unpack_from(e + "I", data, off)[0] == 2:
            return True
    return False

def align(n, a):
    return (n + a - 1) // a * a

def build_elf64_le_stripped(needed, runpath=None, rpath=None):
    """Synthetic ELF64 LE with PT_LOAD+PT_DYNAMIC and no section headers."""
    dynstr = bytearray()
    noffs = []
    for n in needed:
        noffs.append(len(dynstr))
        dynstr += n.encode() + b"\x00"
    rp_off = None
    if runpath is not None:
        rp_off = len(dynstr)
        dynstr += runpath.encode() + b"\x00"
    rpath_off = None
    if rpath is not None:
        rpath_off = len(dynstr)
        dynstr += rpath.encode() + b"\x00"

    phoff = 64
    phnum = 2
    dynstr_off = phoff + phnum * 56
    dyn_off = align(dynstr_off + len(dynstr), 8)
    nent = len(needed) + 3  # strtab + strsz + null
    if runpath is not None:
        nent += 1
    if rpath is not None:
        nent += 1
    dyn_size = nent * 16
    total = dyn_off + dyn_size

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    eh = ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, phoff, 0, 0,
                             64, 56, phnum, 0, 0, 0)
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000,
                          total, total, 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, 0x1000 + dyn_off,
                         0x1000 + dyn_off, dyn_size, dyn_size, 8)

    dyn = bytearray()
    for off in noffs:
        dyn += struct.pack("<QQ", 1, off)
    if rp_off is not None:
        dyn += struct.pack("<QQ", 29, rp_off)
    if rpath_off is not None:
        dyn += struct.pack("<QQ", 15, rpath_off)
    dyn += struct.pack("<QQ", 5, 0x1000 + dynstr_off)
    dyn += struct.pack("<QQ", 10, len(dynstr))
    dyn += struct.pack("<QQ", 0, 0)
    assert len(dyn) == dyn_size, (len(dyn), dyn_size)

    blob = bytearray(eh + ph_load + ph_dyn + dynstr)
    blob += b"\x00" * (dyn_off - len(blob))
    blob += dyn
    assert len(blob) == total
    return bytes(blob)

def build_elf32_be(needed, rpath, comment):
    """Synthetic big-endian ELF32 with RPATH + .comment, using extended
    section numbering (e_shnum=0, e_shstrndx=SHN_XINDEX)."""
    dynstr = bytearray()
    noffs = []
    for n in needed:
        noffs.append(len(dynstr))
        dynstr += n.encode() + b"\x00"
    rp_off = len(dynstr)
    dynstr += rpath.encode() + b"\x00"

    phoff = 52
    phnum = 2
    dynstr_off = phoff + phnum * 32
    dyn_off = align(dynstr_off + len(dynstr), 4)
    nent = len(needed) + 4  # strtab, strsz, rpath, null
    dyn_size = nent * 8
    comment_off = dyn_off + dyn_size
    shstr = b"\x00.comment\x00.shstrtab\x00"
    shstr_off = align(comment_off + len(comment), 4)
    shoff = align(shstr_off + len(shstr), 4)
    shnum = 3
    total = shoff + shnum * 40

    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
    # Extended numbering: e_shnum=0, e_shstrndx=SHN_XINDEX (0xffff)
    eh = ident + struct.pack(">HHIIIIIHHHHHH", 3, 40, 1, 0, phoff, shoff, 0,
                             52, 32, phnum, 40, 0, 0xffff)
    ph_load = struct.pack(">IIIIIIII", 1, 0, 0x1000, 0x1000,
                          total, total, 5, 0x1000)
    ph_dyn = struct.pack(">IIIIIIII", 2, dyn_off, 0x1000 + dyn_off,
                         0x1000 + dyn_off, dyn_size, dyn_size, 6, 4)

    dyn = bytearray()
    for off in noffs:
        dyn += struct.pack(">II", 1, off)
    dyn += struct.pack(">II", 15, rp_off)
    dyn += struct.pack(">II", 5, 0x1000 + dynstr_off)
    dyn += struct.pack(">II", 10, len(dynstr))
    dyn += struct.pack(">II", 0, 0)
    assert len(dyn) == dyn_size

    sh_null = struct.pack(">IIIIIIIIII", 0, 0, 0, 0, 0, shnum, 2, 0, 0, 0)
    sh_comment = struct.pack(">IIIIIIIIII", 1, 1, 0, 0, comment_off,
                             len(comment), 0, 0, 1, 0)
    sh_shstr = struct.pack(">IIIIIIIIII", 10, 3, 0, 0, shstr_off,
                           len(shstr), 0, 0, 1, 0)

    blob = bytearray(eh + ph_load + ph_dyn + dynstr)
    blob += b"\x00" * (dyn_off - len(blob))
    blob += dyn
    assert len(blob) == comment_off
    blob += comment
    blob += b"\x00" * (shstr_off - len(blob))
    blob += shstr
    blob += b"\x00" * (shoff - len(blob))
    blob += sh_null + sh_comment + sh_shstr
    assert len(blob) == total
    return bytes(blob)

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)

    # ---------- Keil/armlink dedicated parser ----------
    pathlib.Path(td, "src").mkdir()
    pathlib.Path(td, "lib").mkdir()
    main_bytes = b"main-object-bytes"
    startup_bytes = b"startup-object-bytes"
    sin_bytes = b"sin-object-bytes"
    pathlib.Path(td, "src/main.o").write_bytes(main_bytes)
    pathlib.Path(td, "src/startup.o").write_bytes(startup_bytes)
    make_ar(pathlib.Path(td, "lib/libm.a"), [("sin.o", sin_bytes)])

    arm_map = r"""ARM Linker, 6.21

Memory Map of the image

  Load Region LR_IROM1 (Base: 0x08000000, Size: 0x00000400, Max: 0x00080000, ABSOLUTE)

Image component sizes


      Code (inc. data)   RO Data    RW Data    ZI Data      Debug   Object Name

        104          12          0          4          0        512   src/main.o
         64           0          0          0          0        128   src/startup.o
    ----------------------------------------------------------------------
        168          12          0          4          0        640   Object Totals
          0           0          0          0          0          0   (incl. Generated)
    ----------------------------------------------------------------------

      Code (inc. data)   RO Data    RW Data    ZI Data      Debug   Library Member Name

         36           0          0          4          0          0   C:\Keil\ARM\lib\libc_nano.a(printf.o)
         28           0          0          0          0          0   lib/libm.a(sin.o)
    ----------------------------------------------------------------------
         64           0          0          4          0          0   Library Totals
    ----------------------------------------------------------------------
      Code (inc. data)   RO Data    RW Data    ZI Data      Debug   Library Name

         64           0          0          4          0          0   libc_nano.a
    ======================================================================
        232          12          0          8          0        640   Grand Totals
          ...                                                        (incl. Static Images)

Removing Unused input sections from the image.

    Removing src/main.o(.text.dead), (4 bytes).
    Removing C:\Keil\ARM\lib\libc_nano.a(printf.o)(i.fmt), (2 bytes).
    Removing src/removed_only.o(i.dead), (12 bytes).
    Removing lib/libdead.a(objdead.o)(i.dead), (8 bytes).
"""
    # Exercise CRLF handling too.
    pathlib.Path(td, "arm.map").write_bytes(arm_map.replace("\n", "\r\n").encode())
    run(["sbom", "--map", "arm.map", "--binary", BIN, "--cdx", "arm.cdx.json"], td, 0)
    comps = components_of(tdp / "arm.cdx.json")
    names = {c["name"] for c in comps}
    assert len(comps) == 4, (len(comps), names)
    assert names == {"main.o", "startup.o", "libc_nano.a(printf.o)",
                     "libm.a(sin.o)"}, names
    raw_arm = (tdp / "arm.cdx.json").read_text()
    for gone in ("removed_only.o", "libdead.a", "objdead.o"):
        assert gone not in raw_arm, gone
    by_name = {c["name"]: c for c in comps}
    main_sha = hashlib.sha256(main_bytes).hexdigest()
    sin_sha = hashlib.sha256(sin_bytes).hexdigest()
    main_c = by_name["main.o"]
    assert main_c.get("hashes", [{}])[0].get("content") == main_sha, main_c
    main_props = {p["name"]: p["value"] for p in main_c.get("properties", [])}
    assert main_props.get("cra:hash-status") == "hashed-object", main_props
    libm_c = by_name["libm.a(sin.o)"]
    assert libm_c.get("hashes", [{}])[0].get("content") == sin_sha, libm_c
    libm_props = {p["name"]: p["value"] for p in libm_c.get("properties", [])}
    assert libm_props.get("cra:hash-status") == "hashed-archive-member", libm_props
    root = json.loads((tdp / "arm.cdx.json").read_text())["metadata"]["component"]
    assert len(root.get("hashes", [])) == 2, root

    # ---------- IAR ILINK dedicated parser ----------
    make_ar(pathlib.Path(td, "lib/libfoo.a"),
            [("member.o", b"member-bytes"), ("printf.o", b"printf-bytes")])
    iar_map = """IAR ELF Linker V9.20.1.4/W32 for ARM

*** MODULE SUMMARY

    Module                              ro code  ro data  rw data
    ------                              -------  -------  -------
    main.o                                     104        0        4
    startup.o                                   64        0        0
    driver.o [1]                                 8        0        0
    lib/libfoo.a:  [2]
      member.o                                  36        0        0
      printf.o                                  28        4        0
    lib/libfoo.a:  [3]
      member.o                                  36        0        0
    Total:                                    276        4        4
    Grand Total:                              276        4        4

*** ENTRY LIST
    Entry          Address   Size  Type   Object
    Reset_Handler  0x08000000  0x40 Code  banner_only.o
    banner_only.o
"""
    pathlib.Path(td, "iar.map").write_text(iar_map)
    run(["sbom", "--map", "iar.map", "--cdx", "iar.cdx.json"], td, 0)
    comps = components_of(tdp / "iar.cdx.json")
    names = {c["name"] for c in comps}
    assert len(comps) == 5, (len(comps), names)
    assert names == {"main.o", "startup.o", "driver.o",
                     "libfoo.a(member.o)", "libfoo.a(printf.o)"}, names
    raw_iar = (tdp / "iar.cdx.json").read_text()
    assert "banner_only.o" not in raw_iar, raw_iar
    assert "Total" not in names
    by_name = {c["name"]: c for c in comps}
    member_c = by_name["libfoo.a(member.o)"]
    assert member_c.get("hashes", [{}])[0].get("content") == \
        hashlib.sha256(b"member-bytes").hexdigest(), member_c

    # ---------- unknown map format still uses generic fallback ----------
    pathlib.Path(td, "custom.map").write_text(
        "some custom linker output\n"
        "    build/foo.o\n"
        "    libx.a(bar.o)\n")
    run(["sbom", "--map", "custom.map", "--cdx", "custom.cdx.json"], td, 0)
    names = {c["name"] for c in components_of(tdp / "custom.cdx.json")}
    assert names == {"foo.o", "libx.a(bar.o)"}, names

    # ---------- fail-closed on over-long line ----------
    pathlib.Path(td, "overlong.map").write_text(
        "ARM Linker\nImage component sizes\nObject Name\n" +
        "1 2 3 " + ("x" * 9000) + "\n")
    run(["sbom", "--map", "overlong.map", "--cdx", "overlong.cdx.json"],
        td, expect=2)

    # ---------- ELF metadata from real built binary ----------
    run(["sbom", "--binary", BIN, "--cdx", "real.cdx.json"], td, 0)
    rp = props_of(tdp / "real.cdx.json")
    if has_pt_dynamic(BIN):
        needed = rp.get("cra:elf-needed", "")
        assert needed, "dynamic ELF missing cra:elf-needed"
        nlist = needed.split(",")
        assert nlist == sorted(nlist), nlist
        libc_name, _ = platform.libc_ver()
        if libc_name == "glibc":
            assert "libc.so.6" in nlist, (needed, platform.libc_ver())
    else:
        print("m15: skip cra:elf-needed assertion (static binary, no PT_DYNAMIC)")
    producer = rp.get("cra:elf-producer", "")
    assert ("GCC" in producer or "clang" in producer.lower()), producer

    # ---------- non-ELF binary: no ELF metadata keys, SBOM still succeeds ----------
    pathlib.Path(td, "notelf.bin").write_bytes(b"plain firmware blob\n" * 16)
    run(["sbom", "--binary", "notelf.bin", "--cdx", "notelf.cdx.json"], td, 0)
    rp = props_of(tdp / "notelf.cdx.json")
    for k in ("cra:elf-needed", "cra:elf-runpath", "cra:elf-producer",
              "cra:elf-build-id"):
        assert k not in rp, (k, rp)
    root = json.loads((tdp / "notelf.cdx.json").read_text())["metadata"]["component"]
    assert any(h["alg"] == "SHA-256" for h in root.get("hashes", [])), root

    # ---------- synthetic stripped ELF64 LE: PT_DYNAMIC only ----------
    blob = build_elf64_le_stripped(
        ["libm.so.6", "libc.so.6", "libm.so.6"],
        runpath="/opt/runpath/lib:/usr/lib",
        rpath="/ignored/rpath")
    pathlib.Path(td, "stripped64.elf").write_bytes(blob)
    run(["sbom", "--binary", "stripped64.elf", "--cdx", "stripped64.cdx.json"],
        td, 0)
    rp = props_of(tdp / "stripped64.cdx.json")
    assert rp.get("cra:elf-needed") == "libc.so.6,libm.so.6", rp
    assert rp.get("cra:elf-runpath") == "/opt/runpath/lib:/usr/lib", rp
    assert "cra:elf-producer" not in rp, rp

    # ---------- optional ELF DT_NEEDED dependency components ----------
    run(["sbom", "--binary", "stripped64.elf", "--elf-deps",
         "--cdx", "elfdeps.cdx.json", "--spdx", "elfdeps.spdx.json"], td, 0)
    d = json.loads((tdp / "elfdeps.cdx.json").read_text())
    names = {c["name"] for c in d["components"]}
    assert names == {"libc.so.6", "libm.so.6"}, names
    rootref = d["metadata"]["component"]["bom-ref"]
    deps = {x["ref"]: x["dependsOn"] for x in d["dependencies"]}
    refs = [c["bom-ref"] for c in d["components"]]
    assert len(set(refs)) == 2, refs
    for c in d["components"]:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        assert props.get("cra:origin") == "elf-needed", c
        assert props.get("cra:identity") == "unknown", c
        assert props.get("cra:elf-needed") == "true", c
        assert c["bom-ref"] in deps[rootref], c
        assert c["bom-ref"] != rootref, c
    s = json.loads((tdp / "elfdeps.spdx.json").read_text())
    assert {"libc.so.6", "libm.so.6"} <= {p["name"] for p in s["packages"]}, s
    rels = {(x["spdxElementId"], x["relationshipType"], x["relatedSpdxElement"])
            for x in s["relationships"]}
    for i in range(2):
        assert ("SPDXRef-Package-root", "DEPENDS_ON",
                f"SPDXRef-Package-ElfNeeded-{i}") in rels, rels
    # --elf-deps requires --binary and a valid ELF binary
    run(["sbom", "--map", "arm.map", "--elf-deps", "--cdx", "x.cdx.json"],
        td, expect=3)
    pathlib.Path(td, "notelf2.bin").write_bytes(b"junk")
    run(["sbom", "--binary", "notelf2.bin", "--elf-deps", "--cdx", "x.cdx.json"],
        td, expect=2)
    # directory paths are rejected as non-regular inputs
    pathlib.Path(td, "adir").mkdir()
    run(["sbom", "--binary", "adir", "--cdx", "x.cdx.json"], td, expect=2)
    run(["sbom", "--map", "adir", "--cdx", "x.cdx.json"], td, expect=2)

    # ---------- synthetic ELF32 big-endian: RPATH + .comment + ext shnum ----------
    comment = (b"\x00  GCC: (BE) 12.2.0 \x00\n\x00"
               b"some\x01bad\x00clang version 17.0.0\x00")
    blob = build_elf32_be(["libc.so.6"], "/be/rpath", comment)
    pathlib.Path(td, "be32.elf").write_bytes(blob)
    run(["sbom", "--binary", "be32.elf", "--cdx", "be32.cdx.json"], td, 0)
    rp = props_of(tdp / "be32.cdx.json")
    assert rp.get("cra:elf-needed") == "libc.so.6", rp
    assert rp.get("cra:elf-runpath") == "/be/rpath", rp
    assert rp.get("cra:elf-producer") == \
        "GCC: (BE) 12.2.0; clang version 17.0.0", rp

print("m15 integration: all assertions passed")
