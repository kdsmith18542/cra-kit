#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M14: package ownership enrichment (dpkg/apk/rpm) + Yocto SPDX import."""
import json, os, pathlib, subprocess, sys, tempfile

BIN, SRC, BLD = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, SOURCE_DATE_EPOCH="1797000000")


def run(args, cwd, expect=None):
    r = subprocess.run([BIN] + args, cwd=cwd, env=env,
                       capture_output=True, text=True)
    if expect is not None:
        assert r.returncode == expect, (args, r.returncode, r.stdout, r.stderr)
    return r


def write(path, text):
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def write_bytes(path, data):
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def make_ar(path, member, data):
    hdr = bytearray(b" " * 60)
    name = (member + "/").encode()
    hdr[:len(name)] = name
    size = str(len(data)).encode()
    hdr[48:48 + len(size)] = size
    hdr[58] = ord("`")
    hdr[59] = ord("\n")
    blob = bytearray(b"!<arch>\n") + hdr + data
    if len(data) & 1:
        blob += b"\n"
    write_bytes(path, bytes(blob))


def make_map(path, entries):
    body = "Linker script and memory map\n\n"
    for i, tok in enumerate(entries):
        body += f" .text.sec{i} 0x{0x1000 + i * 0x10:x} 0x10 {tok}\n"
    write(path, body)


def props(comp):
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def comp_by_file(cdx, fname):
    for c in cdx["components"]:
        p = props(c)
        if p.get("cra:component-file", c["name"]) == fname:
            return c
    raise AssertionError(f"component {fname} not found: {cdx['components']}")


def comp_by_name(cdx, name):
    for c in cdx["components"]:
        if c["name"] == name:
            return c
    raise AssertionError(f"component {name} not found: {cdx['components']}")


# ---------------- dpkg sysroot + determinism + unmatched ----------------
with tempfile.TemporaryDirectory() as td:
    sysroot = pathlib.Path(td, "sysroot")
    lib = sysroot / "usr/lib"
    make_ar(lib / "libfoo.a", "member.o", b"foo-member-bytes")
    write_bytes(lib / "libbar.o", b"bar-object-bytes")
    write_bytes(lib / "libunknown.o", b"unknown-object-bytes")
    write(sysroot / "var/lib/dpkg/status",
          "Package: foo\n"
          "Status: install ok installed\n"
          "Priority: optional\n"
          "Maintainer: Foo Maintainer <foo@example.com>\n"
          "Architecture: amd64\n"
          "Version: 1.2.3\n"
          "Description: foo package\n"
          " multi-line continuation\n\n"
          "Package: bar\n"
          "Status: install ok installed\n"
          "Architecture: arm64\n"
          "Version: 4.5.6\n"
          "Maintainer: Bar Team <bar@example.com>\n"
          "Description: bar package\n")
    write(sysroot / "var/lib/dpkg/info/foo.list",
          "/.\n/usr\n/usr/lib\n/usr/lib/libfoo.a\n")
    write(sysroot / "var/lib/dpkg/info/bar:arm64.list",
          "/usr/lib/libbar.o\n")
    mapf = pathlib.Path(td, "dpkg.map")
    make_map(mapf, [
        f"{sysroot}/usr/lib/libfoo.a(member.o)",
        f"{sysroot}/usr/lib/libbar.o",
        f"{sysroot}/usr/lib/libunknown.o",
    ])
    ccdb = pathlib.Path(td, "compile_commands.json")
    ccdb.write_text(json.dumps([{
        "directory": td,
        "file": "vendor/old/0.1/bar.c",
        "output": "libbar.o",
        "command": "cc -c vendor/old/0.1/bar.c -o libbar.o",
    }]))
    args = ["sbom", "--map", str(mapf), "--ccdb", str(ccdb),
            "--pkg-db", str(sysroot),
            "--cdx", "dpkg.cdx.json", "--spdx", "dpkg.spdx.json"]
    r = run(args, td, 0)
    assert "owned=2" in r.stdout, r.stdout
    cdx_raw = pathlib.Path(td, "dpkg.cdx.json").read_text()
    spdx_raw = pathlib.Path(td, "dpkg.spdx.json").read_text()
    assert td not in cdx_raw, "absolute temp path leaked into CDX"
    assert td not in spdx_raw, "absolute temp path leaked into SPDX"
    cdx = json.loads(cdx_raw)
    spdx = json.loads(spdx_raw)

    foo = comp_by_file(cdx, "libfoo.a(member.o)")
    assert foo["name"] == "foo", foo
    assert foo["version"] == "1.2.3", foo
    assert foo["supplier"]["name"] == "Foo Maintainer", foo
    assert foo["licenses"][0]["license"]["name"] == "NOASSERTION", foo
    assert foo["purl"] == "pkg:deb/foo@1.2.3?arch=amd64", foo
    fp = props(foo)
    assert fp["cra:identity"] == "known-package", fp
    assert fp["cra:ownership"] == "dpkg", fp

    bar = comp_by_file(cdx, "libbar.o")
    assert bar["name"] == "bar", bar
    assert bar["version"] == "4.5.6", bar
    assert bar["supplier"]["name"] == "Bar Team", bar
    assert bar["licenses"][0]["license"]["name"] == "NOASSERTION", bar
    assert bar["purl"] == "pkg:deb/bar@4.5.6?arch=arm64", bar
    bp = props(bar)
    assert bp["cra:identity"] == "known-package" and bp["cra:ownership"] == "dpkg"
    assert bp["cra:source"] == "bar.c", bp

    unknown = comp_by_file(cdx, "libunknown.o")
    assert unknown["name"] == "libunknown.o", unknown
    assert "purl" not in unknown, unknown
    assert "version" not in unknown, unknown
    assert unknown["supplier"]["name"] == "NOASSERTION", unknown
    assert unknown["licenses"][0]["license"]["name"] == "NOASSERTION", unknown
    up = props(unknown)
    assert up["cra:identity"] == "unknown", up
    assert "cra:ownership" not in up, up

    spkgs = {p["name"]: p for p in spdx["packages"]}
    assert spkgs["foo"]["supplier"] == "Organization: Foo Maintainer", spkgs["foo"]
    assert spkgs["foo"]["versionInfo"] == "1.2.3", spkgs["foo"]
    assert spkgs["foo"]["licenseDeclared"] == "NOASSERTION", spkgs["foo"]
    assert spkgs["foo"]["licenseConcluded"] == "NOASSERTION", spkgs["foo"]
    assert spkgs["foo"]["externalRefs"][0]["referenceLocator"] == \
        "pkg:deb/foo@1.2.3?arch=amd64", spkgs["foo"]
    assert "externalRefs" not in spkgs["libunknown.o"], spkgs["libunknown.o"]

    # Determinism: same inputs -> identical bytes.
    run(["sbom", "--map", str(mapf), "--ccdb", str(ccdb),
         "--pkg-db", str(sysroot),
         "--cdx", "dpkg2.cdx.json", "--spdx", "dpkg2.spdx.json"], td, 0)
    assert pathlib.Path(td, "dpkg.cdx.json").read_bytes() == \
        pathlib.Path(td, "dpkg2.cdx.json").read_bytes()
    assert pathlib.Path(td, "dpkg.spdx.json").read_bytes() == \
        pathlib.Path(td, "dpkg2.spdx.json").read_bytes()

# ---------------- apk sysroot ----------------
with tempfile.TemporaryDirectory() as td:
    apkroot = pathlib.Path(td, "apkroot")
    lib = apkroot / "usr/lib"
    make_ar(lib / "libmusl.a", "member.o", b"musl-member-bytes")
    make_ar(lib / "libbusybox.a", "member.o", b"busybox-member-bytes")
    write(apkroot / "lib/apk/db/installed",
          "P:musl\n"
          "V:1.2.4-r0\n"
          "A:x86_64\n"
          "L:MIT\n"
          "m:Alpine Maintainer <dev@alpinelinux.org>\n"
          "F:usr/lib\n"
          "R:libmusl.a\n\n"
          "P:busybox\n"
          "V:1.36.1-r2\n"
          "A:x86_64\n"
          "L:GPL-2.0-only\n"
          "F:usr/lib\n"
          "R:libbusybox.a\n")
    mapf = pathlib.Path(td, "apk.map")
    make_map(mapf, [
        f"{apkroot}/usr/lib/libmusl.a(member.o)",
        f"{apkroot}/usr/lib/libbusybox.a(member.o)",
    ])
    r = run(["sbom", "--map", str(mapf), "--pkg-db", str(apkroot),
             "--cdx", "apk.cdx.json"], td, 0)
    assert "owned=2" in r.stdout, r.stdout
    cdx = json.loads(pathlib.Path(td, "apk.cdx.json").read_text())

    musl = comp_by_file(cdx, "libmusl.a(member.o)")
    assert musl["name"] == "musl", musl
    assert musl["version"] == "1.2.4-r0", musl
    assert musl["supplier"]["name"] == "Alpine Maintainer", musl
    assert musl["licenses"][0]["license"]["name"] == "MIT", musl
    assert musl["purl"] == "pkg:apk/musl@1.2.4-r0?arch=x86_64", musl
    mp = props(musl)
    assert mp["cra:identity"] == "known-package" and mp["cra:ownership"] == "apk"

    bb = comp_by_file(cdx, "libbusybox.a(member.o)")
    assert bb["name"] == "busybox", bb
    assert bb["version"] == "1.36.1-r2", bb
    assert bb["supplier"]["name"] == "NOASSERTION", bb
    assert bb["licenses"][0]["license"]["name"] == "GPL-2.0-only", bb
    assert bb["purl"] == "pkg:apk/busybox@1.36.1-r2?arch=x86_64", bb
    assert props(bb)["cra:ownership"] == "apk"

    # apk fallback path var/lib/apk/db/installed when lib/apk is absent.
    apk2 = pathlib.Path(td, "apk2")
    write(apk2 / "var/lib/apk/db/installed",
          "P:musl\nV:1.2.4-r0\nA:x86_64\nL:MIT\n"
          "m:Alpine Maintainer <dev@alpinelinux.org>\n"
          "F:usr/lib\nR:libmusl.a\n")
    r = run(["sbom", "--map", str(mapf), "--pkg-db", str(apk2),
             "--cdx", "apk2.cdx.json"], td, 0)
    assert "owned=1" in r.stdout, r.stdout
    cdx2 = json.loads(pathlib.Path(td, "apk2.cdx.json").read_text())
    musl2 = comp_by_file(cdx2, "libmusl.a(member.o)")
    assert musl2["purl"] == "pkg:apk/musl@1.2.4-r0?arch=x86_64", musl2
    assert comp_by_file(cdx2, "libbusybox.a(member.o)")["supplier"]["name"] == \
        "NOASSERTION"

# ---------------- rpm manifest ----------------
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td, "rpmroot")
    make_ar(root / "usr/lib/libfoo.a", "member.o", b"rpm-foo-bytes")
    make_ar(root / "usr/lib/libbar.a", "member.o", b"rpm-bar-bytes")
    manifest = pathlib.Path(td, "rpm.txt")
    write(manifest,
          "foo-libs\t1.2.3-4\tx86_64\tMIT\tAcme Inc.\n"
          "/usr/lib/libfoo.a\n"
          "/usr/lib/libfoo.so.1\n"
          "bar\t2.0-1\tnoarch\t(none)\t(none)\n"
          "/usr/lib/libbar.a\n")
    mapf = pathlib.Path(td, "rpm.map")
    make_map(mapf, [
        f"{root}/usr/lib/libfoo.a(member.o)",
        f"{root}/usr/lib/libbar.a(member.o)",
    ])
    r = run(["sbom", "--map", str(mapf), "--rpm-manifest", str(manifest),
             "--cdx", "rpm.cdx.json"], td, 0)
    assert "owned=2" in r.stdout, r.stdout
    cdx = json.loads(pathlib.Path(td, "rpm.cdx.json").read_text())

    foo = comp_by_file(cdx, "libfoo.a(member.o)")
    assert foo["name"] == "foo-libs", foo
    assert foo["version"] == "1.2.3-4", foo
    assert foo["supplier"]["name"] == "Acme Inc.", foo
    assert foo["licenses"][0]["license"]["name"] == "MIT", foo
    assert foo["purl"] == "pkg:rpm/foo-libs@1.2.3-4?arch=x86_64", foo
    fp = props(foo)
    assert fp["cra:identity"] == "known-package" and fp["cra:ownership"] == "rpm"

    bar = comp_by_file(cdx, "libbar.a(member.o)")
    assert bar["name"] == "bar", bar
    assert bar["version"] == "2.0-1", bar
    assert bar["supplier"]["name"] == "NOASSERTION", bar
    assert bar["licenses"][0]["license"]["name"] == "NOASSERTION", bar
    assert bar["purl"] == "pkg:rpm/bar@2.0-1?arch=noarch", bar
    assert props(bar)["cra:ownership"] == "rpm"

# ---------------- Yocto SPDX (2 docs, src path + file suffix) ----------------
with tempfile.TemporaryDirectory() as td:
    write(pathlib.Path(td, "sources/busybox/busybox-1.36.1/libbb/appletlib.c"),
          "int applet(void){return 0;}\n")
    write(pathlib.Path(td, "sources/core/usr/include/zlib.h"),
          "#define ZLIB_VERSION \"1.3\"\n")
    ccdb = pathlib.Path(td, "compile_commands.json")
    ccdb.write_text(json.dumps([
        {"directory": td,
         "file": "sources/busybox/busybox-1.36.1/libbb/appletlib.c",
         "output": "busybox.o",
         "command": "cc -c sources/busybox/busybox-1.36.1/libbb/appletlib.c -o busybox.o"},
        {"directory": td,
         "file": "sources/core/usr/include/zlib.h",
         "output": "zlib.o",
         "command": "cc -c sources/core/usr/include/zlib.h -o zlib.o"},
    ]))
    spdx1 = pathlib.Path(td, "busybox.spdx.json")
    spdx1.write_text(json.dumps({
        "spdxVersion": "SPDX-2.2",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "core-image",
        "packages": [{
            "SPDXID": "SPDXRef-Package-busybox",
            "name": "busybox",
            "versionInfo": "1.36.1",
            "licenseDeclared": "GPL-2.0-only",
            "licenseConcluded": "NOASSERTION",
            "supplier": "Organization: Yocto Project",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": "pkg:generic/busybox@1.36.1?distro=yocto",
            }],
        }],
        "files": [{
            "SPDXID": "SPDXRef-File-busybox",
            "fileName": "/bin/busybox",
        }],
        "relationships": [{
            "spdxElementId": "SPDXRef-Package-busybox",
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": "SPDXRef-File-busybox",
        }],
    }))
    spdx2 = pathlib.Path(td, "zlib.spdx.json")
    spdx2.write_text(json.dumps({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "core-image-zlib",
        "packages": [{
            "SPDXID": "SPDXRef-Package-zlib",
            "name": "zlib",
            "versionInfo": "1.3",
            "licenseDeclared": "NOASSERTION",
            "licenseConcluded": "Zlib",
            "supplier": "Person: Mark Adler",
            "hasFiles": ["SPDXRef-File-zlib"],
        }],
        "files": [{
            "SPDXID": "SPDXRef-File-zlib",
            "fileName": "usr/include/zlib.h",
        }],
    }))
    r = run(["sbom", "--ccdb", str(ccdb),
             "--yocto-spdx", str(spdx1), "--yocto-spdx", str(spdx2),
             "--cdx", "yocto.cdx.json", "--spdx", "yocto.spdx.json"], td, 0)
    assert "owned=2" in r.stdout, r.stdout
    cdx_raw = pathlib.Path(td, "yocto.cdx.json").read_text()
    assert td not in cdx_raw, "absolute temp path leaked into CDX"
    cdx = json.loads(cdx_raw)

    bb = comp_by_name(cdx, "busybox")
    assert bb["version"] == "1.36.1", bb
    assert bb["supplier"]["name"] == "Yocto Project", bb
    assert bb["licenses"][0]["license"]["name"] == "GPL-2.0-only", bb
    assert bb["purl"] == "pkg:generic/busybox@1.36.1?distro=yocto", bb
    bp = props(bb)
    assert bp["cra:identity"] == "known-package", bp
    assert bp["cra:ownership"] == "yocto-spdx", bp

    zl = comp_by_name(cdx, "zlib")
    assert zl["version"] == "1.3", zl
    assert zl["supplier"]["name"] == "Mark Adler", zl
    assert zl["licenses"][0]["license"]["name"] == "Zlib", zl
    assert zl["purl"] == "pkg:generic/zlib@1.3", zl
    zp = props(zl)
    assert zp["cra:identity"] == "known-package", zp
    assert zp["cra:ownership"] == "yocto-spdx", zp

    out_spdx = json.loads(pathlib.Path(td, "yocto.spdx.json").read_text())
    spkgs = {p["name"]: p for p in out_spdx["packages"]}
    assert spkgs["busybox"]["supplier"] == "Organization: Yocto Project"
    assert spkgs["busybox"]["licenseDeclared"] == "GPL-2.0-only"
    assert spkgs["busybox"]["licenseConcluded"] == "GPL-2.0-only"
    assert spkgs["zlib"]["supplier"] == "Organization: Mark Adler"
    assert spkgs["zlib"]["licenseDeclared"] == "Zlib"
    assert spkgs["zlib"]["externalRefs"][0]["referenceLocator"] == \
        "pkg:generic/zlib@1.3"

# ---------------- combined dpkg + apk load ----------------
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td, "both")
    make_ar(root / "usr/lib/libdeb.a", "member.o", b"deb-bytes")
    make_ar(root / "usr/lib/libapk.a", "member.o", b"apk-bytes")
    write(root / "var/lib/dpkg/status",
          "Package: debpkg\nVersion: 1.0\nArchitecture: amd64\n"
          "Maintainer: Deb Person <d@example.com>\n")
    write(root / "var/lib/dpkg/info/debpkg.list", "/usr/lib/libdeb.a\n")
    write(root / "lib/apk/db/installed",
          "P:apkpkg\nV:2.0-r0\nA:x86_64\nL:BSD-3-Clause\n"
          "m:Apk Person <a@example.com>\nF:usr/lib\nR:libapk.a\n")
    mapf = pathlib.Path(td, "both.map")
    make_map(mapf, [
        f"{root}/usr/lib/libdeb.a(member.o)",
        f"{root}/usr/lib/libapk.a(member.o)",
    ])
    r = run(["sbom", "--map", str(mapf), "--pkg-db", str(root),
             "--cdx", "both.cdx.json"], td, 0)
    assert "owned=2" in r.stdout, r.stdout
    cdx = json.loads(pathlib.Path(td, "both.cdx.json").read_text())
    assert comp_by_file(cdx, "libdeb.a(member.o)")["purl"] == \
        "pkg:deb/debpkg@1.0?arch=amd64"
    assert comp_by_file(cdx, "libapk.a(member.o)")["purl"] == \
        "pkg:apk/apkpkg@2.0-r0?arch=x86_64"

# ---------------- fail-closed behavior ----------------
with tempfile.TemporaryDirectory() as td:
    mapf = pathlib.Path(td, "fail.map")
    make_map(mapf, ["/tmp/fakesys/usr/lib/libx.o"])
    n = 0

    def fail(args):
        global n
        n += 1
        out = pathlib.Path(td, f"fail{n}.json")
        r = run(["sbom", "--map", str(mapf)] + args +
                ["--cdx", str(out)], td)
        assert r.returncode == 2, (args, r.returncode, r.stdout, r.stderr)
        assert r.stderr.strip(), (args, r.stderr)

    fail(["--pkg-db", str(pathlib.Path(td, "missing-pkgdb"))])
    empty = pathlib.Path(td, "empty-pkgdb")
    empty.mkdir()
    fail(["--pkg-db", str(empty)])

    bad_dpkg = pathlib.Path(td, "bad-dpkg")
    write(bad_dpkg / "var/lib/dpkg/status", "not a valid stanza line\n")
    fail(["--pkg-db", str(bad_dpkg)])

    bad_apk = pathlib.Path(td, "bad-apk")
    write(bad_apk / "lib/apk/db/installed", "P:foo\n")
    fail(["--pkg-db", str(bad_apk)])

    bad_both = pathlib.Path(td, "bad-both")
    write(bad_both / "var/lib/dpkg/status",
          "Package: ok\nVersion: 1.0\nArchitecture: amd64\n")
    write(bad_both / "var/lib/dpkg/info/ok.list", "/usr/lib/libx.o\n")
    write(bad_both / "lib/apk/db/installed", "garbage-without-colon\n")
    fail(["--pkg-db", str(bad_both)])

    bad_rpm = pathlib.Path(td, "bad-rpm.txt")
    bad_rpm.write_text("only\tfour\tfields\tMIT\n")
    fail(["--rpm-manifest", str(bad_rpm)])
    empty_rpm = pathlib.Path(td, "empty-rpm.txt")
    empty_rpm.write_text("")
    fail(["--rpm-manifest", str(empty_rpm)])
    missing_rpm = pathlib.Path(td, "missing-rpm.txt")
    fail(["--rpm-manifest", str(missing_rpm)])

    bad_yocto = pathlib.Path(td, "bad-yocto.json")
    bad_yocto.write_text("{not json")
    fail(["--yocto-spdx", str(bad_yocto)])
    nopkgs = pathlib.Path(td, "nopkgs.json")
    nopkgs.write_text(json.dumps({"spdxVersion": "SPDX-2.2", "packages": []}))
    fail(["--yocto-spdx", str(nopkgs)])
    missing_yocto = pathlib.Path(td, "missing.spdx.json")
    fail(["--yocto-spdx", str(missing_yocto)])

print("m14 integration: all assertions passed")
