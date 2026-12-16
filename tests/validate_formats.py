#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate cra-kit SBOM outputs against official schemas.

- CycloneDX 1.6 JSON: validated against the official CycloneDX 1.6 JSON
  schema (draft-07) using ``jsonschema``.  The three schema files
  (bom-1.6.schema.json, spdx.schema.json, jsf-0.82.schema.json) are
  downloaded once into a cache directory (``/tmp`` by default, or
  ``--schema-dir``) and referenced locally so external $refs never hit
  the network during validation.
- SPDX 2.3 JSON: parsed and validated with the ``spdx-tools`` package.

If a required Python module is not installed, the corresponding check is
skipped with an explicit ``SKIP: missing python module ...`` message and
the script exits 0 (CI installs both modules).  Any actual validation
error prints details and exits non-zero.

Usage:
    python3 tests/validate_formats.py --cdx FILE --spdx FILE
    python3 tests/validate_formats.py CDX_FILE SPDX_FILE
"""

import argparse
import json
import os
import sys
import tempfile
import urllib.request

SCHEMA_BASE_URL = (
    "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/"
)
SCHEMA_FILES = (
    "bom-1.6.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
)
DEFAULT_SCHEMA_DIR = os.path.join(tempfile.gettempdir(), "cra-kit-cdx-1.6-schema")
SCHEMA_URI_BASE = "http://cyclonedx.org/schema/"

try:
    import jsonschema
    HAVE_JSONSCHEMA = True
except ImportError:
    jsonschema = None
    HAVE_JSONSCHEMA = False

try:
    from spdx_tools.spdx.parser.json import json_parser as spdx_json_parser
    try:
        from spdx_tools.spdx.validation.document_validator import (
            validate_full_spdx_document,
        )
    except ImportError:
        from spdx_tools.spdx.validation.validation import (
            validate_full_spdx_document,
        )
    HAVE_SPDX_TOOLS = True
except ImportError:
    spdx_json_parser = None
    validate_full_spdx_document = None
    HAVE_SPDX_TOOLS = False


def _ensure_schema_file(schema_dir, filename):
    """Return path to a cached schema file, downloading it if necessary."""
    path = os.path.join(schema_dir, filename)
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                json.load(f)
            return path
        except (OSError, ValueError):
            # Corrupt/partial cache entry: fall through and re-download.
            pass

    url = SCHEMA_BASE_URL + filename
    print(f"fetching CycloneDX schema {url}", file=sys.stderr)
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "cra-kit-validate-formats/1.0"}
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read()
    except Exception as exc:
        raise RuntimeError(f"failed to download {url}: {exc}") from exc

    try:
        json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError(f"downloaded schema is not valid JSON: {url}: {exc}") from exc

    os.makedirs(schema_dir, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return path


def _load_schemas(schema_dir):
    schemas = {}
    for filename in SCHEMA_FILES:
        path = _ensure_schema_file(schema_dir, filename)
        with open(path, encoding="utf-8") as f:
            schemas[filename] = json.load(f)
    return schemas


def _make_cdx_validator(schemas):
    bom_schema = schemas["bom-1.6.schema.json"]

    try:
        from referencing import Registry, Resource
    except ImportError:
        # Older jsonschema without the referencing package.
        store = {}
        for filename, contents in schemas.items():
            store[SCHEMA_URI_BASE + filename] = contents
            schema_id = contents.get("$id")
            if isinstance(schema_id, str):
                store[schema_id] = contents
        resolver = jsonschema.RefResolver(
            base_uri=bom_schema.get("$id", ""),
            referrer=bom_schema,
            store=store,
        )
        return jsonschema.Draft7Validator(bom_schema, resolver=resolver)

    registry = Registry()
    for filename, contents in schemas.items():
        resource = Resource.from_contents(contents)
        uris = {SCHEMA_URI_BASE + filename}
        schema_id = contents.get("$id")
        if isinstance(schema_id, str):
            uris.add(schema_id)
        for uri in uris:
            registry = registry.with_resource(uri, resource)
    return jsonschema.Draft7Validator(bom_schema, registry=registry)


def _error_json_path(err):
    json_path = getattr(err, "json_path", None)
    if json_path:
        return json_path
    path = "$"
    for part in err.absolute_path:
        if isinstance(part, int):
            path += f"[{part}]"
        else:
            path += f".{part}"
    return path


def validate_cdx(path, schema_dir):
    try:
        with open(path, encoding="utf-8") as f:
            instance = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"FAIL: CycloneDX: cannot read JSON {path}: {exc}", file=sys.stderr)
        return False

    try:
        schemas = _load_schemas(schema_dir)
        validator = _make_cdx_validator(schemas)
    except Exception as exc:
        print(f"FAIL: CycloneDX: schema setup failed: {exc}", file=sys.stderr)
        return False

    errors = sorted(
        validator.iter_errors(instance),
        key=lambda err: (_error_json_path(err), err.message),
    )
    if errors:
        print(
            f"FAIL: CycloneDX 1.6 schema validation failed for {path}: "
            f"{len(errors)} error(s)",
            file=sys.stderr,
        )
        for idx, err in enumerate(errors, 1):
            print(f"  [{idx}] {_error_json_path(err)}: {err.message}", file=sys.stderr)
            if err.absolute_schema_path:
                schema_path = "/".join(str(p) for p in err.absolute_schema_path)
                print(f"      schema path: {schema_path}", file=sys.stderr)
        return False

    print(f"OK: CycloneDX 1.6 schema validation passed: {path}")
    return True


def validate_spdx(path):
    try:
        if hasattr(spdx_json_parser, "parse_from_file"):
            document = spdx_json_parser.parse_from_file(path)
        else:
            from spdx_tools.spdx.parser.parse_anything import parse_file

            document = parse_file(path)
        messages = validate_full_spdx_document(document)
    except Exception as exc:
        print(
            f"FAIL: SPDX parse/validation error for {path}: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return False

    version = getattr(getattr(document, "creation_info", None), "spdx_version", None)
    if version is not None and version != "SPDX-2.3":
        print(
            f"FAIL: SPDX validation failed for {path}: expected SPDX-2.3, got {version}",
            file=sys.stderr,
        )
        return False

    if messages:
        print(
            f"FAIL: SPDX 2.3 validation failed for {path}: "
            f"{len(messages)} error(s)",
            file=sys.stderr,
        )
        for idx, msg in enumerate(messages, 1):
            text = getattr(msg, "validation_message", str(msg))
            context = getattr(msg, "context", None)
            if context is not None:
                print(f"  [{idx}] {text} ({context})", file=sys.stderr)
            else:
                print(f"  [{idx}] {text}", file=sys.stderr)
        return False

    print(f"OK: SPDX 2.3 validation passed: {path}")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate CycloneDX 1.6 and SPDX 2.3 JSON outputs."
    )
    parser.add_argument("--cdx", metavar="FILE", help="CycloneDX 1.6 JSON file to validate")
    parser.add_argument("--spdx", metavar="FILE", help="SPDX 2.3 JSON file to validate")
    parser.add_argument(
        "cdx_pos",
        nargs="?",
        metavar="CDX_FILE",
        help="Optional positional CycloneDX JSON file",
    )
    parser.add_argument(
        "spdx_pos",
        nargs="?",
        metavar="SPDX_FILE",
        help="Optional positional SPDX JSON file",
    )
    parser.add_argument(
        "--schema-dir",
        default=DEFAULT_SCHEMA_DIR,
        help=f"Cache directory for CycloneDX 1.6 schemas (default: {DEFAULT_SCHEMA_DIR})",
    )
    args = parser.parse_args(argv)

    if args.cdx and args.cdx_pos:
        parser.error("give CycloneDX input either via --cdx or positionally, not both")
    if args.spdx and args.spdx_pos:
        parser.error("give SPDX input either via --spdx or positionally, not both")

    cdx_path = args.cdx or args.cdx_pos
    spdx_path = args.spdx or args.spdx_pos
    if not cdx_path and not spdx_path:
        parser.error("at least one of --cdx FILE or --spdx FILE is required")

    failed = False
    validated_any = False

    if cdx_path:
        if not HAVE_JSONSCHEMA:
            print("SKIP: missing python module jsonschema")
        else:
            validated_any = True
            if not validate_cdx(cdx_path, args.schema_dir):
                failed = True

    if spdx_path:
        if not HAVE_SPDX_TOOLS:
            print("SKIP: missing python module spdx_tools")
        else:
            validated_any = True
            if not validate_spdx(spdx_path):
                failed = True

    if not validated_any:
        # Everything requested was skipped due to missing optional modules.
        return 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
