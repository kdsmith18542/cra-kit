#!/bin/sh
# M4: reproducible self-SBOM + verify smoke. No network.
set -eu
ROOT=$(dirname "$0")/..
BLD=${1:-build}
BIN="$BLD/cra-kit"
cmake -S "$ROOT" -B "$BLD" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON > /dev/null
cmake --build "$BLD" -j > /dev/null
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1797000000} "$BIN" sbom \
  --ccdb "$BLD/compile_commands.json" --binary "$BIN" \
  --cdx "$BLD/sbom.self.cdx.json"
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1797000000} "$BIN" cbom \
  --project-root "$ROOT/src" --out "$BLD/cbom.self.json"
echo "self-SBOM: $BLD/sbom.self.cdx.json"
echo "self-CBOM: $BLD/cbom.self.json"
python3 -c "import json; d=json.load(open('$BLD/sbom.self.cdx.json')); assert d['bomFormat']=='CycloneDX'; print('self-SBOM valid,', len(d.get('components',[])), 'components')"
