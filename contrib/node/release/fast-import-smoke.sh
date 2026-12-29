#!/usr/bin/env bash
# Imports a regtest data directory of Dash Core in fast mode with nothing but a release archive: its
# share/source-report.py asks the running dashd and stops it, its rdashd imports.
#
# usage: contrib/node/release/fast-import-smoke.sh ARCHIVE DASH_BIN_DIR
#   DASH_BIN_DIR: dashd and dash-cli of a release that the fast import takes over.
#
# Needs Python 3 and an archive for this machine's architecture.
set -euo pipefail

usage="usage: fast-import-smoke.sh ARCHIVE DASH_BIN_DIR"
archive=$(realpath -e "${1:?$usage}")
core=$(realpath -e "${2:?$usage}")
work=$(mktemp -d "${TMPDIR:-/tmp}/rdashd-fast-import.XXXXXX")
node=
finish() {
  if [ -n "$node" ]; then kill "$node" 2> /dev/null || true; wait "$node" || true; fi
  rm -rf "$work"
}
trap finish EXIT

mkdir "$work"/{archive,core,rdashd}
tar -xzf "$archive" -C "$work/archive" --strip-components=1
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
core_args=(-regtest "-datadir=$work/core" "-rpcport=$port")
"$core/dashd" "${core_args[@]}" -server -listen=0 -connect=0 -dnsseed=0 -disablewallet > "$work/dashd.log" 2>&1 &
node=$!
cli=("$core/dash-cli" "${core_args[@]}" -rpcwait -rpcwaittimeout=60)
"${cli[@]}" generatetodescriptor 200 'raw(51)' > /dev/null
tip=$("${cli[@]}" getbestblockhash)
python3 "$work/archive/share/source-report.py" --stop --out "$work/report.json" -- "${cli[@]}"
wait "$node"
node=

"$work/archive/bin/rdashd" -regtest "-datadir=$work/rdashd" "-rpcport=$port" \
  "-importcoredatadir=$work/core" -importmode=fast "-importsourcereport=$work/report.json" \
  -stopafterblockimport -connect=0 -listen=0 > "$work/rdashd.log" 2>&1 &
node=$!
wait "$node" || { rc=$?; tail -n 40 "$work/rdashd.log"; echo "fast import smoke: rdashd ended with $rc"; exit 1; }
node=
python3 - "$work/rdashd/regtest/import-report.json" "$tip" << 'PY'
import json, sys
report = json.load(open(sys.argv[1]))
got = {key: report[key] for key in ("status", "import_mode", "relation", "destination_tip")}
print(got)
tip = bytes.fromhex(sys.argv[2])[::-1].hex()
sys.exit(got != {"status": "complete", "import_mode": "fast", "relation": "equal", "destination_tip": tip})
PY
echo "fast import smoke: every check passed"
