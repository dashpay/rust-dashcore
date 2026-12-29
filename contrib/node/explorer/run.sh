#!/usr/bin/env bash
# US-INT-14: the reference explorer stack, ElectrumX, indexes the same data from rdashd as from dashd.
#
#   run.sh RDASHD DASHD WORKDIR
#
# RDASHD and DASHD (v24.0.7) are binaries; DASHD_MN_DATADIR is set as contrib/setup-dashd.py prints
# it. WORKDIR is kept: it holds the ElectrumX installation, for the next run, and one run's nodes.
set -euo pipefail
[ $# = 3 ] || { sed -n '2,7p' "$0" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
rdashd=$(realpath "$1"); dashd=$(realpath "$2"); mkdir -p "$3"; work=$(realpath "$3")
commit=8ee4d14af70c8b0a2ca2f62ad7d7983bc7e0e830
if [ ! -x "$work/venv/bin/electrumx_server" ]; then
  [ -d "$work/electrumx" ] || git clone -q https://github.com/spesmilo/electrumx "$work/electrumx"
  git -C "$work/electrumx" checkout -q "$commit"
  python3 -m venv "$work/venv"
  "$work/venv/bin/pip" install -q "$work/electrumx[leveldb]" dash_hash==1.5.1
fi
exec "$work/venv/bin/python" -I "$here/compare.py" "$rdashd" "$dashd" "$DASHD_MN_DATADIR" "$work"
