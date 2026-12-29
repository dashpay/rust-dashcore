#!/usr/bin/env bash
# Runs feature_v19_reorg_traffic.py on Core's test tree with dashd and rdashd nodes mixed.
#
# Usage: run.sh <work-dir> <mask> [test args...]
#   <mask> names the nodes that run rdashd: "none", "all", or a list such as 1,3,5
#   (nodes 0 to 2 are plain nodes, 3 to 6 masternodes). See test_framework/rust_nodes.py.
#   e.g. for mask in none 1,3,5 2,4,6 3,4,5,6 all; do run.sh /work/scratch/v19 $mask & done; wait
#
# env: RDASHD, RDASH_CLI (default: this checkout's target/release), CORE (default ~/workspace/dash).
# Logs and datadirs stay in <work-dir>/<mask>. Each run has its own network namespace, so runs can go
# side by side. The run with "none" is dashd alone: the reference.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
work="$(realpath -m "${1:?work dir}")"; mask="${2:?mask}"; shift 2
fc="$repo/contrib/node/func-compat"
export RDASHD="${RDASHD:-$repo/target/release/rdashd}" RDASH_CLI="${RDASH_CLI:-$repo/target/release/rdash-cli}"

mkdir -p -m 0700 "$work"
# The tree is shared by all masks; one export at a time.
exec 9> "$work/tree.lock"; flock 9
tree=$(python3 - "$fc" "${CORE:-$HOME/workspace/dash}" "$work" <<'P'
import importlib.util, sys
from pathlib import Path
fc, core, work = sys.argv[1:]
spec = importlib.util.spec_from_file_location("func_compat", f"{fc}/func-compat.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
print(tool.build(core, Path(work), "v24.0", True))
print(tool.pylib(Path(work)))
P
)
pylib=$(tail -n 1 <<< "$tree"); tree=$(tail -n 2 <<< "$tree" | head -n 1)
cp "$here/feature_v19_reorg_traffic.py" "$tree/src/test/functional/"
exec 9>&-

out="$work/$mask"
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
mkdir -m 0700 "$out"
[ "$mask" = none ] || sha256sum "$RDASHD" > "$out/rdashd.sha256"
export RDASHD_NODES="${mask/none/}" RDASHD_OBSERVER=0 RDASHD_STARTS="$out/rdashd-starts.log" PYTHONPATH="$pylib"
rc=0
unshare --user --map-root-user --net sh -c 'ip link set lo up; exec "$@"' sh \
    python3 "$tree/src/test/functional/feature_v19_reorg_traffic.py" --configfile="$tree/src/test/config.ini" \
    --tmpdir="$out/nodes" --cachedir="$out/cache" --nocleanup "$@" > "$out/test.log" 2>&1 || rc=$?
starts=0; [ ! -f "$out/rdashd-starts.log" ] || starts=$(wc -l < "$out/rdashd-starts.log")
echo "$mask: exit $rc, rdashd starts $starts"
exit "$rc"
