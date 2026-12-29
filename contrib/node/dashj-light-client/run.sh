#!/usr/bin/env bash
# Runs dashj's light client and wallet against one node, on Core's test tree.
#
# Usage: run.sh <work-dir> dashd|rdashd [test args...]
#   The client's only peer is node 1: dashd (the reference) or rdashd. The other nodes are dashd.
#   Run setup.sh <work-dir> once before. When both runs are done, compare what the client saw with
#   compare.py <work-dir>/dashd/client.json <work-dir>/rdashd/client.json.
#
# env: RDASHD, RDASH_CLI (default: this checkout's target/release), CORE (default ~/workspace/dash).
# Logs and datadirs stay in <work-dir>/<peer>. Each run has its own network namespace.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
work="$(realpath "${1:?work dir}")"; peer="${2:?dashd or rdashd}"; shift 2
case "$peer" in
    dashd) mask= ;;
    rdashd) mask=1 ;;
    *) echo "dashd or rdashd, not $peer" >&2; exit 2 ;;
esac
export RDASHD="${RDASHD:-$repo/target/release/rdashd}" RDASH_CLI="${RDASH_CLI:-$repo/target/release/rdash-cli}"

# The tree is shared by both runs; one export at a time.
exec 9> "$work/tree.lock"; flock 9
tree=$(python3 - "$repo/contrib/node/func-compat" "${CORE:-$HOME/workspace/dash}" "$work" <<'P'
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
cp "$here/feature_dashj_light_client.py" "$tree/src/test/functional/"
exec 9>&-

out="$work/$peer"
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
mkdir -m 0700 "$out" "$out/classes"
javac -Xlint:-options -cp "$work/jars/*" -d "$out/classes" "$here/DashjClient.java" 2> "$out/javac.log" \
    || { cat "$out/javac.log" >&2; exit 1; }
[ -z "$mask" ] || sha256sum "$RDASHD" > "$out/rdashd.sha256"
export RDASHD_NODES="$mask" RDASHD_OBSERVER=0 RDASHD_STARTS="$out/rdashd-starts.log" PYTHONPATH="$pylib"
rc=0
unshare --user --map-root-user --net sh -c 'ip link set lo up; exec "$@"' sh \
    python3 "$tree/src/test/functional/feature_dashj_light_client.py" --configfile="$tree/src/test/config.ini" \
    --tmpdir="$out/nodes" --cachedir="$out/cache" --nocleanup \
    --dashj-classpath="$out/classes:$work/jars/*" --dashj-lib="$work/lib" --summary="$out/client.json" \
    "$@" > "$out/test.log" 2>&1 || rc=$?
starts=0; [ ! -f "$out/rdashd-starts.log" ] || starts=$(wc -l < "$out/rdashd-starts.log")
echo "$peer: exit $rc, rdashd starts $starts"
exit "$rc"
