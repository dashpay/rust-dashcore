#!/usr/bin/env bash
# Mixed mode B's nightly (O12b-6, O12b-9a): builds rdashd and rdash-cli at the checkout's HEAD
# (release: a test starts up to ten rdashd nodes, and unoptimised they miss its 60 s waits),
# runs `func-compat.py mixed-b` for each preset of the committed
# contrib/node/func-compat/mixed-b.json (modeb<N>, then alt<N>: DEC-2166's alternating rows) with
# its default caps (MIXED_B_CAPS: mn,qdata,sig,lock,gbt,dkg) over that preset's tests, compares each run with them, and writes the
# aggregate criteria.json with its Stage-A line (`func-compat.py stage-a`). The line reads READY
# only when every criterion has a `pass` with Rust provenance across the presets' tests and no
# enabled C3 probe is missing; `vacuous`, `not-run` and missing probes are listed and never
# counted.
#
# usage: contrib/node/func-compat/mixed-b-nightly.sh OUT_DIR [--rehearsal]
#   --rehearsal runs `--caps none`: a rehearsal, never compared and never READY.
#   OUT_DIR gets head.txt, build.log, and per preset mixed-b-<preset>.log and mixed-b-<preset>/
#   (the run's out dir: plan.json, the per-test artifacts and mixed-b-result.json), then
#   criteria.json (the aggregate) and stage-a.txt (its line). The line is also appended, with the
#   time, to MIXED_B_NIGHTLY_SUMMARY.
#
# Exit status: 0 when every run matches mixed-b.json; 1 on a test failure or another difference in
# one; 3 when their only differences are criteria `fail` or `incomplete`; 2 when there is no
# result (the disk or load gate, the build, a harness error, a SIGTERM, or a run without
# mixed-b-result.json). The Stage-A line never changes the exit status. To accept a run, run
# `func-compat.py mixed-b --pin v24.0 --preset <preset> --update` and commit mixed-b.json.
#
# env:
#   MIXED_B_CORE        the Dash Core repository; default ~/workspace/dash
#   MIXED_B_WORK        where the test tree is exported; default func-compat.py's
#   MIXED_B_TMP         root of the test datadirs; default /work/scratch/mixed-b-nightly/tmp
#   MIXED_B_BIN_DIR     skip the build and run the rdashd and rdash-cli in this directory
#   MIXED_B_PRESETS     only these presets of mixed-b.json (space-separated), for a night that takes
#                       turns; it writes no criteria.json and no Stage-A line, which need them all
#   MIXED_B_HASH_DASHD  a dashd of mode B's release that writes state hashes, for C6. Needed except
#                       with --rehearsal: without it C6 is not run, so no test matches mixed-b.json
#   MIXED_B_NIGHTLY_SUMMARY  default /work/scratch/mixed-b-nightly/summary.log
#   MIXED_B_MIN_FREE_G  free GiB the /work filesystem needs before the build and run; default 200
#   MIXED_B_MAX_LOAD    the 5-minute load average must be below this; default 300
set -u

if [ $# -lt 1 ] || [ $# -gt 2 ] || { [ $# = 2 ] && [ "$2" != --rehearsal ]; }; then
  sed -n '2,/^[^#]/{/^#/p}' "$0" >&2
  exit 2
fi
HERE=$(cd "$(dirname "$0")" && pwd)
RDC=$(cd "$HERE/../../.." && pwd)
OUT=$(realpath -m "$1")
SUMMARY=${MIXED_B_NIGHTLY_SUMMARY:-/work/scratch/mixed-b-nightly/summary.log}
caps=()
[ $# = 2 ] && caps=(--caps none)
hashes=()
[ -n "${MIXED_B_HASH_DASHD:-}" ] && hashes=(--digest-dashd "$MIXED_B_HASH_DASHD")
mkdir -p "$OUT" "$(dirname "$SUMMARY")" || exit 2
head=$(git -C "$RDC" rev-parse HEAD) || exit 2
echo "$head" > "$OUT/head.txt"
say() { echo "$1"; echo "$(date -u +%FT%TZ) $1" >> "$SUMMARY"; }
no_result() { say "mixed-b-nightly: ${head:0:12}: no result: $1"; exit 2; }

check_headroom() {
  local free load
  free=$(df -BG --output=avail /work | tail -n 1 | tr -dc 0-9)
  load=$(cut -d' ' -f2 /proc/loadavg)
  [ "${free:-0}" -ge "${MIXED_B_MIN_FREE_G:-200}" ] || no_result "/work has ${free:-?}G free, under ${MIXED_B_MIN_FREE_G:-200}G"
  awk -v l="$load" -v m="${MIXED_B_MAX_LOAD:-300}" 'BEGIN { exit !(l < m) }' \
    || no_result "load5 $load is not under ${MIXED_B_MAX_LOAD:-300}"
}
[ -n "${MIXED_B_HASH_DASHD:-}" ] || [ $# = 2 ] || no_result "MIXED_B_HASH_DASHD is not set"
check_headroom

if [ -n "${MIXED_B_BIN_DIR:-}" ]; then
  BIN=$(realpath -m "$MIXED_B_BIN_DIR")
  echo "mixed-b-nightly: not built; rdashd and rdash-cli from $BIN (MIXED_B_BIN_DIR)" > "$OUT/build.log"
else
  (cd "$RDC" && nice -n 10 cargo build --release -p rdashd -p rdash-cli) > "$OUT/build.log" 2>&1 \
    || no_result "build failed; see $OUT/build.log"
  BIN=$(cd "$RDC" && cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/release \
    || no_result "cargo metadata failed"
fi

rm -f "$OUT/criteria.json" "$OUT/stage-a.txt"
presets=$(python3 -c 'import json, sys; print(*sorted(json.load(open(sys.argv[1]))["presets"], reverse=True))' \
  "$HERE/mixed-b.json") && [ -n "$presets" ] || no_result "no preset in $HERE/mixed-b.json"
partial=${MIXED_B_PRESETS:-}
if [ -n "$partial" ]; then
  [ -n "${partial//[[:space:]]/}" ] || no_result "MIXED_B_PRESETS names no preset"
  for preset in $partial; do
    [[ " $presets " == *" $preset "* ]] || no_result "$preset is not a preset of $HERE/mixed-b.json"
  done
  presets=$partial
fi
results=() statuses=() worst=0
terminated=0
trap 'terminated=1; [ -n "${pid:-}" ] && kill -TERM "$pid" 2>/dev/null' TERM
for preset in $presets; do
  dir=$OUT/mixed-b-$preset
  log=$OUT/mixed-b-$preset.log
  result=$dir/mixed-b-result.json
  mkdir -p "$dir" || exit 2
  rm -f "$result"
  check_headroom
  python3 -u "$HERE/func-compat.py" mixed-b --pin v24.0 --preset "$preset" ${caps[@]+"${caps[@]}"} \
    --core "${MIXED_B_CORE:-$HOME/workspace/dash}" ${MIXED_B_WORK:+--work "$MIXED_B_WORK"} --out "$dir" \
    --tmpdirprefix "${MIXED_B_TMP:-/work/scratch/mixed-b-nightly/tmp}" \
    --rdashd "$BIN/rdashd" --rdash-cli "$BIN/rdash-cli" \
    ${hashes[@]+"${hashes[@]}"} > "$log" 2>&1 &
  pid=$!
  wait "$pid"
  status=$?
  if [ $terminated = 1 ]; then
    wait "$pid" 2>/dev/null
    no_result "SIGTERM; see $log"
  fi
  tail -n 20 "$log"
  case $status in
    0|1|3) [ -s "$result" ] || no_result "mixed-b $preset exited $status without $result; see $log" ;;
    *) no_result "mixed-b $preset exited $status; see $log" ;;
  esac
  results+=(--result "$result")
  statuses+=("$preset $status")
  if [ "$status" = 1 ] || { [ "$status" = 3 ] && [ "$worst" = 0 ]; }; then worst=$status; fi
done
if [ -n "$partial" ]; then
  line="a partial night, no Stage-A line"
else
  line=$(python3 "$HERE/func-compat.py" stage-a "${results[@]}" --write "$OUT/criteria.json") \
    || no_result "stage-a failed on ${results[*]}"
  echo "$line" > "$OUT/stage-a.txt"
fi
say "mixed-b-nightly: ${head:0:12}: mixed-b exit $(IFS=,; echo "${statuses[*]}"); $line; out $OUT"
exit "$worst"
