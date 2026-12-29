#!/bin/bash
# Selftest for rdc-ci-verdict.sh (read-only gh calls against PastaPastaPasta/rust-dashcore).
#   refs:     HEAD and short SHAs are refused (exit 2), not resolved in some other repo
#   usage:    a wrong argument count, a non-numeric run id, a bad override or label is a usage error
#   missing:  a source commit with no node-gate run is MISSING (exit 1) with the push command
#   mismatch: a run checked against another source SHA is a lookup error (exit 2)
#   nightly:  v18's skipped `b4b nightly`, v23's skipped `selftest`, DEC-1862's skipped `mobile`
#             and the skipped `cj1` and `crash` jobs are not counted; any of them failed, or any other job skipped, is RED
#   no macOS: 2f530258b's dispatched green 40829034504 (9/9 jobs, before BL-556) is RED for its missing
#             macOS (and, since BL-931, Loom) jobs, with --override DEC-<n> too (an override covers an earlier red run, not a
#             missing job); the stub cases test the earlier-red rule
#   no Loom:  a green run without BL-931's Loom job is RED for the missing job (stub run 20)
#   red:      that push run (Static and extras failed under node-gate v2)
#   deps:     a deps_only run (40828229334) never passes for a source commit
#   stub gh:  (the fork has no rerun yet) a `rerun --failed` attempt passes and names what attempt 1
#             failed; a second identical failure stays red; a third attempt is red even when it
#             passed; another red run of the source (earlier or later) makes a green one RED unless
#             overridden; a cancelled one is ignored, unless a job of any attempt (not Summary) had
#             failed; another run in
#             progress is PENDING; a dispatch from a branch other than master is a lookup error; the
#             lookup skips a newer cancelled run; a snapshot of node/train-47 matches on its SHA and
#             the line names that ref
set -u
v="$(dirname "$0")/rdc-ci-verdict.sh"
fails=0
check() {
  local name=$1 want_rc=$2 want_text=$3; shift 3
  out=$("$v" "$@" 2>&1); rc=$?
  if [ "$rc" -eq "$want_rc" ] && grep -qF -- "$want_text" <<<"$out"; then
    echo "ok   $name (exit $rc): $(head -1 <<<"$out")"
  else
    echo "FAIL $name: want exit $want_rc with '$want_text', got exit $rc: $out"
    fails=$((fails + 1))
  fi
}
# A made-up SHA: never snapshotted.
never=0d7a9fd440000000000000000000000000000000
check "short SHA refused" 2 "is not a full 40-hex SHA" integration 0d7a9fd44
check "HEAD refused" 2 "is not a full 40-hex SHA" integration HEAD
check "usage" 2 "usage:" integration
check "bad run id" 2 "is not a number" integration "$never" --run abc
check "missing run" 1 "RDC-CI MISSING" integration "$never"
first=2f530258b383dfbeeddad90839420112cd44faf7
url=https://github.com/PastaPastaPasta/rust-dashcore/actions/runs
check "no macOS job" 1 "RDC-CI RED $url/40829034504 integration ci/2f530258b383 $first of node/integration (run success; missing: macOS " integration "$first" --run 40829034504
check "no macOS job, override" 1 "missing: macOS Loom , override DEC-705)" integration "$first" --run 40829034504 --override DEC-705
check "bad override" 2 "is not DEC-<n>" integration "$first" --override 705
check "bad label" 2 "is not [A-Za-z0-9._/-]+" $'a\nRDC-CI GREEN' "$first"
check "red run" 1 "RDC-CI RED $url/40828210879" integration "$first" --run 40828210879
check "run for another commit" 2 "not the node-gate run of" integration "$never" --run 40829034504
check "deps_only run" 2 "not the node-gate run of" integration "$first" --run 40828229334

stub=$(mktemp -d)
trap 'rm -rf "$stub"' EXIT
cat >"$stub/gh" <<'STUB'
#!/bin/bash
# Serves runs of RDC_STUB_SHA: 1 (rerun green), 2 (rerun red), 3 (three attempts), 4 (green),
# 5 (green, dispatched from a feature branch), 8 (cancelled after a failed job), 10 (cancelled with no
# failed job but the pre-v9 Summary failure), 11 (attempt 1 failed, rerun cancelled), 12 (green, no macOS
# job), 13 (green, with v18's nightly job skipped), 14 (the nightly job failed), 15 (a gate job skipped),
# 18 (green, mobile skipped), 19 (the mobile job failed), 20 (green, no Loom job),
# 21 (green, cj1 skipped), 22 (the cj1 job failed), 23 (green, crash skipped), 24 (the crash job failed), and RDC_STUB_RUNS as
# the source's run list; prints the --jq result rows directly. As on GitHub, an attempt lists every job.
for a in "$@"; do case $a in repos/*) path=$a ;; esac; done
title="node-gate ci/${RDC_STUB_SHA:0:12} ci snapshot of ${RDC_STUB_REF:-node/integration} $RDC_STUB_SHA"
info() { printf '%s\t%s\t%s\thttps://x/%s\t%s\t%s\t%s\t.github/workflows/node-gate.yml\n' "$title" "$@"; }
jobs() { printf 'Deps\tsuccess\nStatic\tsuccess\nconformance\tsuccess\nmacOS\tsuccess\nLoom\tsuccess\nruntime\t%s\nSummary\t%s\n' "$1" "$1"; }
case $path in
  */workflows/*/runs*) printf '%b' "$RDC_STUB_RUNS" ;;
  */runs/1) info completed success 1 2 push "ci/${RDC_STUB_SHA:0:12}" ;;
  */runs/2) info completed failure 2 2 workflow_dispatch master ;;
  */runs/3) info completed success 3 3 push "ci/${RDC_STUB_SHA:0:12}" ;;
  */runs/4) info completed success 4 1 workflow_dispatch master ;;
  */runs/5) info completed success 5 1 workflow_dispatch node/feature ;;
  */runs/12) info completed success 12 1 push "ci/${RDC_STUB_SHA:0:12}" ;;
  */runs/1[3-9]|*/runs/2[0-4]) info completed success "${path##*/}" 1 push "ci/${RDC_STUB_SHA:0:12}" ;;
  */runs/[1-3]/attempts/1/jobs*|*/runs/[23]/attempts/2/jobs*|*/runs/8/attempts/1/jobs*) jobs failure ;;
  */runs/1/attempts/2/jobs*|*/runs/3/attempts/3/jobs*|*/runs/[45]/attempts/1/jobs*) jobs success ;;
  */runs/10/attempts/1/jobs*) printf 'Deps\tsuccess\nStatic\tsuccess\nconformance\tcancelled\nmacOS\tsuccess\nLoom\tsuccess\nSummary\tfailure\n' ;;
  */runs/11/attempts/1/jobs*) jobs failure ;;
  */runs/11/attempts/2/jobs*) printf 'Deps\tsuccess\nStatic\tsuccess\nconformance\tsuccess\nmacOS\tsuccess\nLoom\tsuccess\nruntime\tcancelled\nSummary\tcancelled\n' ;;
  */runs/12/attempts/1/jobs*) printf 'Deps\tsuccess\nStatic\tsuccess\nconformance\tsuccess\nLoom\tsuccess\nSummary\tsuccess\n' ;;
  */runs/20/attempts/1/jobs*) printf 'Deps\tsuccess\nStatic\tsuccess\nconformance\tsuccess\nmacOS\tsuccess\nSummary\tsuccess\n' ;;
  */runs/13/attempts/1/jobs*) jobs success; printf 'b4b nightly\tskipped\n' ;;
  */runs/14/attempts/1/jobs*) jobs success; printf 'b4b nightly\tfailure\n' ;;
  */runs/15/attempts/1/jobs*) jobs success; printf 'extras\tskipped\n' ;;
  */runs/16/attempts/1/jobs*) jobs success; printf 'b4b nightly\tskipped\nselftest ${{ matrix.shard }}/${{ strategy.job-total }}\tskipped\n' ;;
  */runs/18/attempts/1/jobs*) jobs success; printf 'b4b nightly\tskipped\nmobile\tskipped\n' ;;
  */runs/19/attempts/1/jobs*) jobs success; printf 'mobile\tfailure\n' ;;
  */runs/17/attempts/1/jobs*) jobs success; printf 'selftest 3/8\tfailure\n' ;;
  */runs/21/attempts/1/jobs*) jobs success; printf 'b4b nightly\tskipped\ncj1\tskipped\n' ;;
  */runs/22/attempts/1/jobs*) jobs success; printf 'cj1\tfailure\n' ;;
  */runs/23/attempts/1/jobs*) jobs success; printf 'b4b nightly\tskipped\ncrash\tskipped\n' ;;
  */runs/24/attempts/1/jobs*) jobs success; printf 'crash\tfailure\n' ;;
  *) echo "stub gh: unexpected $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$stub/gh"
export RDC_STUB_SHA=$first
# row <hour> <run id> <status> <conclusion> <final attempt>
row() { printf '2026-10-29T0%s:00:00Z\t%s\t%s\t%s\thttps://x/%s\t%s\\n' "$1" "$2" "$3" "$4" "$2" "$5"; }
s() { RDC_STUB_RUNS=$1 PATH="$stub:$PATH" check "${@:2}"; }
s "$(row 1 1 completed success 2)" "rerun green" 0 "(7 jobs, attempt 2, rerun of: runtime=failure; Summary=failure; )" integration "$first" --run 1
s "$(row 1 2 completed failure 2)" "rerun red" 1 "RDC-CI RED https://x/2 integration ci/2f530258b383 $first of node/integration (run failure; runtime=failure; Summary=failure; , attempt 2" integration "$first" --run 2
s "$(row 1 3 completed success 3)" "third attempt" 1 "(attempt 3: more than one rerun" integration "$first" --run 3
s "$(row 5 4 completed success 1)$(row 4 9 completed failure 1)" \
  "earlier red" 1 "(green, but run https://x/9 (failure) of this source was red" integration "$first" --run 4
s "$(row 6 7 completed failure 1)$(row 5 4 completed success 1)" \
  "older green past a newer red" 1 "(green, but run https://x/7 (failure) of this source was red" integration "$first" --run 4
s "$(row 5 4 completed success 1)$(row 4 9 completed failure 1)" \
  "earlier red, override" 0 "(7 jobs, after red https://x/9 (failure), override DEC-777)" integration "$first" --run 4 --override DEC-777
s "$(row 6 8 completed cancelled 1)$(row 5 4 completed success 1)" \
  "cancelled after a failure is red" 1 "(green, but run https://x/8 (cancelled after a failed job) of this source was red" integration "$first"
s "$(row 6 10 completed cancelled 1)$(row 5 4 completed success 1)" \
  "lookup skips a clean cancelled run" 0 "RDC-CI GREEN https://x/4 integration ci/2f530258b383 $first of node/integration (7 jobs)" integration "$first"
s "$(row 6 11 completed cancelled 2)$(row 5 4 completed success 1)" \
  "cancelled rerun keeps attempt 1's failure" 1 "(green, but run https://x/11 (cancelled after a failed job) of this source was red" integration "$first" --run 4
s "$(row 6 6 in_progress none 1)$(row 5 4 completed success 1)" \
  "another run in progress" 1 "RDC-CI PENDING https://x/4 integration ci/2f530258b383 $first of node/integration (another run of this source is not done: https://x/6)" integration "$first" --run 4
s "$(row 5 5 completed success 1)" \
  "dispatch off master" 2 "is workflow_dispatch on node/feature" integration "$first" --run 5
s "$(row 5 4 completed success 1)" "run not in the list" 2 "is not in the node-gate.yml runs" integration "$first" --run 1
s "$(row 5 12 completed success 1)" "green without macOS" 1 "(run success; missing: macOS )" integration "$first" --run 12
s "$(row 5 13 completed success 1)" "skipped nightly job" 0 "RDC-CI GREEN https://x/13 integration ci/2f530258b383 $first of node/integration (7 jobs)" integration "$first" --run 13
s "$(row 5 14 completed success 1)" "failed nightly job" 1 "(run success; b4b nightly=failure; )" integration "$first" --run 14
s "$(row 5 15 completed success 1)" "skipped gate job" 1 "(run success; extras=skipped; )" integration "$first" --run 15
s "$(row 5 16 completed success 1)" "skipped selftest job" 0 "RDC-CI GREEN https://x/16 integration ci/2f530258b383 $first of node/integration (7 jobs)" integration "$first" --run 16
s "$(row 5 17 completed success 1)" "failed selftest shard" 1 "(run success; selftest 3/8=failure; )" integration "$first" --run 17
s "$(row 5 18 completed success 1)" "skipped mobile job" 0 "RDC-CI GREEN https://x/18 integration ci/2f530258b383 $first of node/integration (7 jobs)" integration "$first" --run 18
s "$(row 5 19 completed success 1)" "failed mobile job" 1 "(run success; mobile=failure; )" integration "$first" --run 19
s "$(row 5 20 completed success 1)" "green without Loom" 1 "(run success; missing: Loom )" integration "$first" --run 20
s "$(row 5 21 completed success 1)" "skipped cj1 job" 0 "RDC-CI GREEN https://x/21 integration ci/2f530258b383 $first of node/integration (7 jobs)" integration "$first" --run 21
s "$(row 5 22 completed success 1)" "failed cj1 job" 1 "(run success; cj1=failure; )" integration "$first" --run 22
s "$(row 5 23 completed success 1)" "skipped crash job" 0 "RDC-CI GREEN https://x/23 integration ci/2f530258b383 $first of node/integration (7 jobs)" integration "$first" --run 23
s "$(row 5 24 completed success 1)" "failed crash job" 1 "(run success; crash=failure; )" integration "$first" --run 24
RDC_STUB_REF=node/train-47 s "$(row 5 4 completed success 1)" \
  "non-integration source" 0 "RDC-CI GREEN https://x/4 integration ci/2f530258b383 $first of node/train-47 (7 jobs)" integration "$first"
echo "selftest: $fails failure(s)"
exit $((fails > 0))
