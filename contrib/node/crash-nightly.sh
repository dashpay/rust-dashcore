#!/usr/bin/env bash
# The CRASH suite's nightly scenarios: the tests of dashd-chainstate/tests/crash.rs marked
# `#[ignore = "nightly: ..."]`, which no gate runs.
#
# usage: contrib/node/crash-nightly.sh OUT_DIR
#   OUT_DIR gets crash.log and summary.txt. It fails unless every one of those tests ran and passed:
#   a filter that matches nothing would exit 0.
set -euo pipefail
[ $# = 1 ] || { sed -n '2,/^set /{/^set /d;s/^# \{0,1\}//p}' "$0" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."

want=$(grep -c '^#\[ignore = "nightly: ' dashd-chainstate/tests/crash.rs)
rc=0
cargo test --locked -p dashd-chainstate --features alloc-tag,crash --test crash -- --ignored 2>&1 |
  tee "$out/crash.log" || rc=$?
passed=$(sed -n 's/^test result: ok\. \([0-9]*\) passed; 0 failed.*/\1/p' "$out/crash.log")
status=ok
[ "$rc" = 0 ] && [ "$want" -gt 0 ] && [ "${passed:-0}" = "$want" ] || status=FAILED
echo "crash-nightly $(git rev-parse HEAD): $status, ${passed:-0} of $want scenarios passed, cargo rc=$rc" | tee "$out/summary.txt"
[ "$status" = ok ]
