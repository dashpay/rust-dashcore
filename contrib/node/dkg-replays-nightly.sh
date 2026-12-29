#!/usr/bin/env bash
# The DKG model's replays with 33 members: the ignored `_33_` tests of node-fuzz/src/models/dkg_session.rs, about 650
# CPU-seconds in release, which no gate runs. The fuzz input never names that many members, so only they cover it.
# It runs on the build host alone: node-fuzz's findings stay out of public logs.
#
# usage: contrib/node/dkg-replays-nightly.sh OUT_DIR
#   OUT_DIR gets dkg-replays.log and summary.txt. It fails unless every one of those tests ran and passed:
#   a filter that matches nothing would exit 0.
set -euo pipefail
[ $# = 1 ] || { sed -n '2,/^set /{/^set /d;s/^# \{0,1\}//p}' "$0" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."

want=$(grep -c '^ *#\[ignore = "a 33-member run: ' node-fuzz/src/models/dkg_session.rs)
rc=0
cargo test --release --manifest-path node-fuzz/Cargo.toml --locked --lib _33_ -- --ignored --test-threads 7 \
  > "$out/dkg-replays.log" 2>&1 || rc=$?
passed=$(sed -n 's/^test result: ok\. \([0-9]*\) passed; 0 failed.*/\1/p' "$out/dkg-replays.log")
status=ok
[ "$rc" = 0 ] && [ "$want" -gt 0 ] && [ "${passed:-0}" = "$want" ] || status=FAILED
echo "dkg-replays $(git rev-parse HEAD): $status, ${passed:-0} of $want replays passed, cargo rc=$rc" | tee "$out/summary.txt"
[ "$status" = ok ]
