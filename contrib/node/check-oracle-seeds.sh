#!/usr/bin/env bash
# Replay chain targets' public seeds against the pinned fuzz archive, built as node-fuzz/run.sh
# builds them. The tests link the plain archive, so this is what tells a fault of the fuzz
# flavor's before a farm run does: run it for every pin move, after both archives are built.
#
# Usage: contrib/node/check-oracle-seeds.sh [diff_chain_evo_<s3|is|s4|s5|s5a>...]   (default: diff_chain_evo_is)
#   DASH_ORACLE_CACHE and DASH_ORACLE_ALLOW_UNPINNED are as for dash-oracle-sys's build.
#
# Prints one line per target. Exit status 0 only if Core and rdashd agree on every seed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[ $# -gt 0 ] || set -- diff_chain_evo_is
declare -A schedules=([s3]=S3 [is]=S3is [s4]=S4 [s5]=S5 [s5a]=S5a)
for target in "$@"; do
    [ -n "${schedules[${target#diff_chain_evo_}]:-}" ] || { echo "unknown target ${target}" >&2; exit 2; }
done

cd "${root}/node-fuzz"
host="$(rustc -vV | sed -n 's/^host: //p')"
flags="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4"
flags+=" -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table"
flags+=" -Cllvm-args=-sanitizer-coverage-trace-compares"
export DASH_ORACLE_FLAVOR=fuzz
RUSTFLAGS="${flags}" cargo build --locked --release --target-dir target --target "${host}" --features chain-diff --example chain_seeds

out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT
status=0
for target in "$@"; do
    seeds=(public-seeds/"${target}"/*)
    rc=0
    TMPDIR="${out}" CHAIN_SEEDS_SCHEDULE="${schedules[${target#diff_chain_evo_}]}" \
        "target/${host}/release/examples/chain_seeds" "${seeds[@]}" > "${out}/log" 2>&1 || rc=$?
    agreed="$(grep -cE '^chain-seeds: Both(Accept|Reject)$' "${out}/log" || true)"
    echo "${target}: ${agreed} of ${#seeds[@]} public seeds agree, exit ${rc}"
    if [ "${rc}" != 0 ] || [ "${agreed}" != "${#seeds[@]}" ]; then
        status=1
    fi
done
exit "${status}"
