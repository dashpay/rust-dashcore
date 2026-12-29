#!/usr/bin/env bash
# Builds fee_vectors.cpp against Dash Core v24.0.2's own CBlockPolicyEstimator, runs it, and
# writes the JSON that dashd-mempool's `fee::vectors_tests` replays (MP2 S1).
#
# The sources come from the tag v24.0.2 in a Dash Core git repository (not a working tree), so
# the vectors depend only on the tag. src/policy/fees.cpp, fees.h, feerate.cpp, feerate.h and
# util/serfloat.cpp are compiled unchanged. fee_vectors.cpp includes fees.cpp below its
# stand-ins, each of which defines the include guard of the header it replaces:
#   logging.h, sync.h, kernel/mempool_entry.h, primitives/transaction.h, streams.h (AutoFile),
#   util/fs.h, util/system.h and random.h.
# Those headers are still taken from the tag, since fees.cpp names them, but the guards skip
# them. clientversion.h is the tag's, with CLIENT_VERSION_* set to 24.0.2 here. FP contraction
# is off, so no fused multiply-add enters the arithmetic.
#
# Usage: contrib/node/mp2-fee-vectors/fee-vectors.sh <dash git repo> <out.json>
set -euo pipefail
repo="$1"; out="$2"
here="$(cd "$(dirname "$0")" && pwd)"
tag=v24.0.2
work="$(mktemp -d "${TMPDIR:-/tmp}/fee-vectors.XXXXXX")"; trap 'rm -rf "$work"' EXIT
for f in policy/fees.cpp policy/fees.h policy/feerate.cpp policy/feerate.h consensus/amount.h \
        util/serfloat.cpp util/serfloat.h serialize.h span.h prevector.h attributes.h uint256.h \
        crypto/common.h compat/endian.h compat/byteswap.h compat/compat.h support/allocators/secure.h \
        support/lockedpool.h support/cleanse.h tinyformat.h threadsafety.h clientversion.h \
        util/macros.h util/time.h logging.h sync.h kernel/mempool_entry.h primitives/transaction.h \
        streams.h util/fs.h util/system.h random.h; do
    mkdir -p "$work/src/$(dirname "$f")"
    git -C "$repo" show "$tag:src/$f" > "$work/src/$f"
done
for g in logging.h:BITCOIN_LOGGING_H sync.h:BITCOIN_SYNC_H \
        kernel/mempool_entry.h:BITCOIN_KERNEL_MEMPOOL_ENTRY_H \
        primitives/transaction.h:BITCOIN_PRIMITIVES_TRANSACTION_H streams.h:BITCOIN_STREAMS_H \
        util/fs.h:BITCOIN_UTIL_FS_H util/system.h:BITCOIN_UTIL_SYSTEM_H random.h:BITCOIN_RANDOM_H; do
    grep -qx "#ifndef ${g#*:}" "$work/src/${g%%:*}" ||
        { echo "include guard ${g#*:} not found in $tag:src/${g%%:*}" >&2; exit 1; }
done
${CXX:-g++} -std=c++20 -O2 -ffp-contract=off -I"$work/src" \
    -DCLIENT_VERSION_MAJOR=24 -DCLIENT_VERSION_MINOR=0 -DCLIENT_VERSION_BUILD=2 \
    -DCLIENT_VERSION_IS_RELEASE=true -DCOPYRIGHT_YEAR=2024 \
    "$here/fee_vectors.cpp" "$work/src/policy/feerate.cpp" "$work/src/util/serfloat.cpp" \
    -o "$work/fee_vectors"
"$work/fee_vectors" > "$out"
echo "$(git -C "$repo" rev-parse "$tag^{commit}") ($tag)"
