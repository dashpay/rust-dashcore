#!/usr/bin/env bash
# Builds the release archives twice, in directories of different names and lengths, and compares them.
#
# usage: contrib/node/release/check-repro.sh OUT_DIR [TARGET...]    (as build.sh)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: check-repro.sh OUT_DIR [TARGET...]}
shift
tmp=${TMPDIR:-/tmp}
other=$tmp/rdashd-release-second-build
mkdir -p "$out" "$other"
"$here/build.sh" "$out/first" "$@"
TMPDIR=$other "$here/build.sh" "$out/second" "$@"
diff "$out/first/SHA256SUMS" "$out/second/SHA256SUMS"
echo "reproduced"
