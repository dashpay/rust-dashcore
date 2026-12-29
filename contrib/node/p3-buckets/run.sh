#!/usr/bin/env bash
# P3 D7/D22: the bucket counts `dashd-p2p`'s compact blocks are checked with, from a compiled program.
#
#   1. Build probe.cpp statically with GCC 13.3.0 (the release's compiler) in the pinned
#      `gcc:13.3.0` container, and with this box's g++ as a diagnostic. Each prints
#      `bucket_count()` of `std::unordered_map<uint64_t, uint16_t>(n)` after construction and
#      after n distinct inserts, for n = 0..=65535.
#   2. Write the GCC 13.3.0 run's bucket-count transitions to the fixture the sweep test reads.
#
# usage: contrib/node/p3-buckets/run.sh <work-dir>
# The work dir must be empty or new; nothing in it is kept by the repo.
set -euo pipefail

work=$1
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
fixture=$repo/dashd-p2p/tests/fixtures/libstdcxx/unordered-map-buckets-gcc13.3.0.txt
image='gcc@sha256:1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818'  # gcc:13.3.0

mkdir -p "$work"
cp "$here/probe.cpp" "$work/"

# 1. The two probes.
docker run --rm --user "$(id -u):$(id -g)" -v "$work":/p -w /p "$image" \
  g++ -O2 -static probe.cpp -o probe-gcc13
g++ -O2 -static "$work/probe.cpp" -o "$work/probe-host"
"$work/probe-gcc13" > "$work/sweep-gcc13.txt"
"$work/probe-host" > "$work/sweep-host.txt"
tail -n 1 "$work/sweep-gcc13.txt" "$work/sweep-host.txt"
awk 'NR <= 65536 && $2 != $3 { bad++ } END { if (bad) { print "rehash after n inserts" > "/dev/stderr"; exit 1 } }' \
  "$work/sweep-gcc13.txt"
if cmp -s <(head -n 65536 "$work/sweep-gcc13.txt") <(head -n 65536 "$work/sweep-host.txt"); then
  echo "diagnostic: this box's g++ agrees with GCC 13.3.0"
else
  echo "diagnostic: this box's g++ DIFFERS from GCC 13.3.0 (E4's oracle must use GCC 13.3.0, D21)"
fi

# 2. The fixture.
{
  echo "# bucket_count() of std::unordered_map<uint64_t, uint16_t>(n), n = 0..=65535, from"
  echo "# contrib/node/p3-buckets/run.sh: probe.cpp built -O2 -static in $image."
  echo "# Each line is 'n count': the count from n until the next line's n. It is the same after"
  echo "# n distinct inserts (no rehash)."
  awk 'NR <= 65536 { if ($2 != p) { print $1, $2; p = $2 } }' "$work/sweep-gcc13.txt"
} > "$fixture"
echo "wrote $fixture ($(grep -vc '^#' "$fixture") transitions)"
