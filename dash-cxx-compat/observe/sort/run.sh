#!/bin/sh
# run.sh <build dir> <output dir>, with CXX set to the compiler: builds every
# probe and runs it, at most four at a time. The output dir then holds what
# out/ (probes) and ../../tests/golden/ (checksums) hold.
set -e
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1" "$2"; B=$(cd "$1" && pwd); O=$(cd "$2" && pwd); export B O
for p in "$here"/*.cpp; do basename "$p" .cpp; done | xargs -P 4 -I{} sh -c "${CXX:-g++} ${CXXFLAGS:--std=c++20 -O2} -o $B/{} $here/{}.cpp"
{ for a in "" "5" "2 1" "1 2" "1 1" "3 1 2" "2 3 1" "1 2 3" "5 5 3 5 4 6 1"; do echo "== keys: $a"; $B/probe1_events $a; done; } > $O/probe1_small.txt
$B/probe1_events $(seq 1 17) > $O/probe1_17_sorted.txt
$B/probe1_events $($B/probe5_adversary 50) > $O/probe1_50_adversary.txt
$B/probe2_first > $O/probe2.txt
$B/probe3_pivot > $O/probe3.txt
for a in "50 1000 1" "50 3 2" "80 1 1" "60 1000 5"; do $B/probe4_ranges $a; done > $O/probe4.txt
for n in 37 50 64 100 128; do $B/probe5_adversary $n; done > $O/probe5.txt
cut -d'|' -f1 "$here/../../tests/golden/plain_keys.txt" | $B/probe9_keys > $O/plain_keys.txt
$B/probe10_paths > $O/probe10.txt
xargs -P 4 -I{} sh -c "$B/{}" <<J
probe8_short_fallback 25 27 1200000 > $O/8a
probe8_short_fallback 28 28 1200000 > $O/8b
probe8_short_fallback 29 32 1200000 > $O/8c
probe8_short_fallback 33 36 1200000 > $O/8d
probe6_limit 17 3000 > $O/6a
probe6_limit 3001 8300 > $O/6b
probe6_limit powers > $O/6c
probe7_types > $O/probe7.txt
golden random > $O/random.txt
golden shaped > $O/shaped.txt
golden all > $O/all.txt
golden adversary > $O/adversary.txt 2> $O/adversary_count.txt
J
cat $O/6a $O/6b $O/6c > $O/probe6.txt
cat $O/8a $O/8b $O/8c $O/8d > $O/probe8.txt
