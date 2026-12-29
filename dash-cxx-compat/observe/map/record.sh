#!/bin/sh
# Runs every probe, at most four at a time, one core each: record.sh <output directory>
# The binaries go to <output directory>/build. BOX=1 records with the box's g++-15.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/parts"
export BUILD="$out/build"
# A part that is there and newer than its probe is kept, so a stopped run can go on.
go() {
    part=$out/parts/$1
    shift
    if [ "$part" -nt "$here/$1.cpp" ]; then return; fi
    "$here/run.sh" "$@" > "$part.new"
    mv "$part.new" "$part"
}
all() { for job in "$@"; do wait "$job"; done; }

go b1 counts build & a=$!; go b2 growth build & b=$!; go b3 order build & c=$!; go b4 kinds build & d=$!
all $a $b $c $d
go b5 replay build & a=$!; go b6 uses build & b=$!
all $a $b

(go wide1 growth wide 2 40000000; go one growth one; go replay1 replay 1 50) & a=$!
(go wide2 growth wide 100000000 160000000; go wide3 growth wide 900000000 900000000; go hints growth hints
 go reserves growth reserves; go clears growth clears; go replay2 replay 51 100) & b=$!
(go wide4 growth wide 4101556399 4101556399; go counts counts; go order order; go replay3 replay 101 150) & c=$!
(go sweep1 counts sweep 0 1500000; go sweep2 counts sweep 1500001 3000000; go kinds kinds; go state growth state 1
 go replay4 replay 151 200
 go keys uses keys; for s in 1 2 3; do go uses$s uses script 100000 $s; done) & d=$!
all $a $b $c $d

cd "$out/parts"
cat counts sweep1 sweep2 > ../counts.txt
cat one hints reserves clears state wide1 wide2 wide3 wide4 > ../growth.txt
cat order > ../order.txt
cat kinds > ../kinds.txt
cat replay1 replay2 replay3 replay4 > ../replay.txt
cat keys uses1 uses2 uses3 > ../uses.txt
