#!/bin/sh
# Builds one probe with GCC 13.3.0 in the container if its source is newer, then runs it:
# BUILD=<directory for the binaries> run.sh <probe> [arguments]. BOX=1 uses the box's g++-15
# instead. CPUS limits the cores (1).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${BUILD:?}"
build=$(cd "$BUILD" && pwd)
probe=$1
shift
src=$here/$probe.cpp
flags="-std=c++20 -O2"
if [ "${BOX:-0}" = 1 ]; then
    bin=$build/$probe-15
    [ "$bin" -nt "$src" ] || g++-15 $flags -o "$bin" "$src"
    [ "${1:-}" = build ] || exec timeout 300 "$bin" "$@"
else
    bin=$build/$probe-13
    box() { docker run --rm --user "$(id -u):$(id -g)" --cpus "${CPUS:-1}" --memory 2000m -v "$here":/src:ro -v "$build":/build -w /build gcc:13.3.0 "$@"; }
    [ "$bin" -nt "$src" ] || box g++ $flags -o "/build/$probe-13" "/src/$probe.cpp"
    [ "${1:-}" = build ] || box timeout 300 "/build/$probe-13" "$@"
fi
