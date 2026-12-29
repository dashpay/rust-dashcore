#!/usr/bin/env bash
# Fetches dashj 24.0.0 and what it needs into <work-dir>/jars and builds its BLS library into
# <work-dir>/lib. The published library is for Android only, so this one comes from its sources.
#
# Usage: setup.sh <work-dir>      (needs a JDK, CMake and a C++ compiler; the network only here)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "${1:?work dir}/jars" "$1/lib"
work="$(realpath "$1")"

while read -r sum path; do
    jar="$work/jars/${path##*/}"
    [ -e "$jar" ] || curl -fsS --retry 3 -o "$jar" "https://repo1.maven.org/maven2/$path"
    echo "$sum  $jar" | sha256sum --check --quiet
done < "$here/jars.sha256"

# The commit of dashj-bls 1.0.1, and the bls-signatures commit that it names as its submodule.
fetch() {
    mkdir -p "$1"
    git -C "$1" init -q
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
src="$work/dashj-bls"
fetch "$src" https://github.com/HashEngineering/dashj-bls.git 9ab7f3ebfc11863da2fdf8ce3ed470f28c957844
fetch "$src/bls/src/main/cpp/bls-signatures" https://github.com/dashpay/bls-signatures.git \
    "$(git -C "$src" rev-parse HEAD:bls/src/main/cpp/bls-signatures)"
JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"; export JAVA_HOME
cmake -S "$src/bls" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS="-include stdexcept" \
    -DBUILD_BLS_TESTS=0 -DBUILD_BLS_BENCHMARKS=0 -DBUILD_BLS_PYTHON_BINDINGS=0 -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build "$work/build" --target dashjbls -j "${JOBS:-8}"
find "$work/build" -name libdashjbls.so -exec cp {} "$work/lib/" \;
[ -e "$work/lib/libdashjbls.so" ]
