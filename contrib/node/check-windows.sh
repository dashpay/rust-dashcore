#!/usr/bin/env bash
# rdashd, rdash-cli and rdash-wallet for x86_64-pc-windows-gnu, the target of Dash Core's own
# Windows release, from Linux with mingw-w64.
#
# Usage: contrib/node/check-windows.sh [--build [--release]]
#   (none)   cargo check of the three binaries and what they are made of.
#   --build  builds and links them, and checks that they need no DLL that Windows does not have.
#
# Needs: rustup target add x86_64-pc-windows-gnu; apt install g++-mingw-w64-x86-64-posix.
set -euo pipefail

cd "$(dirname "$0")/../.."
target=x86_64-pc-windows-gnu
# RocksDB uses std::thread, which mingw's other thread model lacks, and has more sections than a
# plain object file holds.
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-posix
export CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++-posix
# When a thread ends, mingw-w64 before v13 frees its C++ thread_locals and then runs their
# destructors. RocksDB's performance counters have one of these, and only RocksDB's tools and our tests
# read them, so they are left out.
export CXXFLAGS_x86_64_pc_windows_gnu="-Wa,-mbig-obj -DNPERF_CONTEXT"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=$CXX_x86_64_pc_windows_gnu
# No mingw DLLs beside the binaries. cc links the C++ library dynamically whatever the linker is told.
export CXXSTDLIB_STATIC_x86_64_pc_windows_gnu=1
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C link-arg=-static"
packages=(-p rdashd -p rdash-cli -p rdash-wallet)
case "$*" in
    "") cargo check --locked --target "$target" "${packages[@]}" --bins --lib ;;
    "--build" | "--build --release")
        # A RocksDB that was built elsewhere would have the counters.
        export ROCKSDB_COMPILE=1
        cargo build --locked --target "$target" "${packages[@]}" --bins "${@:2}"
        out="$(cargo metadata --locked --no-deps --format-version 1 | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')"
        [ $# = 1 ] && out="$out/$target/debug" || out="$out/$target/release"
        rc=0
        for exe in "$out"/{rdashd,rdash-cli,rdash-wallet}.exe; do
            dlls="$(x86_64-w64-mingw32-objdump -p "$exe" | sed -n 's/^\s*DLL Name: \(lib.*\)/\1/p')"
            [ -z "$dlls" ] || { echo "error: $exe needs $dlls, which Windows does not have" >&2; rc=1; }
        done
        exit "$rc" ;;
    *) sed -n '2,/^set -euo/p' "$0" | sed '$d' >&2; exit 2 ;;
esac
