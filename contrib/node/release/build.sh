#!/usr/bin/env bash
# Builds the release archives of the commit checked out here: one rdashd-<version>-<platform>.tar.gz
# for each platform, with SHA256SUMS over them. The same commit gives the same bytes in any
# directory (check-repro.sh). It signs nothing.
#
# usage: contrib/node/release/build.sh OUT_DIR [TARGET...]
#   TARGET is x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu; default: both.
#
# Needs an x86_64 Linux host with git, rustup, Python 3.11 or later (venv), binutils (readelf) and
# network access. Everything else is pinned: rustc by rust-toolchain.toml, the crates by Cargo.lock,
# and by requirements.txt zig, which compiles the C and C++ code and links, and the libclang that
# bindgen loads. The build sees none of the caller's environment, cargo configuration, build caches
# or uncommitted changes.
set -euo pipefail
export LC_ALL=C

# The oldest glibc the binaries start with. x86_64 has the floor of Core's release builds. For aarch64,
# glibc before 2.34 has start code without a permission to link it into programs that aren't under the LGPL.
declare -A GLIBC=([x86_64-unknown-linux-gnu]=2.31 [aarch64-unknown-linux-gnu]=2.34)

root=$(cd "$(dirname "$0")/../../.." && pwd)
[ $# -ge 1 ] || { sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
shift
[ $# -gt 0 ] || set -- x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "build.sh: the pinned tools are for x86_64 Linux" >&2; exit 2; }

python3 -c 'import tomllib, venv' || { echo "build.sh: needs Python 3.11 or later with venv" >&2; exit 2; }
command -v readelf > /dev/null || { echo "build.sh: needs readelf (binutils)" >&2; exit 2; }

commit=$(git -C "$root" rev-parse HEAD)
epoch=$(git -C "$root" log -1 --format=%ct "$commit")
work=$(mktemp -d "${TMPDIR:-/tmp}/rdashd-release.XXXXXX")
trap 'rm -rf "$work"' EXIT
scripts=$work/src/contrib/node/release
mkdir "$work"/{src,home,cargo,tmp}
git -C "$root" archive "$commit" | tar -x -C "$work/src"

python3 -m venv "$work/tools"
"$work/tools/bin/pip" install --quiet --disable-pip-version-check --no-deps --only-binary :all: \
  --require-hashes -r "$scripts/requirements.txt"
libclang=$(echo "$work"/tools/lib/python3*/site-packages/clang/native)
zig=$(echo "$work"/tools/lib/python3*/site-packages/ziglang)
[ -e "$libclang/libclang.so" ] || { echo "build.sh: no libclang in $libclang" >&2; exit 1; }

# Paths of this run stay out of the binaries: rustc's and the C compiler's `file!` strings. rustc
# names the standard library's sources by their own path where rust-src is installed, else as /rustc/.
tools_path="$work/tools/bin:$(dirname "$(command -v rustup)"):/usr/bin:/bin"
pinned_rustc() { (cd "$work/src" && env -u RUSTUP_TOOLCHAIN PATH="$tools_path" rustc "$@"); }
sysroot=$(pinned_rustc --print sysroot)
rustc_commit=$(pinned_rustc -vV | sed -n 's/^commit-hash: //p')
rust_flags="--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$rustc_commit --remap-path-prefix=$work/src=/rdashd --remap-path-prefix=$work/cargo=/cargo -Cstrip=debuginfo"
c_flags="-g0 -ffile-prefix-map=$work=/build"
clean() {
  (cd "$work/src" && env -i \
    PATH="$tools_path" LC_ALL=C TZ=UTC \
    HOME="$work/home" TMPDIR="$work/tmp" CARGO_HOME="$work/cargo" \
    RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" SOURCE_DATE_EPOCH="$epoch" \
    LIBCLANG_PATH="$libclang" RUSTFLAGS="$rust_flags" CFLAGS="$c_flags" CXXFLAGS="$c_flags" \
    ${CARGO_BUILD_JOBS:+CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS"} "$@")
}

version=$(clean cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "rdashd"))')

bins=(rdashd rdash-cli rdash-wallet)
archives=()
# Every platform's crates: build scripts run on this machine, whatever the target.
clean cargo fetch --locked
for target in "$@"; do
  clean rustup target add "$target"
  clean cargo zigbuild --release --locked --offline --target "$target.${GLIBC[$target]}" "${bins[@]/#/-p}"

  name=rdashd-$version
  platform=${target/-unknown/}
  dir=$work/$platform/$name
  mkdir -p "$dir"/{bin,share/doc}
  for bin in "${bins[@]}"; do
    file=$work/src/target/$target/release/$bin
    if grep -qaF -e "$work" -e "$sysroot" "$file"; then
      echo "build.sh: $bin for $platform names a directory of this machine" >&2
      exit 1
    fi
    needs=$(python3 "$scripts/glibc.py" "$file" "${GLIBC[$target]}")
    echo "$platform $bin: $needs"
    install -m 0755 "$file" "$dir/bin/"
  done
  clean cargo metadata --locked --offline --format-version 1 --filter-platform "$target" > "$work/metadata.json"
  python3 "$scripts/sbom.py" "$work/src/Cargo.lock" "$commit" "${bins[@]}" \
    < "$work/metadata.json" > "$dir/share/sbom.cdx.json"
  clean cargo tree --locked --offline --target "$target" -e normal,no-proc-macro --prefix none -f '{p}' \
    "${bins[@]/#/-p}" > "$work/linked.txt"
  python3 "$scripts/licenses.py" "$work/src" "$commit" "$work/metadata.json" "$work/linked.txt" \
    "$work/src/target/$target/release/build" "$zig" "$sysroot/share/doc/rust" "$dir/share/licenses"
  install -m 0644 "$work/src/LICENSE" "$dir/"
  install -m 0644 "$scripts/rdashd.service" "$scripts/org.dash.rdashd.plist" "$dir/share/"
  install -m 0644 "$work/src/dash-coreimport/scripts/source-report.py" "$dir/share/"
  install -m 0644 "$work/src/rdashd/README.md" "$dir/share/"
  install -m 0644 "$work"/src/rdashd/doc/*.md "$dir/share/doc/"
  tar --sort=name --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
    --mode=u+rwX,go+rX,go-w -C "$work/$platform" -cf - "$name" | gzip -9n > "$out/$name-$platform.tar.gz"
  archives+=("$name-$platform.tar.gz")
done
(cd "$out" && sha256sum "${archives[@]}" > SHA256SUMS)
echo "$out: commit $commit"
cat "$out/SHA256SUMS"
