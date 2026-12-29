#!/usr/bin/env bash
set -euo pipefail
tag=${1:?usage: build.sh <tag> <context-dir>}
context=${2:?usage: build.sh <tag> <context-dir>}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
max_glibc=2.39

built=$(cargo build --release --locked --message-format=json-render-diagnostics \
    --manifest-path "$root/Cargo.toml" -p rdashd -p rdash-cli)
mkdir -p "$context"
for bin in rdashd rdash-cli; do
    path=$(jq -r --arg bin "$bin" \
        'select(.reason == "compiler-artifact" and .target.name == $bin and .executable) | .executable' <<<"$built")
    need=$(readelf -WV "$path" | grep -oE 'GLIBC_[0-9.]+' | sed 's/GLIBC_//' | sort -V | tail -n 1)
    if [ "$(printf '%s\n%s\n' "$need" "$max_glibc" | sort -V | tail -n 1)" != "$max_glibc" ]; then
        echo "$bin needs glibc $need; the base image has $max_glibc" >&2
        exit 1
    fi
    install -m 0555 "$path" "$context/"
done
install -m 0555 "$here/dashd" "$here/dash-cli" "$here/import-core" "$context/"
docker build -t "$tag" -f "$here/Dockerfile" "$context"
