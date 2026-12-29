#!/usr/bin/env bash
# setup.sh <work-dir>: dashmate and Platform's test suite, once per work directory.
#
# env: PLATFORM, a checkout of dashpay/platform with the tag below (default ~/workspace/platform).
set -euo pipefail
version=5.1.2
before=2026-12-24  # npm takes no dependency published later.
work=$(realpath -m "${1:?usage: setup.sh <work-dir>}")
platform=${PLATFORM:-$HOME/workspace/platform}
umask 022
mkdir -m 0700 "$work"
mkdir "$work/dashmate" "$work/suite"

git -C "$platform" archive "v$version" packages/platform-test-suite | tar -x --strip-components=2 -C "$work/suite"
# Outside Platform's workspace, its own packages come from npm in the version the tag has.
versions=$(git -C "$platform" ls-tree --name-only "v$version" packages/ | while read -r dir; do
    git -C "$platform" show "v$version:$dir/package.json" 2>/dev/null || true
done | jq -s 'map({(.name): .version}) | add')
jq --argjson v "$versions" 'del(.devDependencies)
    | .dependencies |= with_entries(if .value == "workspace:*" then .value = $v[.key] else . end)' \
    "$work/suite/package.json" > "$work/package.json"
mv "$work/package.json" "$work/suite/package.json"

npm install --prefix "$work/dashmate" --no-audit --no-fund --before="$before" "dashmate@$version" &
npm install --prefix "$work/suite" --no-audit --no-fund --before="$before" &
wait -n
wait -n
