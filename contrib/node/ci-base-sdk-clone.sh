#!/usr/bin/env bash
# Clones the public base SDK fork that the root [patch] names, for the checks that read its history
# (base_sdk_pins.py), and names the clone in $BASE_SDK_REPO for the job's later steps. Outside GitHub
# Actions it prints that assignment instead.
#
# Usage: contrib/node/ci-base-sdk-clone.sh DIR      (DIR must not exist)
set -euo pipefail
dir=${1:?usage: ci-base-sdk-clone.sh DIR}
[[ $dir == /* ]] && [ ! -e "$dir" ] || { echo "error: $dir must be an absolute path that does not exist yet" >&2; exit 1; }
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
read -r url rev _ < <(python3 contrib/node/base_sdk_pins.py show)
# A bare clone keeps every branch and tag under its own name, as the pin check wants them. The work
# tree at the pin is for selftest-checks.sh, which plants path dependencies into it.
git clone -q --bare "$url" "$dir/.git"
git -C "$dir" config core.bare false
git -C "$dir" checkout -q --detach "$rev"
echo "base SDK clone: $url at $(git -C "$dir" rev-parse HEAD) in $dir"
echo "BASE_SDK_REPO=$dir" >> "${GITHUB_ENV:-/dev/stdout}"
