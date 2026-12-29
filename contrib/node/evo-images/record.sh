#!/usr/bin/env bash
# BL-875 evo images: checks, builds, records, replay-verifies, stores (plan §1.2).
#
# Usage: contrib/node/evo-images/record.sh <dash-checkout> <bin-dir> <work-dir> [--dev] [--replay-only]
#        contrib/node/evo-images/record.sh --selftest
#   e.g. record.sh ~/workspace/dash ~/.rust-dashcore-test/dashcore-24.0.0/bin /work/scratch/bl875/run1 --dev
# Long (hours): run it under systemd-run --user. Writes <work-dir>/{core,venv,ft,ft-replay,out,record.log,replay.log}.
# <work-dir>/out has test-vectors/evo-v24's layout: rec-N/{recording.json,blocks.dat.zst}, <cut>/{manifest,keys}.json.
# --dev marks every manifest "dev": true and stores nothing; without it the recorder files must be committed and
# clean, and store.sh replaces the images under test-vectors/evo-v24. --replay-only re-runs step 5 on <work-dir>/out.
# --selftest runs every check's fail-first (§4.4), the driver's selftest and the unit tests, without dashd.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"

if [ "${1:-}" = "--selftest" ]; then
    python3 -I "$here/checks.py" --selftest
    python3 -I "$here/driver.py" --selftest
    (cd "$here" && python3 -I -m unittest discover -s tests -q)
    echo "record.sh --selftest: ok"
    exit 0
fi

src="${1:?dash checkout}"; bin="${2:?bin dir}"; work="${3:?work dir}"; shift 3
dev=(); replay_only=0
for a in "$@"; do
    case "$a" in
        --dev) dev=(--dev) ;;
        --replay-only) replay_only=1 ;;
        *) echo "unknown argument $a" >&2; exit 2 ;;
    esac
done
pin() { python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["core"][sys.argv[2]])' \
    "$here/cuts.toml" "$1"; }
tag="$(pin version)"; tag_commit="$(pin tag_commit)"; dashd_sha256="$(pin dashd_sha256)"

# 1. pinned binary and tag
[ "$(git -C "$src" rev-parse "$tag^{commit}")" = "$tag_commit" ] || { echo "tag $tag is not $tag_commit" >&2; exit 1; }
[ "$(sha256sum "$bin/dashd" | cut -d' ' -f1)" = "$dashd_sha256" ] || { echo "$bin/dashd is not $tag" >&2; exit 1; }
clean() { git -C "$repo" diff --quiet HEAD -- contrib/node/evo-images dash-testkit \
    && [ -z "$(git -C "$repo" status --porcelain -- contrib/node/evo-images dash-testkit)" ]; }
dirty=()
if ! clean; then
    [ ${#dev[@]} -eq 1 ] || { echo "recorder files are not committed and clean; use --dev or commit" >&2; exit 1; }
    dirty=(--recorder-dirty)
fi

umask 077
mkdir -p "$work"
# 2. Core's functional-test tree at the tag, as conformance/scripts/regtest-v24.sh does
rm -rf "$work/core" && mkdir -p "$work/core"
git -C "$src" archive "$tag" test/ | tar -x -C "$work/core"
cat > "$work/core/test/config.ini" <<CONF
[environment]
PACKAGE_NAME=Dash Core
PACKAGE_BUGREPORT=https://github.com/dashpay/dash/issues
SRCDIR=$work/core
BUILDDIR=$work/core
EXEEXT=
RPCAUTH=$work/core/share/rpcauth/rpcauth.py
[components]
ENABLE_WALLET=true
USE_SQLITE=true
USE_BDB=true
ENABLE_CLI=true
ENABLE_BITCOIND=true
ENABLE_ZMQ=true
CONF
[ -x "$work/venv/bin/python" ] || { python3 -m venv "$work/venv" && "$work/venv/bin/pip" -q install dash_hash==1.5.1; }
export DASHD="$bin/dashd" DASHCLI="$bin/dash-cli" DASHUTIL="$bin/dash-util" DASHWALLET="$bin/dash-wallet"
export PYTHONPATH="$work/core/test/functional"

# 3. the key tool
target="${CARGO_TARGET_DIR:-$repo/target}"
(cd "$repo" && cargo build --locked --release -p dash-testkit --no-default-features --bin testkit-keys)
keys_bin="$target/release/testkit-keys"

# A --portseed whose p2p, rpc and tor ports (test_framework/util.py _port) are all free on 127.0.0.1: the
# framework's default seed is the pid, and a port another process holds fails the node's start.
free_portseed() {
    PYTHONPATH= python3 -I - <<'PY'
import os, socket
port_min = int(os.getenv("TEST_RUNNER_PORT_MIN", "11000"))
def free(port):
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False
for seed in range(os.getpid(), os.getpid() + 5000):
    if all(free(port_min + r * 10000 + n + (20 * seed) % (10000 - 1 - 20)) for r in range(3) for n in range(21)):
        print(seed)
        break
else:
    raise SystemExit("no free port seed")
PY
}
run() {
    "$work/venv/bin/python" "$here/record_evo_images.py" --configfile="$work/core/test/config.ini" --nocleanup \
        --timeout-factor=4 --portseed="$(free_portseed)" --out="$work/out" --testkit-keys="$keys_bin" \
        "${dev[@]}" "$@"
}
if [ "$replay_only" = 0 ]; then
    # 4. the recording
    rm -rf "$work/ft" "$work/out"
    run --phase=record --tmpdir="$work/ft" "${dirty[@]}" \
        --recorder-commit="$(git -C "$repo" rev-parse HEAD)" \
        --testkit-keys-sha256="$(sha256sum "$keys_bin" | cut -d' ' -f1)" \
        --dash-cli-sha256="$(sha256sum "$bin/dash-cli" | cut -d' ' -f1)" \
        --test-tree="$(git -C "$src" rev-parse "$tag:test")" \
        --tag-commit="$(git -C "$src" rev-parse "$tag^{commit}")" 2>&1 | tee "$work/record.log"
fi
# 5. replay verification of every cut (§4.2)
rm -rf "$work/ft-replay"
run --phase=replay --tmpdir="$work/ft-replay" 2>&1 | tee "$work/replay.log"

# 6. store
if [ ${#dev[@]} -eq 0 ]; then
    clean || { echo "recorder files changed during the run" >&2; exit 1; }
    "$here/store.sh" "$work/out" "$repo/test-vectors/evo-v24"
fi
echo "record.sh: done ($work/out)"
