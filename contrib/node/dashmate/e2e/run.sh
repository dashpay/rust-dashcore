#!/usr/bin/env bash
# run.sh <work-dir> <network> dashd|<rdashd image>: Platform's end-to-end suite on a local dashmate
# network whose first evonode, the one the suite talks to, runs the given Core.
#
# The first call makes the network, with dashd. A later call on the same network swaps the first
# evonode's Core as rdashd/doc/evonode.md says: to rdashd with an import, and back to dashd.
# Results: <work-dir>/<network>.<n>.json, for compare.py. The logs and the .env beside them hold keys.
#
# dashmate's local networks use fixed ports and subnets, so the Docker engine (DOCKER_HOST) must have no
# other one.
set -euo pipefail
umask 022  # The containers' users read what dashmate writes.
work=$(realpath "${1:?work dir}") net=${2:?network} core=${3:?dashd or an rdashd image}
export DASHMATE_HOME_DIR=$work/$net NO_UPDATE_NOTIFIER=1
log=$work/$net
dashmate=$work/dashmate/node_modules/.bin/dashmate
dm() { "$dashmate" "$@"; }
field() { grep -m 1 "$1" "$2" | sed 's/.*: *//' | tr -d ' \r'; }
core_container() { docker ps -aq --filter 'name=_local_1-core-1$' | grep .; }

if [ ! -d "$DASHMATE_HOME_DIR" ]; then
    [ "$core" = dashd ] || { echo "a new network starts with dashd" >&2; exit 2; }
    # As Platform's CI does.
    dm config set --config=local platform.drive.tenderdash.consensus.createEmptyBlocksInterval 10s
    dm setup local --verbose --debug-logs --no-enable-tor --miner-interval=60s --node-count=3 > "$log.setup.log" 2>&1
    {
        echo "DAPI_SEED=127.0.0.1:2443:self-signed"
        for n in 1 2; do
            dm wallet mint --verbose --config=local_seed 50 > "$log.mint$n.log" 2>&1
            echo "FAUCET_${n}_ADDRESS=$(field Address: "$log.mint$n.log")"
            echo "FAUCET_${n}_PRIVATE_KEY=$(field 'Private key:' "$log.mint$n.log")"
        done
        echo "FAUCET_WALLET_USE_STORAGE=true"
        echo "FAUCET_WALLET_STORAGE_DIR=$log.wallet"
        echo "MASTERNODE_OWNER_PRO_REG_TX_HASH=$(field 'ProRegTx transaction ID:' "$log.setup.log")"
        echo "MASTERNODE_OWNER_MASTER_PRIVATE_KEY=$(field 'Owner Private Key:' "$log.setup.log")"
        printf '%s\n' NETWORK=regtest LOG_LEVEL=info BROWSER_TEST_BATCH_INDEX=0 BROWSER_TEST_BATCH_TOTAL=0
    } > "$log.env"
    mkdir "$log.wallet"
    dm config get core.docker.image --config=local_1 > "$log.dashd-image"
else
    dm group stop --group=local --force > "$log.stop.log" 2>&1
fi

volume() { docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}' "$(core_container)"; }
in_volume() { docker run --rm --network none -v "$(volume):/home/dash" --entrypoint sh "$(cat "$log.dashd-image")" -c "$1"; }
sums() { in_volume 'cd ~/.dashcore && find . -type f ! -name .lock -exec sha256sum {} + | sort -k 2'; }
imported() {
    in_volume 'cat ~/.rdashcore/regtest/import-report.json' 2>/dev/null |
        jq -es 'length == 1 and .[0].status == "complete" and .[0].relation == "equal"' >/dev/null
}
name=rdashd
if [ "$core" = dashd ]; then
    name="Dash Core"
    core=$(cat "$log.dashd-image")
    if [ -e "$log.dashcore.sums" ]; then
        diff "$log.dashcore.sums" <(sums) || { echo "rdashd changed dashd's directory" >&2; exit 1; }
        rm "$log.dashcore.sums"
    fi
elif [ ! -e "$log.dashcore.sums" ]; then
    sums > "$log.dashcore.sums.new"
    if ! imported; then
        docker run --rm -i --network none -v "$(volume):/home/dash" "$core" import-core \
            < "$DASHMATE_HOME_DIR/local_1/core/dash.conf" > "$log.import.log" 2>&1
        imported || { echo "the import did not finish: $log.import.log" >&2; exit 1; }
    fi
    mv "$log.dashcore.sums.new" "$log.dashcore.sums"
fi
dm config set core.docker.image "$core" --config=local_1

# It would wait for ever for a Core that doesn't start.
timeout 600 "$dashmate" group start --verbose --group=local --wait-for-readiness > "$log.start.log" 2>&1
for config in local_seed local_1 local_2 local_3; do
    [ "$(dm core cli getblockchaininfo --config="$config" | jq -r .chain)" = regtest ]
done
dm core cli getnetworkinfo --config=local_1 | jq -er --arg name "$name" '.subversion | select(startswith("/\($name):"))'
# As Platform's CI does: the quorum list looks for the masternodes only once.
docker restart "$(docker ps -q --filter label=com.docker.compose.service=quorum_list --filter label=org.dashmate.config.name=local_seed)"
timeout 120 bash -c 'until curl -fsS --max-time 5 http://127.0.0.1:22444/masternodes 2>/dev/null |
    jq -e ".success and any(.data[]?; .status == \"ENABLED\" and .versionCheck == \"success\")" >/dev/null; do sleep 2; done'

n=1
while [ -e "$log.$n.json" ]; do n=$((n + 1)); done
cp "$log.env" "$work/suite/.env"
rc=0
(cd "$work/suite" && NODE_ENV="test" node_modules/.bin/mocha --reporter json --reporter-option "output=$log.$n.json" \
    'test/e2e/**/*.spec.js' 'test/functional/**/*.spec.js') > "$log.$n.log" 2>&1 || rc=$?
[ "$(docker inspect -f '{{.RestartCount}}' "$(core_container)")" = 0 ] || { echo "Core restarted" >&2; rc=1; }
echo "$core: exit $rc, $log.$n.json"
exit "$rc"
