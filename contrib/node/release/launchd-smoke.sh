#!/usr/bin/env bash
# Runs a built rdashd under launchd with org.dash.rdashd.plist, as rdashd/doc/install.md says: the plist is valid,
# the agent starts the node on regtest, RPC answers, and unloading it stops the node cleanly. First it checks that
# RocksDB was built with F_FULLFSYNC (.cargo/config.toml): without it a synced write can be lost in a power cut.
#
# usage: contrib/node/release/launchd-smoke.sh RDASHD
#
# For macOS, in a logged-in session, with sudo. It uses the paths of a real installation and removes them at the
# end, so it refuses to start if one of them exists.
set -euo pipefail

rdashd=${1:?usage: launchd-smoke.sh RDASHD}
plist=$(cd "$(dirname "$0")" && pwd)/org.dash.rdashd.plist
plutil -lint "$plist"
# RocksDB's error text for a failed F_FULLFSYNC, which only that build has.
LC_ALL=C grep -qF 'while fcntl(F_FULLFSYNC)' "$rdashd" || { echo "launchd smoke: RocksDB in $rdashd doesn't use F_FULLFSYNC"; exit 1; }
label=$(plutil -extract Label raw "$plist")
program=$(plutil -extract ProgramArguments.0 raw "$plist")
agent=$HOME/Library/LaunchAgents/$label.plist
data="$HOME/Library/Application Support/RDashCore"
domain=gui/$(id -u)
loaded() { launchctl print "$domain/$label" 2> /dev/null; }
node_pid() { loaded | awk '$1 == "pid" && !seen++ { print $3 }'; }
running() { [ -n "$pid" ] && kill -0 "$pid" 2> /dev/null; }
if loaded > /dev/null; then echo "launchd smoke: $label is loaded; not touching it"; exit 1; fi
for path in "$program" "$agent" "$data"; do
  if [ -e "$path" ] || [ -L "$path" ]; then
    echo "launchd smoke: $path exists; not touching an installation"
    exit 1
  fi
done

pid=
finish() {
  rc=$?
  if [ "$rc" != 0 ]; then
    echo "launchd smoke: failed. launchd has:"
    loaded || launchctl print-disabled "$domain" || true
    echo "debug.log ends:"
    tail -n 60 "$data/regtest/debug.log" || true
  fi
  # A node that never answered has no pid here yet.
  pid=${pid:-$(node_pid || true)}
  launchctl bootout "$domain/$label" 2> /dev/null || true
  for _ in $(seq 60); do
    if ! loaded > /dev/null && ! running; then
      sudo rm -f "$program"
      rm -rf "$agent" "$data"
      exit "$rc"
    fi
    sleep 1
  done
  echo "launchd smoke: the node still runs, so $program, $agent and $data stay"
  exit 1
}
trap finish EXIT

mkdir -p "$data" "$(dirname "$agent")"
printf 'regtest=1\nlisten=0\n' > "$data/dash.conf"
sudo mkdir -p "$(dirname "$program")"
sudo install -m 0755 "$rdashd" "$program"
cp "$plist" "$agent"
launchctl bootstrap "$domain" "$agent"

reply=
for _ in $(seq 120); do
  # Without a user and password curl would ask for them.
  if cookie=$(cat "$data/regtest/.cookie" 2> /dev/null) && [ -n "$cookie" ]; then
    reply=$(curl -s --max-time 10 --user "$cookie" --data '{"method":"getblockcount","params":[]}' \
      http://127.0.0.1:19898/) || true
    if [[ $reply == *'"result":0'* ]]; then break; fi
  fi
  sleep 0.5
done
echo "getblockcount: $reply"
[[ $reply == *'"result":0'* ]]
pid=$(node_pid)
[[ $(ps -o args= -p "$pid") == "$program"* ]]

launchctl bootout "$domain/$label" || true
for _ in $(seq 120); do running || break; sleep 0.5; done
if running; then echo "launchd smoke: still running"; exit 1; fi
tail -n 1 "$data/regtest/debug.log" | grep "Shutdown: done"
echo "launchd smoke: every check passed"
