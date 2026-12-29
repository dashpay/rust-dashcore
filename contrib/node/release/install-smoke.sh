#!/usr/bin/env bash
# Installs a release archive with the commands of rdashd/doc/install.md in the oldest Debian that page names
# (11 on x86_64, 12 on aarch64), booted in a container, and runs rdashd there under systemd: ready only
# once started, RPC as the service's user, SIGHUP reopening debug.log, a restart after SIGKILL, a clean
# stop, and the commands of upgrade.md. Its archive must be next to its SHA256SUMS, as build.sh leaves it.
#
# usage: contrib/node/release/install-smoke.sh ARCHIVE [ROOTFS]
#   ROOTFS: where the Debian system is kept between runs; default: a temporary one.
#
# Needs root (sudo), systemd-nspawn and debootstrap, an archive for this machine's architecture, and
# network access for a new ROOTFS. The node runs on regtest, in a network namespace of its own.
set -euo pipefail

if [ "$0" != /smoke ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  archive=$(realpath -e "${1:?usage: install-smoke.sh ARCHIVE [ROOTFS]}")
  rootfs=${2:-}
  if [ -z "$rootfs" ]; then
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/rdashd-smoke.XXXXXX")
    trap 'sudo rm -rf --one-file-system "$tmp"' EXIT
    # debootstrap makes it: systemd's package doesn't install where / belongs to another user than root.
    rootfs=$tmp/root
  fi
  suite=bullseye
  [ "$(uname -m)" = x86_64 ] || suite=bookworm
  if [ ! -e "$rootfs/etc/debian_version" ]; then
    sudo debootstrap --variant=minbase --include=systemd,systemd-sysv,dbus "$suite" "$rootfs" \
      > "$archive.debootstrap.log" 2>&1
  fi
  # A volatile overlay: nothing of the run stays in ROOTFS. systemd splits its command line at spaces,
  # so the command is one word; a command that never ran can end the boot with success, so the last
  # check's line decides.
  sudo systemd-nspawn --quiet --register=no --volatile=overlay --network-veth --directory "$rootfs" \
    --machine "rdashd-smoke-$$" --bind-ro "$(dirname "$archive"):/release" \
    --bind-ro "$here/../../../rdashd/doc:/doc" --bind-ro "$here/install-smoke.sh:/smoke" \
    --boot systemd.run=/smoke systemd.run_success_action=exit \
    systemd.run_failure_action=exit-force | tee "$archive.smoke.log"
  grep -aq "^install smoke: every check passed" "$archive.smoke.log"
  exit
fi

# In the container, as root.
exec > /dev/console 2>&1
trap 'echo "install smoke: line $LINENO failed"; journalctl --no-pager -u rdashd | tail -40' ERR
cli() { runuser -u rdashd -- rdash-cli -conf=/etc/rdashd/dash.conf -datadir=/var/lib/rdashd "$@"; }

sudo() { if [ "$1" = -u ]; then runuser -u "$2" -- "${@:3}"; else "$@"; fi; }
# The first command block of a page, for this archive and with settings for regtest.
commands() {
  sed -n '/^```bash$/,/^```$/{/^```$/q;/^```/!p}' "/doc/$1" |
    sed "s/<version>/$version/g; s/x86_64/$(uname -m)/g; s|# then add your settings|; echo regtest=1 > /etc/rdashd/dash.conf|"
}
version=$(cd /release && echo rdashd-*-"$(uname -m)"-linux-gnu.tar.gz)
version=${version#rdashd-}
version=${version%%-"$(uname -m)"*}
cp /release/* /tmp/
cd /tmp
commands install.md > install.sh
. ./install.sh

# The start returned once rdashd was ready, so RPC answers at once.
[ "$(systemctl show -p ActiveState --value rdashd)" = active ]
[ "$(cli getblockcount)" = 0 ]
[ "$(stat -c '%U %a' /var/lib/rdashd)" = "rdashd 710" ]
pid=$(systemctl show -p MainPID --value rdashd)
[ "$(cat /run/rdashd/rdashd.pid)" = "$pid" ]

log=/var/lib/rdashd/regtest/debug.log
mv "$log" "$log.1"
systemctl reload rdashd
# The next line logged opens the new file.
cli generatetodescriptor 3 'raw(51)' > /dev/null
grep -q UpdateTip "$log"

kill -KILL "$pid"
for _ in $(seq 100); do
  [ "$(systemctl show -p ActiveState --value rdashd)" = active ] &&
    [ "$(systemctl show -p NRestarts --value rdashd)" = 1 ] && break
  sleep 0.1
done
[ "$(systemctl show -p NRestarts --value rdashd)" = 1 ]
[ "$(systemctl show -p MainPID --value rdashd)" != "$pid" ]
cli generatetodescriptor 3 'raw(51)' > /dev/null
height=$(cli getblockcount)
[ "$height" -ge 3 ]
# Each block as a linearized file has it: the network's magic, the size, the block.
for h in $(seq 0 "$height"); do cli getblock "$(cli getblockhash "$h")" 0; done |
  perl -ne 'chomp; $b = pack "H*", $_; print "\xfc\xc1\xb7\xdc", pack("V", length $b), $b' > /tmp/expected.dat
systemctl stop rdashd
[ "$(systemctl show -p Result --value rdashd)" = success ]
[ ! -e /run/rdashd/rdashd.pid ]
grep -q "Shutdown: done" "$log"
runuser -u rdashd -- rdash-wallet -regtest -datadir=/var/lib/rdashd exportblocks > /tmp/blocks.dat
cmp /tmp/blocks.dat /tmp/expected.dat
commands upgrade.md > upgrade.sh
. ./upgrade.sh
[ "$(cli getblockcount)" = "$height" ]
[ -d /var/lib/rdashd.before/regtest ]
systemctl stop rdashd
echo "install smoke: every check passed"
