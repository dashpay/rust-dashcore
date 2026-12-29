#!/usr/bin/env bash
# Runs rehearse.py in a container of its own with systemd and no network. Needs root (sudo) and systemd-nspawn.
#
# usage: rehearse.sh ARCHIVE DASHD_BIN_DIR TOOLS_DIR ROOTFS OUT
#   ARCHIVE: an rdashd release archive beside its SHA256SUMS. DASHD_BIN_DIR: dashd and dash-cli. TOOLS_DIR: hotswap.py and mn-swap.py.
#   ROOTFS: a Debian system with systemd, iproute2, procps and python3 (3.11 or later); it is copied. OUT: a new directory for the logs.
set -euo pipefail
if [ "$0" != /m/rehearse.sh ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  archive=$(realpath -e "$1") bin=$(realpath -e "$2") tools=$(realpath -e "$3") out=$(realpath "$5")
  mkdir "$out"
  cp -r "$here" "$out/scripts"  # as they are now, whatever is edited meanwhile
  root=$out/root
  trap 'sudo rm -rf --one-file-system "$root"' EXIT
  sudo cp -a --reflink=auto "$4" "$root"
  sudo tee "$root/etc/systemd/system/rehearsal.service" > /dev/null <<UNIT
[Service]
Type=simple
Environment=ARCHIVE=/archive/${archive##*/} DASHD_BIN=/core TOOLS=/tools DKGS=${DKGS:-3} BLOCK_SECONDS=${BLOCK_SECONDS:-6} PYTHONDONTWRITEBYTECODE=1
ExecStart=/m/rehearse.sh
[Install]
WantedBy=multi-user.target
UNIT
  sudo systemctl --root="$root" enable rehearsal.service
  sudo systemd-nspawn --quiet --register=no --property=MemoryMax=16G --property=MemorySwapMax=4G --private-network --machine "rl4-$$" --directory "$root" --boot \
    --bind-ro "$out/scripts:/m" --bind-ro "$(dirname "$archive"):/archive" --bind-ro "$bin:/core" --bind-ro "$tools:/tools" --bind "$out:/out" > "$out/console.txt" 2>&1 || true
  grep "RESULT" "$out/log.txt"
  grep -q "RESULT every step passed" "$out/log.txt"
  exit
fi
exec >> /out/log.txt 2>&1
echo "## $(date -u +%FT%TZ)"
if [ -e /root/rebooted ]; then
  python3 /m/rehearse.py || true
  systemctl poweroff
elif python3 /m/rehearse.py; then
  cp -r /root/state /out/
  systemctl reboot
else
  echo "RESULT FAILED"
  mkdir -p /out/logs && for log in /var/lib/*dashd-*/devnet-rl4/debug.log; do cp "$log" "/out/logs/$(echo "$log" | cut -d/ -f4).log"; done
  chmod -R a+rX /out/logs
  systemctl poweroff
fi
