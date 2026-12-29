# Installing rdashd

The release archives are for Linux:

- on x86_64 with glibc 2.31 or later (from Debian 11 or Ubuntu 20.04)
- on aarch64 with glibc 2.34 or later (from Debian 12 or Ubuntu 22.04)

The binaries load no other library.
`share/licenses` has the licenses of the software in them.

## As a service

```bash
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf rdashd-<version>-x86_64-linux-gnu.tar.gz
cd rdashd-<version>
sudo install -m 0755 bin/rdashd bin/rdash-cli bin/rdash-wallet /usr/bin/
sudo install -m 0644 share/rdashd.service /lib/systemd/system/
sudo useradd --system --user-group --home-dir /var/lib/rdashd --shell /usr/sbin/nologin rdashd
sudo install -d -m 0710 -g rdashd /etc/rdashd
sudo test -e /etc/rdashd/dash.conf ||
  sudo install -m 0640 -g rdashd /dev/null /etc/rdashd/dash.conf   # then add your settings
sudo systemctl daemon-reload
sudo systemctl enable --now rdashd
```

`systemctl start` returns once the node has started. Then ask it something:

```bash
sudo -u rdashd rdash-cli -conf=/etc/rdashd/dash.conf -datadir=/var/lib/rdashd getblockchaininfo
```

| Path | What |
|---|---|
| `/etc/rdashd/dash.conf` | Your settings. The service's user can read it, other users can't |
| `/var/lib/rdashd` | The data directory |
| `/lib/systemd/system/rdashd.service` | Replaced by the next release: change it with `sudo systemctl edit rdashd` |

To move from Dash Core, import its blocks before the first start: see [migrate.md](migrate.md).

## Without a service

```bash
bin/rdashd -daemonwait
bin/rdash-cli getblockchaininfo
bin/rdash-cli stop
```

This uses `~/.rdashcore` for data and `~/.rdashcore/dash.conf` for settings. `-daemonwait` returns once
the node has started, and with a non-zero exit code if it couldn't.

## macOS

There is no release archive for macOS. `contrib/node/release/org.dash.rdashd.plist` is a launchd agent
for a build of your own. Run cargo from inside the repository, so that it reads `.cargo/config.toml`:
without that setting a power cut can lose data the node has synced to disk. The agent starts the node now and
each time you log in:

```sh
sudo mkdir -p /usr/local/bin && mkdir -p ~/Library/LaunchAgents
sudo install -m 0755 target/release/rdashd target/release/rdash-cli /usr/local/bin/
cp contrib/node/release/org.dash.rdashd.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.dash.rdashd.plist
```

`launchctl bootout gui/$(id -u)/org.dash.rdashd` stops it until the next login. Data and `dash.conf` are in
`~/Library/Application Support/RDashCore`. Keep the data directory on a local disk: the node doesn't
start on a volume that can't flush the drive's cache, which some network volumes can't.
