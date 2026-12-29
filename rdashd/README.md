# rdashd

The Rust Dash node daemon: Dash Core's `dashd` main over `dashd-node`. It takes `dashd`'s options and
reads a `dash.conf` the same way. `rdash-cli` is its `dash-cli`, and `rdash-wallet` holds the tools
that work on a stopped node's data directory. The operator pages are in [doc/](doc/README.md).

## Build

```sh
cargo build --release -p rdashd -p rdash-cli -p rdash-wallet
```

The binaries are `rdashd`, `rdash-cli` and `rdash-wallet` in `target/release`.

## Data directory

`rdashd` and `rdash-cli` default to their own data directory, not Dash Core's:

| OS | Default |
|---|---|
| Linux and other Unix | `~/.rdashcore` |
| macOS | `~/Library/Application Support/RDashCore` |
| Windows | `%APPDATA%\RDashCore` |

As with Dash Core v24.0.0, the first run creates the default directory, even for `rdashd -version`
or `rdashd -help`, and init reads `dash.conf` from it without creating one when there is none. A
directory given with `-datadir` must already exist.

## Moving from Dash Core

Stop `dashd` or `dash-qt`. Make a new data directory, then start `rdashd` once with the old
directory's path (the base directory, on every network):

```sh
rdashd -datadir=<new directory> -importcoredatadir=$HOME/.dashcore
```

It copies the block files, sharing their disk space where the filesystem can, and builds its own
chainstate and indexes from them, which takes as long as a `-reindex`. A
[faster import](doc/fast-import.md) takes over the databases too. The peers, bans, sporks,
mempool, fee estimates and onion service key come over too. Nothing in the old directory
changes. If the start is interrupted early, give the option again. Once the reindex has begun,
`rdashd` finishes the import without it.

That first start also copies the old directory's `dash.conf`, unless the new one has its own or you
give `-conf`, and takes the settings changed in `dash-qt` (the old `settings.json`) that your own
file does not set. Later starts read the copies. `rdashd` refuses an option it does not have yet:
remove that line from the copy and start again. `debug.log` names the settings that were left behind.
Check these before you go on:

- Files that `dash.conf` includes by a relative name are copied too, unless the new directory has one
  of that name. Each has to be a regular file, and with `dash.conf` they have at most 4 MiB
  together. The start is refused when the name of a file to copy has a `..` in it, or is one that
  `rdashd` uses itself, such as `settings.json` or `blocks`. It is also refused when `settings=`
  names anything but a `.json` file right in the network's directory, or one that `rdashd` uses for
  something else.
- Import only a directory of your own. The first start already uses every option its files set, such
  as a command (`startupnotify=`) or who may use RPC (`rpcallowip=`).
- A line with an absolute path, such as `debuglogfile=`, still names the old place.
- If `dash-qt` had its RPC server switched off, `rdashd` starts without one too: remove `server` from
  the new `settings.json`.
- The copies stay when the import is refused. Before you import another directory, remove them, or
  start from a new one.

Don't run both nodes at once with the same onion service key or masternode key.

`import-report.json` in the network's data directory says what was imported and whether the chain
ends at the old node's tip. `rdash-wallet` moves wallets ([doc/migrate.md](doc/migrate.md#wallets)). The governance and masternode caches are
fetched from the network again, as after `dashd -reindex`.

## Running beside dashd or dash-qt

Both programs default to the same ports, so a second node on the same machine can't bind them, and
`rdashd` exits as `dashd` does. A taken RPC port ends init with `Error: Unable to start HTTP server.
See debug log for details.` (the log has `Unable to bind any endpoint for RPC server`). A taken P2P port,
or an onion port given as a `bind=<address>=onion` or with `listenonion=1`, ends it with `Error:
Unable to bind to <address> on this computer. rdashd is probably already running.` The default onion
target is optional otherwise: when it is taken, `rdashd` logs `Unable to bind the default onion
service target <address>, continuing without it` and runs without an onion service.

| Network | P2P port | RPC port | Onion target |
|---|---|---|---|
| mainnet | 9999 | 9998 | 127.0.0.1:9996 |
| testnet | 19999 | 19998 | 127.0.0.1:19996 |
| regtest | 19899 | 19898 | 127.0.0.1:19896 |

Without an `=onion` bind, a listening node also binds the default onion target, whatever `port`
says, unless `bind` is given and `listenonion=0`, so changing `port` alone loses the onion service to
the other node. Give `rdashd` its own settings in its `dash.conf`, inside its
data directory. `rdash-cli` reads the same file, so it then talks to `rdashd`, not to `dashd`. Set
them in the network's section: `port`, `rpcport` and `bind` are per network, and before any section
they apply to mainnet only.

The simplest setup doesn't listen at all: `rdashd` still connects out to peers.

```ini
[test]
rpcport=21998
listen=0
```

To accept inbound peers and keep an onion service too, bind every listening address yourself,
including an onion one:

```ini
[test]
rpcport=21998
port=21999
bind=0.0.0.0
bind=127.0.0.1:21996=onion
```

On the command line, `rdashd` takes the same options with a leading `-`. `rdash-cli` needs only the
network and the RPC port:

```sh
rdashd -testnet -rpcport=21998 -listen=0
rdash-cli -testnet -rpcport=21998 getblockchaininfo
```

## Exporting blocks

`rdash-wallet exportblocks` writes a stopped node's active chain to standard output, in the format of
Dash Core's `contrib/linearize`. Both `dashd` and `rdashd` import the file with `-loadblock`:

```sh
rdash-wallet -testnet exportblocks > blocks.dat
dashd -testnet -loadblock=blocks.dat
```

Every block is checked as it is written. If the tool ends with an error, the file is incomplete:
delete it (in a pipeline, `set -o pipefail` keeps the tool's exit status). On Windows, redirect in
`cmd` or PowerShell 7.4 or later; older versions of PowerShell change the bytes.

A first and a last height export only those blocks, both included (`exportblocks 0 999999`), which lets
a chain span several files; import them in height order. A pruned node can export the blocks it still
has, for a node that already has the ones below them.

The tool uses `rdashd`'s default data directory. Give it `-datadir` and `-blocksdir` if the node has
them: like `dash-wallet`, it doesn't read `dash.conf`.

## Looking at a Dash Core wallet

`rdash-wallet info` and `rdash-wallet dump` print and write what `dash-wallet` does for a wallet file of
Dash Core, of either kind, and don't change the file. Dash Core must have closed the wallet:

```sh
rdash-wallet -datadir=$HOME/.dashcore -wallet=savings info
rdash-wallet -datadir=$HOME/.dashcore -wallet=savings -dumpfile=savings.txt dump
```

The dump has the wallet's secret keys in it. Keep it as safe as the wallet.
