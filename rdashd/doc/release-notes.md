# rdashd <version>: release notes

rdashd is a Dash full node written in Rust. It follows the rules of Dash Core v24.0.7, speaks the same P2P
protocol, and takes the same options, `dash.conf` and RPC commands. It is a separate program with its own
data directory, not a new version of Dash Core. This is its first release.

## Should you use it?

| You run | This release |
|---|---|
| A full node, for yourself or behind a service | Yes. Run it beside Dash Core first: `getbestblockhash` and the calls your service makes should give the same answers |
| A masternode on testnet or a devnet, or an evonode on testnet | Yes: [masternode.md](masternode.md), [evonode.md](evonode.md) |
| A masternode or evonode on mainnet | **Not yet.** Stay on Dash Core: rdashd refuses `masternodeblsprivkey` there |
| A wallet with funds that matter | Not yet: keep it in Dash Core. rdashd's wallets are new, and none has mixed with CoinJoin on testnet or mainnet yet |

## What you need

| System | What you get |
|---|---|
| Linux on x86_64, with glibc 2.31 or later (from Debian 11 or Ubuntu 20.04) | Release archives with a systemd service |
| Linux on aarch64, with glibc 2.34 or later (from Debian 12 or Ubuntu 22.04) | Release archives with a systemd service |
| macOS | No archive. You can build it yourself: [install.md](install.md#macos) |
| Windows, 64-bit | No archive. It builds, but [less is tested](limitations.md#on-windows) |

In December 2026 a mainnet node takes 58 GB of disk and a testnet node 6 GB, with the default `txindex` and no
other index. Taking over Dash Core's chain used up to 3.2 GB of memory.

There is no graphical program such as `dash-qt`.

## Install

[install.md](install.md) has the commands. Use `rdashd`, `rdash-cli` and `rdash-wallet` where you used `dashd`,
`dash-cli` and `dash-wallet`; `rdash-cli tx` and `rdash-cli util` replace `dash-tx` and `dash-util`.

On its first start rdashd downloads the chain. To reuse the blocks of a Dash Core node, import them **before**
that start.

## Move from Dash Core

[migrate.md](migrate.md) has every step. In short:

1. Install rdashd, but don't start it: leave out the last command of install.md, `systemctl enable --now`.
2. Choose the import. Both only read Dash Core's directory.
   - The safe one checks every block again. It took 16 and a half hours on mainnet.
   - The [fast one](fast-import.md) took four and a half. It trusts a Dash Core v24.0 node, and needs a report
     from it **before you stop it**.
3. Stop Dash Core, import, and start rdashd. To run both at once, give one of them
   [other ports](../README.md#running-beside-dashd-or-dash-qt): their defaults are the same.
4. Wallets don't come along. `rdash-wallet import-core` [copies them](migrate.md#wallets) in a step of its own.

A node that is pruned, keeps its blocks in a `-blocksdir`, or has blocks that Dash Core 24.1 compressed can't be
imported: let rdashd download the chain.

## Go back to Dash Core

Stop rdashd and start Dash Core on its old directory. It downloads the blocks it missed. A wallet you have used
in rdashd has to be [moved back](migrate.md#wallets) separately.

Keep Dash Core's directory until you are sure. Never run both nodes with the same masternode key.

## Known differences

- **Version checks.** `getnetworkinfo` gives the number of the Dash Core release that rdashd follows in `version`,
  240007 for v24.0.7, so tools that ask for a minimum Dash Core version work. `buildversion` and `subversion`
  name rdashd and its own version. To tell the two nodes apart, use `subversion`.
- **Texts.** Some error messages and log lines are worded differently. Scripts should go by the RPC error code.
- **Wallets are off**, except on regtest, until you set `disablewallet=0`. rdashd can't open a `wallet.dat` of
  Dash Core: import it.
- **Disk errors.** After a failed write rdashd stops, where Dash Core sometimes goes on.

[differences.md](differences.md) lists the differences you can notice, and [limitations.md](limitations.md) what
rdashd can't do yet.

## Later releases

Each release will open the data directories of the two releases before it. Once it has converted a directory or a
wallet, an older release refuses it, so make a copy first: [upgrade.md](upgrade.md). As with Dash Core, install the
release that knows a network upgrade before that upgrade activates.

## If something goes wrong

Go back to Dash Core, then report it at <https://github.com/dashpay/rust-dashcore/issues> with
`rdashd -version`, your system and the end of `debug.log`. Read the log before you post it: it can have your IP
address and file paths in it. Never post keys, `dash.conf` or a wallet.
