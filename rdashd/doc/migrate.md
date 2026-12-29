# Moving between Dash Core and rdashd

rdashd has its own data directory and never writes to Dash Core's. It can take over Core's block files,
so you don't download the chain again. It checks every block itself, so the import takes about as long
as a `-reindex`: on mainnet the better part of a day. If you trust your Dash Core v24.0.x node,
[the fast import](fast-import.md) takes about a quarter of that.

## From Dash Core to rdashd

The import takes a full node's block files from its data directory. It refuses a pruned node, one
that keeps its blocks in a `-blocksdir`, and one whose blocks Core 24.1 compressed
(`-blockcompression`): let rdashd download the chain instead.

1. Install rdashd ([install.md](install.md)), but don't start the service yet. Put your settings in
   `/etc/rdashd/dash.conf`, and for testnet `testnet=1` before anything else: the import and the service
   both take the network from there. [limitations.md](limitations.md) says what
   rdashd doesn't do yet. Leave `blocksdir` and `masternodeblsprivkey` out until step 5: the import refuses them.
2. Stop Dash Core. The import refuses while it runs.
3. Import. `-importcoredatadir` takes Core's base data directory, without `testnet3` or another
   network's subdirectory.

   ```bash
   sudo install -d -m 0710 -o rdashd -g rdashd /var/lib/rdashd
   sudo rdashd -conf=/etc/rdashd/dash.conf -datadir=/var/lib/rdashd \
     -importcoredatadir=/var/lib/dashd -stopafterblockimport -connect=0 -listen=0
   sudo chown -R rdashd:rdashd /var/lib/rdashd
   ```

   rdashd exits when it is done. If it stops earlier, run the same command again: it continues.
4. Read `import-report.json` in the network's data directory. `"status": "complete"` and
   `"relation": "equal"` mean rdashd reached the same block Core had.
5. Add `masternodeblsprivkey` if this is a masternode ([masternode.md](masternode.md)). To keep the blocks on
   another disk, move them as [configure.md](configure.md#disk-use) says. Then
   `sudo systemctl enable --now rdashd`.

Core can run again as soon as the import has exited, beside rdashd if they use different ports.

**Space.** On btrfs and XFS the block files share their disk space with Core's (reflinks). Elsewhere
they are copied. Don't add `-importplacement=hardlink` here: the two nodes would share the files, and the
`chown` would take them from Core's user.

The peers, bans, sporks, mempool and fee estimates come over too.

**Not imported:** wallets, governance data, quorum data and indexes. rdashd builds its indexes and fetches
the rest from the network, so a masternode needs [some time after the switch](masternode.md#swapping-with-dashd).
All wallets move with one command of their own, as [below](#wallets).

## From rdashd to Dash Core

If you kept Core's data directory, start Core on it: it downloads the blocks since. To take them from
rdashd instead, export them to a file and let Core load it:

```bash
sudo systemctl stop rdashd
sudo -u rdashd rdash-wallet -datadir=/var/lib/rdashd exportblocks > blocks.dat &&
  sudo dashd -conf=/etc/dash/dash.conf -datadir=/var/lib/dashd \
    -stopafterblockimport -connect=0 -listen=0 -loadblock="$PWD/blocks.dat"
sudo chown -R dashcore:dashcore /var/lib/dashd
sudo systemctl start dashd
```

The paths and the user `dashcore` are those of Core's own service file. `rdash-wallet` doesn't read
`dash.conf`: give it `-testnet` and `-blocksdir=<directory>` if rdashd's has them. If this is a masternode,
leave `masternodeblsprivkey` out of Core's `dash.conf` until Core has loaded the file.

The file holds the active chain, so it needs as much space as rdashd's `blk*.dat` files. With less,
export and load it in parts, in order: `exportblocks 0 999999`, then `exportblocks 1000000 1999999` and so
on. If Core has part of the chain, begin a little below its height. From a pruned rdashd that is the only
way, and Core must already have the blocks rdashd deleted.

Don't point Core at rdashd's data directory: some files share Core's names, but the databases differ.

## Wallets

[configure.md](configure.md#wallets) says how to turn rdashd's wallets on. Keep Core's `wallet.dat`: the
import only reads it.

**To rdashd.** Stop both nodes. One command takes every wallet of Core's data directory: those in its
wallet directory, and those that its `dash.conf` and `settings.json` name. It doesn't see options on
Core's command line or in its service file: with `-wallet` or `-walletdir` there, put them in a copy of
`dash.conf` and name that. The tool asks for the passphrase of each encrypted wallet and gives the new
one the same. A script can pipe them in, one line each: first for the wallets in the wallet directory,
sorted by name, then for the others as the settings name them. A wallet that is imported already,
or that fails before its passphrase is needed, takes no line. With `-encrypt=1` the tool also asks for
a passphrase for each wallet that has none, at a terminal only.

```bash
sudo rdash-wallet -datadir=/var/lib/rdashd import-core /var/lib/dashd /etc/dash/dash.conf
sudo chown -R rdashd:rdashd /var/lib/rdashd
```

Leave the last argument out if Core's `dash.conf` is in its data directory. For testnet add `-testnet`
to the options.

Each wallet has a report: what the tool wrote, what it could not take over, and the unspent coins,
which you can compare with Core's `getbalances`. A list of all wallets comes last. If one fails, the
others are still imported, the list says why, and the exit status is 1. A wallet that is named in Core's
settings and gone from the disk counts as a failure, and so does one that an earlier run imported.
Wallets outside the wallet directory get the name of their own directory, and two of one name can't both
have it. Import a wallet by itself to choose its name:

```bash
sudo rdash-wallet -datadir=/var/lib/rdashd -wallet=savings import-core /var/lib/dashd/wallets/savings
```

A file that `dumpwallet` or `dash-wallet dump` wrote works there too, and `import-mnemonic` makes a
wallet from a recovery phrase. A wallet from a phrase or from `dumpwallet` is not encrypted unless you
add `-encrypt`. Add `wallet=savings` to `dash.conf` to load a wallet at each start. A legacy wallet
stays one; `migratewallet` makes a descriptor wallet of it.

If Dash Core calls a legacy wallet's file corrupt and you have no backup, stop Core, repair the file with
Core's own tool, and import it as above:

```bash
sudo dash-wallet -datadir=/var/lib/dashd -wallet=savings salvage
sudo chown -R dashcore:dashcore /var/lib/dashd
```

`salvage` keeps the damaged file beside the new one as `wallet.dat.<time>.bak`. It saves only the keys: no
labels, no multisig scripts, no transactions. rdashd finds the transactions again on the chain; Core may show
none of the coins of a repaired HD wallet, so don't judge the repair there.

**To Dash Core.** Stop both nodes. rdashd's tool writes a dump and Core's makes a wallet of it, encrypted
with the same passphrase if rdashd's was.

```bash
sudo rdash-wallet -datadir=/var/lib/rdashd -wallet=savings -dumpfile=/root/savings.dump dump
sudo dash-wallet -datadir=/var/lib/dashd -wallet=savings -dumpfile=/root/savings.dump createfromdump
sudo chown -R dashcore:dashcore /var/lib/dashd
```

Start Core and call `loadwallet savings`. The dump has the wallet's secret keys in it: delete it. Don't
spend from both copies of a wallet.
