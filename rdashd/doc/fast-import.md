# The two ways to import Dash Core's chain

rdashd can take over the chain of a Dash Core data directory in two ways. [migrate.md](migrate.md) has the
whole move with the safe one. This page says when the fast one is worth it, and how it works.

| | Safe (`-importmode=safe`, the default) | Fast (`-importmode=fast`) |
|---|---|---|
| What it does | Takes the block files and checks every block again | Takes Dash Core's databases over as well |
| You trust | Nothing but the block files, which are checked | That the old node checked its chain, and that its databases are sound |
| Accepts | A full node of any release. Not one that is pruned or that compressed its blocks | A full node of Dash Core v24.0.x only |
| Needs first | Nothing | A report from the old node, collected before you stop it |
| Mainnet, block 2,593,153 | 16 h 29 min, up to 3.2 GB of memory | 4 h 28 min, up to 2.3 GB of memory |
| Testnet, block 1,615,987 | 4 h, up to 1.6 GB of memory | 25 min, up to 1.3 GB of memory |

The times are from one busy server in December 2026, with `-dbcache=8000` on mainnet and 2000 on testnet.
Yours will differ; the safe import takes about as long as a `-reindex`.

**Use the safe import** if you have the time, if the old node ever crashed or lost data in a way you didn't
clear up, or if you didn't run it yourself. **Use the fast one** if you trust the old node and want to be done
sooner.

Both only read the old directory: nothing in it changes, and Dash Core can go back to work on it afterwards.

## What the fast import checks, and what it doesn't

It doesn't check the scripts, signatures and other rules of the old blocks again. It checks that the
databases fit together and are all at the same block, that every header has its proof of work, that each
masternode list follows from the one before, that the quorum commitments in the databases, the credit pool and
the hard-fork signals agree with the blocks they come from, and that the undo records of the last 576 blocks
have the right checksums. The coins and the masternodes at the last block must be exactly those of the report.
If rdashd finds something missing or different, it says what and stops, and you can use the safe import
instead. It doesn't read every old block, so it wouldn't notice a quorum commitment that the databases lack for
a block it didn't read.

The report comes from the old node itself. It shows that the import made no mistake, not that the old node was
right. `import-report.json` lists under `trusted` everything that was taken over with fewer checks than a
reindex makes.

On both mainnet and testnet the result was compared with a safe import and with Dash Core v24.0.7 itself:
every coin, block and masternode record is the same, also after 576 blocks back and forth.

## Space

On btrfs and XFS the block files share their disk space with Dash Core's; elsewhere they are copied. In
December 2026 the block files take 52 GB on mainnet and 5 GB on testnet, and rdashd's own databases 5 GB and
1 GB. The fast import also copies Dash Core's databases while it runs, 6 GB on mainnet, and removes the copies
at the end.

## The fast import, step by step

Do step 1 of [migrate.md](migrate.md#from-dash-core-to-rdashd) first, and leave Dash Core running until the
report is written. The paths below are those of the service files.

1. Collect the report, in the directory you unpacked the release archive into (`cd rdashd-<version>`). The
   script needs Python 3. It turns the old node's
   network off, so that no block comes after the report, asks its questions, which takes some minutes on
   mainnet, and stops the node.

   ```bash
   sudo python3 share/source-report.py --stop --out /root/source-report.json -- \
     dash-cli -conf=/etc/dash/dash.conf -datadir=/var/lib/dashd -rpcclienttimeout=0
   sudo systemctl stop dashd
   ```

   Don't start Dash Core again before the import is done. If it connects another block, the report no longer fits:
   the import says so, and you collect a new one.
2. Import:

   ```bash
   sudo install -d -m 0710 -o rdashd -g rdashd /var/lib/rdashd
   sudo rdashd -conf=/etc/rdashd/dash.conf -datadir=/var/lib/rdashd \
     -importcoredatadir=/var/lib/dashd -importmode=fast -importsourcereport=/root/source-report.json \
     -stopafterblockimport -connect=0 -listen=0
   sudo chown -R rdashd:rdashd /var/lib/rdashd
   ```

   `debug.log` in `/var/lib/rdashd` shows how far it is. If it stops early, run the same command again: it
   continues, or begins the databases anew.
3. Read `import-report.json` as in step 4 of [migrate.md](migrate.md#from-dash-core-to-rdashd), and go on there.

## If it refuses

| It says | What to do |
|---|---|
| `the source report is from ..., not from Dash Core 24.0` | From an older release: start Dash Core v24.0.x on the directory once, let it finish its start, and collect the report from that. From a newer one: use the safe import |
| `collect the report again` | The old node connected a block after the report. Start it, and repeat step 1 with a new file name |
| `start and stop the source node again`, `start it once with Dash Core` | The old node didn't stop cleanly, or its databases are still in the form of an older release. Start it, then repeat step 1 with a new file name |
| Anything about a missing record, or a value that differs from the source report | The databases don't fit together. Use the safe import |

To change from a fast import that has begun to a safe one, start again with an empty data directory, without
`-importsourcereport`.
