# Differences from Dash Core

rdashd follows Dash Core v24.0.7: the same rules, the same P2P protocol, and the same options and RPC replies.
This page lists the places where an operator can see a difference. None of these differences changes which
blocks and transactions are valid, or the P2P protocol itself. Where no line says what to do, you have
nothing to do.

What rdashd can't do yet is in [limitations.md](limitations.md). A node with `-spv` has
[a list of its own](spv.md).

## Start and options

| Option or call | What you see |
|---|---|
| `-version`, `getnetworkinfo` | rdashd's own name and version in `-version`, `buildversion` and `subversion`. The number in `version` is that of Dash Core v24.0.7, 240007 |
| `-datadir` | The default is rdashd's own, `~/.rdashcore` |
| `-help` | One more option, `-spv` |
| `-socketevents` | Accepted, checked and shown as in Dash Core, but it changes nothing: rdashd always waits for the network in the way that suits the system |
| `dash.conf` | A line that isn't valid UTF-8 stops the start with `parse error on line N: the line is not UTF-8`. Save the file as UTF-8. In a comment such text is accepted |
| `-forceevodbrepair` | The log says that there is nothing to repair. rdashd never wrote masternode lists that need it |
| `-upnp` | rdashd uses a router only if it has an IPv4 address of the local network and answers from it. If `debug.log` says that no valid IGD was found, forward the port in the router by hand |

## RPC

| Call | What you see |
|---|---|
| Every call | A few error texts are worded differently. Scripts should go by the error code |
| `verifychain` | At level 3 or 4, a node that has been running for a while can check more or fewer blocks than Dash Core does. A transaction sent right after it can be refused with another reason. To compare the two programs, call it right after the start |
| `getblocktemplate` | While the node is stopping, a call with a wrong parameter can get the error for that parameter instead of the one for a stopping node |
| `gobject list`, `diff`, `get` and `deserialize` | Text that isn't valid UTF-8 is shown with the sign `�` for each part that can't be read. `DataHex` has the exact bytes |
| `protx register_prepare` and its `_legacy` and `_evo` forms, `protx shared_update_registrar_prepare` | The inputs of the transaction in `tx` have no signatures yet, so it is shorter. The next step signs it, as in Dash Core. Don't work out a fee rate from it |

## Wallets

Wallets are off until you [turn them on](configure.md#wallets).

### Files and moving

| Option or call | What you see |
|---|---|
| `getwalletinfo`, `rdash-wallet info` | A legacy wallet has the format `sqlite`, not `bdb`. Dash Core can't open it, nor rdashd a legacy wallet of Dash Core: [move it](migrate.md#wallets) |
| `loadwallet`, `-wallet` | A legacy wallet is a directory with a `wallet.dat` in it, as a descriptor wallet is. One that is a plain file isn't loaded. A copy of a loaded legacy wallet can be loaded beside it: don't spend from both |
| `rdash-wallet import-core` | The new wallet's key pool has the default size. With a larger `-keypool`, the next load fills it |
| `rdash-wallet dump`, `createfromdump` | `dump` asks for the passphrase of an encrypted wallet of rdashd, and `createfromdump` for that of an encrypted dump. What can't be taken over is listed on standard error. `createfromdump` refuses a dump whose wallet wouldn't load |
| `rdash-wallet -format` | Changes nothing: every new wallet has the format `sqlite` |
| `rdash-wallet create`, `createfromdump` | No wallet is made where there is a `wallet.dat-journal`, a `wallet.dat-wal`, a `wallet.dat-shm` or a `wallet.dat` that is a link to nowhere: they can belong to another wallet. For the same reason no part of a wallet's name can be one of the first three names or start with `wallet.dat.rdashd-`. Where the network's directory isn't there yet, the command makes it with a `wallets` directory in it, and a relative name starts from `wallets`. With Dash Core's tool it starts from the network's directory itself |
| `rdash-wallet salvage` | Refused: rdashd has no Berkeley DB files. For a damaged wallet use [`recover`](configure.md#wallets) |
| `dumpwallet` | The first line names rdashd and its version |
| `migratewallet` | A legacy wallet with more than one HD account is refused, and it stays loaded and as it was |
| `listdescriptors true` | Shows the recovery phrase also beside descriptors that you imported, if they have the wallet's own master key |

### Keys and seeds

| Option or call | What you see |
|---|---|
| `-mnemonic`, `-mnemonicpassphrase`, `-hdseed` | They also count for a wallet that `createwallet` makes with a passphrase, and `-mnemonic` and `-mnemonicpassphrase` also when they stand in the network's section of `dash.conf`. Dash Core makes such a wallet from a new random phrase. With an invalid phrase or seed there, `createwallet` fails |
| `importprivkey`, `importmulti`, `importelectrumwallet` | In a legacy wallet, the secret key for a public key that you imported earlier is taken at the first call, and kept |
| `getaddressinfo`, `listunspent` | For a watched key in a legacy wallet, `timestamp` and the origin in `desc` can differ after a load. `timestamp` is the time of the import |
| `walletprocesspsbt`, `walletcreatefundedpsbt`, `send`, `sendall` | A PSBT has no key path for a watched key in a legacy wallet that was imported without its origin. If your signer needs the path, import the key with its origin |
| `walletdisplayaddress` | A signing device shows an address that you just imported at once, without loading the wallet again |
| `encryptwallet` | If it fails, the wallet is still whole: without a passphrase, or fully encrypted. The error says so if it is encrypted and the old file couldn't be removed; the next load removes it. If the wallet's calls fail afterwards, load it again |

### Balances and coins

| Option or call | What you see |
|---|---|
| `importdescriptors`, `setwalletflag avoid_reuse`, `setcoinjoinrounds` | Balances and history follow the change at once. In Dash Core they can wait until the wallet is loaded again |
| An import while a payment is in the mempool | If the payment is already spent there too, its coin isn't counted |
| `lockunspent false [...] true` | The lock stays, also over a restart, until the coin is spent or you unlock it |
| `getbalance` and the received-by calls, with `addlocked` | A payment with an InstantSend lock and a ChainLock counts each time, whatever you called before |
| `listtransactions`, `listsinceblock` | A payment that loses its InstantSend lock to a ChainLock is no longer listed as received |
| `getbalances`, `listunspent`, `sendall` | Once InstantSend is turned off, an unconfirmed payment that had a lock counts as untrusted at once |

### Scans and backups

| Option or call | What you see |
|---|---|
| `-walletnotify` | After a crash the wallet reads some blocks again, so the command can run a second time for the same transaction. Your script has to allow for that |
| Imports with a rescan | If the node stops during the rescan, the next load makes up for it and can take longer. If a pruned node no longer has the blocks, `loadwallet` warns you. After an import with the timestamp `now`, the next load reads the blocks of the last two hours |
| `loadwallet` | A reorg during the load doesn't make it fail |
| `rescanblockchain` with `-blockfilterindex` | If a reorg overtakes the rescan, it fails and names the block. Call it again |
| `-walletbackupsdir`, `-createwalletbackups` | Only files with the name of an automatic backup, `<wallet>.<date and time>`, count and are removed. Other files with the wallet's name stay |

## Files

| What | What you see |
|---|---|
| The databases | They are rdashd's own. Neither program can use the other's directory: [migrate.md](migrate.md) says how to move. On regtest, rdashd puts Dash Core's databases into a `core-import-*` directory and builds its own from the blocks |
| Saving | rdashd saves its state at other moments than Dash Core |
| A write to the disk fails | rdashd stops, with exit status 1, and doesn't try the same data again. Free some space or replace the disk, then start it. It goes on from what it last saved, often a few blocks back. If this was at the end of a `-reindex`, that goes on too |
| A write to a wallet's file fails | Only that wallet stops, and its calls answer with an error. Free some space, then call `unloadwallet` and `loadwallet` |
| An internal check fails | rdashd logs it and shuts down with exit status 1, without a core dump. Please [report it](release-notes.md#if-something-goes-wrong) |
| An index is damaged | `getaddressbalance`, `getaddressdeltas`, `getaddresstxids`, `getaddressutxos` and `getblockhashes` answer with an error, not with a part of the result. [Build the index again](upgrade.md#rewriting-the-databases) |

## Logs

A tool that reads `debug.log` can meet these:

- A few lines are worded differently, above all after a disk or database error, where the system's or the
  database's own words follow.
- These lines never appear: the first masternode list snapshot (`initial snapshot`), the expiry of a hard fork
  signal (`is expired at height`), and the lines about the repair of masternode lists at the start.
  `Wrote snapshot` is missing now and then.
- With `-logsourcelocations` a line names rdashd's source files, and with `-logthreadnames` rdashd's threads.
- A warning about a confusing `-no...` option hides the value if the option is a secret one, and so do the
  lines about the options in `settings.json`.
- On 64-bit ARM Linux, a processor with the `RNDR` instructions adds the line
  `Using RNDR and RNDRRS as additional entropy sources`.
