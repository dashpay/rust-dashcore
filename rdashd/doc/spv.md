# SPV mode

`rdashd -spv` runs an SPV client instead of a full node. It keeps block headers, masternode lists and
compact block filters, plus the newest verified ChainLock and peer/ban records (not with `-connect`), and
downloads only blocks that concern a loaded wallet. It takes no inbound connections and caps outbound
connections at 8 (`-maxconnections` lowers it; `-connect=0` or `-maxconnections=0` takes none).

```bash
rdashd -spv
rdashd -testnet -spv
rdashd -regtest -spv -connect=127.0.0.1:19899
```

A node named with `-connect` must serve filters: start it with `-blockfilterindex=1 -peerblockfilters=1`,
and leave `-peerbloomfilters` on. Masternodes serve filters by default.

`spv=1` works in `dash.conf` too. SPV data lives in `spv/` inside the network data directory
(`~/.rdashcore/spv` on mainnet, `testnet3/spv`, `regtest/spv`), with `spv.lock` beside it while running.
One data directory can hold both modes; neither opens the other's store. Starting without `-spv` logs
`Found an SPV store at <dir>; full mode does not use it. Delete it to reclaim space.` Starting with
`-spv` when `chainstate/` exists logs `Found a full node's chainstate at <dir>; -spv does not use it.`

## Options

`-spv` sets `-listen=0`, `-txindex=0` and `-disablegovernance=1`. Network options that work with it are
`-connect`, `-maxconnections`, `-v2transport` and `-blocksonly` (turns off unconfirmed transactions). It
ignores options that only tune parts it doesn't run (such as `-dbcache`, `-maxmempool` or `-port`). The
wallet's options work as in a full node, except those of CoinJoin, which are ignored. A `dash.conf` shared with a full node works only without the refused options below:

- **Blocks, chainstate and indexes:** e.g. `-txindex=1`, `-prune`, `-reindex`, `-blocksdir`
- **Masternodes and governance:** e.g. `-masternodeblsprivkey`, `-disablegovernance=0`, `-sporkkey`
- **Inbound connections and serving:** e.g. `-listen=1`, `-bind`, `-externalip`, `-peerblockfilters`
- **Network and notifications:** e.g. `-proxy`, `-onlynet`, `-addnode`, `-zmqpub*`, `-statshost`,
  `-checkpoints=0`, and `-logips=0` (SPV network log lines name peer addresses)
- **Seeds, DNS and deprecated RPCs:** `-dnsseed=0` or `-fixedseeds=0` without `-connect` or
  `-maxconnections=0` on mainnet/testnet; `-dns=0` with a `-connect` name; `-deprecatedrpc=softforks`

## RPCs

`-spv` answers the control, utility and raw-transaction decode and create commands (such as `help`,
`validateaddress`, `decoderawtransaction`), the chain and network commands (`getblockcount`,
`getbestblockhash`, `getblockhash`, `getblockheader`, `getblockchaininfo`, `getblock`,
`getbestchainlock`, `getconnectioncount`, `getnetworkinfo`, `getpeerinfo`, `sendrawtransaction`,
`mnsync`), and with wallets enabled, a full node's wallet commands. `rdash-cli getspvinfo`
(hidden from `help`) shows sync progress (`"synced": true` when caught up, the wallets too), `masternodes`
and `mempool` state names, `peers`, and `wallet_synced_height`, the height up to which every wallet has
looked. Every other RPC answers `Method not found` (`-32601`).

| Command | Difference from Dash Core |
|---|---|
| `getblockchaininfo` | `blocks` (and `getblockcount`/`getbestblockhash`/`getblockhash`) is the processed height, filters and wallets included, so it goes down while a wallet rescans; `size_on_disk` is `spv/`; `verificationprogress` is from tip time |
| `getblockheader` | `nTx` is `0` for headers whose block was not fetched (as in Dash Core), and the transaction count for fetched blocks |
| `getblock` | Finds only blocks matched by a wallet (none without one); other known headers give `-1` (`Block not found on disk`). Verbosity 2/3 omits `instantlock` and `instantlock_internal` |
| `sendrawtransaction` | Checks the wallets' own inputs (an invalid signature, already spent, an immature coinbase, InstantSend conflict, or outputs above inputs give `-25`/`-26`/`-27`; `maxfeerate` is checked only when every input is an unspent coin of a wallet); foreign inputs are unchecked. Reply means handed over for sending, not accepted; `-25` without peers |
| `getpeerinfo` | Returns only `id`, `addr`, `inbound` (`false`) and `conntime` |
| `getnetworkinfo` | Omits `timeoffset`, `relayfee` and `incrementalfee` |
| `mnsync` | Supports `status` only (other subcommands give `-8`) |
| `-connect` | Names are looked up once, at start; `.onion` and `.i2p` are refused |

## Wallets

As in a full node, wallets are off by default outside regtest; `-disablewallet=0` enables them. They are the
ones a full node has: the same files in `wallets/`, the same commands and the same `rdash-wallet` tool. A
wallet can move between the two modes while neither runs. What differs:

| Command | Difference from a full node |
|---|---|
| `rescanblockchain`, and imports with a past `timestamp` | Return at once, and the scan goes on in the background. `rescanblockchain` answers `"stop_height": null`, and `importdescriptors` and `importmulti` add a warning. Balances can be incomplete until `getwalletinfo` shows `scanning` as `false`. A second rescan goes on from the lower of the two heights, and `abortrescan` returns `false` |
| Payments | There is no fee estimate: set `-fallbackfee`, or give a fee rate. An accepted payment was handed to the peers, which don't say whether they took it |
| Unconfirmed payments | Seen when a peer announces them, but not with `-blocksonly`; the inputs are not checked before the payment is in a block or has its InstantSend lock. The wallet sends only the payments made with its own commands again, not those it received or `sendrawtransaction` sent |
| `listunspent` | Omits `ancestorcount`, `ancestorsize` and `ancestorfees` of an unconfirmed coin |
| Balances | Coins that serve as the collateral of a masternode are locked only if the wallet registered the masternode itself |
| CoinJoin | Mixing needs a full node |

**A wallet can be older than the store.** The first start fixes where the store begins: on regtest and
devnets at genesis, elsewhere at the last built-in checkpoint before the oldest key of the loaded wallets,
or without a wallet at the newest checkpoint. When a wallet with older keys is loaded or restored later, or
older keys are imported, the store begins again at an earlier checkpoint: the client stops for a moment and
downloads the headers and filters from there on. The node and its commands go on meanwhile, `getblockcount`
is lower until the headers are back, and every wallet is scanned again. `getwalletinfo` shows `scanning`
until its wallet is complete. `debug.log` then has a line that starts with `Anchor lowered for a wallet's
birth`. This needs a peer; until there is one, the wallet waits.

`rescanblockchain` with a height at or before the store's first block is refused as in a pruned node, and so
are `importprivkey`, `importaddress` and `importpubkey` with a rescan, and `importelectrumwallet`. Use
`importdescriptors` or `importmulti` with the time of the keys, or `importwallet`, whose file has it.

## Stopping and restarting

`rdashd -spv` stops with exit status 1 if it can't read or write its store, if the client ends or hangs
for 60 seconds, or if any thread panics. `debug.log` then has a line that starts with
`*** SPV client stopped:` or `*** Failed to flush the SPV store:`. Losing its peers doesn't stop it.
The store flushes every 5 seconds and on clean shutdown; a restart goes on from the last flush.
