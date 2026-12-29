# Dash v24.0.7 index-row fixture provenance

`dashd-indexes/tests/fixtures/dashd-v24-index-rows/rows.json` holds LevelDB
rows written by release Dash Core v24.0.7 for `-addressindex=1`,
`-spentindex=1`, and `-timestampindex=1`, paired with the RPC answers that
describe the same chain state. After a clean shutdown of the node,
`contrib/node/index-rows/rowdump` reads stopped copies of the three LevelDB
databases directly through LevelDB's C API.

| Item | Value |
|---|---|
| Producer | `dashcore-24.0.7-x86_64-linux-gnu.tar.gz`, `Dash Core version v24.0.7`, RPC subversion `/Dash Core:24.0.7/` |
| Binary sha256 | `bb066ae4a07eb3681f766bfe2f29443527b58ddb49b82cb3875f6c0db6776d5e` (`bin/dashd`) |
| Fetch command | `DASHVERSION=24.0.7 python3 -I contrib/setup-dashd.py` |
| Row dumper | `contrib/node/index-rows/rowdump` (stand-alone Cargo project using `leveldb-sys 2.0.9`) |
| Row dumper build | `cd contrib/node/index-rows/rowdump && cargo build --release --locked` (run from that directory so its `.cargo/config.toml` defaults `CC`/`CXX` to clang) |
| Capture command | `python3 -I contrib/node/index-rows/capture.py --dashd <path/to/dashd> --scratch <scratch-dir> --rowdump <path/to/rowdump>` |
| Reproduction command | `python3 -I contrib/node/index-rows/capture.py --dashd <path/to/dashd> --scratch <scratch-dir> --rowdump <path/to/rowdump> --check` |
| Initial mock time | `1700000000` (`SIM_START` in `contrib/node/p2a-transcripts/capture.py`) |
| Index settings | `-txindex=1 -addressindex=1 -spentindex=1 -timestampindex=1` |
| Small-chain settings | `-disablewallet=1 -par=1 -parbls=1 -persistmempool=0 -tinyblk=1` |
| Captured rows | `a`: 16, `u`: 6, `p`: 6, `s`: 107 (149,749 bytes JSON) |

`capture.py` imports `contrib/node/p2a-transcripts/capture.py` for node
startup, JSON-RPC, `SIM_START`, `sha256d`, and CompactSize encoding; it stops
the node itself. All temporary datadirs, version probes, and stopped LevelDB copies
live inside `--scratch` (created mode `0700`); nothing is written to `/tmp`.
Free P2P and RPC port pairs are chosen below 32768. Runtime datadir and RPC
arguments are omitted from `producer.args`, and listener ports are replaced
with `<p2p-port>`. Every process started by `capture.py` is stopped before the
script returns, including on failure. The databases are dumped only after the
`stop` RPC returns and dashd exits with status 0; any other shutdown fails the
capture.

## Deterministic keys and chain recipe

No wallet is loaded (`-disablewallet=1`). Five fixed regtest secp256k1 keys are
derived deterministically in `capture.py` from domain-separated SHA-256 hashes
(`dashd-indexes-v24-index-rows:<label>`):

- `miner`: compressed P2PKH key receiving block 1's coinbase and transaction
  change.
- `p2pkh`: compressed P2PKH key (`AddressType::P2PK_OR_P2PKH`, type `1`).
- `p2sh`: compressed key wrapped in a `<pubkey> OP_CHECKSIG` redeem script
  behind P2SH (`AddressType::P2SH`, type `2`).
- `p2pk_compressed`: compressed key paid directly via a 35-byte P2PK script
  (`AddressType::P2PK_OR_P2PKH`, type `1`, indexed by `Hash160(pubkey)`).
- `p2pk_uncompressed`: uncompressed key paid directly via a 67-byte P2PK script
  (`AddressType::P2PK_OR_P2PKH`, type `1`, indexed by `Hash160(pubkey)`).

Transactions are built deterministically with `createrawtransaction` (with
explicit custom output scripts substituted for P2PK and `OP_TRUE`), signed
deterministically with `signrawtransactionwithkey`, and mined via
`generateblock` / `generatetodescriptor`.

| Height | Mock time | Activity |
|---|---|---|
| 1 | `SIM_START + 1` | Coinbase pays `miner` (P2PKH, 500 DASH). |
| 2–101 | `SIM_START + height` | 100 coinbase-only blocks paid to `raw(51)` (`OP_TRUE`, Core type `0`) to mature block 1 without adding coinbase rows to `addressindex`. |
| 102 | `SIM_START + 102` | Funding tx spends block 1 coinbase and pays P2PKH (10 DASH), P2SH (20 DASH), compressed P2PK (30 DASH), uncompressed P2PK (40 DASH), `OP_TRUE` (50 DASH, type `0`), and `miner` change. |
| 103 | `SIM_START + 103` | Spending tx spends all five funding outputs (creating spending `a` rows for the four typed scripts and `p` rows for all five, including type `0` with a null hash) and creates unspent outputs for all four typed scripts plus `miner` change. |
| 104–106 | `SIM_START + height` | Three empty blocks paid to `raw(51)` for additional `timestampindex` rows. |
| 107 | `SIM_START + 106` | Final empty block sharing height 106's mock time to exercise LevelDB tie-breaking by `uint256` hash bytes. |

## Recorded fixture contents

`rows.json` is formatted with sorted keys, 2-space indentation, and a trailing
newline:

- `producer`: Dash Core version string, subversion, binary SHA-256, initial
  mock time, and normalized node arguments.
- `rows`: LevelDB dumps of stopped copies of `regtest/indexes/addressindex`,
  `regtest/indexes/spentindex`, and `regtest/indexes/timestampindex`, filtered
  to Core's four row-prefix bytes (`a`, `u`, `p`, `s`), preserving LevelDB key
  order. `BaseIndex`'s own metadata rows (the one-byte keys `B`, the best-block
  locator, and `U`, the uncommitted tip; Core v24.0.7 `src/index/base.cpp:27-28`)
  are excluded; any other key fails the capture.
- `rpc`:
  - `addresses`: for each tracked address (`miner`, `p2pkh`, `p2sh`,
    `p2pk_compressed`, `p2pk_uncompressed`), the answers to `getaddressdeltas`,
    `getaddressutxos`, `getaddresstxids`, `getaddressbalance`, and
    `validateaddress`.
  - `spentinfo`: `getspentinfo` for all six spent outpoints (block 1 coinbase
    and all five spent outputs of the funding transaction).
  - `rawtransactions`: verbose `getrawtransaction <txid> true` for block 1's
    coinbase, the funding transaction, and the spending transaction.
  - `getblockhashes` and `blockheaders`: `getblockhashes` spanning
    `SIM_START + 1` through `SIM_START + 106` and `getblockheader` for every
    returned block hash.

All 64-hex hashes and transaction IDs in `rows.json` belong to this
deterministic regtest rig. Running `capture.py` with `--check` re-runs the full
node, dumps the stopped databases afresh into a new subdirectory of `--scratch`,
and verifies byte-for-byte identity against `rows.json`.
