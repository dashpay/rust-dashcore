# EV4-serve vector capture

The tools that built `dash-coreimport/tests/data/evodb/*.json.gz`, the fixtures of
`dash-coreimport/tests/evodb_serve.rs` (EV4-serve notes D9). Everything in a fixture is produced
by Dash Core v24.0.0-rc.3 on the regtest chains its functional tests left behind (BS2,
`/work/conformance/regtest-v24/<test>-node0`); no live oracle is read.

1. Copy each datadir twice under `/work/scratch/ev4s`: `pristine/<test>-node0` (never started
   again) and `chains/<test>` (for dashd).
2. Dump the pristine copy's evodb with LevelDB's own C API:
   `cd evodump && CC=clang CXX=clang++ CARGO_TARGET_DIR=$PWD/target cargo build --release`, then
   `evodump <pristine>/regtest/evodb > /work/scratch/ev4s/<test>-node0.evodb.txt`.
   (leveldb-sys builds LevelDB from source; gcc rejects its `-Wthread-safety`.)
3. `run_all.sh` starts rc.3 `dashd` on each `chains/` copy (`node.sh`, with the consensus
   arguments the test's node0 `debug.log` records), and `capture.py` writes the fixture: block
   hashes and coinbases over RPC, the target blocks' txids, the evodb's `dmn_*` and `q_mc`
   records, and the node's `mnlistdiff` reply to a P2P `getmnlistd` (`getmnlistd.py`) for each
   chosen (base, block) pair in each of the seven serialization bands (70221, 70225, 70227,
   70228, 70229, 70230, 70242), plus a null base.
4. `gzip -9n` each fixture into `dash-coreimport/tests/data/evodb/`.

The pairs are fixed per chain (seeded `ev4s-<test>`): genesis to the tip and to half the tip,
DIP3 to the tip, a quarter and half the tip to the tip, the tip's parent and the tip itself, ten
random parent-to-child steps and four random spans; genesis to block 1 (below DIP3: a null
`blockHash`) and a null base to block 1; and for `rpc_netinfo`, 204 to 260, which deletes two
masternodes out of proTxHash order.

## Refusals

`negative.py HOST:PORT fcc1b7dc DEBUG_LOG REQUESTS.jsonl` sends each request on its own
connection, then a `ping`, and records whether Core answered and what it logged (the node runs with
`-debug=net`, so `Misbehaving` lines show the score). The steps behind
`dash-coreimport/tests/data/evodb/refusals-*.jsonl` are in that directory's PROVENANCE.md.

## Random pairs on a real chain (US-LCS-04)

`random_pairs.py` sends one seeded random plan of `getmnlistd` and `getqrinfo` requests to a dashd
and an rdashd on the same chain and compares the raw bytes a peer gets, or that it gets nothing, or
that its connection closes. Its cases are the keys of `MNLISTD` and `QRINFO`: pairs from the whole
chain, around each activation and at the tip, null and first bases, and requests Core refuses. Each
case is asked once at one version of every serialization band; the rest of the requests are random.
`summary.json` counts what came back for each case and version, and names those without a reply and
the blocks at an activation height, and the two before, that no reply was for. Last, one connection
per command sends the same refused request until the node closes it, after as many on both nodes.

Both nodes run on copies of one datadir's chain, offline: `-connect=0 -dnsseed=0 -discover=0
-listen=1 -bind=127.0.0.1:<port> -maxtipage=100000000` and an RPC port of their own. The script's
docstring gives the arguments and exit codes. Run it once with `--plant 1` first: that run must
end in exit code 1.

## RPCs about the chain's history (US-MN-09, US-MN-10, US-NODE-14)

`history_rpcs.py` asks a dashd and an rdashd on the same chain the same RPCs and compares the raw
replies, in parts. `lists` and `bans` need the `events.json` that `walk` or `find` wrote to the same
`--out`; the others run on their own:

- `walk`: `protx listdiff` of every block since DIP3 and the one before it. This compares every change
  of the masternode list and finds every ban and revival.
- `lists`: the whole list with its PoSe scores at each block with a ban or a revival, around each
  activation and at random heights; `protx info` of each masternode concerned, at that block and the
  one before; every mode of `masternode list`, which only knows the tip.
- `pairs`: `protx listdiff` and `protx diff` of random pairs of blocks, `protx info` at random blocks,
  and requests Core refuses.
- `deployments`: `getdeploymentinfo` around every period boundary, at every change of a deployment's
  state and at the blocks around it.
- `find`: only looks for the bans and revivals, with the left node alone. It compares nothing.
- `bans`: `protx listdiff` and `protx info` at the blocks with a ban or a revival alone.

`find` and `bans` only run when `--parts` names them. They are for mainnet, where the walk and all lists
take more than a night: `--parts find,lists,bans --events 100 --minutes 60`, dashd on the left. Give a
pair of nodes one client at a time: a second one makes both slower.

The tool leaves out `metaInfo`, which holds what the node itself saw of a masternode (mixing, connection
attempts, Platform bans), and the order of `updatedMNs`, which differs between two runs of dashd.

The nodes run as for `random_pairs.py`, with `-disablewallet`: a loaded wallet adds a `wallet` object
to the masternode lists. Keep the RPC ports below 32768: above it an outgoing
connection of the machine can hold one, and dashd then listens on IPv6 only. The walk takes about
2 ms a block, so give several pairs of nodes a range each with `--blocks`. Run one part with
`--plant <part>` first: that run must end in exit code 1.
