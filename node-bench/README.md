# node-bench

Reproducible side-by-side benchmarks of **dashd** and the **rust-dashcore node**.

The program rule is that the Rust node is never slower than dashd on any tracked
metric (same hardware, network conditions and configuration), and aims for 2x
dashd wherever the node's own work is the bottleneck. node-bench measures that.
It records a pinned dashd baseline today, and the Rust node plugs into the same
scenarios once it exists (see [Plugging in the Rust node](#plugging-in-the-rust-node)).

```bash
node-bench/run list -v                        # scenarios and exact metric definitions
node-bench/run fetch-dashd                    # pinned Dash Core release, sha256 + signatures checked
node-bench/run run quick                      # regtest: startup, RPC, mempool, getblocktemplate
node-bench/run run microbench                 # bench_dash (build: scripts/build-dashd-bench.sh)
node-bench/run run ibd-mainnet-net --keep-datadir /work/bench/data/seed-main   # hours
node-bench/run pair quick --rust-bin <rust-node> --quiet-window --reservation <window> --tag m3   # wall-clock gate
node-bench/run summary --impl dashd           # latest result per scenario, as Markdown
node-bench/run workload mempool-accept --wrap "perf stat -D -1 --control fifo:ctl,ack -x, -o c.csv --" \
               --ctl-fifo ctl,ack                                       # one fixed workload under counters (PF0)
```

Per DEC-23, wall-clock side-by-side comparisons (`pair`) are milestone evidence and run only in
manager-reserved quiet windows. Per-PR gating uses PF0's deterministic counters, for which `run workload`
provides the fixed work and its measurement boundaries.

Python 3.11+, stdlib only (the [quorum masternode](#quorum-masternode) scenarios need `dash_hash`, and one of them `pyzmq`). Lint with `uvx ruff check node-bench`; unit tests
(parsers, statistics, the gate) with `python3 -m unittest discover -s node-bench/tests`.

## Where things live

Nothing large goes in the repository. Everything else is under `NODE_BENCH_ROOT`
(default `/work/bench`):

| path | contents |
|---|---|
| `bin/dashcore-<v>/` | pinned release, from `run fetch-dashd` |
| `bin/bench_dash-v<v>` | dashd microbenchmarks, from `scripts/build-dashd-bench.sh` |
| `data/seed-main`, `data/seed-test` | fully synced datadirs produced by the `*-net` IBD runs. They serve the local-seed scenarios, and every run gets a reflink clone of them. |
| `data/workloads/<impl>-<binary>-<fixture>` | PF0 workload inputs, prepared per binary (newest three kept per implementation) |
| `data/indexed-main` | mainnet with txindex+addressindex, for `rpc-mainnet` |
| `data/fixtures/regtest-v1` | regtest chain + 30,000 pre-signed transactions |
| `data/fixtures/tip-<main\|test>-<height>` | the blocks after the frozen seed's tip and the network's sporks, for `mn-tip-{mainnet,testnet}` |
| `data/mn-tip/<impl>-...` | a synced datadir with every index built, for `mn-tip-{mainnet,testnet}` |
| `results/<run_id>.json` / `.md` | one result per (scenario, implementation) run |
| `results/runs/<run_id>/` | artifacts: harness.log, samples.csv, `logs/` (node log tails); datadirs only while running (see [Retention](#write-boundary-and-retention)) |
| `results/pairs/<pair_id>/report.{md,json}`, `expect.json` | paired comparisons, and what each pair set out to run |
| `results/ledger.jsonl` | one line per paired comparison: the per-PR history |

## Pinned dashd

- **Baseline:** Dash Core **v23.1.8**, the newest release (2026-08-03), x86_64 linux-gnu tarball.
  - sha256 `e664cad0fe860afa3d005be0db1eb06da598f2f83421083afae77191e3115825`, matching the release's `SHA256SUMS.asc`.
  - That file carries good signatures from pasta, Konstantin Akimov and UdjinM6.
  - `paths.py` pins the hash, and `fetch-dashd` re-verifies it.
- `contrib/setup-dashd.py` pins 23.1.0 for the integration tests. The benchmark baseline is deliberately the newest release.
- **Second baseline: v24.0.0-rc.3** (2026-10-07; 24.0.0 final hasn't shipped yet). Testnet runs v24, while mainnet parity stays pinned to 23.1.8 (PLAN §8.1), so both are recorded.
  - sha256 `9327f00018afd12f11676ac66e688c76b253e4783bf0d595f08476de4269ff52`, verified against `SHA256SUMS.asc` (signed by pasta).
  - Fetch it with `run fetch-dashd --version 24.0.0-rc.3`.
  - Select it with `NODE_BENCH_DASHD_VERSION=24.0.0-rc.3`, or run `scripts/baseline.sh --dashd-version 24.0.0-rc.3 --skip-mainnet`.
  - Replace it with 24.0.0 when that ships.
- **bench_dash:** the release tarball doesn't ship it.
  - `scripts/build-dashd-bench.sh v23.1.8` builds it from the tag (commit `728f5055`) with depends, inside `debian:bookworm`.
  - For a develop baseline, the same script works with any ref in `~/workspace/dash`.

## Metrics

Each metric is defined in code (`run list -v` prints the definitions) and stored with its result:
- `value`: the headline figure
- `statistic`: how that figure is computed
- `samples` and descriptive `stats` (n, min, median, p95, p99, cv, MAD)
- `better`: lower or higher
- `gate`: whether it participates in the merge gate
- `target_2x`: whether the 2x target applies

| group | scenario | headline metrics | config | cold/warm | reps · statistic |
|---|---|---|---|---|---|
| sync | `ibd-{mainnet,testnet}-net[-noav]` | `ibd_time_s`, `header_sync_s`, `blocks_per_s`, `cpu_ms_per_block`, peak/steady RSS, disk per component | real P2P network, txindex=1, dbcache=4096, par=auto, no wallet; `-noav` = `-assumevalid=0` | cold (empty datadir) | 1 run. Informational: the network is not controlled, so not gated. |
| sync | `ibd-{mainnet,testnet}-seed[-noav]` | same | as above, but the only peers are local dashd seeds serving a frozen chain; the node also gets `-maxtipage` so it can leave IBD at the frozen tip | cold | 1 run per round. **Gated:** `ibd_time_s` (2x), `header_sync_s`, `cpu_s`, `peak_rss_mib`, `disk_total_gib`, `disk_{blocks,state,indexes}_gib` (see Disk layout), and per index under `indexes/` `disk_txindex_gib` (with txindex) and `disk_{addressindex,spentindex,timestampindex}_gib` (with `--addressindex 1`); `disk_{blockfilter,coinstats}_gib` are recorded when present, never required; `disk_{llmq,block_index,chainstate,evodb}_gib` are information. With `--addressindex 1`, a run that reached its target also records `getaddressutxos_ms` (one sequential call per address over a fixed set sampled from the chain, seed 42; required when gated) and the call set's size and sha256. Done = the seed's tip with the same hash, `initialblockdownload=false`, every enabled index synced. `--stop-height` runs stop via `-stopatheight` and are information only. |
| sync | `reindex-{mainnet,testnet}`, `reindex-chainstate-mainnet[-noav]`, `reindex-chainstate-testnet-noav` | `reindex_time_s` (gated, 2x), and the same footprint metrics as IBD. With `--bench-log 1`: `block_connect_ms_*` and `script_verify_txin_per_s` as information, and nothing gated. | reflink clone of the seed, no peers | cold | 1 run. Done = the source's tip hash (a mismatch is an error) and every enabled index synced. |
| sync | `spv-headers-{mainnet,testnet}` | `header_sync_s` | localhost seed with a block filter index (built once into the master seed). `--impl rust` runs **dash-spv** (dash-spv-bench, `--rust-bench-bin`) until the full Rust node exists. dash-spv is timed from spawn: the offset to its first log line plus its `block_headers_ms`. | cold | 5 · median |
| sync | `spv-sync-{mainnet,testnet}` | `spv_sync_s`, `instructions_u`; `peak_rss_mib`, `peak_rss_anon_mib` (information) | `--impl spvbin` (dash-spv-bench) vs `--impl rust` (`rdashd -spv`), empty storage (start height 200000 on mainnet, genesis 0 on testnet via `birth=1` / `BENCH_START_HEIGHT=1` and on regtest), one watch-only wallet (rdashd's is dated just after block 200000 on mainnet), 2 workers / 2 blocking threads, filters and masternodes on, mempool off, matched `RUST_LOG`, no idle time, from the same localhost seeds as `spv-filters-*`, both wrapped in `perf stat -e instructions:u`. Remaining differences: rdashd's node shell (RPC, scheduler, liveness), four-arena `mallopt` vs default glibc arenas, user agent, `MockClock` vs `SystemClock`, and on regtest masternodes on vs off. The 10 Hz `getspvinfo` poll adds 0–100 ms (~50 ms mean) to rdashd's time (noticeable for syncs under ~5 s). `dash-spv-bench` formats eight progress messages per progress update even without a terminal (`dash-spv-bench/src/dashboard.rs`), whereas rdashd clones progress into its cache. | cold (empty storage) | 3 · median |
| mobile | `spv-filters-{mainnet,testnet}` | `filters_sync_s`; `filter_headers_sync_s`, `spv_total_s`, `synced_rss_mib`, `peak_rss_mib` (information) | `--impl rust` only: dash-spv-bench on the mobile runtime (2 workers, 2 blocking threads) with a watch-only account-0 wallet, from the same localhost seeds as `spv-headers-*`. A sync that stops short of the seed's height is an error. `--keep-fixture` moves the last rep's store to `data/workloads/spv-store-<chain>`, beside a `.json` that names the bench and seed it came from. | cold (empty storage) | 3 · median |
| mobile | `spv-startup-{mainnet,testnet}` | `startup_s`; `idle_rss_mib`, `peak_rss_mib` (information) | `--impl rust` only: spawn until the client runs on a copy of that store, mobile runtime, no network, a fresh watch-only wallet born at the store's tip. That is not an app's whole start: no address book is loaded, the wallet has no history, and what the client does after `run()` returned is not timed. The run fails if a peer connects or the wallet is scanned. A copy that would leave under 220 GiB free is refused. | warm (the copy is read through first) | 5 · median |
| mobile | `spv-size` | `libdash_spv_ffi_bytes`, `sqlite_symbol_bytes`, `delta_vs_record`, `size_bar_bytes` (all information) | `--impl rust`: `contrib/node/check-mobile.sh --build-only`, the L7 build (aarch64-linux-android, `profile.mobile`, the NDK through `contrib/mobile/android-env.sh`) of the checkout. The record and bar come from `contrib/node/mobile-size.txt` as committed at the merge base with node/integration, as L7 reads it (DEC-1702 (2)); check-mobile.sh stays the gate. It refuses `--rust-bench-bin`, so it runs in a node-bench command of its own. | n/a | 1 build |
| wallet | `rescan-{mainnet,testnet}` | `rescan_time_s`; `rescan_blocks_per_s`, `rescan_cpu_s` (information) | watch-only descriptor wallet watching the coinbase payee of every 20,000th block (testnet: the first output of its other transactions) | warm (1 untimed rescan first) | 2 · median |
| resources | `startup-regtest`, `startup-mainnet` | `startup_s` (spawn → RPC out of warmup), `startup_cold_s`, `shutdown_s`, `idle_rss_mib` | fixture chain / synced mainnet clone, no peers | warm (+ cold on mainnet with `--drop-caches`; not in concurrent pairs) | 10 / 5 after 1 warmup · median |
| resources | `tip-mainnet` | `node_steady_rss_anon_mib` (gated, no 2x), `node_cpu_ms_per_block`, `node_instructions_per_block`, idle CPU rate and `node_steady_rss_mib` (information) | the `node` configuration of `mn-tip-mainnet` alone. See [Masternode at the tip](#masternode-at-the-tip) | warm (synced node, 60 s settling) | 576 blocks (a day) · 10 samples · median |
| mempool | `mempool-accept` | `tx_accept_latency_ms` (+p99 info), `tx_accept_tps`, `mempool_rss_mib` | regtest fixture, empty mempool per rep, node `-dbcache` 1024 (`--dbcache`). Latency: 2,000 sequential sendrawtransaction. Throughput: 20,000 more txs from 8 client processes. | warm | 5 · median of per-rep medians |
| mining | `gbt-regtest` | `gbt_ms_mempool_{0,1000,5000,20000}`, `cnb_total_ms_*` | each sample adds one tx and waits 6.1 s, so dashd's template cache can't answer it | warm | 10 · median |
| mining | `gbt-mainnet` | `gbt_ms_mainnet`, `cnb_total_ms_mainnet` (information: the live mempool differs between runs) | synced mainnet clone on the live network, waits for tip + mnsync; before each sample a mempool tx is re-prioritised ±1 duff (bumps the update counter) and we wait 6.1 s; an empty mempool may give the cached template | warm | 20 · median |
| rpc | `rpc-regtest`, `rpc-mainnet` | `rpc_<call>_ms` (+p99), `rpc_<call>_ops_c<N>` | txindex+addressindex, no peers. Fixed parameter sets (seed 42): blocks, txs, outpoints and addresses sampled from the chain. Calls: getblockchaininfo, getbestblockhash, getblockcount, getblockhash, getblockheader, getblock v0/1/2, getrawtransaction v0/1, gettxout, getmempoolinfo, getnetworkinfo, getaddress{balance,utxos,txids}, masternode count, masternodelist, protx list, quorum list (+ quorum info on mainnet). All are required. | warm (1 untimed pass) | 500 / 300 calls · median; throughput for six calls at `--clients` 16 and 64 × 5 s |
| validation | `microbench` | `micro_<bench_dash name>_ns` | curated bench_dash set: ECDSA/BLS verify and sign, script checks, block (de)serialisation, X11/SHA256, CCoinsCaching, mempool, AssembleBlock | warm | 5 processes · median of nanobench medians |
| masternode | `mn-coinjoin-regtest` | `coinjoin_round_s`, `coinjoin_sessions_per_hour`, `coinjoin_cpu_ms_per_session` (all gated, no 2x: the protocol's timers bound them), `coinjoin_{serve,join,entries,signing}_ms` and `coinjoin_instructions_per_session` (information) | `regtest-mn` image on the real clock: dashd v24.0.7 mines, funds and signs; the node under test is masternode 0, synced from an empty datadir, txindex + block filters, dbcache 300; scripted P2P participants with everything signed beforehand. See [CoinJoin](#coinjoin-masternode). | warm | 20 rounds of 3 participants · median; 120 full sessions (20 participants) back to back · one value |
| masternode | `mn-dkg-regtest`, `mn-recsig-regtest`, `mn-islock-regtest`, `mn-chainlock-regtest` | `dkg_round_s`, `recsig_ms`, `islock_ms`, `chainlock_ms` (gated, no 2x: the nodes' loops and the protocol bound them), their p95 and p99, `dkg_phase_<phase>_ms`, `dkg_phase_<phase>_cpu_ms`, `dkg_status_poll_cpu_ms` (information) | fresh regtest network on the real clock: one miner and five masternodes in quorums of five, threshold three. The node under test is the first masternode, all others are dashd v24.0.7; txindex + block filters, dbcache 300. See [Quorum masternode](#quorum-masternode). | warm (1 or 2 untimed DKGs) | 10 DKGs / 200 signatures / 200 transactions / 50 blocks · median |
| masternode | `mn-tip-{mainnet,testnet}` | `mn_cpu_ms_per_block` (gated), `{node,mn,mn_indexed}_steady_rss_anon_mib` (gated, no 2x), the CPU figure of the other two configurations, its user and system parts, `*_instructions_per_block`, idle CPU rates and `*_steady_rss_mib` (information) | clones of a synced datadir at the frozen seed's tip, one start each as node, masternode and masternode with all indexes; the next real blocks arrive one at a time from a scripted peer; dbcache 300. See [Masternode at the tip](#masternode-at-the-tip). | warm (synced node, 60 s settling) | 576 blocks (a day) · one value; memory: 10 samples · median |

Note: `sendrawtransaction` latency and throughput live in `mempool-accept`, not in the RPC scenarios.

Other things to know about these metrics:
- **RSS, disk size and other footprint metrics** are gated as "never worse", but the 2x target does not apply to them.
- **Per-block latency and script-check throughput** come from the node's own instrumentation:
  - dashd: `-debug=bench` lines in `debug.log`
  - the Rust node: the JSONL bench log described below

  `script_verify_txin_per_s` only means something when scripts are actually checked: the `-noav` variants, or blocks above the assumevalid point.
- **Regtest is configured like mainnet.** `-checkmempool=0 -checkblockindex=0` disable regtest's default consistency checks. With them on, dashd runs a full mempool check after every accepted transaction: acceptance falls to about 8 tx/s at 6k mempool entries, which measures the check, not the node.
- **Client ceiling.** `rpc_ceiling_ops`, recorded with every mempool run, is the load generator's own rate on a trivial call. A note is added when throughput gets within 30% of it.

### CoinJoin masternode

`mn-coinjoin-regtest` needs dashd v24.0.7 and the `regtest-mn` image, whichever dashd is under test:

```bash
DASHVERSION=24.0.7 python3 contrib/setup-dashd.py
```

`NODE_BENCH_MN_DASHD` and `NODE_BENCH_MN_IMAGE` select other copies. Neither is modified: the controller runs on a clone.

- **Success.** A session counts only when every participant got `dsc` MSG_SUCCESS and its mixing transaction is in the node's mempool. Anything else fails the run: a refusal, a closed connection, an unexpected final transaction, or no completion within 120 s. A collateral that the masternode charges at random after a success is recorded, not a failure.
- **Admission limits.** The queue-rate threshold is a fifth of the enabled masternodes: 0 with the image's 4. The limit of 5 mixing transactions per queue applies where a DSTX is received, not to the masternode that serves the session, and every session announces a new queue. So sessions run back to back, with no block mined while measuring.
- **What bounds the figures.** The protocol's timers do: a round that isn't full waits out the 30 s queue timeout, and the server completes a full queue on its once-a-second tick, so the rate cannot pass about 3,600 sessions per hour. About 1x is the expected result for both. `coinjoin_serve_ms` and `coinjoin_cpu_ms_per_session` show the node's own work. The CPU figure needs a quiet host and at least the default session count: on a loaded host, runs of 10 sessions of the same binary varied up to fourfold. `coinjoin_instructions_per_session` counts the same sessions with `perf stat -p`; other load on the host hardly changes it. The mixing server's idle time between two ticks is part of both. What the count needs is under [Masternode at the tip](#masternode-at-the-tip); without it the run gets a note and no such figure.
- **Options.** `--reps` sets the latency rounds and `--sessions` the full sessions.

### Quorum masternode

`mn-dkg-regtest`, `mn-recsig-regtest`, `mn-islock-regtest` and `mn-chainlock-regtest` run `scripts/masternode-timings.py` inside Dash Core's own functional framework (`DashTestFramework`), in the tree that `contrib/node/func-compat/func-compat.py` exports, with its `core-tests.patch`, which selects the binary of each node. They need:

- a Dash Core checkout with the tag `v24.0.7`, at `~/workspace/dash` or `NODE_BENCH_CORE`. It is only read.
- dashd v24.0.7 for the other nodes, as for [CoinJoin](#coinjoin-masternode).
- dashd v24 or later under test, with `--dashd-bin`. The default 23.1.8 is refused: its `quorum dkgstatus` shows a phase before the node did its work for it.
- `dash_hash`, which the framework imports. When Python doesn't have it, the first run installs it with pip into `data/func-compat/`, for which it needs the network.
- `pyzmq` for `mn-recsig-regtest`.

```bash
node-bench/run pair mn-islock-regtest --dashd-bin ~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd --rust-bin <rdashd>
```

- **Clock.** The framework normally stops the nodes' clock and moves it by hand. Here it doesn't: no node gets `-mocktime`, and the run fails if one would. Both ends of every wall time are `CLOCK_MONOTONIC` readings of the script, and CPU times are the clock of the node's process.
- **DKG.** A block is mined as soon as every member finished the phase, in the two quorum types whose phases start at the same blocks (`llmq_test` and `llmq_test_instantsend`). So `dkg_round_s` contains the slowest member of each phase, and the per-phase figures only the node under test. A phase's end is read with `quorum dkgstatus`, asked again 10 ms after each reply. Its start is the first `getblockcount` that shows the block, asked without a pause. The CPU figures contain these calls: `dkg_status_poll_cpu_ms` is the cost of one, and `result.json` in the run directory has the number of calls per phase (`polls`).
- **Recovered signature.** `quorum sign` goes to the node under test first and then at once to the other members. The end is the node's own `rawrecoveredsig` ZMQ notice.
- **ISDLOCK and CLSIG.** A P2P client of the node under test sends it the transaction or the block, fetches the lock as soon as the node announces it, and takes the time when the lock arrives.
- **Quiet network.** Quorum connections (spork 21) are on. After the set-up, spork 17 turns DKGs off for the three latency scenarios, so none runs beside the samples and the quorums stay the same. A pause of 0 to 100 ms, from a fixed seed, separates samples, so that they don't start in step with the nodes' 100 ms loops.
- **Success.** A run counts only when every sample's event happened on the node under test and that node is a valid member of each quorum in its final commitment. Anything else fails the run. No sample is repeated or dropped. The untimed DKGs before the first sample also wait for the masternodes' connections.
- **What bounds the figures.** The nodes' worker loops sleep up to 100 ms between passes, on both sides, and a signature needs three of the five members. An ISDLOCK takes two signatures one after the other, first for the inputs and then for the lock. So even a much faster node under test gives a small difference.
- **Options.** `--reps` sets the samples.

### Masternode at the tip

`mn-tip-testnet` and `mn-tip-mainnet` measure a synced node while new blocks arrive, and `tip-mainnet` only its first configuration, the plain node. They need:

- dashd v24 or later under test, with `--dashd-bin`. v23 can turn the address, spent and timestamp indexes on only with a `-reindex`.
- a synced datadir of that network from the implementation under test, at the frozen seed's tip. On testnet that is `data/seed-test` for dashd. For rdashd it is `data/seed-test-rdashd`, made with `ibd-testnet-seed --impl rust --keep-datadir <root>/data/seed-test-rdashd`. On mainnet the names have `main` for `test`. `--source-datadir` names another one, and in a `pair` `--a-source-datadir` and `--b-source-datadir`.
- once, dashd v24.0.7 (as for [CoinJoin](#coinjoin-masternode)) and the real network, for the blocks and the sporks. They start from the dashd datadir `data/seed-test` or `data/seed-main`, whatever `--source-datadir` names.
- for `mn-tip-mainnet`, a build that takes `-masternodeblsprivkey` on mainnet. rdashd refuses it there until its mainnet pilot, and the run ends at the second configuration: use `tip-mainnet`.
- on mainnet, a tip with the network's minimum chain work, or the nodes stay in initial block download. A datadir that stops at an early height is no source.

```bash
node-bench/run pair mn-tip-testnet --dashd-bin ~/.rust-dashcore-test/dashcore-24.0.7/bin/dashd --rust-bin <rdashd> --par 4 \
    --a-source-datadir /work/bench/data/seed-test --b-source-datadir /work/bench/data/seed-test-rdashd
```

- **Blocks.** `data/fixtures/tip-<main|test>-<height>` holds the 576 blocks after the seed's tip, in height order with their hashes. The first run makes it: a clone of the dashd seed syncs from the network and stops there. After that no run uses the network. A fixture that is short, damaged or out of order is refused.
- **Three configurations.** `node` has the transaction index, which a node needs for governance. `mn` adds what a masternode must have: the operator key and the block filter index. `mn_indexed` adds the address, spent and timestamp indexes. Each is a start of its own, on its own clone.
- **One prepared datadir.** Both nodes build an index in the background from the block files and don't open the directory of an index that is off. So the first run builds all of them on one clone of the source, kept in `data/mn-tip/`, and every configuration starts from a clone of that. No configuration needs a reindex.
- **Masternode mode.** The key is made for the run and registered nowhere, so the masternode stays in the state `WAITING_FOR_PROTX`. It is a member of no quorum: no DKG, no signing and no connections to other masternodes are in the figures.
- **Sporks.** On testnet DKGs, ChainLocks and InstantSend are off until the node has the network's signed spork messages. A clone may not have them: v24 drops the `sporks.dat` of a v23 seed. The fixture holds the network's, and the peer sends them with the handshake. Mainnet fixes every value in the code, so a fixture without messages is complete there.
- **Feeding.** The node connects to the scripted peer (`-connect`); a masternode takes no inbound connection before its sync is finished. The peer announces each block with `headers`, the node asks for it with `getdata`, and the peer sends the full `block`. The next one follows 0.5 s after the block became the tip, so work the node does after a block still counts.
- **Old block times.** The blocks are weeks old.
  - `-maxtipage` lets both nodes leave initial block download, and with that announce, download and finish the masternode sync as at a new tip.
  - Neither node asks for a compact block when its tip is older than 50 minutes (`CanDirectFetch`). The peer doesn't offer compact blocks, so both ask for the full block whatever the time.
- **CPU per block.** The process's user and system time from the first announcement to the end of the last gap, less the idle rate of the same process over the 60 s before, divided by the number of blocks. `raw.json` in the run directory has the times, and the process counters after every block. The harness's own share is normally one `getbestblockhash` per block. A node that has not connected the block by then is asked again every 100 ms; `tip_polls` in `raw.json` counts them.
- **Instructions per block.** `perf stat -p` counts the node's user and kernel instructions over the same two windows, and the idle rate is subtracted in the same way. Unlike CPU time they hardly change when the host is busy, so they show a difference that CPU time can't. Switching the counters with the node's threads adds a little to its kernel time, on both sides. They need `perf` and `kernel.perf_event_paranoid` of 1 or lower; without a count the run gets a note and no such figure.
- **Connect latency.** From the moment the peer sends the block's header, and from the moment it sends the block, to the node's `UpdateTip` line, whose time has microseconds; the median and the 95th percentile over the blocks, information only. Peer and node read the same clock. `raw.json` has every block's two times, or `null` for a block without such a line, which the percentiles leave out and a note counts.
- **Steady RSS.** Taken 60 s after the last block.
  - Gated is the resident memory without file pages (`RssAnon` + `RssShmem`). dashd maps its LevelDB tables, and the kernel drops such pages when the host needs memory, so `VmRSS` depends on what else runs. rdashd reads its tables into a cache of its own, which counts here, so this is the stricter comparison for it. `*_steady_rss_mib` has all of `VmRSS`.
  - Each node runs in a systemd user scope with `MemorySwapMax=0`, because on a busy host the kernel swaps an idle node out. That makes its RSS too small and adds CPU time. With `--limits`, `mem=` turns swap off instead, and limits without it are refused. A run in which any of the node is in swap fails.
- **Success.** Before and after the blocks each node must say over RPC that it is out of initial block download, has finished its masternode sync, has every index synced, has the fixture's spork values, is in the masternode state above (or runs none), and is at the expected hash. Anything else fails the run.
- **Options.** `--reps` sets the number of blocks.

## Fairness methodology

### The same work under the same conditions

- **One configuration, verified.** Every implementation receives the same `NodeConfig` (`impls.py`), rendered as the same dashd-style flags: chain, indexes, dbcache, script threads, assumevalid, peers.
  - On mainnet and testnet a full node with local peers or none (`connect`) gets v24.0's minimum chain work and assumed-valid block (`CHAIN_MARKS`), whatever the release under test, and the run stops if the node's log names others. The `-noav` variants keep `-assumevalid=0`. A later release's values can lie above the tip of a benchmark datadir, and a node with them would never leave initial block download there, download nothing from the seeds and check every script. Runs against the real network keep the release's own values; the wallet and `-spv` starts of the SPV scenarios don't get the options.
  - From v24.1 a node with governance keeps the governance collateral index by itself. The results name it, it isn't an extra index that wasn't asked for, and a sync ends only when it is ready too.
  - `run` refuses scenario options the scenario does not use, so a result never describes a setting that had no effect.
  - After startup, each node under test reports what it actually applied (`effective_config` in the result). Indexes and the mempool cap come over RPC: `getindexinfo`, plus the index RPCs for dashd v23, which does not list address/spent/timestamp indexes. dbcache (the sum of the "Cache configuration" lines), script threads and assumevalid come from the startup log of that invocation, because dashd has no RPC for them.
  - A value that differs from the request, or that cannot be verified, fails the run. `pair` additionally requires identical effective configurations on both sides. With `--par 0` (auto) the two implementations must therefore pick the same thread count, or the pair is an ERROR: pass an explicit `--par` when their auto rules differ.
- **Fixed CPU slices.**
  - The node under test runs on `--node-slice` (default `numa:0`: cores 0-15 *and* NUMA node 0's memory, via `numactl`).
  - Seeds, load generators and the harness itself run on `--aux-slice` (default `numa:1`).
  - Nothing the harness does competes with the node for its cores.
  - A slice can also be `CPUS@NODE`, e.g. `16-27@1`.
- **A controlled network.** Gated IBD uses local dashd seeds: same binary, frozen chain, over localhost, whitelisted so they never throttle. The network is identical for both implementations and is not the bottleneck. The `*-net` variants measure the real network and are reported for information only.
  - There are 4 seeds by default (`--seeds`). dashd keeps at most 16 blocks in flight per peer, so one localhost peer is latency-bound.
  - Measured on testnet, blocks 5k–60k: ~110 blocks/s from one seed, with both processes under one core; ~445 blocks/s from four. The real network with 10 peers gives ~670.
  - Each seed is its own reflink clone.
- **Identical inputs.**
  - Regtest scenarios sync the same fixture chain from a seed over P2P, so any implementation works: nobody reads dashd's LevelDB.
  - They then submit the same pre-signed transactions.
  - RPC parameter sets are sampled deterministically from the node's own chain.
- **Cold starts.**
  - IBD, reindex and spv runs start from empty storage.
  - `--drop-caches` also drops the page cache right before cold measurements, after all preparation. It is opt-in because it is host-wide and slows every other process on a shared box.
  - A drop that fails is an error (a "cold" result is never silently warm), and every drop is recorded (`page_cache_drops`).
  - In a concurrent pair, both sides meet at a barrier and side A drops once while side B waits. A second drop in the same run (repeated cold measurements: spv reps, `startup_cold_s`) is refused there; use `--mode interleave`.
- **Timing is the node's own where possible.**
  - IBD and reindex end when block *target* became the tip, read from the node's per-block log (dashd `UpdateTip` timestamps), not from polling. When indexes are enabled, they end when the last index reports synced, if that is later (polled).
  - Only this invocation's log entries count: dashd lines after the byte offset at spawn, and timestamps between spawn and now. Clones drop old `debug.log` and `bench.jsonl`.
  - Readiness is polled every 5 ms.
  - Shutdown is timed with a blocking `waitpid`.
  - cgroup cleanup happens after the clock stops.
- **Instrumentation is not measured against itself.**
  - `-debug=bench` costs dashd, and rdashd since BL-1352, about 20 log lines per block. A JSONL log costs one.
  - So runs with `--bench-log 1` keep their timings as information only.
  - Self-reported per-block numbers (`block_connect_ms_*`, `script_verify_txin_per_s`) are never gated: each implementation instruments itself differently.
- **What is gated.** Derived metrics are information only: `blocks_per_s`, `cpu_ms_per_block`, p99s. So are metrics whose inputs differ between runs (`gbt-mainnet` on the live mempool), and `steady_rss_mib` of a sync run, which is not the PRD's settled-tip RSS (`mn-tip-*` has that). Per-component disk sizes are gated next to the total, because components can trade against each other inside it.

### Shared, noisy hosts

the build host is shared. Two long-running reference dashd nodes (`/work/chains`, owned by another task, never touched by node-bench), cargo builds and other test suites run next to the benchmark. Background load cannot be removed, so node-bench measures it, labels runs by it, and cancels it out by pairing.

1. **A load record on every result** (`doc["load"]`, plus the `noise:` line in every Markdown summary).
   - **Own processes.** Everything the run started carries `NODE_BENCH_MARK` in its environment: nodes, seeds, load workers and bench binaries. Both sides of a pair share one mark.
   - **Snapshots** at start and end:
     - the load average
     - CPU/IO/memory PSI
     - foreign processes by kind: dashd (with their datadirs), rust builds, C builds, test binaries, containers
     - the top CPU users
   - **Foreign load during the run**, sampled every 2 s:
     - **host foreign** = busy cores on the host − CPU of own processes
     - **slice foreign** = busy cores on the node slice − CPU of own processes pinned to it
     - Guest time is not double-counted.
   - Every interval also records CPU, IO and memory pressure (PSI some-avg10). The intervals and the measurement boundaries are stored with the result.
   - **Classes**, from the intervals of the measured work only (from the scenario's `start` barrier, so a quiet preparation phase cannot dilute a busy measurement), using p50/p90/max rather than means:
     - **quiet:** p90 slice foreign ≤ 10% of the slice and no interval above 30%, p90 host foreign ≤ 25%
     - **heavy:** median slice foreign > 30%, or median host foreign > 50%
     - **moderate:** everything else
   - PSI is host-wide, so during a measurement it includes the node under test and our own load generators: there it is recorded, not classified. It does decide admission to a quiet window (before any of our work runs): p90 cpu < 5%, io < 10%, memory < 5%. Foreign disk contention during a run therefore shows only in the stored intervals; the reserved window is what rules it out.
   - A result is **official** only if it ran with `--quiet-window`, in a manager-reserved window (`--reservation <id>`, DEC-23(b)), and its measured work classified quiet. Everything else is **provisional**. Results from before noise accounting existed have no load record and are provisional by definition.
   - The quiet thresholds tolerate small foreign load. That is why official wall-clock evidence also needs a reservation: the window, not the classifier, is what keeps other work off the box.
2. **Quiet-window mode for official baselines.**
   - `run ... --quiet-window[=0.10] [--quiet-timeout 21600]` waits before each scenario until a 30 s measurement is quiet.
   - If the host never gets quiet within the timeout, the scenario is refused and stored as status `refused-noisy`.
   - `pair` applies the same check before each round and records it in both sides' results.
3. **Paired comparisons for every verdict** (`run pair`). dashd (A) and the Rust node (B) always run under the same conditions, and only their *ratio* is judged:
   - **`--mode interleave`** (default): fresh processes in A B B A A B … order (ABBA) on the same slices, so drift cancels.
   - **`--mode concurrent`:**
     - A and B run at the same time on disjoint, equally sized cpusets.
     - Each side has its own seed/load-generator CPUs: A gets node `0-11@0` + aux `12-15`, B gets `16-27@1` + aux `28-31`.
     - Slices swap every round, so NUMA and core asymmetry cancel.
     - Both sides wait at a barrier before measuring.
     - With `--drop-caches`, side A drops the page cache once per round at the shared measurement barrier, after both sides are prepared; side B waits for it.
     - `--limits cpu=12,mem=24G,io=100` puts each node and bench binary in its own cgroup v2 group with identical `cpu.max` / `memory.max` (swap off) / `io.weight`. This needs sudo. `io.weight` only takes effect with the BFQ scheduler; the build host's `/work` disk uses `none`, and the harness warns about this.
   - **Layout checks:** in concurrent mode the four slices must be pairwise disjoint, with node slices and aux slices of equal size; in interleave mode both sides use the same slices. CPUs that do not exist are refused, and the pinning method is recorded (`env.pinning`; without numactl memory is not bound).
   - **Rounds:** the default is 6, and the count must be even, so ABBA ordering and slice swaps balance.
   - **Per-round ratios:** for each metric and round, `speedup_r = A_r/B_r` (lower is better) or `B_r/A_r` (higher is better).
   - **Headline:** the geometric-mean speedup, with a 95% t-interval over the rounds' log-ratios (≥ 3 rounds). The report also shows per-round values and both sides' medians.
4. **A/A noise floor.** `run pair <scenario> --a dashd --b dashd` compares dashd with itself. The CI must contain 1, and its width shows the smallest regression the setup can currently resolve.

   Measured on 2026-10-08 under heavy load: 3 concurrent rounds gave `tx_accept_tps` 1.01× [0.86–1.19] and `startup_s` 1.08× [0.86–1.36]. So, on that day, about 15–25% resolution. Quiet windows and more rounds narrow it.
5. **The gate is PRD NFR-PERF-02(f)/(g).** It works on per-run values (one headline value per run or round), with A = dashd (or the previous integration head) and B = the candidate.
   - **Required inventory (profile `nfr-perf-02/b1-r4`).** Every scenario declares the gated metrics a comparison must observe (`required=` in `scenarios/*.py`; `compare.required_metrics`). The inventory is never inferred from what a run happened to record. A required metric, or a metric either side reports as gated, needs a valid value on both sides of every complete round.
     - The inventory always includes the one for the scenario's default parameters. Narrowing options cannot shrink it: a `--filter`, fewer `--mempool-sizes` or `--clients`, `--stop-height`, `--bench-log`, `--txindex 0`. The metrics they drop come out MISSING, or as an ERROR for a required metric recorded as information.
     - A scenario without an inventory (network IBD, `gbt-mainnet`) adds an `(inventory)` row: its other rows can never make a PASS.
   - **Row verdicts:**
     - **FAIL (slower):** B's median is worse than A's by ≥ 1% (`--effect`), *and* a one-sided Mann-Whitney test gives p < 0.05 (`--alpha`). The test is exact, with midranks, up to C(n+m, n) = 200,000 splits (6 vs 6 and 10 vs 10 are exact), and the normal approximation above that. Each row names the method used.
     - **MISSING:** a required or gated metric is absent on a side in some round, or required on both and absent on both. A Rust node that lacks a feature shows up here.
     - **ERROR:** a side errored, was interrupted or wrote no result; a value is invalid (not finite, or negative; zero is a value); the sides ran with different parameters, seed/source chains, timing methods, cold/warm state or effective configuration; or a re-analysis has neither `expect.json` nor a scenario list.
     - **INSUFFICIENT:** fewer runs than (f) requires: 5, or 4 for the long sync scenarios (DEC-23(a); with 3 vs 3 the minimum p is 0.05, so "slower" could never be shown).
     - **INCONCLUSIVE:** with `--strict` only. Not shown slower, but the 95% CI of the paired speedup reaches below 1 − 2% (`--margin`), or there is no CI.
     - **PASS**, or **2x** when the speedup is ≥ 2 on a metric where the target applies.
     - **CLEARED:** a FAIL that an independent confirmation showed is not a slowdown (see below).
   - **Overall gate**, most severe first:
     - **FAIL:** some row is FAIL.
     - **INCOMPLETE:** some row is ERROR, MISSING, INSUFFICIENT or INCONCLUSIVE, or no gated row exists. Partial coverage is never a pass.
     - **PROVISIONAL:** every required metric was observed and none is slower, but the evidence is not official: some run was not official (above), or `--effect`/`--alpha` were weaker than the PRD's. It is never merge or milestone evidence.
     - **PASS:** none of the above. `pair` exits 0 only for PASS.
   - **Ratios alongside the verdict.** Every row also reports the paired speedup (geometric mean of per-round ratios) with its 95% t-interval, the medians and p95s of both sides over the rounds, and p. The test, the medians and the CI all use exactly the same rounds.
   - **`--strict`** adds non-inferiority on the paired CI. It narrows, but does not close, the gap left by an under-powered test. With the 2% margin, a precisely measured 1.5% paired slowdown still passes, and Mann-Whitney over rounds ignores the pairing. The PRD rule is the unpaired test; PF0 counters and reserved windows are the program's answer to weak wall-clock power.
   - **Multiplicity and confirmation.** With dozens of gated metrics, about 5% of truly equal metrics come out "significant" by chance. So `pair` re-runs the scenarios that FAILed in an independent pair (`--no-confirm` skips this).
     - A FAIL is CLEARED only when the confirmation measured that metric cleanly, passed, and its paired 95% CI excludes a slowdown of the effect size (lower bound ≥ 1/(1+effect)). For a true slowdown of that size, that happens at most 2.5% of the time, so the confirmation keeps the first run's detection power. Mere non-significance never clears a FAIL.
     - Every confirmation row is added to the report, so a FAIL (or ERROR, MISSING) that only the confirmation found decides the gate.
     - The report is official only if the confirmation's runs are too.
   - **Each node on its own datadir:** `pair reindex-testnet --a-source-datadir <dashd seed> --b-source-datadir <rdashd seed>` gives each side its own snapshot for the scenarios that take `--source-datadir` (rdashd does not write to a dashd datadir). `pair` refuses to start unless both snapshots name the same chain, height and tip.
   - **PR vs previous head** (A1 §3.11): `pair --a rust --a-bin <previous head> --b rust --b-bin <PR>` runs the same rule. It covers node scenarios only. `spv-filters-*` and `spv-startup-*` take one dash-spv-bench per side: `pair --a rust --a-rust-bench-bin <previous> --b rust --b-rust-bench-bin <PR>`, for `spv-startup-*` both on the one kept store. The other bench-binary scenarios (microbench, `spv-headers-*`) run the same binary on both sides.
   - **`compare` is indicative only.** It lines up separately recorded results: successful, non-paired runs per scenario from the newest run's binary (sha256) and parameters. A newer failed attempt stays visible as an ERROR. It applies the same rule and inventory, warns when hosts, slices, parameters, seed/source chains, cache state or load class differ, and is never official: PROVISIONAL at best.
6. **Long runs don't get lost.**
   - IBD and reindex write a `partial` checkpoint as soon as the core numbers exist.
   - Secondary extraction failures (disk sizes, log parsing) become notes. A required metric lost that way then blocks the gate as MISSING.
   - Poll RPCs retry transient timeouts.
   - `run recover <run_dir> [--keep-datadir PATH]` rebuilds an IBD result from `samples.csv` and the node's log if the harness failed after the node finished. The datadir must still be there: run long IBDs with `--keep-datadir` or `--keep-failed`.
7. **No process outlives its run.**
   - Every node and bench binary starts as a session and process-group leader. Every stop path, including timeouts and SIGTERM/SIGHUP to the harness, signals the group. It ends by killing and draining the whole group, wrapper children included, before the datadir or cgroup is removed. An atexit hook reaps leftovers, and `run` notes and kills any group that outlives its scenario.
   - With `--limits`, the cgroup exists before the child starts. The child moves itself in before exec'ing the wrapper or the node, so nothing it forks escapes the caps. Removal kills whatever is still inside, and a failed removal is noted in the result.
   - The group leader gets SIGTERM if the harness dies (`setpriv --pdeathsig`). If the harness is SIGKILLed while a *forking* wrapper (perf, strace) runs, the wrapper's child can survive: Linux offers no reaper for that case. Find and kill such a group by its process group id (`ps -eo pid,pgid,args`).

## Write boundary and retention

- node-bench writes, moves and deletes only under `NODE_BENCH_ROOT` (default `/work/bench`). It never reads from or writes to `/work/chains`, the reference oracles; `NODE_BENCH_PROTECTED` adds more protected trees, colon-separated.
- Paths are checked after resolving symlinks. That covers `--out`, `--datadir`, `--keep-datadir`, `--source-datadir`, seeds, the filter-index build, the workload caches and every cleanup. The root and its first two levels (`bin/`, `data/seed-*`, `results/`, ...) are never deleted.
- Clones refuse a source with a symlink that leaves the datadir, and empty `dash.conf`: every option comes from the command line. Clones for a node under test drop the seed masters' block filter index (built for spv-headers), so it is neither carried nor charged on disk.
- Per-component disk sizes follow the dashd version's layout: v23 keeps the address/spent/timestamp indexes in `blocks/index`, v24 in `indexes/`. So on v23 with `-addressindex` they count in `disk_state_gib`, which is then not like for like, and the required per-index rows come out MISSING: such a pair cannot pass.
- **Retention.** Once a scenario ends, the datadirs in its run directory are removed and the last 64 MiB of each node log is kept in `run_dir/logs/`. Kept:
  - the datadir `--keep-datadir` asked for;
  - after a failure, every datadir of a long scenario (so `recover` works), or of any scenario when `--keep-failed` or `--keep-datadir` was given.
- **Space.** A scenario refuses to start with less than `--min-free-gib` free: 200 GiB for long scenarios, 20 GiB otherwise. A clone on a filesystem without reflink support first checks that a full copy fits.
- Result, report and manifest files are strict JSON (no NaN), written atomically.

## Counter workloads (PF0)

The per-PR gate counts deterministic events instead of wall-clock time (task PF0: instructions, allocations, syscalls via `perf stat` / cachegrind). Wall-clock side-by-side runs (`pair`) remain for milestone reports, in reserved quiet windows (DEC-23(b)).

`run workload <name> [--impl dashd|rust] --wrap "<counter command> --" [--ctl-fifo CTL[,ACK]] [--json manifest.json]` is the entry point. It does not parse counters, measure noise floors or compare heads; that is PF0's.

1. It prepares fixed inputs without the wrapper. The regtest fixture chain is synced once per implementation binary and cached under `data/workloads/`: built under a lock, published by rename, newest three kept per implementation.
2. It reflink-clones those inputs for the run, and pins itself to the aux slice.
3. It runs the node under test *inside* `--wrap` for one fixed piece of work, with a fixed `-par` (default 1), and returns when the wrapper has exited and written its counters.
4. **Boundaries.** Markers go to `markers.jsonl` and the manifest: spawn, ready, begin/end around each piece of fixed work, stop, exit. Each marker has monotonic and wall time.
   - With `--ctl-fifo`, the harness writes `enable` at each begin and `disable` at each end to `perf stat -D -1 --control fifo:CTL[,ACK]`. The counters then cover only the fixed work, not startup, setup or shutdown.
   - Measured: `mempool-accept --txs 300` counted 268 M `instructions:u` this way.
   - The whole-lifetime workloads enable at spawn and disable at exit.
5. **Failure is loud.** The command exits nonzero and the manifest says `status: error` when:
   - the wrapper or the node exits nonzero (e.g. perf's 129 for a refused event);
   - a workload times out (`--timeout`);
   - a stop-at-height run did not connect exactly its target block. The hash is checked against a seed, or against the seed master's own log for the reindex.
6. **Manifest** (atomic, also in the run directory): workload, impl (binary sha256), harness commit, full argv, `NodeConfig`, effective config, exit code, endpoint, markers, operation count (`ops` and `unit`), and input digests (fixture txs sha256, RPC call-list sha256).

| workload | fixed work (inside the begin/end markers) | ops |
|---|---|---|
| `startup` | the whole lifetime: start on the fixture chain, RPC ready, `stop` | 1 |
| `mempool-accept` | `sendrawtransaction` of the first `--txs` (2000) fixture txs, one client | txs |
| `gbt` | each of `--gbt-calls` (3) `getblocktemplate` calls, after filling the mempool with `--gbt-mempool` (5000) txs and adding one tx + 6.1 s idle before each call (both outside the markers) | templates |
| `rpc --call <label>` | `--calls` (200) sequential calls from rpc-regtest's seed-42 parameter set; discovery of the set is outside | calls |
| `reindex-chainstate-testnet` | the whole lifetime: `-reindex-chainstate` of testnet blocks 0..`--height` (300000), no peers, ends via `-stopatheight` | blocks |
| `ibd-testnet-seed` | the whole lifetime: IBD of testnet 0..`--height` from `--seeds` (4) local seeds, ends via `-stopatheight` | blocks |

Known limits, PF0's to settle (documented here, not redesigned in B1):
- **Startup subtraction is not sound.** A plain startup run on the fixture datadir is not the startup/shutdown overhead of an indexed RPC node, an empty IBD node, a replay node, or a node with a full mempool. Subtracting independently noisy values also adds their variance. Use the markers with `--ctl-fifo` instead. For the whole-lifetime workloads, any subtraction needs a matched configuration and propagated uncertainty. It is meaningless for non-additive metrics such as peak RSS.
- **Timer-driven work.** dashd's background threads (scheduler, mempool/GBT timers, polling) run during the measured window in proportion to its wall time. Measured on the build host (2026-10-08, heavily loaded): whole-lifetime `startup` user-space instructions varied about 30% (1.02 G vs 1.33 G), and `mempool-accept --txs 1000` repeated within 2%. Neither demonstrates repeatability at a 0.5% threshold: PF0 must measure its own noise floors (five runs) before gating.
- **Windows.** The replay workloads run blocks 0..`--height`, not the fixed 2,000-block historical windows of A1. A mid-chain window needs a snapshot at its start height, which PF0 has to prepare. `ibd-testnet-seed` with several seeds has a nondeterministic message order; `--seeds 1` fixes the peer order at the cost of speed.
- **Previous-head comparison and noise floors** (max(noise floor, 0.5%)) are not implemented here.
- **perf permissions.** `kernel.perf_event_paranoid=2` permits user-space hardware/software counters such as `instructions:u` and `page-faults`. Syscall tracepoints (`syscalls:*`) are refused, and perf exits 129, which the workload now reports as a failure. Count syscalls with `strace -c -f` as the wrapper instead.
- **Microbenchmarks** need no wrapper: run `bench_dash` / the Rust bench binary directly under the counter tool.

## Plugging in the Rust node

`--impl rust --rust-bin <daemon>` (or `NODE_BENCH_RUST_BIN`). The contract:

- **Flags:** the dashd-style flags `NodeConfig` emits.
  - `-datadir -server -daemon=0 -printtoconsole=0 -logtimemicros`
  - `-rpcuser -rpcpassword -rpcbind -rpcallowip -rpcport -rpcthreads -rpcworkqueue`
  - `-dbcache -par -txindex -testnet/-regtest -listen -bind -port`
  - `-connect` (`-connect=0` = no peers) `-dnsseed=0 -fixedseeds=0`
  - `-addressindex -spentindex -timestampindex -blockfilterindex -peerblockfilters`
  - `-minimumchainwork -assumevalid -disablewallet -debug=bench -reindex -reindex-chainstate -maxmempool -stopatheight`
  - regtest extras: `-maxtipage -persistmempool=0 -checkmempool=0 -checkblockindex=0`

  Flags with no meaning for the Rust node must be accepted and ignored. Anything mapped differently goes in `RustImpl.translate` (`impls.py`). Seeded IBD also passes `-maxtipage`, and bounded runs and workloads pass `-stopatheight` (stop cleanly, exit 0, at that height).
- **Effective configuration** (checked after every start, see Fairness):
  - indexes through `getindexinfo` with dashd's names (`txindex`, `addressindex`, `spentindex`, `timestampindex`, `basic block filter index`), each with `synced`;
  - the mempool cap through `getmempoolinfo.maxmempool`;
  - dashd's startup lines in `debug.log`: `Cache configuration:` followed by `* Using X MiB for ...` lines adding up to `-dbcache`; `Script verification uses N additional threads` (N = par − 1); and `Assuming ancestors of block <hash> have valid signatures.` or `Validating signatures for all blocks.`.
- **Disk layout:** components are compared by what they hold, not by directory name (`Impl.disk_parts`, `RustImpl.disk_parts`):
  - `blocks`: block and undo files. dashd: `blocks/` without `blocks/index`; rdashd: `blocks/`.
  - `state`: the block index, coins, evo and mined-quorum data. dashd: `blocks/index` + `chainstate` + `evodb`; rdashd: `chainstate`, one store holding all of them.
  - `indexes`, and per index `indexes/{txindex,blockfilter,coinstats,addressindex,spentindex,timestampindex}`, the same on both.
  - Information only: `llmq`, and dashd's `block_index`, `chainstate` and `evodb` on their own (no rdashd counterpart, so `pair` shows no row for them).
  - A node with another layout maps its directories onto these names in its `disk_parts`.
- **RPC:**
  - JSON-RPC 1.0 over HTTP with basic auth, including batches.
  - `-28` while warming up; `-32601` for unknown methods. Metrics for unknown methods are reported as unsupported or missing, not as failures.
  - Calls used:
    - chain: getblockcount, getblockchaininfo, getbestblockhash, getblockhash, getblock (0/1/2), getblockheader, getconnectioncount, getindexinfo, stop
    - transactions and mempool: getrawtransaction, gettxout, getmempoolinfo, getnetworkinfo, sendrawtransaction, getblocktemplate
    - address index: getaddressbalance, getaddressutxos, getaddresstxids
    - masternodes and quorums: masternode count, masternodelist, protx list, quorum list/info
    - wallet: createwallet, importdescriptors, getdescriptorinfo, rescanblockchain, getbalances, getwalletinfo, unloadwallet
- **Per-block log:** `<datadir>/bench.jsonl`, one object per connected block:

  ```json
  {"height": 123, "hash": "0000…", "ts": 1700000000.123456, "connect_ms": 1.9, "verify_txins": 42, "verify_ms": 0.8}
  ```

  `height`, `hash` and `ts` are required: endpoints are verified by hash.

  Alternatively, emit dashd-style `UpdateTip:` / `- Connect block:` lines in `debug.log` and set `NODE_BENCH_RUST_LOG_FORMAT=dashd`.
- **Microbenchmarks:** `--rust-bench-bin` must print nanobench-style JSON:

  ```json
  {"results": [{"name": "ECDSAVerify", "unit": "op", "median(elapsed)": 4.9e-05}]}
  ```

  Use bench_dash's names for the operations the Rust benches reproduce exactly (same inputs and the same unit of work), so rows line up.
- **dash-spv today:** `spv-headers-*` with `--impl rust` runs `target/release/dash-spv-bench` (`cargo build --release -p dash-spv-bench`), or whatever `--rust-bench-bin` points to. The bench gets only the `BENCH_*` settings node-bench gives it: the caller's, and its `RUST_LOG`, are dropped. This is the Rust piece that can be compared now.

  `spv-filters-*` and `spv-startup-*` run the same binary and refuse `--impl dashd`. `spv-sync-*` compares `--impl spvbin` (dash-spv-bench) with `--impl rust` (`rdashd -spv`), and `pair --a spvbin --b rust` pairs them (`--a-bin/--b-bin` also select each side's `rdashd` for `rust` vs `rust`). All `-regtest` variants check the harness on any small chain at `data/seed-regtest` (with its `bench-meta.json`); they are not measurements.

The seed and the fixture generator are always the pinned dashd: they are test infrastructure, not the node under test.

## Recording results

1. **Per PR** (DEC-23(b)): PF0's counter gate, built on `run workload`. Wall-clock pairs on a shared host are PROVISIONAL and never merge evidence.
2. **Milestones** (M3 onwards): `pair` in a manager-reserved quiet window. Long scenarios need ≥ 4 rounds (DEC-23(a)):

   ```bash
   node-bench/run pair quick microbench --rust-bin target/release/<node> --rust-bench-bin <benches> \
       --quiet-window --reservation <window-id> --tag m3
   node-bench/run pair ibd-mainnet-seed reindex-chainstate-mainnet --rounds 4 --quiet-window --reservation <window-id> --tag m3
   ```
3. `results/pairs/<pair_id>/report.md` goes into the milestone report. Only gate PASS is a pass. FAIL, INCOMPLETE and PROVISIONAL are not.
4. Every comparison appends one line to `results/ledger.jsonl`: tag, gate, official, profile, gate options, counts, harness commit, load classes and the report path. Raw results stay under `results/`, each linked by its `run_id`.
5. **Baselines.** `scripts/baseline.sh [--quiet --reservation <id>] [--runs N]` records dashd's numbers per scenario. It is resumable: a step's marker holds its profile and result files, and a step is redone when the profile changes. With `--quiet`, a step is only marked done when its result came out official. A baseline is a record, not a comparison: one run per step by default. Refresh it when the pinned dashd changes or the harness changes a definition. `summary --impl dashd --md …` produces the table for the research notes.

## PRD coverage and B1b

The scenarios cover part of the PRD's tracked metrics (NFR-PERF-01/02, metrics 1–18) exactly, and part of them only approximately. A PASS covers exactly the required inventory of the scenarios it ran, never the unrestricted contract. Per DEC-23(d), the gaps below are task **B1b**, due before the first Rust-vs-dashd comparison (M3).

| PRD metric | Covered now | Gap (B1b unless noted) |
|---|---|---|
| 1, 2: IBD to tip, default / `assumevalid=0` | seeded IBD to the seed's tip: hash checked, out of IBD, indexes synced | network runs are information (uncontrolled); 4-seed throughput is below the real network's, and seed saturation is not checked |
| 3: reindex / reindex-chainstate | mainnet and testnet variants, tip hash and indexes enforced | a Rust import path from a Core-format clone is untested end to end |
| 4: rescan, wallet ≥ 100,000 txs | `rescan-mainnet` watches coinbase payees every 20,000 blocks (warm); `rescan-testnet` about 15,000 transactions | a real ≥ 100k-tx wallet, asserted |
| 5: ConnectBlock + flush p50/p95, last 50,000 mainnet blocks and live tip | own-log connect times, information (median/mean/p99); `mn-tip-{mainnet,testnet}`, `tip-mainnet`: from the header's and from the block's sending to `UpdateTip`, p50/p95, information | p95 rows, the last-50k window, the flush after a block at the tip, the live network, gating |
| 6: ECDSA/BLS checks/s, fixed corpora | bench_dash per-unit times, required by name | corpus/unit equality with the Rust benches is a manual contract; no input hash |
| 7: replayed mainnet tx stream, rate and p50/p95 | regtest P2PKH fixture into an empty mempool; median latency and tps gated | mainnet replay corpus; p95 gated |
| 8: GBT p50/p95 at typical and full 300 MB mempool | 0/1k/5k/20k fixture txs; `gbt-mainnet` (information) | full 300 MB fixture; p95 gated |
| 9: synced mainnet startup with/without txindex/addressindex | `startup-mainnet` (txindex; all indexes with `--addressindex 1`, none with `--txindex 0`, which also turns governance off; cold with `--drop-caches`) | |
| 10: IBD peak RSS, tip steady RSS, node/MN/MN-all-indexes | peak RSS gated; idle RSS at startup; `mn-tip-{mainnet,testnet}`, `tip-mainnet`: RSS after a day of blocks at the tip in all three modes, gated without its file pages | all of `VmRSS` is information; no mempool traffic; no quorum work |
| 11: disk per blocks+undo, chainstate, MN/LLMQ, each index | total, blocks+undo, state (block index + coins + MN/LLMQ) and each index gated; llmq/ information | MN/LLMQ separately from coins (one store in rdashd) |
| 12: CPU per block at tip, MN mode | whole-run CPU gated; `mn-tip-{mainnet,testnet}`: CPU per block in masternode mode, gated | no mempool traffic, so no block's transactions are known before; full blocks, not compact ones; no quorum work and no `clsig` or `isdlock` messages |
| 13: RPC mix at concurrency 1/16/64 | per-call latency (c1), throughput at c16/c64 for six calls | concurrent latency, throughput for every call, a fixed mixed schedule, heavy addresses |
| 14–17: DKG, recsig, ISDLOCK, CLSIG | `mn-{dkg,recsig,islock,chainlock}-regtest`: the PRD's end points on a local network, medians gated | quorums of five on one host, without network latency; DKG wall and CPU time per phase are information; p95 is not gated |
| 18: CoinJoin servicing | `mn-coinjoin-regtest`: `dsa` → `dsc` success latency (3 participants), sessions per hour and CPU per session of full sessions back to back, all gated | one denomination and one input per participant, pre-V24 rules, regtest; p95 is not gated |
| NFR-PERF-02(f): CIs for median and p95 | paired ratio CI, medians and p95s over rounds | per-side median/p95 CIs; per-call p95 rather than p95 of per-run medians |

## Layout

```
run                    entry point
nodebench/cli.py       commands: run, pair, compare, summary, recover, list, env, fetch-dashd, workload
nodebench/impls.py     NodeConfig, dashd/Rust implementations, effective config, Node lifecycle, process groups
nodebench/paths.py     NODE_BENCH_ROOT, the write boundary (/work/chains protected), the pinned dashd
nodebench/workloads.py fixed-input counter workloads and their measurement boundaries (PF0)
nodebench/proc.py      pinning (numactl/taskset), /proc sampler, footprint
nodebench/noise.py     foreign-load accounting, snapshots, quiet window
nodebench/limits.py    cgroup v2 caps
nodebench/pair.py      paired runs + analysis + ledger
nodebench/compare.py   unpaired comparison, the non-inferiority rule
nodebench/load.py      multi-process RPC load generator
nodebench/fixture.py   regtest fixture (chain + signed txs), seed helpers
nodebench/coinjoin.py  regtest masternode network, scripted CoinJoin participants and their sessions
nodebench/mnnet.py    regtest quorum network inside Dash Core's functional framework
nodebench/tipfeed.py   the blocks after the seed's tip and the sporks, and the scripted peer that serves them
nodebench/logparse.py  dashd debug.log / JSONL per-block parsing
nodebench/scenarios/   one module per scenario group; common.py has seeds, clones, tracking
scripts/               build-dashd-bench.sh, baseline.sh; masternode-timings.py runs inside the framework
tests/                 unit tests (no node needed)
```

## Relation to dash-spv-bench

`dash-spv-bench/` (docker peers, `tc netem` link shaping, wallet scenarios) stays the tool for SPV client tuning. node-bench reuses its client binary for `spv-headers-*`, `spv-filters-*` and `spv-startup-*`, and its local-peer idea for the seeds. It doesn't use docker: native processes with cpusets and cgroups make CPU and memory accounting exact.
