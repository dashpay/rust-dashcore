# dash-testkit

A regtest harness for running `rdashd` beside Dash Core's `dashd` (PLAN O16; PRD US-DEV-09,
REL-5.7). It is test-only (layer T), so use it only as a dev-dependency.

It wraps dash-spv's `test-utils` without moving them. `DashCoreNode`, `DashdTestContext` and the
`contrib/setup-dashd.py` environment stay in dash-spv and are re-exported here. On top of them it
provides:

| Item | What it does |
|---|---|
| `RustNode` | Runs `rdashd` in an owner-only (0700) data directory with its own `HOME`, and takes optional mock time, P2P, RPC and extra arguments. It is started once the process is still running, this run logged `init message: Done loading`, and the pid file names it; this run's log must also hold `rdashd version`, so another binary at `RDASHD_PATH` (Dash Core, say) fails with `StartError::NotRdashd`. An unsupported option comes back as `StartError::Refused { option, owner }`. Arguments that daemonize (`-daemon`, `-daemonwait`), set what the harness owns (the chain, `-datadir`, `-debuglogfile`, `-pid`, `-shrinkdebugfile`, `-conf`, `-includeconf`) or what it reports (`-mocktime`, `-listen`, `-port`, `-bind`, `-connect`, `-server`, `-rpcport`, `-rpcbind`, and `-rpcuser`, `-rpcpassword`, `-rpcauth`, which would remove the cookie) are refused before anything starts. It always passes `-daemon=0 -daemonwait=0`, which override a `dash.conf` in an existing data directory (other conf settings still apply, so keep option-bearing confs out of test datadirs), and `-shrinkdebugfile=0`, so a restart on a debug.log over 11 MB still finds its own lines. `stop()` sends SIGTERM to the spawned process and returns its pid, exit status and this run's debug.log; it is cancel-safe, so a `timeout` around it still leaves the node to be killed. Dropping a node kills it, and on Linux the node also dies with the thread that started it (`PR_SET_PDEATHSIG`): start nodes on a thread that outlives them, not in `spawn_blocking` or `block_in_place`. P2P and RPC stay off (`-listen=0 -server=0`) unless configured. |
| `MixedNetwork` | Starts N `dashd` and M `rdashd` regtest nodes on one mock clock. Ports come from dash-spv's shared per-process allocator; rdashd's are taken after the dashd nodes are up. For edges, a dashd uses `addnode onetry` and an rdashd gets `-connect`/`-listen`. `start` returns once every edge is a peer: each dashd edge's peer has sent its `version`, and each dashd has as many handshaken inbound peers as edges lead into it. dashd arguments are held to the same rules. `advance_mocktime` tries every node and moves the network's clock even if some fail; the error names the nodes left behind. |
| `MockTime` | Gives every node the same `-mocktime` at start, then `setmocktime` on `advance`. |
| `NodeRpc` | A one-method JSON-RPC trait. `dashcore_rpc::Client` implements it, which serves dashd today and rdashd from RP0. |
| `NodeImpl` | The `DASHD_IMPL` switch, which lives in dash-spv. |
| `TestDir` | A 0700 temporary directory, retained like dash-spv's datadirs. |
| `keys::derive_basic_bls_key` | The fixtures' basic-scheme BLS key number `index` under a 32-byte seed (`SHA-256("dash-testkit/basic-bls/v1" ‖ seed ‖ index BE)`, then IETF KeyGen), as base-sdk byte bags. `testkit-keys bls-derive (--seed <64-hex> | --seed-file <path>) --index <u32> [--count <n>]` prints them (the seed file must be a regular file with no group or other permission bits) as JSON lines in Core's RPC hex. Built without the default `harness` feature, so `default-features = false` pulls in no dash-spv or tokio. Vectors: `test-vectors/evo-v24/derive-kat.json`. |
| `mixnet::contract` | O12b's mixed-network contract (PLAN-O12b §4 O12b-1): the observation-log records (one flat JSON `Envelope` per line, `v` 1, strict kinds and fields) and the `RolePlan` that gives each slot (`node0`, `reg<i>`, `evo<i>`) a label, what it runs and whether a dashd twin does its DKG, from a preset, the Rust-masternode caps (`RDASHD_MN_CAPS`) and the context. The preset table is in the module doc. `mixnet-plan --preset <P> --caps <none\|cap,...> --context <regtest\|devnet>` prints a plan; `mixnet/plan-{regtest,rehearsal,devnet}.json` are its output. Pure, and built without `harness`. |

## Environment

| Variable | Effect |
|---|---|
| `DASHD_PATH`, `DASHD_TEST_DATA`, `DASHD_MN_DATADIR` | From `eval $(python3 contrib/setup-dashd.py)`. `MixedNetwork` takes its dashd from `DASHD_PATH`. |
| `RDASHD_PATH` | The rdashd binary, required by `RustNode` and by `DASHD_IMPL=rdashd`, which check from its debug.log that it is rdashd. There is no fallback, so a stale build is never tested: run `cargo build -p rdashd` and point `RDASHD_PATH` at a copy of `target/debug/rdashd` (`cargo test --workspace` rebuilds that file with test features). CI's node-runtime group does this. |
| `DASHD_IMPL=rdashd` | dash-spv's `DashdTestContext` and `MasternodeTestContext` start rdashd in place of dashd, with the same arguments, on an import of the fixture's chain and wallets. See "The dashd suites as rdashd". They check that the node is rdashd, and a missing RPC miner fails the test rather than skipping it. |
| `RDASH_WALLET_PATH` | The rdash-wallet binary, which `DASHD_IMPL=rdashd` requires: it imports the fixtures' wallets. |
| `RDASHD_FIXTURE_CACHE` | A directory for the imported fixtures of `DASHD_IMPL=rdashd`. Without it every test imports its own. Each rdashd binary gets a subdirectory of its own, with one import per fixture; delete old ones by hand. |
| `DASHD_FRONT=rdashd` | The same contexts start their dashd as before, then an rdashd (`RDASHD_PATH`) that follows it, and give the client only the rdashd's address. See "The dashd suites behind an rdashd". |
| `DASHD_FRONT_CACHE` | A directory for the front's synced copies of the fixture chains. Without it every test syncs its chain from genesis. Each rdashd binary gets a subdirectory of its own, with one import per fixture; delete old ones by hand. |
| `SPV_IMPL=rdashd` | Runs the ported `dash-spv` `dashd_sync` tests against an `rdashd -regtest -spv` process (`RDASHD_PATH`, no fallback) instead of the in-process client. Unset or `dash-spv` keeps the in-process client; any other value or combining with `DASHD_FRONT` panics. See "The dashd suites as rdashd `-spv`". |
| `DASHD_TEST_RETAIN_DIR`, `DASHD_TEST_RETAIN_ALWAYS` | Copy a failed test's directory (or every test's) to `<dir>/<test name>/<label>`. A failed setup is retained too: a dash-spv context whose setup panics before the context exists (in a node's start, say), and an rdashd that fails a `MixedNetwork` start (the error says where). |
| `DASHD_TEST_LOG` | rdashd also prints its log to the test's console (`-printtoconsole=1`). |
| `SKIP_DASHD_TESTS` | Skips the tests that start dashd. |

## What runs against today's rdashd

rdashd today is the process shell from ND1. It has init, the Core-format debug.log, the pid file, the data directory lock, SIGTERM shutdown and `-mocktime`.

| Test | State |
|---|---|
| `rust_node`: start/init log/pid, the stopped pid is the spawned one, daemon arguments and daemonizing confs, owner-only datadir (also when it existed as 0755), lock (in turn and two at once), ready-then-exit and a foreign pid file are not started, restart (also past 11 MB of debug.log), start mocktime, refusal with owner, Dash Core as rdashd refused, an abandoned stop still kills, the node dies with its starting thread (Linux), clean shutdown | runs |
| `retain`: a panicking test's node, a refused rdashd's network (no panic) and a dash-spv node that does not start, under `DASHD_TEST_RETAIN_DIR` | runs |
| `mixed_network`: 2 dashd (connected, handshaken at both ends) + 1 rdashd process on one mock clock; unit test: an accepted connection without a handshake is not an edge | runs |
| `wallet_layouts`: a plain rdashd reads the wallet files of older builds in all three layouts of the key record, and writes the same record as builds with key-wallet's `bls` and `eddsa` | runs |
| `wrong_binary`: Dash Core at `RDASHD_PATH` under `DASHD_IMPL=rdashd` is refused by dash-spv's harness | runs (needs `DASHD_TEST_DATA`) |
| `rust_node::serves_rpc_and_follows_setmocktime` | ignored: needs RP0 |
| `mixed_network::dashd_and_rdashd_connect_both_ways` | ignored: needs P2b and P2a-net |
| `mixed_network::advance_mocktime_moves_every_node` | ignored: needs RP0, plus P2a-net or P2b |

## The dashd suites behind an rdashd (`DASHD_FRONT=rdashd`)

dashd keeps the wallet, the miner and the spork key, an rdashd follows it with `-connect`, and the
SPV client gets only the rdashd's address. So every block, filter, transaction, InstantSend lock
and ChainLock the client sees comes from rdashd. Use a release rdashd: a debug one takes several
minutes to sync the 40,000-block fixture chain.

```bash
eval $(python3 contrib/setup-dashd.py)
cargo build --release -p rdashd
export RDASHD_PATH=$PWD/target/release/rdashd DASHD_FRONT=rdashd DASHD_FRONT_CACHE=<directory>
cargo test -p dash-spv --test dashd_sync -- --test-threads=4
cargo test -p dash-spv --test dashd_masternode -- --test-threads=4
cargo test -p dash-spv-ffi --test dashd_sync -- --test-threads=4
```

Measured on 2026-12-22 at 05de0f5ca9, with dashd 23.1.0 behind a release rdashd of that commit:

| Suite | Tests | Result |
|---|---|---|
| dash-spv `dashd_sync` | 53 | 53 pass |
| dash-spv `dashd_masternode`, `tests_bip37` included | 17 | 17 pass |
| dash-spv-ffi `dashd_sync` | 7 | 7 pass |

The masternode suite needs dashd's sporks at the rdashd, which the harness has dashd sign again for
it. Without them `test_quorum_mined_after_start_is_verified_on_arrival` failed in 2 of 5 runs.

What such a run does not show: the rdashd runs with `-maxtipage` at its largest value, because the
fixture chains' tips are old and a node in initial block download relays no transactions, and with
`-checkblockindex=0`, because regtest's default walks the whole block index at every header. The
masternode suite moves its masternode sync along with `mnsync next`, as it does dashd's.
`generate_blocks` returns once the rdashd has the new blocks; while the rdashd's networking is off,
it hands them over with `submitblock`. `invalidate_block` and `reconsider_block` act on both nodes.

`tests_bip37` in `dashd_masternode` is a raw BIP37 client: it checks that a filtered block arrives
as `merkleblock`, then its transactions, then their InstantSend locks.

## The dashd suites as rdashd `-spv` (`SPV_IMPL=rdashd`)

Runs the `dash-spv` `dashd_sync` tests that need nothing but peers and RPC against an
`rdashd -regtest -spv` process (via `SpvUnderTest`). Without `SPV_IMPL` (or with `SPV_IMPL=dash-spv`),
all tests run in-process unchanged. `SPV_IMPL=rdashd` requires `RDASHD_PATH` (no fallback lookup) and
cannot be combined with `DASHD_FRONT`.

```bash
eval "$(python3 contrib/setup-dashd.py)"
cargo build -p rdashd
cp target/debug/rdashd /tmp/rdashd-under-test
SPV_IMPL=rdashd RDASHD_PATH=/tmp/rdashd-under-test \
  cargo test -p dash-spv --test dashd_sync -- --test-threads=4 --show-output
```

### Allowed backend differences

1. **Fresh wallet at each start:** the `rdashd -spv` side makes a new wallet with the same keys after
   every start, which scans the store again, whereas in-process tests reuse one warm wallet object
   across restarts.
2. **Masternode sync on:** `rdashd -spv` has no `without_masternodes()` switch; on the regtest
   fixture chain this syncs an empty masternode list.
3. **State read before `stop`:** `Stopped` is read from `getspvinfo` and the wallet RPCs right before
   sending the `stop` RPC (whose process exits), whereas in-process
   reads after `stop()`.

### Reorg coverage

`tests_fork::test_sync_follows_reorg` stays out because it signs with the client wallet and inspects
in-process `ChainTruncated` events. The two other reorg tests of `tests_fork` are in; neither
replaces a block that holds a transaction of the wallet. Dashd-side reorg coverage under
`rdashd -spv` (removing one wallet transaction and moving another to a different block, signing
nothing on the client side, and checking the new best hash, height, and wallet RPC view on the new
chain) lives in `rdashd/tests/spv_wallets.rs` (`the_wallets_follow_a_reorg`).

### Suite matrix (20 in, 37 out; 57 total)

`dash-spv/tests/dashd_sync/sut.rs::every_dashd_sync_test_is_classified` verifies that every entry
in `RDASHD_OUT` exists in its file, `create_and_start_client` panics under `SPV_IMPL=rdashd`, and
`contrib/check-rdashd-spv-suite.py` checks that every `tests_*` case in the run either spawned
`rdashd` (`[rdashd-in]`) or printed `[rdashd-out]` with the expected count. `dash-spv-ffi`'s
`dashd_sync` is excluded as a set (it exercises the in-process C FFI surface).

| Test | Status | Notes / reason |
|---|---|---|
| `tests_basic::test_sync_empty_wallet` | **in** | Full chain sync with empty mnemonic |
| `tests_basic::test_sync_wallet_paid_past_the_gap_window_in_one_transaction` | out | Needs `WalletManager::take_persistence_receiver`; no RPC equivalent |
| `tests_basic::sync_with_one_credit_per_manager` | out | Scopes in-process `SUBSCRIPTION_CAP` and reads `progress.blocks().downloaded()/processed()`; no RPC equivalent |
| `tests_basic::test_wallet_sync` | out | Needs `client.latest_coinbase()`; no RPC equivalent and rdashd runs MN sync |
| `tests_basic::test_empty_wallet_manager_no_spurious_rescan` | out | Needs `SyncEvent::FiltersSyncComplete` stream; no RPC equivalent |
| `tests_basic::test_sync_from_genesis_only_chain` | **in** | Synced at genesis, then follows two new blocks |
| `tests_restart::test_sync_restart_with_fresh_wallet` | **in** | Restart on existing store with fresh wallet |
| `tests_restart::test_sync_with_random_restarts` | **in** | 10 random-delay restarts then full sync |
| `tests_restart::test_sync_restart_consistency` | out | Needs post-stop `NetworkEvent`s and on-disk segment corruption (`StorageError::Corruption`) |
| `tests_restart::test_sync_with_multiple_restarts` | out | Needs `SyncEvent` progress stream to pick restart points |
| `tests_restart::test_sync_restarts_same_client` | out | Needs `run()` after `stop()` on one client object and `SyncEvent::SyncComplete` |
| `tests_restart::test_clear_storage_stops_running_client` | out | Needs `clear_storage()`, `is_running()`, and `tip_header()` |
| `tests_disconnect::test_sync_with_peer_disconnection` | out | Disconnect points come from the `SyncEvent` progress stream |
| `tests_disconnect::test_sync_with_peer_disconnection_non_exclusive` | out | Needs non-exclusive peer (`-connect` is exclusive) and `SyncEvent` stream |
| `tests_fork::test_sync_follows_reorg` | out | Signs with client wallet (`build_and_sign`), reads `ChainTruncated`, `PeerTracker`, `tip_header()` |
| `tests_fork::test_restart_follows_reorg_while_stopped` | **in** | Restart on a tip dashd replaced while the client was stopped (`getbestblockhash`) |
| `tests_fork::test_sync_follows_reorg_announced_by_inv` | **in** | Ten-block branch announced with `inv` after a reconnect (`getbestblockhash`) |
| `tests_stall::test_sync_keeps_a_peer_frozen_mid_sync` | out | Freeze point comes from the `SyncEvent` progress stream |
| `tests_stall::test_filter_sync_passes_frozen_peers` | out | Freezes peers on `SyncEvent::FilterHeadersStored` and reads `progress.filters().stored_height()` |
| `tests_handshake::handshake_matches_core_outbound_against_dashd` | out | Sets `TransportPreference::V1Only` via sole `Relay` peer and asserts `PeerTracker.connected == 1` |
| `tests_handshake::k4_takes_our_ping_and_pong_in_either_order` | out | Needs no client |
| `tests_handshake::k4_names_a_missing_ping` | out | Needs no client |
| `tests_handshake::handshake_completes_over_v2_against_dashd` | out | Sets `TransportPreference::V2Only` via sole `Relay` (`-spv` has no `V2Only`) and asserts `PeerTracker.connected == 1` |
| `tests_slow_peer::a_slow_peer_is_kept_through_its_first_round_trip` | out | `Spawn` always connects `ctx.dashd.addr` instead of a sole `Relay` peer and the plan has no `PeerTracker` row |
| `tests_transaction::test_sync_then_generate_blocks` | **in** | Incremental sync, balance, tx count, `has_transaction` |
| `tests_transaction::test_multiple_transactions_in_single_block` | **in** | Three txs in one block |
| `tests_transaction::test_multiple_transactions_across_blocks` | **in** | One tx per block over three blocks |
| `tests_transaction::test_burst_payment_beyond_gap_window_synced_from_scratch` | **in** | Burst payment past gap limit discovered from scratch |
| `tests_transaction::test_coinbase_matures_without_later_wallet_activity` | **in** | Coinbase maturity without later wallet activity |
| `tests_transaction::test_coinbase_matures_when_a_later_block_touches_the_wallet` | **in** | Coinbase maturity with later wallet block |
| `tests_transaction::test_rescan_re_emits_a_record_grown_past_its_first_window` | out | Needs `WalletManager::take_persistence_receiver` (`BlockProcessed.updated`) |
| `tests_transaction::test_spend_change_balance` | out | Signs with client wallet (`build_and_sign`) |
| `tests_transaction::test_concurrent_builds_do_not_double_spend` | out | Signs with client wallet (`build_and_sign`) |
| `tests_transaction::test_spend_incoming_balance` | out | Signs with client wallet (`build_and_sign`) |
| `tests_transaction::test_drain_account_into_another` | out | Signs with client wallet and needs a BIP32 account |
| `tests_mempool::test_mempool_detects_incoming_tx` | **in** | FetchAll half under rdashd (BloomFilter returns `None`) |
| `tests_mempool::test_mempool_ignores_irrelevant_tx` | **in** | FetchAll half under rdashd |
| `tests_mempool::test_mempool_to_confirmed_lifecycle` | **in** | FetchAll half under rdashd |
| `tests_mempool::test_mempool_multiple_txs` | **in** | FetchAll half under rdashd |
| `tests_mempool::test_mempool_incoming_and_outgoing_tx` | **in** | FetchAll half under rdashd (outgoing via `send` entry) |
| `tests_mempool::test_mempool_lifecycle` | **in** | FetchAll half under rdashd (disconnect, reconnect, mempool dump, confirm) |
| `tests_mempool::test_mempool_peer_disconnect_reactivation` | **in** | FetchAll half under rdashd with two `-connect` peers |
| `tests_mempool::test_broadcast_transaction_local_detection` | **in** | FetchAll half under rdashd (`sendrawtransaction`) |
| `tests_mempool::test_broadcast_transaction_network_acceptance` | out | Needs `broadcast_transaction_and_wait`'s `BroadcastResult`; `sendrawtransaction` returns only a txid |
| `tests_mempool::test_mempool_during_sync_detects_a_payment_before_sync_completes` | out | Needs `ClientConfig::mempool_during_sync`; rdashd has no option for it |
| `tests_multi_wallet::test_wallet_added_at_runtime_catches_up` | out | Needs runtime wallet add (`client.wallet().write()`) |
| `tests_multi_wallet::test_runtime_add_shared_block_two_wallets` | out | Needs runtime wallet add (`client.wallet().write()`) |
| `tests_multi_wallet::test_runtime_add_during_initial_sync` | out | Needs runtime wallet add (`client.wallet().write()`) |
| `tests_multi_wallet::test_runtime_add_with_tip_advance_during_rescan` | out | Needs runtime wallet add (`client.wallet().write()`) |
| `tests_multi_wallet::test_ensure_wallet_already_loaded_and_missing` | out | Tests the dashd fixture; no SPV client |
| `tests_multi_wallet::test_wallet_added_below_synced_wallet` | out | Needs two wallets in one manager and `DiskStorageManager` checkpoint seeding (4 `test_case`s) |
| `tests_multi_wallet::test_rescan_below_birth_of_a_wallet_born_at_the_anchor` | out | Needs `DiskStorageManager` checkpoint seeding and wallet write access to rewind the scan |
| `tests_multi_wallet::test_legacy_seeded_store_resets_to_the_start_height_anchor` | out | Needs `ClientConfig::start_from_height`, `legacy_opens()`, and `DiskStorageManager` |
| `tests_multi_wallet::test_wallet_born_below_the_anchor_gets_its_history` | out | rdashd refuses a wallet born below store start by design; reads `DiskStorageManager` |
| `tests_node_start::start_moves_to_fresh_ports_when_its_p2p_port_is_taken` | out | Tests the dashd fixture; no SPV client |
| `tests_node_start::start_moves_to_fresh_ports_when_its_rpc_port_is_taken` | out | Tests the dashd fixture; no SPV client |
| `tests_node_start::start_fails_at_once_when_dashd_exits_for_another_reason` | out | Tests the dashd fixture; no SPV client |

## The masternode suite as rdashd `-spv`

`dash-spv/tests/dashd_masternode/tests_rdashd.rs` runs an `rdashd -regtest -spv` process against the
regtest masternode network (controller + four masternodes), passing the network's
`dashd_extra_args` and `-connect`. The first start on a data directory makes a wallet over RPC with the
controller wallet's keys, and later starts load it. Each test is `#[ignore = "needs RDASHD_PATH"]` and
panics if `RDASHD_PATH` is unset or not a file.

```bash
eval "$(python3 contrib/setup-dashd.py)"
cargo build -p rdashd
cp target/debug/rdashd /tmp/rdashd-under-test
RDASHD_PATH=/tmp/rdashd-under-test \
  cargo test -p dash-spv --test dashd_masternode -- --ignored tests_rdashd --test-threads=2
```

### Suite matrix (5 with `tests_rdashd` counterpart, 12 in-process only; 17 total)

| Test | Counterpart / status | Reason / coverage |
|---|---|---|
| `tests_instantsend::test_instantsend_full_lifecycle` | `tests_rdashd::test_rdashd_instantsend_full_lifecycle` | Initial MN sync, DKG cycle, 0-conf IS lock (`instantlock_internal`), ChainLock (`getbestchainlock`), and confirmed wallet tx |
| `tests_instantsend::test_instantsend_across_quorum_rotation` | `tests_rdashd::test_rdashd_instantsend_across_quorum_rotation` | 0-conf IS lock before and after a second DKG cycle, the two signed in different cycles |
| `tests_instantsend::test_instantsend_islock_arrives_before_tx` | `tests_rdashd::test_rdashd_instantsend_islock_arrives_before_tx` | Stop, send and controller-lock while down, restart on same datadir and observe IS lock |
| `tests_chainlock::test_chainlock_promotes_in_block_tx` | `tests_rdashd::test_rdashd_chainlock_without_instantsend` | SPORK_2 off, unlocked mempool tx, mined and ChainLocked with `instantlock_internal == false` |
| `tests_sync::test_masternode_list_sync_with_restart` | `tests_rdashd::test_rdashd_restart_with_new_blocks_and_dkg_cycle` | A start without a reachable peer has the stored headers and ChainLock height (that the lists come from the store is shown in process only); after new blocks and a DKG cycle, the next start verifies a new ChainLock |
| `helpers::wallet_txs_status_takes_the_txids_in_any_order` | in-process only | Unit test of the in-process `WalletEvent` helper; no dashd or SPV client |
| `tests_bip37::test_filtered_block_is_merkleblock_then_txs_then_islocks` | in-process only | Raw BIP37 TCP client checking dashd's `MSG_FILTERED_BLOCK` reply order; no SPV client |
| `tests_restart::restart_answers_from_rows_without_network` | in-process only | Reads `MnStatus`, `get_quorum_at_height`, `MnRequestLog`, and `SpvStore` masternode rows (`mn_rows`) |
| `tests_restart::restart_after_tip_only_retention` | in-process only | Reads `llmq_config().h_keep()`, `MnStatus`, `MnRequestLog`, and `SpvStore` rows/locator to check pruning |
| `tests_sync::test_masternode_list_sync` | in-process only | Reads `MnStatus` (`list()`), `latest_masternode_list`, `latest_masternode_list_blocking`, `latest_coinbase`, and `MasternodesProgress` |
| `tests_sync::test_masternode_list_sync_with_new_blocks` | in-process only | Waits on `SyncEvent::MasternodeStateUpdated` height (`getspvinfo` reports `masternodes` state only, not list height) |
| `tests_sync::test_masternode_list_sync_with_quorum_rotation` | in-process only | Reads `MnStatus` across 3 DKG cycles to check `LlmqtypeTestDIP0024` `QuorumState::Verified` and rotation cycle heights |
| `tests_sync::test_rotated_quorums_stored_when_sync_starts_post_dkg` | in-process only | Reads `MnStatus` (`list()`) to assert the freshly-mined DIP0024 cycle hash and `QuorumState::Verified` in the initial list |
| `tests_sync::test_masternode_list_sync_end_to_end` | in-process only | Reads `MnStatus` (`list()`) to check every `pro_tx_hash` and `QuorumState::Verified` on `LlmqtypeTest` and `LlmqtypeTestDIP0024` |
| `tests_sync::test_quorum_mined_after_start_is_verified_on_arrival` | in-process only | Subscribes to `SyncEvent::MasternodeStateUpdated` and `MnStatus` with a `mine_dkg_cycle_with_hook` barrier before the DIP24 QRInfo window |
| `tests_sync::test_masternodes_report_synced_once_the_network_starts` | in-process only | Checks `mnsync status` on the four dashd masternodes; no SPV client |
| `tests_sync::test_public_queries_on_the_switch_and_after_an_empty_restart` | in-process only | Reads `MnStatus`, `latest_masternode_list`, `latest_coinbase`, and `get_quorum_at_height` (including immediate error after `stop()`) |

## The dashd suites as rdashd (`DASHD_IMPL=rdashd`)

rdashd is the only node: its wallet funds and mines the tests, and in the masternode suite it is the
controller and every masternode. The harness makes the data directories as somebody moving from
Dash Core would, with `rdashd -importcoredatadir` and `rdash-wallet import-core`. Use release
builds.

```bash
eval $(python3 contrib/setup-dashd.py)
cargo build --release -p rdashd -p rdash-wallet
export RDASHD_PATH=$PWD/target/release/rdashd RDASH_WALLET_PATH=$PWD/target/release/rdash-wallet
export DASHD_IMPL=rdashd RDASHD_FIXTURE_CACHE=<directory>
cargo test -p dash-spv -- --test-threads=4
cargo test -p dash-spv-ffi -- --test-threads=4
```

The import brings no quorum shares ([migrate.md](../rdashd/doc/migrate.md)), so in the masternode suite
nobody can sign with the fixture's quorums, only with those formed in the test:

- The masternodes run with `-llmq-data-recovery=0`. They would only ask each other, and a request ends by
  closing the connection.
- The first `mine_dkg_cycle` mines two cycles, because two quorums take turns to sign the ChainLocks. Until
  both are new, about half of the blocks get none, and the harness waits 15 seconds for each. The suite takes
  about twice as long as with dashd.

Results of 2026-12-25 at 4b721ca0d5, with no Dash Core binary available:

| Suite | Passed | Left out |
|---|---|---|
| dash-spv `dashd_sync` | 66 of 66 | none |
| dash-spv `dashd_masternode` | 17 of 17 | the 5 of `tests_rdashd`, which test rdashd as the light client |
| dash-spv-ffi `dashd_sync` | 9 of 9 | none |
