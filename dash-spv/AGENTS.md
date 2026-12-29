# dash-spv

The SPV client: peer networking, on-disk storage and event-driven sync. The root `AGENTS.md` applies here too. This file adds what is specific to this crate.

## Module map

- `client/`: `DashSpvClient`, its `ClientConfig` and the `EventHandler` callbacks. It wires storage, network, wallet and sync together.
- `network/`: `SpvRouter` (`router/`), the default network, on dash-p2p's `NetCore`, and the `NetworkManager` trait the sync layer depends on. `hub.rs` delivers inbound messages to bounded (capped) subscriptions, and `ledger.rs` tracks, routes, times out and retries their requests. `costs.rs` estimates response sizes and `limiter.rs` sizes the bytes in flight. `legacy/` is the network before the router, `PeerNetworkManager`, behind the `legacy-net` feature; it takes fixes only and goes away one release after the switch.
- `sync/`: one directory per sync manager (`block_headers`, `filter_headers`, `filters`, `blocks`, `masternodes`, `chainlock`, `instantsend`, `mempool`). In each, `manager.rs` holds the state and logic, `sync_manager.rs` implements the `SyncManager` trait, `pipeline.rs` batches requests where there is one, and `progress.rs` reports progress. `sync_coordinator.rs` spawns the managers.
- `storage/`: private. `DiskStorageManager` keeps headers, filter headers, filters, blocks, the masternode owner's rows and metadata in `store/`: the active header chain in segment files, the rest in SQLite. `migrator/` upgrades older on-disk versions.
- `validation/`: header, block and filter validation. Masternode lists, quorums, ChainLocks and InstantLocks are verified by `dash-mnlist`'s `MasternodeListEngine`, which the masternode owner (`client/chain/mn_owner.rs`) runs; the managers reach it through `MnRoute` and the lock seams.
- `chain/`: checkpoints, chain tips and chain work.
- `test_utils/`: `MockNetworkManager`, `DashdTestContext`, `DashCoreNode` and other helpers, behind the `test-utils` feature.

The wallet is not in this crate. The client drives any `key_wallet_manager::WalletInterface`.

## Invariants

- Each sync manager runs in its own task (`SyncManager::run`). Managers never call each other. They return `SyncEvent`s, the coordinator broadcasts them, and the other managers react in `handle_sync_event`.
- Receive through a capped `Subscription` from `NetworkManager::subscribe`, and send tracked requests (headers, filter headers, filters, blocks) with its `request`, `request_filters` or `request_on`. The ledger de-duplicates a request in play, times it out, retries it, and hands its owner a terminal failure. Call `request_answered` once an answer is used, and drop or cancel what is no longer wanted. Untracked traffic goes through `SendRequest::send`, `NetworkManager::enqueue` (a bounded keyless queue), `send_to` or `broadcast`, which refuse the tracked kinds.
- `on_disconnect` drops only state tied to the lost peer. Progress that storage or batch bookkeeping can rebuild must survive, so a reconnect resumes instead of restarting.
- Time-based work (expiry, retries the ledger does not own) belongs in `tick`, which runs every 100 ms.
- Use `tokio::sync` locks. `std::sync::Mutex` and `std::sync::RwLock` are denied by `clippy.toml`. A `parking_lot::Mutex` is allowed for short critical sections that never span an `.await`, as in `network/` (`hub.rs`, `ledger.rs`, `router/`, `legacy/` and others), `client/chain/` and `sync/sync_manager.rs`.
- Changing the on-disk format needs a new migrator in `storage/migrator/` and a bump of `CURRENT_VERSION`. A migration that hits corrupt data wipes the storage and syncs again.
- The store has no sentinel values: a missing item is `None` or an error, and an all-zero record is data. Only the `migrator/` readers of older segment files treat sentinel records (such as an all-zero filter header) as missing.

## Tests

- Unit tests that set a manager's state by hand can pass on a path production never takes. Drive a change to sync, restart or disconnect handling through the real handlers, so that reverting the change fails a test.
- Add or extend a dashd test when that change alters what a client sees against a real node, such as whether a sync, restart or reconnect completes, and no existing test covers it. Skip it when the test would also pass without the change, or would need new fault injection or a proxy. See "dashd integration tests" in the root `AGENTS.md` for setup. `dashd_sync` and `dashd_masternode` run on the router; `dashd_sync_legacy` and `dashd_masternode_legacy` run the same tests on the old network and need `--features legacy-net`.
- The CLI binary helps with manual runs: `cargo run -p dash-spv-cli --bin dash-spv -- --network testnet --data-dir <dir>`.
