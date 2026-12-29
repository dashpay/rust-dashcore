//! The flip (DEC-2394): the client opens the chain host, its managers follow the chain, and its
//! stop ends the header task before the storage drain, through the client's own wiring.

use std::time::Duration;

use dashcore::consensus::serialize;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::hash_types::{FilterHash, FilterHeader};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::CFHeaders;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::ManagedWalletInfo;
use key_wallet_manager::{WalletInterface, WalletManager};
use tokio::sync::{broadcast, mpsc, RwLock};

use super::client_rig::{peer, ClientRig, Recording, Served};
use super::open_check::MNEMONICS;
use super::*;
use crate::bridge::headers::BridgedHeaders;
use crate::chain::CheckpointManager;
use crate::client::chain_mode::{ChainMode, ChainRun};
use crate::client::{ClientConfig, DashSpvClient};
use crate::network::{NetworkEvent, NetworkManager};
use crate::storage::StorageManager;
use crate::sync::{FilterHeadersManager, SyncEvent, SyncManager};
use crate::test_utils::MockNetworkManager;

const WAIT: Duration = Duration::from_secs(60);

fn base(hash: dashcore::BlockHash) -> BlockHash {
    BlockHash::from(hash.to_byte_array())
}

/// The client's chain opens so far.
fn opens(r: &ClientRig) -> Vec<LegacyOpen> {
    r.client.legacy_opens.lock().clone()
}

fn genesis_open(r: &ClientRig) -> LegacyOpen {
    LegacyOpen::Anchored((0, base(r.genesis)))
}

/// The store holds no header.
async fn empty(r: &ClientRig) -> bool {
    r.client.storage.lock().await.store().view().active.hi.is_none()
}

/// Q-8: `new` writes no chain row to an empty store (a router client's network writes its own
/// rows, DEC-3065 Q2 (a)); the first run's open writes the anchor once and reports it, and a
/// later run reads the stored chain.
#[tokio::test]
async fn a_first_open_on_an_empty_store_writes_the_anchor_once() {
    let r = ClientRig::new().await;
    let marker = r.client.storage.lock().await.store().store().marker_stored();
    assert!(empty(&r).await && !marker, "new writes no chain row");
    assert!(r.client.tip_header().await.is_none());
    r.client.run().await.unwrap();
    let tip = r.client.tip_header().await.expect("the open wrote the anchor");
    assert_eq!((tip.height(), *tip.hash()), (0, r.genesis));
    assert_eq!(opens(&r), [genesis_open(&r)]);
    r.client.stop().await;
    r.client.run().await.unwrap();
    assert_eq!(opens(&r), [genesis_open(&r)], "a reopen writes no anchor");
    r.client.stop().await;
}

/// `clear_storage` leaves an empty store, and the next run opens a fresh chain on it.
#[tokio::test]
async fn clear_storage_reopens_a_fresh_chain() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    r.client.clear_storage().await.unwrap();
    assert!(!r.client.is_running());
    assert!(empty(&r).await);
    r.client.run().await.unwrap();
    let tip = r.client.tip_header().await.expect("a fresh chain");
    assert_eq!((tip.height(), *tip.hash()), (0, r.genesis));
    assert_eq!(opens(&r), [genesis_open(&r), genesis_open(&r)]);
    r.client.stop().await;
}

/// DEC-2241: a store with legacy headers and no chain, which no pack re-anchors, is reset once
/// at the first open with one typed event; the next open reads the stored chain.
#[tokio::test]
async fn legacy_store_resets_once_at_first_chain_open() {
    let r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 5, 1, &r.script, &[]);
    let raw: Vec<_> = std::iter::once(r.genesis)
        .chain(a.iter().copied())
        .map(|hash| {
            let header = r.peer.chains.lock().header(&hash);
            (hash.to_byte_array(), <[u8; 80]>::try_from(serialize(&header)).unwrap())
        })
        .collect();
    let store = r.client.storage.lock().await.store().clone();
    store.store().put_headers(0, &raw).unwrap();
    store.store().sync_wal().unwrap();
    assert_eq!(store.store().legacy_start(), Some(0));
    r.client.run().await.unwrap();
    let seen = opens(&r);
    let genesis = (0, base(r.genesis));
    assert!(
        matches!(seen[..], [LegacyOpen::Reset { from, to, .. }] if from == genesis && to == genesis),
        "{seen:?}"
    );
    assert_eq!(store.store().legacy_start(), None);
    assert_eq!(r.client.tip_header().await.unwrap().height(), 0, "every legacy header cleared");
    r.client.stop().await;
    r.client.run().await.unwrap();
    assert_eq!(opens(&r).len(), 1, "the reset chain reopens as stored: {:?}", opens(&r));
    r.client.stop().await;
}

/// DEC-2241: a legacy store holding a checkpoint's window, with no chain and no meta row, is
/// re-anchored there with every header kept, once.
#[tokio::test]
async fn legacy_store_qualifying_for_reanchor_keeps_its_headers() {
    let dir = tempfile::tempdir().unwrap();
    let config = ClientConfig::testnet().without_masternodes().with_storage_path(dir.path());
    let wallet = Arc::new(RwLock::new(Recording::new(dashcore::ScriptBuf::new())));
    let client =
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![]).await.unwrap();
    let checkpoint = CheckpointManager::for_network(dashcore::Network::Testnet)
        .checkpoints()
        .filter(|c| c.anchor_pack().is_some())
        .last()
        .expect("a testnet checkpoint with a pack");
    let (start, top) = (checkpoint.start_height(), checkpoint.headers().last().unwrap());
    let raw: Vec<_> = checkpoint
        .headers()
        .iter()
        .map(|h| (h.hash().to_byte_array(), <[u8; 80]>::try_from(serialize(h.header())).unwrap()))
        .collect();
    let store = client.storage.lock().await.store().clone();
    store.store().put_headers(start, &raw).unwrap();
    store.store().sync_wal().unwrap();
    assert!(!store.store().meta_stored() && store.store().legacy_start() == Some(start));
    let top_height = start + raw.len() as u32 - 1;

    client.run().await.unwrap();
    let seen = client.legacy_opens.lock().clone();
    assert!(
        matches!(seen[..], [LegacyOpen::Reanchored(done)]
            if done.from == (start, BlockHash::from(raw[0].0))
                && done.to == (top_height, base(*top.hash()))),
        "{seen:?}"
    );
    let tip = client.tip_header().await.unwrap();
    assert_eq!((tip.height(), tip.hash()), (top_height, top.hash()));
    for (hash, _) in &raw {
        assert!(store.store().by_hash(&BlockHash::from(*hash)).unwrap().is_some(), "kept");
    }
    client.stop().await;
    client.run().await.unwrap();
    assert_eq!(client.legacy_opens.lock().len(), 1);
    client.stop().await;
}

/// [`first_scan_of`] a wallet born at `birth`.
async fn first_scan(start_from_height: Option<u32>, birth: u32) -> (Vec<LegacyOpen>, u32) {
    let wallet = Recording::new(dashcore::ScriptBuf::new()).born_at(birth);
    first_scan_of(start_from_height, wallet).await
}

/// A testnet client on the built-in checkpoint packs, with `wallet`: the chain opens it reports,
/// and the start height of its filters' first scan request. The peer is at the anchor, so it
/// serves no header above it and a filter header for each height asked.
async fn first_scan_of<W: WalletInterface + 'static>(
    start_from_height: Option<u32>,
    wallet: W,
) -> (Vec<LegacyOpen>, u32) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = ClientConfig::testnet().without_masternodes().with_storage_path(dir.path());
    config.enable_mempool_tracking = false;
    config.start_from_height = start_from_height;
    let mock = Arc::new(MockNetworkManager::new());
    let (served, mut asked) = Served::new(Arc::clone(&mock));
    let client =
        DashSpvClient::new(config, served, Arc::new(RwLock::new(wallet)), vec![]).await.unwrap();
    client.run().await.unwrap();
    let opens = client.legacy_opens.lock().clone();
    let [LegacyOpen::Anchored((tip, _))] = opens[..] else {
        panic!("one first open: {opens:?}");
    };
    mock.set_connected(1);
    mock.set_tip(tip);
    mock.emit_event(NetworkEvent::PeerConnected(peer())).await;
    mock.emit_event(NetworkEvent::PeersUpdated {
        addresses: vec![peer()],
        best_height: tip,
    })
    .await;
    let empty = FilterHash::from_raw_hash(dashcore_hashes::sha256d::Hash::hash(&[0]));
    let scan = tokio::time::timeout(WAIT, async {
        while let Some(msg) = asked.recv().await {
            let reply = match msg {
                NetworkMessage::GetHeaders(_) => NetworkMessage::Headers(Vec::new()),
                NetworkMessage::GetCFHeaders(get) => NetworkMessage::CFHeaders(CFHeaders {
                    filter_type: 0,
                    stop_hash: get.stop_hash,
                    previous_filter_header: FilterHeader::all_zeros(),
                    filter_hashes: vec![empty; (tip + 1 - get.start_height) as usize],
                }),
                NetworkMessage::GetCFilters(get) => return get.start_height,
                _ => continue,
            };
            mock.inject(peer(), reply).await;
        }
        panic!("the client stopped asking");
    })
    .await
    .expect("a filter scan request");
    client.stop().await;
    (opens, scan)
}

/// DEC-2483 (2): an explicit `start_from_height` anchors the chain at the newest built-in pack
/// at or below it, and the filters' first scan starts at that anchor, not at the wallet's lower
/// birth. Without the start, the same wallet's birth anchors the chain, and the scan, lower.
#[tokio::test]
async fn an_explicit_start_height_starts_the_filter_scan_at_its_checkpoint() {
    let packs: Vec<_> = CheckpointManager::for_network(dashcore::Network::Testnet)
        .checkpoints()
        .filter_map(|c| c.anchor_pack())
        .map(|p| (p.height, p.hash))
        .collect();
    let [.., low, high, _] = packs[..] else {
        panic!("three testnet packs: {packs:?}");
    };

    let (opens, scan) = first_scan(Some(high.0 + 1), low.0).await;
    assert!(matches!(opens[..], [LegacyOpen::Anchored(at)] if at == high), "{opens:?} {high:?}");
    assert_eq!(scan, high.0, "the scan starts at the anchor, above the wallet's birth");

    let (opens, scan) = first_scan(None, low.0).await;
    assert!(matches!(opens[..], [LegacyOpen::Anchored(at)] if at == low), "{opens:?} {low:?}");
    assert_eq!(scan, low.0, "without the start, the wallet's birth places the anchor");
}

/// BL-1317: a wallet born at 0 beside one born at a pack places the anchor at that pack, in
/// either order; with no other wallet, at the newest pack.
#[tokio::test]
async fn a_birth_of_0_leaves_the_first_anchor_to_the_wallet_beside_it() {
    let (low, high) = testnet_packs();
    let wallets = |births: &[u32]| {
        let mut wallets = WalletManager::<ManagedWalletInfo>::new(dashcore::Network::Testnet);
        for (birth, mnemonic) in births.iter().zip(MNEMONICS) {
            let default = WalletAccountCreationOptions::Default;
            wallets.create_wallet_from_mnemonic(mnemonic, *birth, default).unwrap();
        }
        wallets
    };
    for births in [[0, low.0], [low.0, 0]] {
        let (opens, scan) = first_scan_of(None, wallets(&births)).await;
        assert!(matches!(opens[..], [LegacyOpen::Anchored(at)] if at == low), "{opens:?}");
        assert_eq!(scan, low.0, "{births:?}");
    }
    let (opens, _) = first_scan_of(None, wallets(&[0])).await;
    assert!(matches!(opens[..], [LegacyOpen::Anchored(at)] if at == high), "{opens:?}");
}

/// The testnet packs' last two: `(height, hash)`. A header sync ends a segment at every checkpoint
/// above its start, so only one from the last pack ends with a peer that has no headers.
fn testnet_packs() -> ((u32, BlockHash), (u32, BlockHash)) {
    let packs: Vec<_> = CheckpointManager::for_network(dashcore::Network::Testnet)
        .checkpoints()
        .filter_map(|c| c.anchor_pack())
        .map(|p| (p.height, p.hash))
        .collect();
    let [.., low, high] = packs[..] else {
        panic!("two testnet packs: {packs:?}");
    };
    (low, high)
}

/// A testnet client on `dir`, masternodes off, its wallet born at `birth`; the mock and what
/// the client asks it.
async fn testnet_client(
    dir: &std::path::Path,
    birth: u32,
) -> (
    DashSpvClient<Recording, Served>,
    Arc<MockNetworkManager>,
    mpsc::UnboundedReceiver<NetworkMessage>,
) {
    let mut config = ClientConfig::testnet().without_masternodes().with_storage_path(dir);
    config.enable_mempool_tracking = false;
    let mock = Arc::new(MockNetworkManager::new());
    let (served, asked) = Served::new(Arc::clone(&mock));
    let wallet = Recording::new(dashcore::ScriptBuf::new()).born_at(birth);
    let client =
        DashSpvClient::new(config, served, Arc::new(RwLock::new(wallet)), vec![]).await.unwrap();
    (client, mock, asked)
}

/// Plan §3.6, DEC-2216 Q11: a testnet store Established at pack `high` for a wallet born there,
/// opened again for a new wallet, with nothing committed, born at pack `low`. Open keeps `high`;
/// the filters manager lowers the anchor to `low` once; headers are asked again from `low`, and
/// the filters' first scan starts at `low`, the birth. The peer serves no header above a pack.
#[tokio::test]
async fn after_a_reanchor_headers_resync_from_the_new_anchor_and_a_new_wallet_scans_from_its_birth()
{
    let (low, high) = testnet_packs();
    let dir = tempfile::tempdir().unwrap();
    let (client, _, _asked) = testnet_client(dir.path(), high.0).await;
    client.run().await.unwrap();
    let opens = client.legacy_opens.lock().clone();
    assert!(matches!(opens[..], [LegacyOpen::Anchored(at)] if at == high), "{opens:?}");
    client.stop().await;
    drop(client);

    let (client, mock, mut asked) = testnet_client(dir.path(), low.0).await;
    let mut events = client.subscribe_sync_events().await;
    client.run().await.unwrap();
    assert_eq!(client.tip_header().await.unwrap().height(), high.0, "open keeps the anchor");
    // The filter scan takes a wallet write lock before it can lower the anchor.
    let mut wallet = Some(client.wallet().read().await);
    mock.set_connected(1);
    mock.set_tip(high.0);
    mock.emit_event(NetworkEvent::PeerConnected(peer())).await;
    mock.emit_event(NetworkEvent::PeersUpdated {
        addresses: vec![peer()],
        best_height: high.0,
    })
    .await;
    let empty = FilterHash::from_raw_hash(dashcore_hashes::sha256d::Hash::hash(&[0]));
    let at = |hash: dashcore::BlockHash| {
        if base(hash) == low.1 {
            low.0
        } else {
            high.0
        }
    };
    let (mut reanchored, mut from_low, mut scan) = (Vec::new(), false, None);
    tokio::time::timeout(WAIT, async {
        while reanchored.is_empty() || !from_low || scan.is_none() {
            tokio::select! {
                event = events.recv() => {
                    match event {
                        Ok(SyncEvent::BlockHeaderSyncComplete { tip_height, .. }) => {
                            assert_eq!(tip_height, high.0);
                            drop(wallet.take());
                        }
                        Ok(SyncEvent::Reanchored { from_height, to_height }) => {
                            assert!(wallet.is_none(), "headers must be synced before lowering");
                            reanchored.push((from_height, to_height));
                        }
                        _ => {}
                    }
                }
                msg = asked.recv() => {
                    let reply = match msg.expect("the client asks") {
                        NetworkMessage::GetHeaders(get) => {
                            from_low |= get.locator_hashes.first().map(|h| base(*h)) == Some(low.1);
                            NetworkMessage::Headers(Vec::new())
                        }
                        NetworkMessage::GetCFHeaders(get) => NetworkMessage::CFHeaders(CFHeaders {
                            filter_type: 0,
                            stop_hash: get.stop_hash,
                            previous_filter_header: FilterHeader::all_zeros(),
                            filter_hashes: vec![empty; (at(get.stop_hash) + 1 - get.start_height) as usize],
                        }),
                        NetworkMessage::GetCFilters(get) => {
                            scan.get_or_insert(get.start_height);
                            continue;
                        }
                        _ => continue,
                    };
                    mock.inject(peer(), reply).await;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("reanchored {reanchored:?}, headers from low {from_low}, scan {scan:?}"));
    assert_eq!(reanchored, [(high.0, low.0)]);
    assert_eq!(scan, Some(low.0), "the first scan starts at the birth");
    client.stop().await;
}

/// The storage's `version.json`.
fn version(config: &ClientConfig) -> serde_json::Value {
    let path = config.storage_path.join("version.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The rig synced to 3 and stopped, its tip's record damaged in memory, and the committed file
/// confirming the damage when `confirmed`.
async fn damaged_tip(confirmed: bool) -> (ClientRig, crate::storage::SpvStore) {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    r.client.stop().await;
    let store = r.client.storage.lock().await.store().clone();
    store.store().damage_resident(3).unwrap();
    store.store().integrity.force_damaged.store(confirmed, std::sync::atomic::Ordering::Relaxed);
    (r, store)
}

fn corrupt(e: &crate::error::SpvError) -> bool {
    matches!(e, crate::error::SpvError::Storage(crate::error::StorageError::Corruption(_)))
}

/// D52, DEC-2479: a header the open re-hashes to another hash, damaged in the committed file
/// too, fails the open and marks the store; the next open clears it, and the run after anchors
/// a fresh chain at genesis with one typed event.
#[tokio::test]
async fn a_confirmed_corrupt_header_at_open_resets_the_store_at_the_next_open() {
    let (r, store) = damaged_tip(true).await;
    let err = r.client.run().await.unwrap_err();
    assert!(corrupt(&err), "{err}");
    let config = r.client.config.read().await.clone();
    let generation = store.store().generation();
    assert_eq!(version(&config)["mismatch"], generation, "{}", version(&config));
    let genesis = genesis_open(&r);
    drop(store);
    let _dir = r.into_dir();

    let wallet = Arc::new(RwLock::new(Recording::new(dashcore::ScriptBuf::new())));
    let client = DashSpvClient::new(config.clone(), MockNetworkManager::new(), wallet, vec![])
        .await
        .unwrap();
    let cleared = version(&config);
    assert!(cleared.get("mismatch").is_none(), "{cleared}");
    assert_eq!(cleared["generation"], generation + 1, "{cleared}");
    client.run().await.unwrap();
    assert_eq!(client.legacy_opens.lock()[..], [genesis]);
    assert_eq!(client.tip_header().await.unwrap().height(), 0, "a fresh chain at genesis");
    client.stop().await;
}

/// DEC-2479: a header the open re-hashes to another hash, sound in the committed file, marks
/// nothing and resets nothing. The open's read trips the fail-stop, so the client's next `run`
/// opens nothing; a new client opens the sound file.
#[tokio::test]
async fn an_unconfirmed_mismatch_at_open_stops_the_client_and_resets_nothing() {
    let (r, store) = damaged_tip(false).await;
    let err = r.client.run().await.unwrap_err();
    assert!(corrupt(&err), "{err}");
    let config = r.client.config.read().await.clone();
    assert!(version(&config).get("mismatch").is_none(), "{}", version(&config));
    assert_eq!(store.store().view().active.hi, Some(3), "nothing reset");
    assert_eq!(opens(&r), [genesis_open(&r)]);
    let cause = r.client.fail_stop.cause().expect("tripped");
    assert_eq!(cause.source, FailStopSource::Storage, "{cause}");
    assert!(cause.message.contains("but hashes to"), "{cause}");
    r.runs_fail_reported_once(cause).await;
    assert_eq!(opens(&r), [genesis_open(&r)], "no second open");
    drop(store);
    let _dir = r.into_dir();

    let wallet = Arc::new(RwLock::new(Recording::new(dashcore::ScriptBuf::new())));
    let client =
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![]).await.unwrap();
    client.run().await.unwrap();
    assert_eq!(client.tip_header().await.unwrap().height(), 3);
    client.stop().await;
}

/// A testnet client anchored at the built-in pack its wallet's birth picks, run, stopped and
/// established, then its anchor's record (an override row in SQLite) damaged on disk when
/// `on_disk`, or else only as the open reads it: the client, its store, and the anchor.
async fn damaged_anchor(
    dir: &std::path::Path,
    on_disk: bool,
) -> (DashSpvClient<Recording, MockNetworkManager>, crate::storage::SpvStore, (u32, BlockHash)) {
    let config = ClientConfig::testnet().without_masternodes().with_storage_path(dir);
    let wallet = Arc::new(RwLock::new(Recording::new(dashcore::ScriptBuf::new())));
    let client =
        DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![]).await.unwrap();
    client.run().await.unwrap();
    let opens = client.legacy_opens.lock().clone();
    let [LegacyOpen::Anchored(anchor)] = opens[..] else {
        panic!("one first open: {opens:?}");
    };
    assert_ne!(anchor.0, 0, "a pack anchor");
    client.stop().await;
    let store = client.storage.lock().await.store().clone();
    let s = store.store();
    s.establish().unwrap();
    let id = dash_chain::HeaderStore::by_hash(s, &anchor.1).unwrap().expect("the anchor").id;
    match on_disk {
        true => s.damage_row(id).unwrap(),
        false => *s.integrity.damage_read.lock().unwrap() = Some(id.0),
    }
    (client, store, anchor)
}

fn rehash_at(e: &crate::error::SpvError, at: u32) -> bool {
    matches!(e, crate::error::SpvError::StoredAnchor(
        crate::client::anchor::StoredAnchorError::Rehash { height, .. }) if *height == at)
}

/// DEC-2484 (1): on a checkpoint-anchored store, the anchor window's read meets the anchor's
/// row damaged in SQLite: the open fails, re-reads the row, finds it damaged and marks the
/// store, and the next client open clears it and anchors afresh at the pack, with one typed
/// event.
#[tokio::test]
async fn a_confirmed_damaged_anchor_record_resets_the_store_at_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    let (client, store, anchor) = damaged_anchor(dir.path(), true).await;
    let config = client.config.read().await.clone();
    let err = client.run().await.unwrap_err();
    assert!(rehash_at(&err, anchor.0), "{err}");
    let generation = store.store().generation();
    assert_eq!(version(&config)["mismatch"], generation, "{}", version(&config));
    drop((client, store));

    let wallet = Arc::new(RwLock::new(Recording::new(dashcore::ScriptBuf::new())));
    let client = DashSpvClient::new(config.clone(), MockNetworkManager::new(), wallet, vec![])
        .await
        .unwrap();
    let cleared = version(&config);
    assert!(cleared.get("mismatch").is_none(), "{cleared}");
    assert_eq!(cleared["generation"], generation + 1, "{cleared}");
    client.run().await.unwrap();
    assert_eq!(client.legacy_opens.lock()[..], [LegacyOpen::Anchored(anchor)]);
    client.stop().await;
}

/// DEC-2479 (2) 4, DEC-2484 (1): the anchor's row damaged only as the open reads it, sound in
/// SQLite: the open fails, its re-read finds nothing damaged and marks nothing, and so does the
/// next.
#[tokio::test]
async fn a_damaged_anchor_record_sound_on_disk_fails_the_open_and_resets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (client, store, anchor) = damaged_anchor(dir.path(), false).await;
    let config = client.config.read().await.clone();
    let err = client.run().await.unwrap_err();
    assert!(rehash_at(&err, anchor.0), "{err}");
    assert!(version(&config).get("mismatch").is_none(), "{}", version(&config));
    assert_eq!(store.store().start().map(|(h, _)| h), Some(anchor.0), "nothing reset");
    let again = client.run().await.unwrap_err();
    assert!(rehash_at(&again, anchor.0), "the next open fails as well: {again}");
}

/// DEC-2484 (1): a reorg leaves the old branch's records off the chain, in SQLite; one of them
/// damaged on disk fails the open, which re-reads the row, finds it damaged and marks the
/// store; the next client open clears it and anchors a fresh chain at genesis.
#[tokio::test]
async fn a_damaged_side_branch_record_resets_the_store_at_the_next_open() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    let b = r.peer.mine(a[0], 4, 2, &r.script, &[]);
    r.peer.serve(b[3]);
    r.peer.announce(1).await;
    r.synced_to(5, b[3]).await;
    r.client.stop().await;
    let store = r.client.storage.lock().await.store().clone();
    let side = store.store().by_hash(&base(a[2])).unwrap().expect("the old branch's tip");
    assert_eq!(store.store().active_height_of(&a[2].to_byte_array()).unwrap(), None);
    store.store().damage_row(side.id).unwrap();

    let err = r.client.run().await.unwrap_err();
    assert!(corrupt(&err), "{err}");
    let config = r.client.config.read().await.clone();
    let generation = store.store().generation();
    assert_eq!(version(&config)["mismatch"], generation, "{}", version(&config));
    let genesis = genesis_open(&r);
    drop(store);
    let _dir = r.into_dir();

    let wallet = Arc::new(RwLock::new(Recording::new(dashcore::ScriptBuf::new())));
    let client = DashSpvClient::new(config.clone(), MockNetworkManager::new(), wallet, vec![])
        .await
        .unwrap();
    assert_eq!(version(&config)["generation"], generation + 1, "{}", version(&config));
    client.run().await.unwrap();
    assert_eq!(client.legacy_opens.lock()[..], [genesis]);
    client.stop().await;
}

/// The chain run the client is running.
async fn running_chain<T>(r: &ClientRig, f: impl FnOnce(&ChainRun) -> T) -> T {
    let sync_loop = r.client.sync_loop.lock().await;
    match &sync_loop.as_ref().expect("running").chain {
        ChainMode::Chain(run) => f(run),
        ChainMode::Headers(_) => panic!("a running client follows the chain"),
    }
}

/// Q3: the stop drops the header task's handles and waits for its `Stopped` before the storage
/// drain: a store job the test holds keeps the drain open, and by then the task has stopped.
#[tokio::test]
async fn stop_awaits_the_header_task_before_the_storage_drain() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    let source = running_chain(&r, |run| run.host.source()).await;
    let store = r.client.storage.lock().await.store().clone();
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let job = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .run(move |s| {
                    let _ = started.send(());
                    let _ = parked.recv();
                    s.metadata("parked").map(drop)
                })
                .await
        })
    };
    running.await.unwrap();
    let client = r.client.clone();
    let stop = tokio::spawn(async move { client.stop().await });
    tokio::time::timeout(WAIT, store.wait_closed()).await.expect("the drain starts");
    assert!(
        matches!(source.borrow().state, SourceState::Stopped),
        "the header task stopped before the storage drain"
    );
    release.send(()).unwrap();
    job.await.unwrap().unwrap();
    stop.await.unwrap();
}

/// A synced client whose stop timed out with a 100 ms bound: its header task is paused inside the
/// test's batch, so it may still write.
struct TimedOut {
    r: ClientRig,
    source: tokio::sync::watch::Receiver<ChainSource>,
    hold: super::sub::Hold,
    batch: tokio::task::JoinHandle<Result<HeadersReply, crate::error::SpvError>>,
    store: crate::storage::SpvStore,
}

const LIMIT: Duration = Duration::from_millis(100);

fn timed_out<T: std::fmt::Debug>(out: &Result<T, crate::error::SpvError>) -> bool {
    matches!(
        out,
        Err(crate::error::SpvError::Sync(crate::error::SyncError::HeaderTaskStopTimedOut {
            limit
        })) if *limit == LIMIT
    )
}

async fn timed_out_stop() -> TimedOut {
    timed_out_stop_behind(false).await
}

/// [`timed_out_stop`]; with `behind`, the test's batch is queued behind a peer's batch that the
/// task has taken and not stepped yet, as the sync's own batch can be under load (BL-1166).
async fn timed_out_stop_behind(behind: bool) -> TimedOut {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    let b = r.peer.mine(a[2], 1, 2, &r.script, &[]);
    let header = r.peer.chains.lock().header(&b[0]);
    let ours = dash_chain::PeerId(7);
    let (handle, source, subs) =
        running_chain(&r, |run| (run.host.handle(), run.host.source(), Arc::clone(&run.host.subs)))
            .await;
    let task = &subs.task;
    let hold = task.hold_step_of(ours);
    let ahead = match behind {
        true => {
            let taken = task.hold_batch();
            r.peer.announce(0).await;
            tokio::time::timeout(WAIT, taken.reached.notified()).await.expect("a peer batch taken");
            Some((taken, task.hold_settle(), task.stepped_peers().len()))
        }
        false => None,
    };
    let sent = handle.sent();
    let mut batch = tokio::spawn({
        let handle = handle.clone();
        async move { handle.headers(ours, BridgedHeaders::from_core(&[header])).await }
    });
    tokio::time::timeout(WAIT, async {
        while handle.sent() == sent {
            if batch.is_finished() {
                panic!("the test's batch ended before it was queued: {:?}", (&mut batch).await);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the test's batch is queued");
    drop(handle);
    if let Some((taken, settled, before)) = ahead {
        taken.release.notify_one();
        tokio::time::timeout(WAIT, settled.reached.notified())
            .await
            .expect("the peer batch settles");
        let stepped = task.stepped_peers().split_off(before);
        assert!(
            !stepped.is_empty() && !stepped.contains(&ours),
            "the peer batch went past the step hook: {stepped:?}"
        );
        settled.release.notify_one();
    }
    tokio::time::timeout(WAIT, hold.reached.notified()).await.expect("the step is paused");
    match &mut r.client.sync_loop.lock().await.as_mut().expect("running").chain {
        ChainMode::Chain(run) => run.stop_bound = LIMIT,
        ChainMode::Headers(_) => panic!("a running client follows the chain"),
    }
    let store = r.client.storage.lock().await.store().clone();
    let out = tokio::time::timeout(WAIT, r.client.try_stop()).await.expect("the stop returns");
    assert!(timed_out(&out), "{out:?}");
    assert!(r.client.fail_stop.is_tripped());
    assert!(!store.is_closed(), "no storage drain while the task can still write");
    assert!(!matches!(source.borrow().state, SourceState::Stopped));
    TimedOut {
        r,
        source,
        hold,
        batch,
        store,
    }
}

impl TimedOut {
    /// Releases the paused step, lets its batch complete, and waits for the task's `Stopped`.
    async fn release(&mut self) {
        self.hold.release.notify_one();
        let reply = tokio::time::timeout(WAIT, &mut self.batch).await.unwrap().unwrap().unwrap();
        assert!(reply.inserted, "the paused batch completed after the stop failed");
        let stopped = self.source.wait_for(|s| matches!(s.state, SourceState::Stopped));
        tokio::time::timeout(WAIT, stopped).await.unwrap().unwrap();
    }
}

/// A header task paused inside a batch past the stop's bound: the client's stop fails with the
/// typed error and trips the fail-stop, and the storage drain never starts while the task can
/// still write.
#[tokio::test(start_paused = true)]
async fn a_header_task_past_the_stop_bound_fails_the_stop_with_no_drain() {
    timed_out_stop().await.release().await;
}

/// After a timed-out stop, `clear_storage` fails while the task may still write, and clears
/// nothing; once the task has stopped it clears.
#[tokio::test(start_paused = true)]
async fn clear_storage_after_a_timed_out_stop_waits_for_the_header_task() {
    let mut t = timed_out_stop().await;
    let out = t.r.client.clear_storage().await;
    assert!(timed_out(&out), "{out:?}");
    assert!(t.r.client.header_at(3).await.unwrap().is_some(), "nothing cleared");
    t.release().await;
    t.r.client.clear_storage().await.unwrap();
    assert!(t.r.client.header_at(3).await.unwrap().is_none(), "cleared");
}

/// BL-1166: a peer's batch stepped just ahead of the test's own goes past the step hold, so the
/// stop still times out inside the test's batch, which completes once released.
#[tokio::test(start_paused = true)]
async fn a_peer_batch_ahead_of_the_test_batch_leaves_the_test_batch_paused() {
    let mut t = timed_out_stop_behind(true).await;
    let out = t.r.client.clear_storage().await;
    assert!(timed_out(&out), "{out:?}");
    assert!(t.r.client.header_at(3).await.unwrap().is_some(), "nothing cleared");
    t.release().await;
    t.r.client.clear_storage().await.unwrap();
    assert!(t.r.client.header_at(3).await.unwrap().is_none(), "cleared");
}

/// A timed-out stop tripped the fail-stop with no loop left to report it: the next `run` reports
/// it once and starts nothing, while the task may still write and after it has stopped.
#[tokio::test(start_paused = true)]
async fn run_after_a_timed_out_stop_reports_the_fail_stop_and_starts_nothing() {
    let mut t = timed_out_stop().await;
    let cause = t.r.client.fail_stop.cause().expect("tripped");
    assert_eq!(cause.source, FailStopSource::Other);
    assert!(t.r.errors.1.lock().is_empty(), "no loop was left to report it");
    let refused = |out: Result<(), crate::error::SpvError>| {
        assert!(
            matches!(&out, Err(crate::error::SpvError::FailStopped(c)) if *c == cause),
            "{out:?}"
        );
    };
    refused(t.r.client.run().await);
    assert!(t.r.client.sync_loop.lock().await.is_none(), "no second header task");
    t.release().await;
    refused(t.r.client.run().await);
    assert!(t.r.client.sync_loop.lock().await.is_none());
    assert_eq!(*t.r.errors.1.lock(), std::slice::from_ref(&cause));
    assert!(t.r.errors.0.lock().is_empty(), "{:?}", t.r.errors.0.lock());
    t.r.client.try_stop().await.unwrap();
}

/// A `try_stop` after a timed-out stop runs the storage drain it skipped once the task has
/// stopped: the drain closes the store and waits on a store job the test keeps open.
#[tokio::test(start_paused = true)]
async fn a_later_try_stop_runs_the_skipped_drain() {
    let mut t = timed_out_stop().await;
    t.release().await;
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let job = {
        let store = t.store.clone();
        tokio::spawn(async move {
            store
                .run(move |s| {
                    let _ = started.send(());
                    let _ = parked.recv_timeout(WAIT);
                    s.metadata("parked").map(drop)
                })
                .await
        })
    };
    running.await.unwrap();
    let client = t.r.client.clone();
    let stop = tokio::spawn(async move { client.try_stop().await });
    tokio::time::timeout(WAIT, t.store.wait_closed()).await.expect("the skipped drain runs");
    let _ = release.send(());
    job.await.unwrap().unwrap();
    stop.await.unwrap().unwrap();
}

/// The next `BlockHeaderSyncComplete` on the client's bus: its tip and connection epoch.
async fn next_completion(r: &mut ClientRig) -> (u32, u64) {
    r.event(|e| match e {
        SyncEvent::BlockHeaderSyncComplete {
            tip_height,
            connection_epoch,
        } => Some((*tip_height, *connection_epoch)),
        _ => None,
    })
    .await
}

/// Q5: the headers manager's completion is the only one: one `BlockHeaderSyncComplete` for the
/// sync to the tip, none for a later block, and one more after a loss of every peer. A later
/// block's completion would be on the bus before the loss's.
#[tokio::test]
async fn one_block_header_sync_complete_per_caught_up_transition() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 4, 1, &r.script, &[]);
    r.peer.serve(a[3]);
    r.run(4).await;
    assert_eq!(next_completion(&mut r).await, (4, 0));
    r.synced_to(4, a[3]).await;
    let more = r.peer.mine(a[3], 1, 1, &r.script, &[]);
    r.peer.serve(more[0]);
    r.peer.announce(4).await;
    r.synced_to(5, more[0]).await;

    r.disconnect().await;
    let last = r.peer.mine(more[0], 1, 1, &r.script, &[]);
    r.peer.serve(last[0]);
    r.connect(6).await;
    assert_eq!(next_completion(&mut r).await, (6, 1), "none for the block at 5");
    r.synced_to(6, last[0]).await;
    r.client.stop().await;
}

/// DEC-2479: the `SyncComplete` after a post-sync block names the block's height, not the tip
/// before it.
#[tokio::test]
async fn a_post_sync_block_completes_the_sync_at_its_height() {
    let mut r = ClientRig::new().await;
    let complete = |e: &SyncEvent| match e {
        SyncEvent::SyncComplete {
            header_tip,
            ..
        } => Some(*header_tip),
        _ => None,
    };
    let a = r.peer.mine(r.genesis, 4, 1, &r.script, &[]);
    r.peer.serve(a[3]);
    r.run(4).await;
    assert_eq!(r.event(complete).await, 4);
    let more = r.peer.mine(a[3], 1, 1, &r.script, &[]);
    r.peer.serve(more[0]);
    r.peer.announce(4).await;
    assert_eq!(r.event(complete).await, 5, "the step's completion names its block");
    r.client.stop().await;
}

/// BL-1171: filters that count twice make the reply look incomplete, as those of an earlier request
/// do when the peer sends them late. The client asks for the batch again.
#[tokio::test]
async fn a_batch_with_filters_counted_twice_is_asked_for_again() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 4, 1, &r.script, &[]);
    r.peer.serve(a[3]);
    r.peer.chains.lock().repeat_filters = 2;
    r.run(4).await;
    r.synced_to(4, a[3]).await;
    assert_eq!(r.peer.chains.lock().repeat_filters, 0);
    let sent = r.mock.sent_messages().await;
    let asks_for_it =
        |m: &&NetworkMessage| matches!(m, NetworkMessage::GetCFilters(g) if g.stop_hash == a[3]);
    assert_eq!(sent.iter().filter(asks_for_it).count(), 2);
    r.client.stop().await;
}

/// DEC-2419, DEC-2454, BL-1109: a header reorg reaches the wallet as one truncate at its fork;
/// a deeper one, whose fork is below the first, as one more at its own. The wallet keeps its
/// locator across a truncate, and neither fork is owed again: the next batches on the winning
/// branch commit, with that branch's locator. There can be more than one: the filter headers may
/// have been planned up to a tip read while the header store moved to that branch (BL-1171).
#[tokio::test]
async fn a_header_reorg_reaches_the_wallets_as_one_truncate_at_the_fork() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 12, 1, &r.script, &[]);
    r.peer.serve(a[11]);
    r.run(12).await;
    r.synced_to(12, a[11]).await;

    r.peer.chains.lock().hold_filters = true;
    let b = r.peer.mine(a[7], 6, 2, &r.script, &[]);
    r.peer.serve(b[5]);
    r.peer.announce(8).await;
    let book = r.when(|b| !b.truncates.is_empty()).await;
    assert_eq!(book.truncates, [8]);
    assert_eq!((book.synced, book.locator.map(|l| l[0])), (8, Some(a[11])), "BL-1109");

    let c = r.peer.mine(a[3], 12, 3, &r.script, &[]);
    r.peer.serve(c[11]);
    r.peer.announce(4).await;
    let book = r.when(|b| b.truncates.len() == 2).await;
    assert_eq!(book.truncates, [8, 4]);
    let commits = book.commits.len();

    r.peer.release();
    let book = r.synced_to(16, c[11]).await;
    assert_eq!(book.truncates, [8, 4], "no fork is owed again");
    let commits = &book.commits[commits..];
    assert!(commits.is_sorted_by_key(|commit| commit.0), "{commits:?}");
    for (height, hash) in commits {
        assert_eq!(*hash, Some(c[*height as usize - 5]), "on the winning branch");
    }
    assert!(!r.client.fail_stop.is_tripped());
    assert!(r.client.is_running());
    r.client.stop().await;
}

/// DEC-2419 (PLAN-S6b3 §2.5), BL-1151: a ChainLock above the filters' keep height and at or
/// below the fork. The old branch's filters are stored after the header store holds the new one,
/// so they leave a pending cut at the committed height, below the lock. The wallet, committed on
/// the chain below the fork with no block above it, lost nothing: neither the keep height nor the
/// reorg's fork is owed to it. No fail-stop, and the client syncs on.
#[tokio::test]
async fn a_chainlock_between_the_keep_height_and_the_fork_does_not_stop_the_client() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 12, 1, &r.script, &[]);
    r.peer.serve(a[5]);
    r.run(6).await;
    r.synced_to(6, a[5]).await;

    r.peer.chains.lock().hold_filters = true;
    r.peer.serve(a[11]);
    r.peer.announce(6).await;
    r.peer.wait_held().await;
    r.wallet.write().await.apply_chain_lock(ChainLock {
        block_height: 8,
        block_hash: a[7],
        signature: dashcore::bls_sig_utils::BLSSignature::from([0; 96]),
    });

    let filters = r.client.storage.lock().await.filters();
    let guard = filters.write().await;
    let mut released = r.served_releases();
    let first = r.mock.filter_entry(7).unwrap().0;
    r.peer.release();
    tokio::time::timeout(WAIT, released.wait_for(|keys| keys.contains(&first)))
        .await
        .expect("the old branch's filters arrive")
        .unwrap();

    let b = r.peer.mine(a[8], 6, 2, &r.script, &[]);
    r.peer.serve(b[5]);
    r.peer.announce(9).await;
    r.event(|e| matches!(e, SyncEvent::ChainReorganized { .. }).then_some(())).await;
    drop(guard);

    let book = r.synced_to(15, b[5]).await;
    assert!(book.truncates.is_empty(), "nothing is owed: {:?}", book.truncates);
    assert!(!r.client.fail_stop.is_tripped());
    assert!(r.client.is_running());
    r.client.stop().await;
}

/// DEC-2419, BL-1151: a ChainLock at 8, below the fork at 9. The wallet, synced to A12, has a
/// locator block that left the chain at 9, so the reorg's fork is owed to it as its own. It
/// truncates at 9, which the lock allows: no fail-stop, and the client syncs on. No filters are
/// kept back here, so the keep height is the fork; the filters' unit test
/// `a_pending_cut_folded_into_a_reorg_truncates_wallets_at_the_notice_fork` covers the notice fork
/// against a lower keep height.
#[tokio::test]
async fn a_chainlock_below_the_fork_lets_a_wallet_that_left_it_truncate_there() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 12, 1, &r.script, &[]);
    r.peer.serve(a[11]);
    r.run(12).await;
    r.synced_to(12, a[11]).await;
    r.wallet.write().await.apply_chain_lock(ChainLock {
        block_height: 8,
        block_hash: a[7],
        signature: dashcore::bls_sig_utils::BLSSignature::from([0; 96]),
    });

    let b = r.peer.mine(a[8], 6, 2, &r.script, &[]);
    r.peer.serve(b[5]);
    r.peer.announce(9).await;
    let book = r.synced_to(15, b[5]).await;
    assert_eq!(book.truncates, [9], "at the fork, its own");
    assert!(!r.client.fail_stop.is_tripped());
    assert!(r.client.is_running());
    r.client.stop().await;
}

/// DEC-2419, DEC-2757 (ii), BL-1151: the wallet is committed at A6, on the chain below the fork
/// at 9, and A10, paying it on the old branch, is applied to it through the blocks manager before
/// the reorg. A12's block, which pays it too, is kept back, so the batch doesn't commit. Under a
/// ChainLock at 8, the reorg owes the wallet 9 for A10's applied entry, as its own fork: it
/// truncates at 9, which the lock allows, with no fail-stop, and the client syncs on.
#[tokio::test]
async fn a_chainlock_below_the_fork_lets_a_wallet_that_applied_a_block_above_it_truncate_there() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 12, 1, &r.script, &[9, 11]);
    r.peer.serve(a[5]);
    r.run(6).await;
    r.synced_to(6, a[5]).await;

    r.peer.chains.lock().held_blocks.insert(a[11]);
    r.peer.serve(a[11]);
    r.peer.announce(6).await;
    r.peer.wait_held().await;
    let book = r.when(|b| b.blocks.contains(&(10, a[9]))).await;
    assert_eq!(book.synced, 6, "A12's block is kept back: no commit");
    r.wallet.write().await.apply_chain_lock(ChainLock {
        block_height: 8,
        block_hash: a[7],
        signature: dashcore::bls_sig_utils::BLSSignature::from([0; 96]),
    });

    let b = r.peer.mine(a[8], 6, 2, &r.script, &[]);
    r.peer.serve(b[5]);
    r.peer.announce(9).await;
    r.event(|e| matches!(e, SyncEvent::ChainReorganized { .. }).then_some(())).await;
    r.peer.release();
    let book = r.synced_to(15, b[5]).await;
    assert_eq!(book.truncates, [9], "at the fork, A10's");
    assert!(!r.client.fail_stop.is_tripped());
    assert!(r.client.is_running());
    r.client.stop().await;
}

/// DEC-2271: the open check reads every wallet before the chain's subscribers start.
#[tokio::test]
async fn the_open_check_runs_before_start_subscribers() {
    let r = ClientRig::new().await;
    let config = r.client.config.read().await.clone();
    let run = r.client.open_chain(&config).await.unwrap();
    let subs = Arc::clone(&run.host.subs);
    let probed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    {
        let probed = Arc::clone(&probed);
        r.wallet.write().await.probe(Box::new(move || probed.lock().push(subs.started().0)));
    }
    let mut mode = ChainMode::Chain(run);
    let mut sub = mode.subscribe(SubKind::Blocks).unwrap();
    let (failure, mut failed) = mpsc::channel(1);
    let check = Arc::clone(&r.client.open_check);
    mode.start(Arc::clone(&r.wallet), check, broadcast::channel(16).0, failure, None);
    let first = tokio::time::timeout(WAIT, sub.next()).await.expect("the start").unwrap();
    assert!(matches!(first, SubItem::Notice(ChainNotice::Resync { .. })), "{first:?}");
    assert_eq!(probed.lock()[..], [false], "one open check, before the start");
    assert!(failed.try_recv().is_err());
    drop(sub);
    mode.stop_subscribers();
    mode.stop().await.unwrap();
}

/// DEC-2317, DEC-2484: the run's chain hands the headers manager its way to the header task
/// once; asked again, it is an error, never a headers manager that follows no chain.
#[tokio::test]
async fn the_header_task_ingress_is_handed_out_once() {
    let r = ClientRig::new().await;
    let config = r.client.config.read().await.clone();
    let mut mode = ChainMode::Chain(r.client.open_chain(&config).await.unwrap());
    assert!(mode.chain_io().unwrap().is_some());
    let again = mode.chain_io();
    assert!(
        matches!(
            again,
            Err(crate::error::SpvError::Sync(crate::error::SyncError::InvalidState(_)))
        ),
        "{:?}",
        again.map(|io| io.is_some())
    );
    mode.stop().await.unwrap();
}

/// Q1, R-3, Q6: with masternodes on, the driver establishes the anchor at the first caught-up
/// completion, not before, and the starter starts the subscribers after the open check. A
/// `BlockHeaderSyncComplete` the filter-headers manager handles before then is harmless: its
/// subscriber's `Resync` start follows.
#[tokio::test]
async fn mn_on_interim_establishes_at_the_first_caught_up_completion() {
    let r = ClientRig::new().await;
    let mut config = r.client.config.read().await.clone();
    config.enable_masternodes = true;
    let mut run = r.client.open_chain(&config).await.unwrap();
    let (mut ingress, _replies) = run.ingress.take().unwrap();
    let subs = Arc::clone(&run.host.subs);
    let mut status = run.host.status();
    let handle = run.host.handle();
    let mut mode = ChainMode::Chain(run);
    let storage = r.client.storage.lock().await;
    let mut filter_headers =
        FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
            .await
            .unwrap()
            .with_chain(mode.subscribe(SubKind::FilterHeaders));
    drop(storage);
    let mut sub = filter_headers.take_chain_sub().unwrap();
    let (failure, mut failed) = mpsc::channel(1);
    let check = Arc::clone(&r.client.open_check);
    let wallet = r.wallet.write().await;
    mode.start(Arc::clone(&r.wallet), check, broadcast::channel(16).0, failure, None);
    assert!(!status.borrow().established, "a Candidate until the first caught-up completion");

    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    let core: Vec<_> = a.iter().map(|h| r.peer.chains.lock().header(h)).collect();
    let full = Round {
        asked: status.borrow().asked(),
        complete: false,
        unknown_announced: false,
    };
    ingress.reply(super::step::PEER, BridgedHeaders::from_core(&core), full).unwrap();
    tokio::time::timeout(WAIT, status.wait_for(|s| s.tip.height == 3 && s.behind))
        .await
        .expect("the full reply's steps published")
        .unwrap();
    // The task answers its commands in order: an establish the starter asked for runs first.
    handle.count(dash_chain::PeerId(0)).await;
    drop(handle);
    assert!(!status.borrow().established, "not established while behind");
    let round = Round {
        asked: status.borrow().asked(),
        complete: true,
        unknown_announced: false,
    };
    ingress.reply(super::step::PEER, BridgedHeaders::from_core(&[]), round).unwrap();
    tokio::time::timeout(WAIT, status.wait_for(|s| s.established))
        .await
        .expect("established at the completion")
        .unwrap();
    assert!(!subs.started().0, "the open check holds the start");

    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let _delivery = filter_headers.subscription(&net).await.unwrap();
    let completed = SyncEvent::BlockHeaderSyncComplete {
        tip_height: 3,
        connection_epoch: 0,
    };
    filter_headers.handle_sync_event(&completed, &net).await.unwrap();
    assert!(!subs.started().0);
    drop(wallet);
    let first = tokio::time::timeout(WAIT, sub.next()).await.expect("the start").unwrap();
    assert!(
        matches!(
            first,
            SubItem::Notice(ChainNotice::Resync {
                why: ResyncWhy::Start,
                ..
            })
        ),
        "{first:?}"
    );
    assert!(subs.started().0);
    filter_headers.handle_chain_item(first, &net).await.unwrap();
    assert!(failed.try_recv().is_err());
    drop((filter_headers, sub, ingress));
    mode.stop_subscribers();
    mode.stop().await.unwrap();
}

/// A pin of the running client's chain.
async fn running_pin(r: &ClientRig) -> PinnedChain {
    running_chain(r, |run| run.host.pinned().expect("live")).await
}

fn retired(pin: &PinnedChain) -> bool {
    matches!(pin.active_tip(), Err(dash_chain::AncestryError::Retired))
}

/// DEC-2198 Q2: a run after a stop, and one after `clear_storage`, opens above every generation
/// the client used; a pin kept from an earlier run answers `Retired`, and a gen check against
/// the live chain sees the change.
#[tokio::test]
async fn chain_gen_rises_across_clear_storage_and_restart() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    let first = running_pin(&r).await;
    r.client.stop().await;
    assert!(retired(&first), "the stop retired the first run's generation");

    r.run(3).await;
    let second = running_pin(&r).await;
    assert!(second.gen > first.gen, "{:?} after {:?}", second.gen, first.gen);
    assert!(retired(&first));
    r.client.clear_storage().await.unwrap();
    assert!(retired(&second), "the stop in clear_storage retired the second run's generation");

    r.run(3).await;
    let third = running_pin(&r).await;
    assert!(third.gen > second.gen, "{:?} after {:?}", third.gen, second.gen);
    for kept in [&first, &second] {
        assert_ne!(kept.gen, third.gen, "a gen check sees a kept pin's chain is gone");
        assert!(retired(kept));
    }
    assert!(!retired(&third));
    r.client.stop().await;
}

/// DEC-2216 Q7: two clients in one process each raise their own generations across a stop,
/// `clear_storage` and a run; no generation is compared across the two.
#[tokio::test]
async fn two_clients_each_raise_their_own_gens() {
    let rigs = [ClientRig::new().await, ClientRig::new().await];
    let mut gens = [Vec::new(), Vec::new()];
    for (r, gens) in rigs.iter().zip(&mut gens) {
        r.client.run().await.unwrap();
        gens.push(running_pin(r).await.gen);
    }
    for (r, gens) in rigs.iter().zip(&mut gens) {
        r.client.stop().await;
        r.client.run().await.unwrap();
        gens.push(running_pin(r).await.gen);
    }
    for (r, gens) in rigs.iter().zip(&mut gens) {
        r.client.clear_storage().await.unwrap();
        r.client.run().await.unwrap();
        gens.push(running_pin(r).await.gen);
        r.client.stop().await;
    }
    for gens in gens {
        assert!(gens.windows(2).all(|w| w[0] < w[1]), "{gens:?} rise strictly");
    }
}
