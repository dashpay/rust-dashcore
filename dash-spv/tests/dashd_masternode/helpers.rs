use std::collections::BTreeMap;
use std::path::Path;

use dash_mnlist::{ListView, QuorumState};
use dash_spv::client::mn_status::MnStatus;
use dash_spv::test_utils::{Bounds, DashCoreNode, SpvStore, Subscriber};
use dash_spv::{FilterHeadersProgress, MasternodesProgress, SyncEvent, SyncProgress, SyncState};
use dash_types::Numeric;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::sml::llmq_type::LLMQType;
use dashcore::Txid;
use key_wallet::transaction_checking::TransactionContext;
use key_wallet_manager::WalletEvent;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::sync::{broadcast, watch};
use tokio::time;

use super::setup::{TestContext, SYNC_TIMEOUT};

/// What the storage at `root` holds after a shutdown: the SPV store's headers and filter headers
/// (reopening the store, which the client must have released; its headers live in
/// `block_headers/`, SB14) and the files under each other top-level entry, a top-level file
/// counting as one.
pub(super) fn storage_snapshot(root: &Path) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return counts;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "spv" || name == "block_headers" {
            continue;
        }
        let files = if path.is_dir() {
            walkdir_count(&path)
        } else {
            1
        };
        counts.insert(name, files);
    }
    if !root.join("block_headers").exists() {
        return counts;
    }
    let store = SpvStore::open(root).expect("the SPV store reopens after a shutdown");
    let rows = |b: Bounds| b.lo.zip(b.hi).map_or(0, |(lo, hi)| (hi - lo + 1) as usize);
    let view = store.view();
    counts.insert("spv/headers".into(), rows(view.active));
    counts.insert("spv/filter_headers".into(), rows(view.sub(Subscriber::FilterHeaders)));
    counts
}

fn walkdir_count(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| {
            let path = e.path();
            if path.is_dir() {
                walkdir_count(&path)
            } else {
                1
            }
        })
        .sum()
}

pub(super) const EXPECTED_STORAGE: &[(&str, &str)] = &[
    ("spv/headers", "headers synced to the tip"),
    ("spv/filter_headers", "filter headers synced to the tip"),
    ("version.json", "the storage version system"),
];

pub(super) fn assert_storage_persisted(snapshot: &BTreeMap<String, usize>, what: &str) {
    let missing: Vec<String> = EXPECTED_STORAGE
        .iter()
        .filter(|(dir, _)| snapshot.get(*dir).is_none_or(|files| *files == 0))
        .map(|(dir, why)| format!("  {dir}/ — {why}"))
        .collect();
    assert!(
        missing.is_empty(),
        "{what}: {} storage entr{} empty or absent after a clean shutdown:\n{}\n\nstorage holds {snapshot:?}",
        missing.len(),
        if missing.len() == 1 { "y is" } else { "ies are" },
        missing.join("\n"),
    );
}

pub(super) fn assert_storage_did_not_shrink(
    before: &BTreeMap<String, usize>,
    after: &BTreeMap<String, usize>,
    what: &str,
) {
    for (dir, before_count) in before {
        match after.get(dir) {
            None => panic!(
                "{what}: storage directory {dir:?} disappeared across the restart\n  before: {before:?}\n  after:  {after:?}"
            ),
            Some(after_count) if after_count < before_count => panic!(
                "{what}: storage directory {dir:?} shrank across the restart, {before_count} -> {after_count}\n  before: {before:?}\n  after:  {after:?}"
            ),
            Some(_) => {}
        }
    }
}

/// Mine a DKG cycle and wait for the SPV to surface a `MasternodeStateUpdated`
/// event above `baseline_height`.
pub(super) async fn mine_dkg_cycle_and_wait(
    ctx: &mut TestContext,
    sync_event_receiver: &mut broadcast::Receiver<SyncEvent>,
    baseline_height: u32,
) -> u32 {
    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("DKG cycle should succeed");
    wait_for_mn_state_event_above(sync_event_receiver, baseline_height, SYNC_TIMEOUT).await
}

/// The quorums of `llmq_type` in `list`, with their states.
pub(super) fn quorums_of(
    list: &ListView,
    llmq_type: LLMQType,
) -> impl Iterator<
    Item = &(std::sync::Arc<dash_consensus::primitives::P2pCommitment>, Option<QuorumState>),
> {
    list.quorums.iter().filter(move |(q, _)| q.llmq_type().to_base() == u8::from(llmq_type))
}

/// Assert every rotated quorum in the owner's newest list is `Verified`.
pub(super) fn assert_all_rotated_quorums_verified(list: &ListView) {
    for (q, state) in quorums_of(list, LLMQType::LlmqtypeTestDIP0024) {
        assert!(
            matches!(state, Some(QuorumState::Verified(_))),
            "Rotated quorum (index={:?}, hash={}) at list {} should be Verified, got {state:?}",
            q.quorum_index(),
            block_hash(q.quorum_hash().as_bytes()),
            list.height,
        );
    }
}

fn block_hash(bytes: &[u8; 32]) -> dashcore::BlockHash {
    dashcore::BlockHash::from_byte_array(*bytes)
}

/// The heights of the rotation cycles `list` holds, each its index-0 quorum's block on `node`,
/// ascending.
pub(super) fn rotated_cycle_heights(list: &ListView, node: &DashCoreNode) -> Vec<u32> {
    let mut heights: Vec<u32> = quorums_of(list, LLMQType::LlmqtypeTestDIP0024)
        .filter(|(q, _)| q.quorum_index() == Some(0))
        .map(|(q, _)| {
            let hash = block_hash(q.quorum_hash().as_bytes()).to_string();
            let header = node.try_rpc_call("getblockheader", &[hash.into()]);
            header.and_then(|h| h["height"].as_u64()).expect("getblockheader") as u32
        })
        .collect();
    heights.sort_unstable();
    heights.dedup();
    heights
}

/// [`rotated_cycle_heights`] on the controller, from the blocking pool.
pub(super) async fn cycle_heights(ctx: &mut TestContext, list: &ListView) -> Vec<u32> {
    let list = list.clone();
    ctx.blocking(move |mn| rotated_cycle_heights(&list, &mn.controller)).await
}

/// Waits until the owner's newest list holds a rotation cycle above `min_cycle_height`, every
/// rotated quorum `Verified`, and returns the list's height.
pub(super) async fn wait_for_rotated_cycle_above(
    status: &mut watch::Receiver<MnStatus>,
    ctx: &mut TestContext,
    min_cycle_height: u32,
    timeout_secs: u64,
) -> u32 {
    let deadline = time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let list = status.borrow_and_update().snapshot.list.clone();
        if let Some(list) = list {
            let mut rotated = quorums_of(&list, LLMQType::LlmqtypeTestDIP0024);
            let verified = rotated.all(|(_, s)| matches!(s, Some(QuorumState::Verified(_))));
            let newest = cycle_heights(ctx, &list).await.last().copied();
            if verified && newest.is_some_and(|h| h > min_cycle_height) {
                tracing::info!(
                    "list {} holds a verified rotation cycle at {newest:?}",
                    list.height
                );
                return list.height;
            }
        }
        match time::timeout_at(deadline, status.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => panic!("the masternode owner stopped"),
            Err(_) => panic!(
                "Timeout waiting for a verified rotation cycle above height {min_cycle_height}: {:?}",
                status.borrow().snapshot.list.as_ref().map(|l| l.height)
            ),
        }
    }
}

/// Waits until `pick` picks something out of the client's progress, and returns it.
async fn wait_for_progress<T>(
    progress_receiver: &mut watch::Receiver<SyncProgress>,
    timeout_secs: u64,
    what: &str,
    pick: impl Fn(&SyncProgress) -> Option<T>,
) -> T {
    if let Some(picked) = pick(&progress_receiver.borrow_and_update()) {
        return picked;
    }

    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                let progress = progress_receiver.borrow();
                panic!("Timeout waiting for {what}. Current progress: {:?}", progress);
            }
            result = progress_receiver.changed() => {
                if result.is_err() {
                    panic!("Progress channel closed");
                }
                if let Some(picked) = pick(&progress_receiver.borrow_and_update()) {
                    return picked;
                }
            }
        }
    }
}

/// Wait for masternode sync to reach Synced state.
pub(super) async fn wait_for_masternode_sync(
    progress_receiver: &mut watch::Receiver<SyncProgress>,
    timeout_secs: u64,
) -> MasternodesProgress {
    let progress = wait_for_progress(progress_receiver, timeout_secs, "masternode sync", |p| {
        p.masternodes().ok().filter(|m| m.state() == SyncState::Synced).cloned()
    })
    .await;
    tracing::info!("Masternode sync complete at height {}", progress.current_height());
    progress
}

/// Wait for filter-header sync to reach Synced state.
pub(super) async fn wait_for_filter_headers_sync(
    progress_receiver: &mut watch::Receiver<SyncProgress>,
    timeout_secs: u64,
) -> FilterHeadersProgress {
    wait_for_progress(progress_receiver, timeout_secs, "filter-header sync", |p| {
        p.filter_headers().ok().filter(|f| f.state() == SyncState::Synced).cloned()
    })
    .await
}

/// Wait for the MasternodeStateUpdated sync event.
pub(super) async fn wait_for_mn_state_event(
    event_receiver: &mut broadcast::Receiver<SyncEvent>,
    timeout_secs: u64,
) -> u32 {
    wait_for_mn_state_event_above(event_receiver, 0, timeout_secs).await
}

/// Wait for a MasternodeStateUpdated event at a height strictly above `min_height`.
pub(super) async fn wait_for_mn_state_event_above(
    event_receiver: &mut broadcast::Receiver<SyncEvent>,
    min_height: u32,
    timeout_secs: u64,
) -> u32 {
    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                panic!(
                    "Timeout waiting for MasternodeStateUpdated above height {}",
                    min_height
                );
            }
            result = event_receiver.recv() => {
                match result {
                    Ok(SyncEvent::MasternodeStateUpdated { height, .. }) if height > min_height => {
                        tracing::info!("MasternodeStateUpdated at height {} (above {})", height, min_height);
                        return height;
                    }
                    Ok(SyncEvent::MasternodeStateUpdated { height, .. }) => {
                        tracing::debug!("MasternodeStateUpdated at height {} (waiting for > {})", height, min_height);
                        continue;
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("Event receiver lagged by {} messages", n);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        panic!("Sync event channel closed");
                    }
                }
            }
        }
    }
}

/// Wait for an `InstantLockReceived` sync event for `txid` with the desired validation state.
///
/// Returns the received `InstantLock`. Ignores events for unrelated txids and events
/// whose `validated` flag does not match `want_validated`.
pub(super) async fn wait_for_instant_lock_received(
    event_receiver: &mut broadcast::Receiver<SyncEvent>,
    txid: Txid,
    want_validated: bool,
    timeout_secs: u64,
) -> InstantLock {
    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                panic!(
                    "Timeout waiting for InstantLockReceived(txid={}, validated={})",
                    txid, want_validated
                );
            }
            result = event_receiver.recv() => {
                match result {
                    Ok(SyncEvent::InstantLockReceived { instant_lock, validated })
                        if instant_lock.txid == txid && validated == want_validated =>
                    {
                        tracing::info!(
                            "InstantLockReceived(txid={}, validated={})",
                            txid, validated
                        );
                        return instant_lock;
                    }
                    Ok(SyncEvent::InstantLockReceived { instant_lock, validated }) => {
                        tracing::debug!(
                            "Ignoring InstantLockReceived(txid={}, validated={}) — waiting for txid={} validated={}",
                            instant_lock.txid, validated, txid, want_validated
                        );
                        continue;
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("Sync event receiver lagged by {} messages", n);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        panic!("Sync event channel closed");
                    }
                }
            }
        }
    }
}

/// Wait for every txid in `txids` to be surfaced by the wallet as
/// chainlock-finalized, via either a
/// [`WalletEvent::ChainLockProcessed`] event whose
/// `locked_transactions` includes the txid (across any account) or a
/// [`WalletEvent::BlockProcessed`] event with `chain_lock = Some(..)`
/// whose `inserted` / `updated` list includes the txid.
///
/// A single event can cover multiple txids at once (e.g. one chainlock
/// promotes several `InBlock` records into `InChainLockedBlock` in one
/// pass, or one chainlocked block contains several IS-locked txs that
/// confirm together), which is why this consumes the receiver in a
/// loop until every txid has been observed.
pub(super) async fn wait_for_wallet_txs_chainlocked(
    event_receiver: &mut broadcast::Receiver<WalletEvent>,
    txids: &[Txid],
    timeout_secs: u64,
) {
    let mut pending: HashSet<Txid> = txids.iter().copied().collect();
    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    while !pending.is_empty() {
        tokio::select! {
            _ = &mut timeout => {
                panic!(
                    "Timeout waiting for chainlock finalization, {} txids still pending: {:?}",
                    pending.len(), pending,
                );
            }
            result = event_receiver.recv() => {
                match result {
                    Ok(WalletEvent::ChainLockProcessed {
                        chain_lock,
                        locked_transactions,
                        ..
                    }) => {
                        for finalized in locked_transactions.values().flatten() {
                            if pending.remove(finalized) {
                                tracing::info!(
                                    "Wallet ChainLockProcessed(chainlock_height={}, txid={})",
                                    chain_lock.block_height, finalized,
                                );
                            }
                        }
                    }
                    Ok(WalletEvent::BlockProcessed {
                        chain_lock: Some(cl),
                        inserted,
                        updated,
                        ..
                    }) => {
                        for record in inserted.iter().chain(updated.iter()) {
                            if pending.remove(&record.txid) {
                                tracing::info!(
                                    "Wallet BlockProcessed(chainlock_height={}, txid={})",
                                    cl.block_height, record.txid,
                                );
                            }
                        }
                    }
                    Ok(other) => {
                        tracing::debug!("Ignoring wallet event: {}", other);
                    }
                    Err(err) => {
                        panic!("Wallet event receiver failed: {}", err);
                    }
                }
            }
        }
    }
}

/// Single-txid variant of [`wait_for_wallet_txs_chainlocked`] that
/// also returns the chainlock height that drove the promotion. Use
/// this when the test asserts on the promotion height. Otherwise
/// prefer the plural form which consumes events more robustly.
pub(super) async fn wait_for_wallet_tx_chainlocked(
    event_receiver: &mut broadcast::Receiver<WalletEvent>,
    txid: Txid,
    timeout_secs: u64,
) -> u32 {
    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                panic!("Timeout waiting for ChainLockProcessed carrying txid {}", txid);
            }
            result = event_receiver.recv() => {
                match result {
                    Ok(WalletEvent::ChainLockProcessed {
                        chain_lock,
                        locked_transactions,
                        ..
                    }) if locked_transactions
                        .values()
                        .any(|txids| txids.contains(&txid)) =>
                    {
                        tracing::info!(
                            "Wallet ChainLockProcessed(chainlock_height={}, txid={})",
                            chain_lock.block_height, txid
                        );
                        return chain_lock.block_height;
                    }
                    Ok(WalletEvent::BlockProcessed {
                        chain_lock: Some(cl),
                        inserted,
                        updated,
                        ..
                    }) if inserted.iter().chain(updated.iter()).any(|r| r.txid == txid) =>
                    {
                        tracing::info!(
                            "Wallet BlockProcessed(chainlock_height={}, txid={})",
                            cl.block_height, txid
                        );
                        return cl.block_height;
                    }
                    Ok(other) => {
                        tracing::debug!("Ignoring wallet event: {}", other);
                        continue;
                    }
                    Err(err) => {
                        panic!("Wallet event receiver failed: {}", err);
                    }
                }
            }
        }
    }
}

/// Wait for a wallet event about `txid` whose `TransactionContext` matches `pred`.
///
/// Returns the matching context. Single-txid form of [`wait_for_wallet_txs_status`].
pub(super) async fn wait_for_wallet_tx_status<F>(
    event_receiver: &mut broadcast::Receiver<WalletEvent>,
    txid: Txid,
    pred: F,
    timeout_secs: u64,
) -> TransactionContext
where
    F: Fn(&TransactionContext) -> bool,
{
    wait_for_wallet_txs_status(event_receiver, &[txid], pred, timeout_secs).await.remove(0)
}

/// Wait until every txid has a wallet event whose `TransactionContext` matches `pred`, in any
/// order, and return the contexts in `txids` order.
///
/// Matches both `TransactionDetected` (first-time seen, predicate runs against
/// `record.context`) and `TransactionInstantLocked` (subsequent IS-lock application,
/// synthesized as `InstantSend(lock)` so the same predicate works). Events for other txids
/// are skipped.
pub(super) async fn wait_for_wallet_txs_status<F>(
    event_receiver: &mut broadcast::Receiver<WalletEvent>,
    txids: &[Txid],
    pred: F,
    timeout_secs: u64,
) -> Vec<TransactionContext>
where
    F: Fn(&TransactionContext) -> bool,
{
    let mut found: HashMap<Txid, TransactionContext> = HashMap::new();
    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    while found.len() < txids.len() {
        tokio::select! {
            _ = &mut timeout => {
                let pending: Vec<_> = txids.iter().filter(|t| !found.contains_key(*t)).collect();
                panic!("Timeout waiting for wallet event for txids {:?}", pending);
            }
            result = event_receiver.recv() => {
                let (txid, status) = match result {
                    Ok(WalletEvent::TransactionDetected { record, .. }) => {
                        (record.txid, record.context.clone())
                    }
                    Ok(WalletEvent::TransactionInstantLocked { txid, instant_lock, .. }) => {
                        (txid, TransactionContext::InstantSend(instant_lock))
                    }
                    Ok(other) => {
                        tracing::debug!("Ignoring wallet event: {}", other);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("Wallet event receiver lagged by {} messages", n);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        panic!("Wallet event channel closed");
                    }
                };
                if txids.contains(&txid) && !found.contains_key(&txid) && pred(&status) {
                    tracing::info!("Wallet event matched (txid={}, context={})", txid, status);
                    found.insert(txid, status);
                }
            }
        }
    }
    txids.iter().map(|txid| found.remove(txid).expect("every txid was found")).collect()
}

#[tokio::test(start_paused = true)]
async fn wallet_txs_status_takes_the_txids_in_any_order() {
    let txid = |n: u8| Txid::from_byte_array([n; 32]);
    let locked = |n: u8| WalletEvent::TransactionInstantLocked {
        wallet_id: [0; 32],
        txid: txid(n),
        instant_lock: InstantLock {
            txid: txid(n),
            ..InstantLock::default()
        },
        balance: Default::default(),
        account_balances: BTreeMap::new(),
    };
    let (tx, mut rx) = broadcast::channel(8);
    for n in [2, 9, 3, 1] {
        tx.send(locked(n)).unwrap();
    }
    let contexts = wait_for_wallet_txs_status(
        &mut rx,
        &[txid(1), txid(2), txid(3)],
        |ctx| matches!(ctx, TransactionContext::InstantSend(_)),
        5,
    )
    .await;
    let locked_txids: Vec<_> = contexts
        .iter()
        .map(|ctx| match ctx {
            TransactionContext::InstantSend(lock) => lock.txid,
            other => panic!("not an InstantSend context: {}", other),
        })
        .collect();
    assert_eq!(locked_txids, [txid(1), txid(2), txid(3)]);
}

/// Wait for `InstantSendProgress::valid()` to reach at least `min_valid`.
pub(super) async fn wait_for_instantsend_valid_at_least(
    progress_receiver: &mut watch::Receiver<SyncProgress>,
    min_valid: u32,
    timeout_secs: u64,
) {
    {
        let progress = progress_receiver.borrow();
        if let Ok(is_progress) = progress.instantsend() {
            if is_progress.valid() >= min_valid {
                return;
            }
        }
    }

    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                let progress = progress_receiver.borrow();
                panic!(
                    "Timeout waiting for InstantSendProgress.valid >= {}. Current: {:?}",
                    min_valid, progress.instantsend().ok()
                );
            }
            result = progress_receiver.changed() => {
                if result.is_err() {
                    panic!("Progress channel closed");
                }
                let progress = progress_receiver.borrow_and_update().clone();
                if let Ok(is_progress) = progress.instantsend() {
                    if is_progress.valid() >= min_valid {
                        return;
                    }
                }
            }
        }
    }
}

/// Wait for validated ChainLock progress to reach at least `min_height`.
pub(super) async fn wait_for_chainlock_height_at_least(
    progress_receiver: &mut watch::Receiver<SyncProgress>,
    min_height: u32,
    timeout_secs: u64,
) -> u32 {
    {
        let progress = progress_receiver.borrow();
        if let Ok(chainlock_progress) = progress.chainlocks() {
            let height = chainlock_progress.best_validated_height();
            if height >= min_height {
                return height;
            }
        }
    }

    let timeout = time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                panic!("Timeout waiting for ChainLock height >= {}", min_height);
            }
            result = progress_receiver.changed() => {
                if result.is_err() {
                    panic!("Progress channel closed");
                }
                let progress = progress_receiver.borrow_and_update().clone();
                if let Ok(chainlock_progress) = progress.chainlocks() {
                    let height = chainlock_progress.best_validated_height();
                    if height >= min_height {
                        return height;
                    }
                }
            }
        }
    }
}
