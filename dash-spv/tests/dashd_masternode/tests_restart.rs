//! A2: the masternode state survives a restart from its rows alone (SB15 S9).
//!
//! Each session waits until the owner owes nothing before it stops, so a restart has no request
//! left from the session before (ruling Q3 (a); `a4b1e1e9c0` dropped a count that ran without it).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use dash_evo::llmq::SIGN_HEIGHT_OFFSET;
use dash_kv::KvRead;
use dash_mnlist::QuorumState;
use dash_spv::client::chain::{MnRequestKind, MnRequestPhase};
use dash_spv::test_utils::{SpvStore, Subscriber};
use dashcore::sml::llmq_type::LLMQType;
use dashcore::QuorumHash;
use tokio::time;

use super::helpers::{quorums_of, wait_for_chainlock_height_at_least, wait_for_masternode_sync};
use super::setup::{
    create_and_start_client, create_dummy_wallet, create_mn_test_config, owes_nothing, refused,
    restarted, settled, TestContext, SYNC_TIMEOUT,
};

/// The old engine's snapshot directory, which S8 removed.
const OLD_ENGINE_DIR: &str = "mn_engine";

/// A table's tag and a row's key.
type RowKey = (u8, Vec<u8>);
/// The engine's rows, by table and key.
type Rows = BTreeMap<RowKey, Vec<u8>>;
/// A stored locator: the block hash and height.
type Locator = Option<([u8; 32], u32)>;

/// Every row of the masternode engine's three tables in the stopped client's store, and its
/// locator.
fn mn_rows(root: &Path) -> (Rows, Locator) {
    let store = SpvStore::open(root).expect("the SPV store reopens after a stop");
    let inner = store.store();
    let read = inner.mn_read();
    let cfs = Subscriber::MN_CFS;
    let mut rows = BTreeMap::new();
    for (tag, cf) in [(0, cfs.lists), (1, cfs.quorums), (2, cfs.snapshots)] {
        for row in read.iter_prefix(cf, &[]) {
            let (key, value) = row.expect("a masternode row");
            rows.insert((tag, key), value);
        }
    }
    let locator = inner.locator(Subscriber::Masternodes).expect("the locator reads");
    (rows, locator)
}

/// The list rows' heights: their keys are `L` ‖ height (big-endian) ‖ block hash.
fn list_heights(rows: &Rows) -> BTreeSet<u32> {
    rows.keys()
        .filter(|(tag, key)| *tag == 0 && key.first() == Some(&b'L'))
        .map(|(_, key)| u32::from_be_bytes(key[1..5].try_into().expect("a height")))
        .collect()
}

/// Sync, wait until the owner owes nothing, stop. A restart with its only peer refused reads the
/// same list, each quorum's `QuorumState` and a lookup inside R from the rows; it owes nothing
/// and sends nothing. A restart with the peer sends no request until a new tip. Once the new
/// tip's ChainLock is validated, it has asked for the tip's diff once and, besides it, only the
/// set that ChainLock is checked against (tip − `SIGN_HEIGHT_OFFSET`), never a list the rows hold.
/// The two requests come in either order: the header and the ChainLock reach the owner on separate
/// paths. No session writes the old engine's directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_answers_from_rows_without_network() {
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };
    let quorum_hash = ctx.mn_ctx.mine_dkg_cycle().expect("DKG cycle should succeed");
    let quorum_hash = QuorumHash::from_byte_array(quorum_hash.to_byte_array());
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);

    let mut handle = create_and_start_client(&config, create_dummy_wallet()).await;
    let log = handle.client.mn_request_log();
    wait_for_masternode_sync(&mut handle.progress_receiver, SYNC_TIMEOUT).await;
    let tip = ctx.mn_ctx.controller.get_block_count();
    let before = settled(&handle, tip).await;
    let list = before.snapshot.list.clone().expect("a list");
    assert!(
        quorums_of(&list, LLMQType::LlmqtypeTest)
            .any(|(q, s)| q.quorum_hash().as_bytes() == quorum_hash.as_byte_array()
                && matches!(s, Some(QuorumState::Verified(_)))),
        "the cycle's quorum is in the list, verified"
    );
    let lookup = handle
        .client
        .get_quorum_at_height(tip, LLMQType::LlmqtypeTest, quorum_hash)
        .await
        .expect("a lookup inside R is found");
    assert!(log.sent_count() > 0, "the first session's requests are logged");
    handle.shutdown().await;
    assert!(!ctx.storage_path().join(OLD_ENGINE_DIR).exists());

    let sent = log.sent_count();
    let handle = restarted(&refused(&config), &log).await;
    settled(&handle, tip).await;
    let after = owes_nothing(&handle, tip).await;
    let reloaded = after.snapshot.list.clone().expect("a list from the rows");
    assert_eq!(reloaded.quorums, list.quorums, "each quorum's state comes from the rows");
    assert_eq!(reloaded, list, "the list comes from the rows");
    let again = handle
        .client
        .get_quorum_at_height(tip, LLMQType::LlmqtypeTest, quorum_hash)
        .await
        .expect("the lookup is answered from the rows, with no peer");
    assert_eq!(again, lookup);
    assert_eq!(log.sent()[sent..], [], "nothing is sent with no peer");
    handle.shutdown().await;
    assert!(!ctx.storage_path().join(OLD_ENGINE_DIR).exists());
    let stored = list_heights(&mn_rows(ctx.storage_path()).0);

    let mut handle = restarted(&config, &log).await;
    wait_for_masternode_sync(&mut handle.progress_receiver, SYNC_TIMEOUT).await;
    settled(&handle, tip).await;
    owes_nothing(&handle, tip).await;
    time::sleep(Duration::from_secs(5)).await;
    assert_eq!(log.sent()[sent..], [], "no request before the first new tip");
    ctx.mn_ctx
        .mine_blocks_and_wait_for_chainlock(1, 60)
        .expect("dashd signs a ChainLock at the new tip");
    let next = tip + 1;
    settled(&handle, next).await;
    wait_for_chainlock_height_at_least(&mut handle.progress_receiver, next, SYNC_TIMEOUT).await;
    let new = log.sent()[sent..].to_vec();
    let tips: Vec<_> = new.iter().filter(|s| s.phase == MnRequestPhase::Tip).collect();
    assert_eq!(
        tips.iter().map(|s| (s.kind, s.target_height)).collect::<Vec<_>>(),
        [(MnRequestKind::MnListDiff, next)],
        "the new tip's diff is asked for once: {new:?}"
    );
    let scan = (MnRequestPhase::Engine, MnRequestKind::MnListDiff, next - SIGN_HEIGHT_OFFSET);
    let others: Vec<_> = new
        .iter()
        .filter(|s| s.phase != MnRequestPhase::Tip)
        .map(|s| (s.phase, s.kind, s.target_height))
        .collect();
    assert!(
        others.iter().all(|o| *o == scan),
        "besides it, only the set the new tip's ChainLock scans from: {new:?}"
    );
    assert!(
        new.iter().all(|s| !stored.contains(&s.target_height)),
        "no list the rows hold is asked for again ({stored:?}): {new:?}"
    );
    handle.shutdown().await;
    assert!(!ctx.storage_path().join(OLD_ENGINE_DIR).exists());
}

/// r3: blocks past H_keep that change no masternode state, then a stop and a restart with the
/// peer refused. The rows the tip-only retention pruned stay absent, nothing is rewritten, and
/// the locator stays the tip before the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_after_tip_only_retention() {
    let Some(ctx) = TestContext::new(true).await else {
        return;
    };
    let config = create_mn_test_config(ctx.storage_path().to_path_buf(), &ctx.mn_ctx);
    let controller = &ctx.mn_ctx.controller;

    let mut handle = create_and_start_client(&config, create_dummy_wallet()).await;
    let log = handle.client.mn_request_log();
    let h_keep = handle.client.llmq_config().h_keep();
    wait_for_masternode_sync(&mut handle.progress_receiver, SYNC_TIMEOUT).await;
    let start = controller.get_block_count();
    let first = settled(&handle, start).await;
    handle.shutdown().await;
    let (rows, locator) = mn_rows(ctx.storage_path());
    let start_hash = controller.get_best_block_hash().to_byte_array();
    assert_eq!(locator, Some((start_hash, start)));

    let handle = restarted(&config, &log).await;
    let grown = h_keep + 8;
    controller.generate_blocks(u64::from(grown), &controller.get_new_address());
    let tip = start + grown;
    let last = settled(&handle, tip).await;
    let (list, last_list) =
        (first.snapshot.list.clone().unwrap(), last.snapshot.list.clone().unwrap());
    assert_eq!(
        (last_list.sml.clone(), last_list.quorums.clone()),
        (list.sml, list.quorums),
        "the blocks change no masternode state"
    );
    handle.shutdown().await;
    let (kept, locator) = mn_rows(ctx.storage_path());
    let tip_hash = controller.get_best_block_hash().to_byte_array();
    assert_eq!(locator, Some((tip_hash, tip)), "the locator is the tip before the stop");
    let pruned: BTreeSet<_> = rows.keys().filter(|k| !kept.contains_key(k)).collect();
    let horizon = tip - h_keep;
    let below: Vec<_> = list_heights(&rows).difference(&list_heights(&kept)).copied().collect();
    assert!(
        !below.is_empty() && below.iter().all(|h| *h < horizon),
        "the retention dropped the lists below tip − H_keep ({horizon}) only: {:?} → {:?}",
        list_heights(&rows),
        list_heights(&kept)
    );

    let sent = log.sent_count();
    let handle = restarted(&refused(&config), &log).await;
    settled(&handle, tip).await;
    let reopened = owes_nothing(&handle, tip).await;
    assert_eq!(reopened.snapshot.list, last.snapshot.list);
    assert_eq!(log.sent()[sent..], [], "nothing is sent with no peer");
    handle.shutdown().await;
    let (reread, locator) = mn_rows(ctx.storage_path());
    assert_eq!(locator, Some((tip_hash, tip)));
    assert_eq!(reread, kept, "the pruned rows stay absent and nothing is rewritten");
    assert!(pruned.iter().all(|k| !reread.contains_key(*k)));
    assert!(!ctx.storage_path().join(OLD_ENGINE_DIR).exists());
}
