//! A8: the masternode pipeline from genesis on Core's default regtest, where DIP0003 activates at
//! 432 and no masternode ever registers. Heights come from the client's `LlmqConfig`.

use std::time::Duration;

use dash_chain::AnchorState;
use dash_evo::llmq::SIGN_HEIGHT_OFFSET;
use dash_kv::KvRead;
use dash_spv::client::chain::{MnRequestKind, MnRequestLog, MnRequestPhase, MnRequestSent};
use dash_spv::test_utils::Subscriber;
use tokio::time;

use super::setup::{config, fresh_node, mine_to, store, ClientHandle, Storage};

/// The tip below DIP0003 the store is Established at.
const EARLY_TIP: u32 = 20;
/// How far above A_q the chain grows before the restart.
const ABOVE_A_Q: u32 = 18;

/// `(kind, phase, target height)` of each request sent after the first `from`.
fn sent_since(log: &MnRequestLog, from: usize) -> Vec<(MnRequestKind, MnRequestPhase, u32)> {
    log.sent()[from..].iter().map(|s| (s.kind, s.phase, s.target_height)).collect()
}

/// Established at genesis with the tip at 20, below DIP0003: the request log is empty, the owner
/// holds no list and owes nothing, and the filter headers are stored before any quorum exists.
/// The store keeps no list or quorum row, its locator the tip. Restarted with the tip at A_q + 18,
/// the store opens Established, so no coverage runs: the owner sends one tip diff and its list
/// then follows each new tip with one tip diff per block (r3 `established_with_no_mn_rows_advances`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn established_below_dip3_then_restart_above_a_q() {
    let storage = Storage::new();
    let Some((node, addr)) = fresh_node(&storage.path("dashd")).await else {
        return;
    };
    mine_to(&node, EARLY_TIP);
    let config = config(storage.path("spv"), addr);

    let mut handle = ClientHandle::new(&config).await;
    let llmq = handle.client.llmq_config().clone();
    assert!(EARLY_TIP < llmq.dip3_height(), "{llmq:?}");
    let log = handle.client.mn_request_log();
    handle.run().await;
    handle.synced_at(EARLY_TIP).await;
    let status = handle.settled(EARLY_TIP).await;
    assert_eq!(status.snapshot.list, None, "no list below DIP0003");
    time::sleep(Duration::from_secs(2)).await;
    assert_eq!(log.sent(), [], "nothing is asked below DIP0003");
    handle.shutdown().await;
    {
        let store = store(&storage.path("spv"));
        let view = store.view();
        let meta = view.meta.expect("a meta");
        assert_eq!((meta.anchor.1, meta.anchor_state), (0, AnchorState::Established));
        assert_eq!(view.sub(Subscriber::FilterHeaders).hi, Some(EARLY_TIP));
        let locator = store.store().locator(Subscriber::Masternodes).expect("the locator reads");
        let early = node.get_block_hash(EARLY_TIP).to_byte_array();
        assert_eq!(locator, Some((early, EARLY_TIP)), "the retention ran at the tip");
        let read = store.store().mn_read();
        let cfs = Subscriber::MN_CFS;
        for (cf, tag) in
            [(cfs.lists, b'L'), (cfs.lists, b'B'), (cfs.lists, b'S'), (cfs.quorums, b'Q')]
        {
            assert_eq!(read.iter_prefix(cf, &[tag]).count(), 0, "no list or quorum row");
        }
    }

    let tip = llmq.a_q() + ABOVE_A_Q;
    mine_to(&node, tip);
    let mut handle = ClientHandle::new(&config).await;
    handle.client.set_mn_request_log(log.clone());
    handle.run().await;
    handle.synced_at(tip).await;
    let status = handle.settled(tip).await;
    let list = status.snapshot.list.clone().expect("the owner's list follows the tip");
    assert_eq!(list.height, tip);
    assert!(list.sml.is_empty() && list.quorums.is_empty(), "no masternode, no quorum");
    let sent = log.sent();
    assert_eq!(
        sent,
        [MnRequestSent {
            kind: MnRequestKind::MnListDiff,
            phase: MnRequestPhase::Tip,
            target_height: tip,
            base: None,
        }],
        "an Established store runs no coverage: one tip diff, with no list to base it on"
    );

    for next in [tip + 1, tip + 2] {
        let sent = log.sent_count();
        mine_to(&node, next);
        handle.settled(next).await;
        assert_eq!(
            sent_since(&log, sent),
            [(MnRequestKind::MnListDiff, MnRequestPhase::Tip, next)],
            "one tip diff per block, with no lock or query"
        );
    }
    handle.shutdown().await;
}

/// A fresh store with the tip at A_q + 18: the Candidate's coverage asks for exactly the lists
/// coverage of the tip needs, oldest = max(tip − H_keep, A_q) and newest = tip −
/// SIGN_HEIGHT_OFFSET (432 and 442 on Core's default regtest), then the Established owner one tip
/// diff to the tip. No masternode or quorum exists, and the subscribers ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn candidate_above_a_q_asks_coverage_then_tip() {
    let storage = Storage::new();
    let Some((node, addr)) = fresh_node(&storage.path("dashd")).await else {
        return;
    };
    let config = config(storage.path("spv"), addr);
    let mut handle = ClientHandle::new(&config).await;
    let llmq = handle.client.llmq_config().clone();
    let (a_q, h_keep) = (llmq.a_q(), llmq.h_keep());
    let tip = a_q + ABOVE_A_Q;
    mine_to(&node, tip);
    let log = handle.client.mn_request_log();
    handle.run().await;
    handle.synced_at(tip).await;
    let status = handle.settled(tip).await;
    let list = status.snapshot.list.clone().expect("the owner's list at the tip");
    assert!(list.sml.is_empty() && list.quorums.is_empty(), "no masternode, no quorum");
    let sent = log.sent();
    let (oldest, newest) = (tip.saturating_sub(h_keep).max(a_q), tip - SIGN_HEIGHT_OFFSET);
    assert_tip_bootstrap(&sent, oldest, newest, tip);
    assert!(
        sent.iter().all(|s| s.phase != MnRequestPhase::Engine),
        "coverage, then the tip: {sent:?}"
    );
    handle.shutdown().await;
}

/// The requests a store with no list sends at `tip`: `getmnlistd` to `oldest` and `newest`, in
/// one phase, then one tip diff to `tip`. Coverage's fetched lists are no base for the host
/// (D34), so the tip diff has none.
fn assert_tip_bootstrap(sent: &[MnRequestSent], oldest: u32, newest: u32, tip: u32) {
    let (lists, tips): (Vec<_>, Vec<_>) = sent.iter().partition(|s| s.phase != MnRequestPhase::Tip);
    let mut heights: Vec<_> = lists.iter().map(|s| s.target_height).collect();
    heights.sort_unstable();
    assert_eq!(heights, [oldest, newest], "{sent:?}");
    assert!(lists.iter().all(|s| s.kind == MnRequestKind::MnListDiff), "{sent:?}");
    let [tip_diff] = tips[..] else {
        panic!("one tip diff: {sent:?}");
    };
    assert_eq!(
        (tip_diff.kind, tip_diff.target_height, tip_diff.base),
        (MnRequestKind::MnListDiff, tip, None),
        "{sent:?}"
    );
    assert_eq!(sent.last(), Some(tip_diff), "the tip diff comes last: {sent:?}");
}
