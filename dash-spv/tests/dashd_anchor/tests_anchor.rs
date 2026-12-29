//! A4, regtest leg: anchor selection from packs built out of dashd's own headers and chain work,
//! on `TestChain::Full` (40,000 blocks, past regtest's first post-DGW pack height).

use std::sync::Arc;

use dash_chain::{AnchorPack, AnchorState, Work};
use dash_clock::MockClock;
use dash_evo::llmq::SIGN_HEIGHT_OFFSET;
use dash_spv::bridge::headers::{block_hash_to_base, header_to_base};
use dash_spv::client::chain::{MnRequestKind, MnRequestPhase};
use dash_spv::client::ClientConfig;
use dash_spv::test_utils::{DashCoreNode, DashdTestContext, TestChain};
use dashcore::block::Header;
use dashcore::consensus::encode::deserialize;

use super::setup::{store, ClientHandle, Storage};

/// dashd's header at `height`, serialized.
fn raw_header(node: &DashCoreNode, height: u32) -> Vec<u8> {
    let hash = node.get_block_hash(height).to_string();
    let raw = node.rpc_call("getblockheader", &[hash.into(), false.into()]);
    hex_conservative::decode_to_vec(raw.as_str().expect("hex")).expect("hex")
}

/// The pack at `height`: dashd's block hash and chain work there, and its 25 headers, oldest
/// first.
fn pack_at(node: &DashCoreNode, height: u32) -> AnchorPack {
    let headers: Vec<_> = (height - 24..=height)
        .map(|h| header_to_base(&deserialize::<Header>(&raw_header(node, h)).expect("a header")))
        .collect();
    let hash = node.get_block_hash(height);
    let verbose = node.rpc_call("getblockheader", &[hash.to_string().into()]);
    let work = hex_conservative::decode_to_vec(verbose["chainwork"].as_str().expect("chainwork"))
        .expect("hex");
    AnchorPack {
        height,
        hash: block_hash_to_base(&hash),
        chain_work: Work::from_bendian(work.try_into().expect("32 bytes")),
        headers: headers.try_into().expect("25 headers"),
    }
}

/// Syncs a client on `config` to `node`'s tip with `packs` in place of the embedded checkpoints,
/// stops it, and returns the height of the anchor it stored, checking that the store's meta and
/// the first header of its active chain are that pack's. With masternode sync on, it also waits
/// for the owner to settle at `tip` and checks that coverage ran: Coverage-phase `getmnlistd`s to
/// exactly the two `targets`, then one tip diff to `tip` with no base, and no Engine send.
async fn anchored(
    node: &DashCoreNode,
    config: &ClientConfig,
    packs: &[AnchorPack],
    tip: u32,
    targets: [u32; 2],
) -> u32 {
    let mut handle = ClientHandle::new(config).await;
    handle.client.set_anchor_packs(packs.to_vec());
    let log = handle.client.mn_request_log();
    handle.run().await;
    handle.synced_at(tip).await;
    if config.enable_masternodes {
        handle.settled(tip).await;
    }
    handle.shutdown().await;
    let store = store(&config.storage_path);
    let view = store.view();
    let meta = view.meta.expect("a meta");
    assert_eq!(meta.anchor_state, AnchorState::Established);
    let pack = packs.iter().find(|p| (p.hash, p.height) == meta.anchor).expect("a pack's anchor");
    let sent = log.sent();
    if config.enable_masternodes {
        let coverage: Vec<_> =
            sent.iter().filter(|s| s.phase == MnRequestPhase::Coverage).collect();
        assert!(coverage.iter().all(|s| s.kind == MnRequestKind::MnListDiff), "{sent:?}");
        let mut heights: Vec<_> = coverage.iter().map(|s| s.target_height).collect();
        heights.sort_unstable();
        heights.dedup();
        assert_eq!(heights, targets, "coverage asks for the lists the tip needs: {sent:?}");
        assert!(targets.iter().all(|t| *t >= pack.height), "on the anchored chain: {sent:?}");
        let last = sent.last().expect("a send");
        assert_eq!(
            (last.phase, last.kind, last.target_height, last.base),
            (MnRequestPhase::Tip, MnRequestKind::MnListDiff, tip, None),
            "one tip diff comes last: {sent:?}"
        );
        assert_eq!(sent.iter().filter(|s| s.phase == MnRequestPhase::Tip).count(), 1, "{sent:?}");
        assert!(sent.iter().all(|s| s.phase != MnRequestPhase::Engine), "{sent:?}");
    } else {
        assert_eq!(sent, [], "no masternode request with masternode sync off");
    }
    assert_eq!(view.active.lo, Some(pack.height), "the active chain starts at the pack's anchor");
    let lo = pack.height;
    let [(hash, raw)] = store.store().headers(lo..lo + 1).expect("the first header")[..] else {
        panic!("one header");
    };
    assert_eq!(hash, node.get_block_hash(lo).to_byte_array());
    assert_eq!(raw[..], raw_header(node, lo)[..], "the first stored header is the pack's");
    let anchor = header_to_base(&deserialize::<Header>(&raw).expect("a header"));
    assert_eq!(anchor, pack.headers[24]);
    pack.height
}

/// Three packs at or above `pow_dgw_height + 24`, with a mock clock whose time rule passes the
/// middle pack's anchor time and not the newest's: the client anchors at the middle pack. With a
/// birth height between the lower two, it anchors at the lowest. Masternode sync is off, so the
/// candidate establishes with no coverage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn candidate_from_test_packs() {
    selects_from_packs(false).await;
}

/// [`candidate_from_test_packs`] with masternode sync on: coverage runs on the chosen pack (the
/// chain has no masternode and no quorum) before the store establishes at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn candidate_from_test_packs_with_coverage() {
    selects_from_packs(true).await;
}

async fn selects_from_packs(masternodes: bool) {
    let Some(ctx) = DashdTestContext::new(TestChain::Full).await else {
        return;
    };
    let storage = Storage::new();
    let tip = ctx.initial_height;
    let probe = ClientConfig::regtest();
    let probe = ClientHandle::new(&probe.with_storage_path(storage.path("probe"))).await;
    let llmq = probe.client.llmq_config().clone();
    let floor = probe.client.chain_setup().consensus.pow_dgw_height.to_u32() + 24;
    let spacing = probe.client.chain_setup().consensus.pow_target_spacing;
    probe.shutdown().await;
    assert!(tip > floor + 2_000, "the chain reaches past the first pack height: {tip}");

    let heights = [floor, tip - 1_000, tip - 30];
    let packs: Vec<_> = heights.iter().map(|h| pack_at(&ctx.node, *h)).collect();
    let time = |p: &AnchorPack| i64::from(p.headers[24].time());
    assert!(time(&packs[0]) < time(&packs[1]) && time(&packs[1]) < time(&packs[2]));
    let age = spacing * 2 * i64::from(llmq.history_blocks());
    let targets = [tip.saturating_sub(llmq.h_keep()).max(llmq.a_q()), tip - SIGN_HEIGHT_OFFSET];
    let clock = Arc::new(MockClock::at(time(&packs[2]) - 1 + age));

    let config = |name: &str| {
        let mut config = ClientConfig::regtest().with_storage_path(storage.path(name));
        if !masternodes {
            config = config.without_masternodes();
        }
        config.peers.clear();
        config.add_peer(ctx.addr);
        config.clock = clock.clone();
        config
    };
    let newest_too_young = anchored(&ctx.node, &config("time"), &packs, tip, targets).await;
    assert_eq!(newest_too_young, heights[1], "the time rule skips the newest pack");

    let mut born = config("birth");
    born.start_from_height = Some(heights[1] - 1);
    let below_birth = anchored(&ctx.node, &born, &packs, tip, targets).await;
    assert_eq!(below_birth, heights[0], "a birth below a pack picks the lower one");
}
