//! G2 on the tip path (CH3 §2.17, D31; DEC-1874): a refused block waits. V does not stop, the
//! block stays `HAVE_DATA`, unfailed and a candidate, and the tip stays at its parent until a
//! ChainLock covers it, through V's ChainLock path. Only a helper without governance meets it; a
//! node's always has governance and asks SP1's sync state
//! (`a_disabled_node_checks_bounds_only_where_g2_waited` here,
//! `a_fallen_behind_node_checks_bounds_only_until_it_is_synced_again` in dashd-governance).

use dash_chain::Status;
use dash_consensus::params::genesis_block;
use dash_consensus::subsidy::{
    SubsidyParams, block_subsidy_inner, genesis_reward, superblock_payments_limit,
};
use tracing::Level;

use super::super::abc::Q::{self, Connected, Tip};
use super::super::failure::tip;
use super::super::locks::{intake, lock, record, settle};
use super::*;
use crate::chain::ShutdownFlag as _;

/// The queued `BlockConnected`s and `UpdatedBlockTip`s, in order.
#[derive(Default)]
struct Signals(Mutex<Vec<Q>>);

impl Signals {
    fn watch(rig: &Rig) -> Arc<Signals> {
        rig.sync();
        let s = Arc::new(Signals::default());
        rig.signals.register(s.clone());
        s
    }

    fn take(&self, rig: &Rig) -> Vec<Q> {
        rig.sync();
        std::mem::take(&mut *self.0.lock().expect("signals"))
    }
}

impl ValidationInterface for Signals {
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        self.0.lock().expect("signals").push(Tip(new, fork, ibd));
    }

    fn block_connected(&self, _: &Arc<Block>, id: BlockId) -> crate::chain::Cont {
        self.0.lock().expect("signals").push(Connected(id));
        crate::chain::Cont::Done
    }
}

/// `last` (on `parent`, the tip) waits on G2 with `msg`: its `BlockChecked` is the error, one
/// more warning on V's thread (`warned` before), nothing reported, no shutdown, and V still
/// serves.
fn assert_waiting(w: &World, last: &Mined, parent: &Mined, msg: &str, warned: usize) {
    let r = w.rig.submit(last);
    assert!(r.accepted, "{r:?}");
    assert_waits(w, last, parent, msg, warned + 1);
    let states = checked(&w.rig);
    assert_eq!(states.last(), Some(&(last.hash(), BlockState::Error(msg.to_owned()))));
}

/// The waiting state of `waiting` above `parent`, with `warned` warnings for it on V's thread.
fn assert_waits(w: &World, waiting: &Mined, parent: &Mined, msg: &str, warned: usize) {
    w.rig.assert_no_abort();
    assert!(w.sink.messages().is_empty(), "{:?}", w.sink.messages());
    assert!(!w.rig.shutdown.shutdown_requested(), "V is not stopping");
    let status = w.rig.status(waiting);
    assert!(status.has(Status::HAVE_DATA), "{status:?}");
    assert!(!status.has(Status::HAVE_UNDO) && !status.has(Status::FAILED_MASK), "{status:?}");
    assert_eq!(tip(&w.rig), w.rig.id(parent));
    assert_eq!(coins_at(&w.coins), Some(parent.hash()));
    let id = w.rig.id(waiting);
    assert!(w.rig.idx(move |ix| ix.candidates().any(|c| c == id)), "still a candidate");
    let line = format!("ConnectTip: ConnectBlock {} failed, {msg}", waiting.hash());
    assert_eq!(levels_on(w.rig.v_thread(), &line), vec![Level::WARN; warned]);
}

/// G2 at step 19: the interim helper's refusal waits.
#[test]
fn g2_waits_where_the_helper_cannot_judge() {
    install_accept_log();
    let p = regtest();
    let g = Mined::genesis(&p);
    let b1 = block_on(&p, &g, vec![]);
    let msg = g2_refusal_text(&p, &at(&b1), INTERIM_REFUSAL);
    assert!(msg.ends_with(" is not built; waiting for a ChainLock at or above 1"));
    let w = world(Setup {
        helper: Scripted {
            interim_at: Some(1),
            ..Scripted::default()
        },
        node_stop: true,
        ..Setup::default()
    });
    assert_waiting(&w, &b1, &g, &msg, 0);
}

/// Regtest's chain where heights 2 to 9 are inside an old-budget payment window
/// (`masternode/payments.cpp:262-295`): governance heights.
fn budget_from_2() -> Arc<ChainSetup> {
    let mut p = (*regtest()).clone();
    p.consensus.budget_payments_start_block = 2u32.into();
    let p = Arc::new(p);
    assert!(!is_governance_height(&p, 1) && is_governance_height(&p, 2));
    assert!(is_governance_height(&p, 3));
    p
}

/// `NodeHelper` under `guard`, ten minutes after genesis (its tip younger than -maxtipage: out
/// of IBD) unless `after_genesis` says otherwise, wired to stop as the node does.
fn node_setup(
    p: &Arc<ChainSetup>,
    guard: GuardScope,
    after_genesis: Option<i64>,
    stores: Option<Stores>,
) -> Setup {
    Setup {
        params: Some(p.clone()),
        node_helper: true,
        guard: Some(guard),
        after_genesis,
        stores,
        node_stop: true,
        ..Setup::default()
    }
}

/// A world with SPORK_19 on.
fn cl_world(setup: Setup) -> World {
    world_with(setup, |cfg| RigConfig {
        chainlocks: true,
        ..cfg
    })
}

/// G2 through the production helper (CH3 §2.17, D31): `NodeHelper` refuses a governance height
/// no ChainLock covers on a live network out of IBD, and the block waits; the same block connects
/// under the declared regime (regtest's) and in IBD.
#[test]
fn g2_through_node_helper_waits_only_live_and_out_of_ibd() {
    install_accept_log();
    let p = budget_from_2();
    let g = Mined::genesis(&p);
    let b1 = block_on(&p, &g, vec![]);
    let b2 = block_on(&p, &b1, vec![]);
    let msg = g2_refusal_text(&p, &at(&b2), INTERIM_REFUSAL);
    let w = world(node_setup(&p, GuardScope::Live, Some(600), None));
    w.rig.accept(&b1);
    assert_waiting(&w, &b2, &b1, &msg, 0);
    for (guard, after_genesis) in [(GuardScope::Declared, Some(600)), (GuardScope::Live, None)] {
        let w = world(node_setup(&p, guard, after_genesis, None));
        w.rig.accept(&b1);
        w.rig.accept(&b2);
        w.rig.assert_no_abort();
    }
}

/// [`budget_from_2`] with superblocks from 20: old-budget windows at 2 to 9, a superblock at 20.
fn budget_from_2_superblock_at_20() -> Arc<ChainSetup> {
    let mut p = (*budget_from_2()).clone();
    p.consensus.superblock_start.0 = 20u32.into();
    let p = Arc::new(p);
    let governance: Vec<u32> = (1..=21).filter(|&h| is_governance_height(&p, h)).collect();
    assert_eq!(governance, [2, 3, 4, 5, 6, 7, 8, 9, 20]);
    p
}

/// A `-disablegovernance` node's helper, live, out of IBD, with SP1 `synced` or not.
fn disabled_node(p: &Arc<ChainSetup>, synced: bool) -> Setup {
    Setup {
        disabled_gov: Some(Arc::new(move || synced)),
        ..node_setup(p, GuardScope::Live, Some(600), None)
    }
}

/// The block on `parent` whose coinbase pays `value`.
fn paying(p: &ChainSetup, parent: &Mined, value: Amount) -> Mined {
    with_coinbase(p, parent, coinbase_tx(parent.height + 1, 1, 0, value), vec![])
}

/// `GetBlockSubsidy` of the block on `parent` (the reward of an empty block) and its
/// `GetPaymentsLimit`.
fn reward_on(p: &ChainSetup, parent: &Mined) -> (Amount, Amount) {
    let genesis = genesis_reward(&genesis_block(p)).expect("a genesis reward");
    let sp = SubsidyParams::from_chain_params(p, genesis).expect("subsidy parameters");
    let h = parent.height + 1;
    let v20 = h >= p.consensus.deployment_height(BuriedDeployment::V20).to_u32();
    let prev = i32::try_from(parent.height).expect("small");
    let reward = block_subsidy_inner(parent.block.header().bits(), prev, v20, &sp).expect("reward");
    let limit = superblock_payments_limit(prev + 1, &sp).expect("a payments limit");
    (reward, limit)
}

/// `m` arrives and its `BlockChecked` state is `want`; a valid `m` becomes the tip.
fn assert_checked(w: &World, m: &Mined, want: &BlockState) {
    let state = last_state(w, std::slice::from_ref(m));
    assert_verdict(&state, want);
    if *want == BlockState::Valid {
        assert_eq!(tip(&w.rig), w.rig.id(m), "{} connects", m.height);
    }
}

/// Core with `-disablegovernance` (`init.cpp:1735`, `:2262-2263`): `LoadCache` never runs, so the
/// superblock manager's `IsValid()` stays false (`governance/superblock.h:151`,
/// `governance/governance.cpp:110`), and masternode sync still finishes: its governance asset ends
/// at once at the governance manager's `!IsValid()` (`governance/governance.h:279`,
/// `node/sync_manager.cpp:239-243`). Where G2 waited, a live block out of IBD that no ChainLock
/// covers gets the bounds checks of `IsBlockValueValid` (`masternode/payments.cpp:279-294`,
/// `:349-360`): synced, the block reward in an old-budget window and the superblock maximum at a
/// superblock height; unsynced (`NoCheck`, `evo/chainhelper.cpp:47-58`), any value in an old-budget
/// window, and above the block reward up to the superblock maximum at a superblock height
/// (`:349-360`).
// Core: v24.0.6 src/masternode/payments.cpp:313-390
#[test]
fn a_disabled_node_checks_bounds_only_where_g2_waited() {
    install_accept_log();
    let p = budget_from_2_superblock_at_20();
    let amount = reject(BlockValidationResult::Unset, "bad-cb-amount");

    let w = world(disabled_node(&p, true));
    let b1 = block_on(&p, &w.rig.genesis, vec![]);
    w.rig.accept(&b1);
    let (reward, _) = reward_on(&p, &b1);
    let b2 = paying(&p, &b1, reward);
    assert_checked(&w, &b2, &BlockState::Valid);
    let (reward, _) = reward_on(&p, &b2);
    assert_checked(&w, &paying(&p, &b2, reward + 1), &amount);
    let b3 = paying(&p, &b2, reward);
    assert_checked(&w, &b3, &BlockState::Valid);
    let rest = chain_on(&p, &b3, 16);
    connect_each(&w, &rest);
    let b19 = rest.last().expect("b19");
    let (reward, limit) = reward_on(&p, b19);
    assert!(limit > 1, "{limit}");
    assert_checked(&w, &paying(&p, b19, reward + limit + 1), &amount);
    assert_checked(&w, &paying(&p, b19, reward + 1), &BlockState::Valid);
    let g2 =
        |w: &World| lines_on(w.rig.v_thread()).into_iter().any(|l| l.contains(INTERIM_REFUSAL));
    assert!(!g2(&w), "no G2 text");
    w.rig.assert_no_abort();

    let w = world(disabled_node(&p, false));
    w.rig.accept(&b1);
    let (reward, _) = reward_on(&p, &b1);
    let over = paying(&p, &b1, reward + 1);
    assert_checked(&w, &over, &BlockState::Valid);
    let unsynced = chain_on(&p, &over, 17);
    connect_each(&w, &unsynced);
    let b19 = unsynced.last().expect("b19");
    let (reward, limit) = reward_on(&p, b19);
    let within = paying(&p, b19, reward + 1);
    assert_checked(&w, &within, &BlockState::Valid);
    super::disconnect::invalidate(&w, &within);
    assert_eq!(tip(&w.rig), w.rig.id(b19));
    assert_checked(&w, &paying(&p, b19, reward + limit + 1), &amount);
    assert!(!g2(&w), "no G2 text");
    w.rig.assert_no_abort();
}

/// DEC-1874 (a), (b): b2 waits at a governance height. b2 again, and b3 on it, retry b2 under
/// the same tip, ChainLock and IBD: it waits again without a `ConnectBlock` (no `BlockChecked`)
/// or another warning. A ChainLock on b2, recorded through V's ChainLock path while b2 is off the
/// active chain, retries it through EnforceBestChainLock's ABC: b2 connects as mined, and b3, a
/// governance height above the lock, waits in turn until a ChainLock on b3.
#[test]
fn g2_waits_for_a_chainlock_then_connects() {
    install_accept_log();
    let p = budget_from_2();
    let w = cl_world(node_setup(&p, GuardScope::Live, Some(600), None));
    let g = &w.rig.genesis;
    let b1 = block_on(&p, g, vec![]);
    let b2 = block_on(&p, &b1, vec![]);
    let b3 = block_on(&p, &b2, vec![]);
    let msg2 = g2_refusal_text(&p, &at(&b2), INTERIM_REFUSAL);
    let msg3 = g2_refusal_text(&p, &at(&b3), INTERIM_REFUSAL);
    w.rig.accept(&b1);
    assert_waiting(&w, &b2, &b1, &msg2, 0);
    // A duplicate and a new block re-run ABC, which meets b2 again.
    for m in [&b2, &b3] {
        assert!(w.rig.submit(m).accepted);
        assert_waits(&w, &b2, &b1, &msg2, 1);
        assert_eq!(checked(&w.rig), [], "no ConnectBlock");
    }
    assert!(w.rig.status(&b3).has(Status::HAVE_DATA));
    intake(&w.rig);
    assert!(record(&w.rig, &lock(&b2)), "the lock on an inactive block is recorded");
    settle(&w.rig);
    assert_eq!(tip(&w.rig), w.rig.id(&b2));
    assert_eq!(coins_at(&w.coins), Some(b2.hash()));
    assert!(w.rig.status(&b2).has(Status::HAVE_UNDO));
    assert_waits(&w, &b3, &b2, &msg3, 1);
    assert!(record(&w.rig, &lock(&b3)));
    settle(&w.rig);
    assert_eq!(tip(&w.rig), w.rig.id(&b3));
    assert_eq!(coins_at(&w.coins), Some(b3.hash()));
    w.rig.assert_no_abort();
    assert!(w.sink.messages().is_empty(), "{:?}", w.sink.messages());
}

/// `n` empty blocks on `parent`.
fn chain_on(p: &ChainSetup, parent: &Mined, n: usize) -> Vec<Mined> {
    let mut blocks: Vec<Mined> = Vec::new();
    for _ in 0..n {
        let next = block_on(p, blocks.last().unwrap_or(parent), vec![]);
        blocks.push(next);
    }
    blocks
}

/// Regtest's chain where only every third height is inside an old-budget payment window:
/// governance heights 3, 6 and 9.
fn budget_every_3() -> Arc<ChainSetup> {
    let mut p = (*regtest()).clone();
    p.consensus.budget_payments_start_block = 1u32.into();
    p.consensus.budget_payments_cycle_blocks = 3;
    p.consensus.budget_payments_window_blocks = 1;
    let p = Arc::new(p);
    let governance: Vec<u32> = (1..=6).filter(|&h| is_governance_height(&p, h)).collect();
    assert_eq!(governance, [3, 6]);
    p
}

/// DEC-1874 (m2): b2 and b3 in one ABC, b3 waiting: b2 stays connected, with its
/// `BlockConnected` and `UpdatedBlockTip`, and the tip is b2.
#[test]
fn g2_keeps_what_its_abc_connected_before_it() {
    install_accept_log();
    let p = budget_every_3();
    let w = world(node_setup(&p, GuardScope::Live, Some(600), None));
    let blocks = chain_on(&p, &w.rig.genesis, 3);
    let (b1, b2, b3) = (&blocks[0], &blocks[1], &blocks[2]);
    let msg = g2_refusal_text(&p, &at(b3), INTERIM_REFUSAL);
    w.rig.accept(b1);
    w.rig.headers(&blocks[1..]);
    // Its parent's data is missing: stored, not connected.
    assert!(w.rig.submit(b3).accepted);
    assert_eq!(tip(&w.rig), w.rig.id(b1));
    let a = Signals::watch(&w.rig);
    assert!(w.rig.submit(b2).accepted);
    let [i1, i2] = w.rig.ids_n(&blocks[..2]);
    assert_eq!(a.take(&w.rig), [Connected(i2), Tip(i2, Some(i1), false)]);
    assert_waits(&w, b3, b2, &msg, 1);
}

/// DEC-1874 (m2): a lock above the waiting block. While b2 waits, a ChainLock on b3 connects b2
/// and b3 in one ABC, EnforceBestChainLock's.
#[test]
fn g2_waits_until_a_lock_above_it_connects_both() {
    install_accept_log();
    let p = budget_from_2();
    let w = cl_world(node_setup(&p, GuardScope::Live, Some(600), None));
    let g = w.rig.genesis.clone();
    let b1 = block_on(&p, &g, vec![]);
    let b2 = block_on(&p, &b1, vec![]);
    let b3 = block_on(&p, &b2, vec![]);
    let msg = g2_refusal_text(&p, &at(&b2), INTERIM_REFUSAL);
    w.rig.accept(&b1);
    assert_waiting(&w, &b2, &b1, &msg, 0);
    assert!(w.rig.submit(&b3).accepted);
    intake(&w.rig);
    let a = Signals::watch(&w.rig);
    assert!(record(&w.rig, &lock(&b3)));
    settle(&w.rig);
    let [i1, i2, i3] = w.rig.ids_n(&[b1, b2, b3.clone()]);
    // One ABC, a step per block: each raises the work (`v:3676-3679` at v24.0.0).
    let want = [Connected(i2), Tip(i2, Some(i1), false), Connected(i3), Tip(i3, Some(i2), false)];
    assert_eq!(a.take(&w.rig), want);
    assert_eq!(tip(&w.rig), i3);
    assert_eq!(coins_at(&w.coins), Some(b3.hash()));
    w.rig.assert_no_abort();
}

/// `blocks` arrive one at a time and each becomes the tip.
fn connect_each(w: &World, blocks: &[Mined]) {
    for m in blocks {
        w.rig.accept(m);
        assert_eq!(tip(&w.rig), w.rig.id(m), "{} connects", m.height);
    }
}
