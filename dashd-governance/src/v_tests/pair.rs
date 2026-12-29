//! A masternode's governance tip on a real V: the paired listener leaves the tip to the signer's
//! command, and the trigger the signer builds is the payee's of V's list at the tip.

use dash_governance::manager::StoreState;
use dash_governance::object::{PROPOSAL, TRIGGER};
use dash_governance::tally::VoteInstance;
use dashd_chainstate::chain::Blocking;

use super::*;
use crate::operator::label::LabelOperator;
use crate::signer::GovSigner;

/// On a masternode the listener posts no queued tip, and of startup's two kicks only the one
/// before `Init` arms the masternode, which Core sends to `CDSNotificationInterface` alone; the
/// signer's command carries the rest.
// Core: init.cpp:2485-2491, :2583-2592; active/context.cpp:110-112
#[test]
fn a_paired_listener_posts_only_startup_s_first_kick() {
    let mut rig = Rig::start(true);
    let view = rig.v.view_handle();
    let dmn: Arc<dyn DmnTip> = rig.fixed.clone();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listener = GovernanceListener::new(Arc::clone(&rig.handle), dmn, view);
    let paired = Arc::new(listener.paired(Arc::clone(&armed)));
    rig.signals.register(paired.clone());
    let posted = rig.exec.next_id();
    rig.extend(0, OUTPUT_VALUE);
    rig.signals.sync(&mut Blocking).expect("the signals ran");
    rig.drain_v();
    assert_eq!(rig.exec.next_id(), posted, "no queued tip");
    assert_eq!(rig.cached(), (SB - 2) as i32);

    for _ in 0..2 {
        rig.v.initialize_current_block_tip().recv().expect("V");
        wait_until("V runs the posted commands", || rig.exec.idle());
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    assert_eq!(rig.exec.next_id(), posted + 1, "one kick");
    assert_eq!(rig.cached(), (SB - 1) as i32);
    rig.assert_running();
}

fn pro_tx(n: u32) -> [u8; 32] {
    *testkit::numbered(n).pro_tx_hash.as_bytes()
}

/// The superblock's one approved proposal, voted YES-FUNDING by `numbered(2)`.
fn approve(rig: &Rig) {
    let (obj, _) = proposal(1);
    let hash = object::hash(&obj);
    let mut state = ObjectState::new(PROPOSAL, hash);
    let yes = VoteInstance {
        outcome: vote::OUTCOME_YES,
        last_update: 0,
        creation_time: 0,
    };
    let current = BTreeMap::from([(vote::SIGNAL_FUNDING, yes)]);
    state.current.insert(outpoint_key(&testkit::numbered(2).collateral), current);
    let mut store = StoreState::default();
    store.objects.insert(hash, (obj, state));
    let mut m = rig.handle.state_for_test();
    m.import_state(store);
    m.init_on_load(&clock(), rig.handle.params());
}

/// The triggers `numbered(n)` signed.
fn triggers_of(rig: &Rig, n: u32) -> usize {
    let outpoint = testkit::numbered(n).collateral;
    let m = rig.handle.state_for_test();
    let objects = m.all_newer_than(0, false);
    objects
        .into_iter()
        .filter(|o| object::object_type(o) == TRIGGER && o.masternode_outpoint() == outpoint)
        .count()
}

/// The first payee of V's list at `h`.
fn payee_at(rig: &Rig, h: u32) -> [u8; 32] {
    let id = rig.id(h);
    let list = rig.v.query(move |q| q.evo_view().list_for_block(id)).recv().expect("V");
    let rules = PayeeRules {
        v19: false,
        mn_rr: false,
    };
    *list.expect("a list").payee(rules).expect("a payee").pro_tx_hash.as_bytes()
}

/// In the superblock's maturity window, V's lists at the tip and at its parent name different
/// first payees: the parent's payee builds no trigger, the tip's builds it, from the one command
/// the masternode's tip posts.
// Core: governance/signing.cpp:138-158, :325-338; evo/deterministicmns.cpp:200-206
#[test]
fn the_trigger_is_built_by_the_payee_of_the_list_at_the_tip() {
    let tip = SB - 1;
    let mut rig = Rig::with(Cfg {
        dip3: true,
        shifted_from: Some(tip),
        ..Cfg::default()
    });
    approve(&rig);
    rig.extend(0, OUTPUT_VALUE);
    assert_eq!(rig.height(), tip);
    let (parent_payee, tip_payee) = (payee_at(&rig, tip - 1), payee_at(&rig, tip));
    assert_eq!((parent_payee, tip_payee), (pro_tx(1), pro_tx(2)));
    for n in [1, 2] {
        let operator = Arc::new(LabelOperator::with_key(operator_key(n)));
        operator.set_identity(Some((pro_tx(n), testkit::numbered(n).collateral)));
        let signer = GovSigner::new(Arc::clone(&rig.handle), operator);
        let done = off_v(move || signer.updated_block_tip_with_governance(tip as i32));
        assert!(done.expect("ran").is_some());
    }
    assert_eq!((triggers_of(&rig, 1), triggers_of(&rig, 2)), (0, 1));
    assert_eq!(rig.cached(), tip as i32);
    rig.assert_running();
}
