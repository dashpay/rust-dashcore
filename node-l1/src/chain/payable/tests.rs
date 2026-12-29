use std::cell::Cell;
use std::sync::Arc;

use dash_dml::{Dmn, MnList};

use super::*;
use crate::chain::build::{Built, Input, Lock, TxPlan};
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use crate::chain::evo::EvoAt;
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::generate::{Gen, TEST_APPLY, TEST_PRECONDITION};
use crate::chain::intent::{Encoding, Intent};
use crate::chain::mutate::{Cx, EVO_BANK, Kept, TEST_KEPT};
use crate::chain::world::Coin;
use crate::chain::world::Outpoint;

/// S3's image world after one generated block of spends, and its generator; `None` without the
/// images.
fn s3_world() -> Option<(World, Gen)> {
    let img = match load_cut("S3") {
        Ok(img) => img,
        Err(LoadError::MissingDefault(_)) => return None,
        Err(e) => panic!("S3: {e}"),
    };
    let mut w = img.world(Schedule::S3);
    w.loaded();
    let era = img.require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let spends = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 1 << 3,
    };
    g.resolve(&mut w, &spends, &mut Census::default());
    w.tip = w.blocks.len() - 1;
    Some((w, g))
}

/// `w`'s tip state seeded with `left` payable masternodes: every valid one but the first `left`
/// is banned. Returns the first kept one's collateral outpoint.
fn leave_payable(w: &mut World, left: usize) -> Option<Outpoint> {
    let tip = w.tip;
    let height = i32::try_from(w.blocks[tip].height).expect("a height");
    let state = evo::state(w, tip).expect("the tip's state");
    let kept: Vec<Arc<Dmn>> = state.list.iter_valid().take(left).cloned().collect();
    assert_eq!(kept.len(), left, "{left} valid masternodes");
    let mut list = (*state.list).clone();
    for d in state.list.iter_valid().skip(left) {
        let mut hot = d.hot;
        hot.ban_if_not_banned(height);
        list.update_hot(&d.pro_tx_hash, hot).expect("updated");
    }
    assert_eq!(count(&list), left);
    let at = EvoAt {
        list: Arc::new(list),
        ..(*state).clone()
    };
    w.evo.as_mut().expect("an evo model").seed_state(tip, at);
    kept.first().map(|d| (*d.collateral.txid().as_bytes(), d.collateral.index()))
}

/// A transaction spending `collateral`, with no outputs and no fee. The model's list build
/// removes a masternode by its collateral outpoint alone, so the image's collateral needs no
/// coin or key here.
fn spend(collateral: Outpoint) -> TxPlan {
    TxPlan::simple(vec![Input::new(collateral, Lock::True.script_sig())], Vec::new())
}

thread_local! {
    static SPEND: Cell<Option<Outpoint>> = const { Cell::new(None) };
    static TRACKED: Cell<usize> = const { Cell::new(0) };
}

/// A test operator body: the spend of [`SPEND`]'s collateral.
fn spends_the_collateral(plan: &mut BlockPlan, _: &Cx<'_>) {
    plan.txs.push(spend(SPEND.get().expect("a collateral")));
}

/// A generated block on the tip, as the generator builds one, and whether the block's armed
/// operator (the first `EVO_BANK` slot, its body [`spends_the_collateral`] of `collateral`, its
/// precondition met) kept it.
fn armed_block(
    w: &mut World,
    g: &mut Gen,
    collateral: Outpoint,
    census: &mut Census,
) -> (usize, bool) {
    assert!(!EVO_BANK.is_empty());
    SPEND.set(Some(collateral));
    TEST_APPLY.set(Some(spends_the_collateral));
    TEST_PRECONDITION.set(Some(|_, _| true));
    g.resolve(
        w,
        &Intent::MutateEvo {
            slot: 0,
        },
        census,
    );
    let one = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 1 << 3,
    };
    g.resolve(w, &one, census);
    TEST_APPLY.set(None);
    TEST_PRECONDITION.set(None);
    SPEND.set(None);
    let id = w.blocks.len() - 1;
    (id, w.blocks[id].mutation.is_some())
}

/// The payable count is the list's valid masternodes, and a block keeps a payable masternode
/// unless it removes the last: a spend of the last one's collateral does not, of one of two
/// does, and a parent with none has nothing to keep.
#[test]
fn a_block_keeps_one_unless_it_removes_the_last_payable_masternode() {
    let Some((mut w, _)) = s3_world() else {
        return;
    };
    let tip = w.tip;
    let block = w.blocks[tip].built.as_ref().expect("built").bytes.clone();
    let parent = w.blocks[tip].parent.expect("a parent");
    let generated = BlockPlan::from_block(&block).expect("a block");
    assert!(keeps_one(&mut w, parent, &generated), "the generated block");
    let image = evo::state(&mut w, tip).expect("the tip's state");
    assert!(count(&image.list) > 1);
    let mut valid = image.list.iter_valid();
    let payable = Arc::clone(valid.next().expect("a valid masternode"));
    let mut banned = Dmn::clone(valid.next().expect("a second one"));
    banned.hot.ban_if_not_banned(1);
    let mut fixture = MnList::scratch();
    fixture.insert_for_tests(Arc::clone(&payable));
    assert_eq!(count(&fixture), 1, "a valid masternode counts");
    fixture.insert_for_tests(Arc::new(banned));
    assert_eq!(count(&fixture), 1, "a banned one does not");

    let (mut w, _) = s3_world().expect("the images");
    let tip = w.tip;
    let collateral = leave_payable(&mut w, 2).expect("a collateral");
    let mut plan = generated_on_tip(&mut w);
    plan.txs.push(spend(collateral));
    let tag = w.tag;
    evo::seal(&mut w, tip, &mut plan, tag, |_| {}).expect("sealed");
    assert!(keeps_one(&mut w, tip, &plan), "one of two left");

    let (mut w, _) = s3_world().expect("the images");
    let tip = w.tip;
    let collateral = leave_payable(&mut w, 1).expect("a collateral");
    let mut plan = generated_on_tip(&mut w);
    assert!(keeps_one(&mut w, tip, &plan), "no spend");
    plan.txs.push(spend(collateral));
    let tag = w.tag;
    evo::seal(&mut w, tip, &mut plan, tag, |_| {}).expect("sealed");
    let after = evo::list_after(&mut w, tip, &plan).expect("the list after");
    assert_eq!(count(&after), 0);
    assert!(!keeps_one(&mut w, tip, &plan), "the last one's collateral spent");

    let (mut w, _) = s3_world().expect("the images");
    let tip = w.tip;
    assert_eq!(leave_payable(&mut w, 0), None);
    let plan = generated_on_tip(&mut w);
    assert!(keeps_one(&mut w, tip, &plan), "none to keep");
}

/// A sealed block on `w`'s tip with its due commitments only, as the generator builds an empty
/// one.
fn generated_on_tip(w: &mut World) -> BlockPlan {
    use crate::chain::build::{REGTEST_BITS, SPACING, VERSION_BITS_TOP, coinbase, subsidy};
    use crate::chain::quorum;

    let tip = w.tip;
    let height = w.blocks[tip].height + 1;
    let due: Vec<quorum::Due> =
        w.quorums.due_slots(w, tip, height).into_iter().map(quorum::Due::from).collect();
    let picks: Vec<quorum::Pick<'_>> = due.iter().map(|_| quorum::Pick::Null).collect();
    let mut txs = vec![coinbase(height, subsidy(height), w.tag + 1)];
    txs.extend(
        quorum::build_commitments(&due, height, &picks, &std::collections::HashMap::new())
            .expect("the nulls"),
    );
    w.tag += 1;
    let mut plan = BlockPlan {
        prev: w.blocks[tip].hash,
        version: VERSION_BITS_TOP,
        time: w.blocks[tip].time + SPACING,
        bits: REGTEST_BITS,
        txs,
        merkle_override: None,
    };
    evo::seal(w, tip, &mut plan, w.tag, |_| {}).expect("sealed");
    plan
}

/// DEC-1666 (d): the generator drops an armed op whose block would leave no payable masternode
/// (the block is generated plain and the census counts the drop), and keeps one whose block
/// leaves one.
#[test]
fn the_generator_drops_an_op_that_would_leave_no_payable_masternode() {
    let Some((mut w, mut g)) = s3_world() else {
        return;
    };
    let mut census = Census::default();
    let collateral = leave_payable(&mut w, 2).expect("a collateral");
    let (_, kept) = armed_block(&mut w, &mut g, collateral, &mut census);
    assert!(kept, "one of two left: the op stands");
    assert_eq!(census.avoided.get(DROPPED), None);

    let (mut w, mut g) = s3_world().expect("the images");
    let mut census = Census::default();
    let collateral = leave_payable(&mut w, 1).expect("a collateral");
    let (id, kept) = armed_block(&mut w, &mut g, collateral, &mut census);
    assert!(!kept, "the last one's collateral: the op selects nothing");
    assert_eq!(census.avoided.get(DROPPED), Some(&1));
    let plan =
        BlockPlan::from_block(&w.blocks[id].built.as_ref().expect("built").bytes).expect("a block");
    assert!(
        plan.txs.iter().all(|t| t.inputs.iter().all(|i| i.prevout != collateral)),
        "the generated block spends no collateral"
    );
    let parent = w.blocks[id].parent.expect("a parent");
    assert!(evo::list_after(&mut w, parent, &plan).is_ok_and(|l| count(&l) == 1));
}

/// A test family's keyed-output tracking: counts its calls.
fn counts_the_call(_: &mut World, _: &BlockPlan, _: &Built, _: u32, _: &mut Vec<Coin>) {
    TRACKED.set(TRACKED.get() + 1);
}

const KEPT: Kept = Kept {
    name: "payable_test",
    row: Some("payable_test_row"),
    track: counts_the_call,
};

/// MGR DEC-3123: the payable drop comes before the keep. A kept row's op whose block would leave
/// no payable masternode is dropped and counted as such: its block is plain, with no keep (no
/// track call, no `w.kept` entry). One whose block leaves one is kept.
#[test]
fn a_kept_op_that_would_leave_no_payable_masternode_is_dropped_not_kept() {
    let Some((mut w, mut g)) = s3_world() else {
        return;
    };
    let mut census = Census::default();
    let collateral = leave_payable(&mut w, 2).expect("a collateral");
    TRACKED.set(0);
    TEST_KEPT.set(Some(KEPT));
    let (id, mutated) = armed_block(&mut w, &mut g, collateral, &mut census);
    TEST_KEPT.set(None);
    assert!(!mutated, "a kept block is plain");
    assert_eq!((TRACKED.get(), w.kept.get(&id)), (1, Some(&KEPT.row)), "one of two left: kept");
    assert_eq!(census.avoided.get(DROPPED), None);

    let (mut w, mut g) = s3_world().expect("the images");
    let mut census = Census::default();
    let collateral = leave_payable(&mut w, 1).expect("a collateral");
    TRACKED.set(0);
    TEST_KEPT.set(Some(KEPT));
    let (id, mutated) = armed_block(&mut w, &mut g, collateral, &mut census);
    TEST_KEPT.set(None);
    assert!(!mutated);
    assert_eq!((TRACKED.get(), w.kept.get(&id)), (0, None), "the last one's collateral: dropped");
    assert_eq!(census.avoided.get(DROPPED), Some(&1));
}
