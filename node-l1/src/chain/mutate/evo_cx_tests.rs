//! The evo operator context ([`EvoCx`]) on S3's image world.

use super::*;
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::generate::Gen;
use crate::chain::intent::{Encoding, Intent, Ref as At, RefKind};

/// S3's image world after `n` generated blocks of spends, or `None` without the images.
#[allow(clippy::print_stdout)]
pub(super) fn s3_world_after(n: usize) -> Option<World> {
    let img = match load_cut("S3") {
        Ok(img) => img,
        Err(LoadError::MissingDefault(path)) => {
            println!("evo-v24 images not present at {}: skipped", path.display());
            return None;
        }
        Err(LoadError::Invalid(msg)) => panic!("load_cut(S3) failed: {msg}"),
    };
    let mut w = img.world(Schedule::S3);
    w.loaded();
    let era = img.require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let mut census = Census::default();
    for _ in 0..n {
        let spends = Intent::Extend {
            branch: 0,
            n: 1,
            flags: 1 << 3,
        };
        g.resolve(&mut w, &spends, &mut census);
        w.tip = w.blocks.len() - 1;
    }
    Some(w)
}

/// The context seals a generated block's body back into the same block, and an edit to the
/// draft lands in the coinbase's CbTx; its state is the parent's, its reserved coins are the
/// model's, and it signs a keyed coin's spend.
#[test]
fn the_evo_context_reseals_a_generated_block_and_writes_an_edited_cbtx() {
    let Some(mut w) = s3_world_after(3) else {
        return;
    };
    let id = w.tip;
    let parent = w.blocks[id].parent.expect("a parent");
    let bytes = w.blocks[id].built.as_ref().expect("built").bytes.clone();
    let tag = w.tag;
    let reserved = w.evo.as_ref().expect("an evo model").reserved().len();
    let cx = EvoCx::new(&mut w, parent, tag);

    let mut plan = BlockPlan::from_block(&bytes).expect("a block");
    let draft = cx.seal(&mut plan, |_| {}).expect("sealed");
    assert_eq!(plan.build().bytes, bytes, "the same block again");
    assert!(draft.cl.is_some(), "the image's CbTx carries a ChainLock forward");

    let edited = cx.seal(&mut plan, |d| d.cl = None).expect("sealed");
    assert_eq!(edited.cl, None);
    assert_eq!(plan.txs[0].extra_payload, edited.payload());
    assert_ne!(plan.build().bytes, bytes);

    let state = cx.state().expect("the parent's state");
    let coins = cx.reserved_coins();
    assert_eq!(coins.len(), reserved, "every reserved coin unspent on the parent");
    assert!(!coins.is_empty());
    let spend = cx
        .world()
        .utxos(parent)
        .into_values()
        .find(|c| evo::keyed(c) && !coins.contains(c))
        .expect("a keyed coin");
    let mut tx = TxPlan::simple(
        vec![Input::new(spend.outpoint, Vec::new())],
        vec![(spend.value - 10_000, Lock::True.script_pubkey())],
    );
    cx.sign(&mut tx, &[spend]).expect("signed");
    assert!(tx.inputs[0].script_sig.len() > 60, "a signature and a key");
    let again = evo::state(&mut w, parent).expect("the parent's state");
    assert!(Arc::ptr_eq(&state, &again), "the model's own state");
}

/// The generator's reseal ([`reseal`]): a body the operator changed under the coinbase the
/// generator sealed gets the coinbase sealed from it; a coinbase the operator rewrote, or a
/// body it left alone, stays as the operator left it.
#[test]
fn reseal_follows_the_body_unless_the_operator_wrote_the_coinbase() {
    use crate::chain::generate::reseal;

    let Some(mut w) = s3_world_after(3) else {
        return;
    };
    let id = w.tip;
    let parent = w.blocks[id].parent.expect("a parent");
    let bytes = w.blocks[id].built.as_ref().expect("built").bytes.clone();
    let tag = w.tag;
    let cx = EvoCx::new(&mut w, parent, tag);
    let sealed = BlockPlan::from_block(&bytes).expect("a block");
    let spend = cx
        .world()
        .utxos(parent)
        .into_values()
        .find(|c| {
            c.lock == Lock::True
                && c.value > 100_000
                && !sealed.txs.iter().any(|t| t.inputs.iter().any(|i| i.prevout == c.outpoint))
        })
        .expect("a plain coin");
    let fee_bearing = TxPlan::simple(
        vec![Input::new(spend.outpoint, Lock::True.script_sig())],
        vec![(spend.value - 7_000, Lock::True.script_pubkey())],
    );

    let mut plan = sealed.clone();
    reseal(&cx, &mut plan, &sealed.txs);
    assert_eq!(plan, sealed, "a body left alone");

    let mut plan = sealed.clone();
    plan.txs.push(fee_bearing.clone());
    let operator = plan.clone();
    reseal(&cx, &mut plan, &sealed.txs);
    assert_ne!(plan.txs[0], sealed.txs[0], "the coinbase follows the body");
    let mut expected = operator.clone();
    cx.seal(&mut expected, |_| {}).expect("sealed");
    assert_eq!(plan, expected);
    let paid = |p: &BlockPlan| p.txs[0].outputs.iter().map(|o| o.0).sum::<i64>();
    assert_eq!(paid(&plan) - paid(&sealed), 7_000, "the new fee is paid out");

    let mut plan = sealed.clone();
    plan.txs.push(fee_bearing);
    plan.txs[0].outputs[0].0 += 1;
    let operator = plan.clone();
    reseal(&cx, &mut plan, &sealed.txs);
    assert_eq!(plan, operator, "the operator's coinbase");
}

/// On S3 the generator reseals a BANK operator's body: `script_false`'s block carries the
/// coinbase its own body seals to. Its spend pays a fee the first seal did not see.
#[test]
fn the_generator_reseals_an_operators_body_on_s3() {
    let Some(mut w) = s3_world_after(6) else {
        return;
    };
    let m = (0..OPERATORS.len())
        .find(|&m| chain_operator(m).name == "script_false")
        .expect("script_false");
    let era = load_cut("S3").expect("S3").require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let mut census = Census::default();
    let op = u8::try_from(m).expect("a byte");
    g.resolve(
        &mut w,
        &Intent::Mutate {
            op,
        },
        &mut census,
    );
    let extend = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 0,
    };
    g.resolve(&mut w, &extend, &mut census);
    let id = w.blocks.len() - 1;
    assert_eq!(w.blocks[id].mutation, Some(m), "the operator's block");
    let parent = w.blocks[id].parent.expect("a parent");
    let bytes = w.blocks[id].built.as_ref().expect("built").bytes.clone();
    let tag = w.tag;
    let mut plan = BlockPlan::from_block(&bytes).expect("a block");
    let cx = EvoCx::new(&mut w, parent, tag);
    cx.seal(&mut plan, |_| {}).expect("sealed");
    assert_eq!(plan.build().bytes, bytes, "the block's coinbase is its body's");
}

/// A test operator body: one fee-bearing spend of coin 0 ([`spend`] leaves 1,000 duffs).
fn pays_a_fee(p: &mut BlockPlan, cx: &Cx<'_>) {
    p.txs.push(spend(cx, 0, 1));
}

/// A test operator body: an asset lock of coin 0's whole value (no fee), to one P2PKH credit
/// output. Core's CbTx credit pool balance covers it.
fn locks_credit(p: &mut BlockPlan, cx: &Cx<'_>) {
    const ASSET_LOCK: u16 = 8;
    let mut tx = spend(cx, 0, 1);
    let value = cx.coins[0].value;
    let credit = [&[0x76, 0xa9, 0x14][..], &[0x11; 20], &[0x88, 0xac]].concat();
    tx.version = 3;
    tx.tx_type = ASSET_LOCK;
    tx.outputs = vec![(value, vec![OP_RETURN, OP_0])];
    tx.extra_payload = [&[1, 1][..], &value.to_le_bytes(), &[credit.len() as u8], &credit].concat();
    p.txs.push(tx);
}

/// `intent` resolved on `w` and each op stepped through Core, the world following Core's
/// replies as the run loop's does: each block op's id and Core's reply class.
fn drive(
    core: &mut crate::chain::core::CoreSut,
    g: &mut Gen,
    w: &mut World,
    census: &mut Census,
    intent: &Intent,
) -> Vec<(usize, crate::chain::step::ReplyClass)> {
    use crate::chain::generate::What;

    let mut blocks = Vec::new();
    for p in g.resolve(w, intent, census) {
        let step = core.step(&p.op).expect("a Core step").step;
        if let What::Block(id) = p.what {
            blocks.push((id, step.class(&p.op)));
        }
        w.observe(&p.op, &step);
    }
    blocks
}

/// B-r1-4 (MGR DEC-3079): on the evo schedules the generator seals a mutated block's coinbase
/// after its operator, from the body the operator left. Core accepts a block whose operator
/// added a fee-bearing spend (sealed before the operator, the masternode payment misses the
/// fee: `bad-cb-payee`) and one whose operator added an asset lock (sealed before, the CbTx's
/// credit pool balance misses it: `bad-cbtx-assetlocked-amount`).
#[test]
fn core_accepts_operator_bodies_under_a_coinbase_sealed_after_the_operator() {
    use crate::chain::core::CoreSut;
    use crate::chain::generate::{Apply, TEST_APPLY};
    use crate::chain::step::ReplyClass;
    use dash_oracle_sys::Pin;

    match load_cut("S3") {
        Err(LoadError::MissingDefault(_)) => return,
        r => drop(r.expect("the S3 image")),
    }
    let (mut core, mut w) = CoreSut::start(Pin::V24_0, Schedule::S3).expect("Core on S3");
    let restored = core.restore(w.mocktime).expect("the image restored");
    assert!(!restored.step.post.down);
    w.loaded();
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, core.evo_era());
    let mut census = Census::default();
    let spends = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 1 << 3,
    };
    for _ in 0..3 {
        for (id, class) in drive(&mut core, &mut g, &mut w, &mut census, &spends) {
            assert_eq!(class, ReplyClass::Ok, "generated block {id}");
        }
    }
    let m = (0..OPERATORS.len())
        .find(|&m| chain_operator(m).name == "script_false")
        .expect("script_false");
    let op = u8::try_from(m).expect("a byte");
    let plain = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 0,
    };
    let bodies: [(&str, Apply); 2] =
        [("a fee-bearing spend", pays_a_fee), ("an asset lock", locks_credit)];
    let arm = Intent::Mutate {
        op,
    };
    let mut classes = Vec::new();
    for (name, body) in bodies {
        TEST_APPLY.set(Some(body));
        drive(&mut core, &mut g, &mut w, &mut census, &arm);
        let replies = drive(&mut core, &mut g, &mut w, &mut census, &plain);
        TEST_APPLY.set(None);
        let (id, class) = replies.last().cloned().expect("the operator's block");
        assert_eq!(w.blocks[id].mutation, Some(m), "{name}: the operator's block");
        classes.push((name, class));
    }
    assert_eq!(classes, bodies.map(|(name, _)| (name, ReplyClass::Ok)));
}

/// A block whose coinbase height is wrong is one the evo model cannot apply, so its state is
/// its parent's: the generator builds nothing on it, by an extend or by a proposal.
#[test]
fn the_generator_builds_nothing_on_a_block_the_evo_model_cannot_apply() {
    let Some(mut w) = s3_world_after(3) else {
        return;
    };
    let m =
        (0..OPERATORS.len()).find(|&m| chain_operator(m).name == "cb_height").expect("cb_height");
    let era = load_cut("S3").expect("S3").require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let mut census = Census::default();
    let op = u8::try_from(m).expect("a byte");
    g.resolve(
        &mut w,
        &Intent::Mutate {
            op,
        },
        &mut census,
    );
    let before = w.blocks.len();
    let extend = Intent::Extend {
        branch: 0,
        n: 2,
        flags: 0,
    };
    g.resolve(&mut w, &extend, &mut census);
    assert_eq!(w.blocks.len(), before + 1, "only the operator's block");
    let id = before;
    assert_eq!(w.blocks[id].mutation, Some(m), "the operator's block");
    assert_eq!(evo::applied(&mut w, id), Ok(false), "its state is its parent's");
    let propose = Intent::Propose {
        on: At::of(RefKind::Built(0)),
        mutate: 0,
        again: false,
    };
    g.resolve(&mut w, &propose, &mut census);
    assert_eq!(w.blocks.len(), before + 1, "no proposal on it");
}
