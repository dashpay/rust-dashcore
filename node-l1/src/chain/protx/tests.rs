use std::sync::Arc;

use super::*;
use crate::chain::build::{BlockPlan, REGTEST_BITS, SPACING, VERSION_BITS_TOP};
use crate::chain::core::Schedule;
use crate::chain::evo_image::{EvoImage, LoadError, load_cut};
use crate::chain::generate::{absorb, due_commitments, effects};
use crate::chain::world::{Block, Held, Seq};

/// `schedule`'s image world, loaded; `None` where the images are not present.
fn world(schedule: Schedule) -> Option<World> {
    let img: EvoImage = match load_cut(schedule.name()) {
        Ok(img) => img,
        Err(LoadError::MissingDefault(_)) => return None,
        Err(e) => panic!("{}: {e}", schedule.name()),
    };
    let mut w = img.world(schedule);
    w.loaded();
    Some(w)
}

/// A block on `parent` carrying its due commitments and `body`, sealed and added to `w`; recorded
/// in the evo model when `record`. Its id and bytes.
fn mine(w: &mut World, parent: usize, body: Vec<TxPlan>, record: bool) -> (usize, Vec<u8>) {
    let height = w.blocks[parent].height + 1;
    let mut txs = vec![TxPlan::simple(Vec::new(), Vec::new())];
    txs.extend(due_commitments(w, parent, height));
    txs.extend(body);
    w.tag += 1;
    let tag = w.tag;
    let mut plan = BlockPlan {
        prev: w.blocks[parent].hash,
        version: VERSION_BITS_TOP,
        time: w.blocks[parent].time + SPACING,
        bits: REGTEST_BITS,
        txs,
        merkle_override: None,
    };
    evo::seal(w, parent, &mut plan, tag, |_| {}).expect("sealed");
    let built = plan.build();
    let bytes = built.bytes.clone();
    let (mut creates, spends) = effects(&plan, &built, height);
    track_collaterals(w, &plan, &built, height, &mut creates);
    let id = w.add(Block {
        hash: built.hash,
        parent: Some(parent),
        height,
        time: plan.time,
        built: Some(built),
        creates,
        spends,
        held: Held::Nothing,
        invalid: false,
        mutation: None,
        seq: Seq::Arrived,
        durable: None,
    });
    absorb(w, id, height, &bytes);
    if record {
        evo::record(w, id).expect("the model applies it");
    }
    (id, bytes)
}

fn list(w: &mut World, id: usize) -> Arc<MnList> {
    Arc::clone(&evo::state(w, id).expect("its state").list)
}

/// The session masternode `n` of `list`.
fn mn(list: &MnList, n: u32) -> Option<Arc<Dmn>> {
    list.iter().find(|d| session_of(d) == Some(n)).cloned()
}

fn pro_tx(list: &MnList, n: u32) -> [u8; 32] {
    *mn(list, n).expect("the masternode").pro_tx_hash.as_bytes()
}

/// The body that builds the ops of one step of [`steps`], on `parent` at `height`.
type Step = fn(&World, usize, u32, &MnList, &mut Vec<Outpoint>) -> Result<Vec<TxPlan>, String>;
type Check = fn(&MnList);

fn fee(w: &World, parent: usize, height: u32, taken: &mut Vec<Outpoint>) -> Result<Coin, String> {
    let c = fee_coin(w, parent, height, taken).ok_or("no fee coin")?;
    taken.push(c.outpoint);
    Ok(c)
}

fn pool(
    w: &World,
    parent: usize,
    height: u32,
    list: &MnList,
    evo: bool,
    taken: &mut Vec<Outpoint>,
) -> Result<Coin, String> {
    let c = pool_collateral(w, parent, height, list, evo, taken).ok_or("no pool collateral")?;
    taken.push(c.outpoint);
    Ok(c)
}

/// The valid ops in six blocks, and what the model's list holds after each:
/// 1. `ProReg` internal regular (session 0) and external regular with an operator reward (1);
/// 2. `ProReg` internal evo (2) and internal regular with an empty service (3, banned);
/// 3. `ProUpServ` of 3 (revived) and `ProUpReg` of 0 with a new operator key (banned);
/// 4. `ProUpServ` of 0 under its new key (revived) and `ProUpRev` of 1 (banned);
/// 5. `CollateralSpend` of 0 and `CollateralMove`'s spend of 2 (both removed);
/// 6. `ProReg` external of 2 on the moved collateral.
fn steps() -> [(&'static str, Step, Check); 6] {
    fn s1(w: &World, p: usize, h: u32, l: &MnList, t: &mut Vec<Outpoint>) -> R {
        let internal = Reg {
            collateral: Collateral::Internal(pool(w, p, h, l, false, t)?),
            evo: false,
            empty: false,
            operator_reward: 0,
        };
        let a = pro_reg(w, h, 0, &internal, &fee(w, p, h, t)?)?;
        let coin = pool(w, p, h, l, false, t)?;
        let Lock::P2pkh(pkh) = coin.lock else {
            return Err("an unkeyed pool coin".into());
        };
        let ring = &w.evo.as_ref().expect("an evo world").mirror().keys;
        let external = Reg {
            collateral: Collateral::External {
                outpoint: coin.outpoint,
                key: *ring.get(&pkh).ok_or("its key")?,
            },
            evo: false,
            empty: false,
            operator_reward: 1_000,
        };
        let b = pro_reg(w, h, 1, &external, &fee(w, p, h, t)?)?;
        Ok(vec![a, b])
    }
    fn s2(w: &World, p: usize, h: u32, l: &MnList, t: &mut Vec<Outpoint>) -> R {
        let evo = Reg {
            collateral: Collateral::Internal(pool(w, p, h, l, true, t)?),
            evo: true,
            empty: false,
            operator_reward: 0,
        };
        let a = pro_reg(w, h, 2, &evo, &fee(w, p, h, t)?)?;
        let empty = Reg {
            collateral: Collateral::Internal(pool(w, p, h, l, false, t)?),
            evo: false,
            empty: true,
            operator_reward: 0,
        };
        let b = pro_reg(w, h, 3, &empty, &fee(w, p, h, t)?)?;
        Ok(vec![a, b])
    }
    fn s3(w: &World, p: usize, h: u32, l: &MnList, t: &mut Vec<Outpoint>) -> R {
        let a = pro_up_serv(w, h, l, pro_tx(l, 3), &fee(w, p, h, t)?)?;
        let key = fresh_operator(l, &[]).ok_or("no operator key")?;
        let b = pro_up_reg(w, h, l, pro_tx(l, 0), Some(key), &fee(w, p, h, t)?)?;
        Ok(vec![a, b])
    }
    fn s4(w: &World, p: usize, h: u32, l: &MnList, t: &mut Vec<Outpoint>) -> R {
        let a = pro_up_serv(w, h, l, pro_tx(l, 0), &fee(w, p, h, t)?)?;
        let b = pro_up_rev(w, h, l, pro_tx(l, 1), &fee(w, p, h, t)?)?;
        Ok(vec![a, b])
    }
    fn s5(w: &World, p: usize, h: u32, l: &MnList, t: &mut Vec<Outpoint>) -> R {
        let a = collateral_spend(w, p, l, pro_tx(l, 0), None, &fee(w, p, h, t)?)?;
        let b = collateral_spend(w, p, l, pro_tx(l, 2), Some(2), &fee(w, p, h, t)?)?;
        Ok(vec![a, b])
    }
    fn s6(w: &World, p: usize, h: u32, _: &MnList, t: &mut Vec<Outpoint>) -> R {
        // The move's new output: output 0 of the parent's second transaction after the
        // commitments, which pays session 2's collateral key.
        let moved = w.blocks[p]
            .built
            .as_ref()
            .and_then(|b| b.txids.last().copied())
            .ok_or("the parent's last transaction")?;
        let reg = Reg {
            collateral: Collateral::External {
                outpoint: (moved, 0),
                key: session(2).collateral,
            },
            evo: true,
            empty: false,
            operator_reward: 0,
        };
        Ok(vec![pro_reg(w, h, 2, &reg, &fee(w, p, h, t)?)?])
    }
    type R = Result<Vec<TxPlan>, String>;
    [
        ("ProReg internal and external", s1, |l| {
            assert!(mn(l, 0).is_some_and(|d| d.is_valid() && d.operator_reward == 0));
            assert!(mn(l, 1).is_some_and(|d| d.is_valid() && d.operator_reward == 1_000));
        }),
        ("ProReg evo and empty service", s2, |l| {
            assert!(mn(l, 2).is_some_and(|d| d.is_valid() && d.is_evo()));
            assert!(mn(l, 3).is_some_and(|d| !d.is_valid()), "an empty service bans");
        }),
        ("ProUpServ revives, ProUpReg's new key bans", s3, |l| {
            assert!(mn(l, 3).is_some_and(|d| d.is_valid()), "revived");
            let d = mn(l, 0).expect("session 0");
            assert!(!d.is_valid(), "a new operator key bans");
            assert_eq!(operator_of(&d).map(|j| j % 2), Some(1), "an odd key");
        }),
        ("ProUpServ under the new key, ProUpRev bans", s4, |l| {
            assert!(mn(l, 0).is_some_and(|d| d.is_valid()), "revived under the new key");
            assert!(mn(l, 1).is_some_and(|d| !d.is_valid()), "revoked");
        }),
        ("collateral spent and moved", s5, |l| {
            assert!(mn(l, 0).is_none() && mn(l, 2).is_none(), "both removed");
        }),
        ("ProReg on the moved collateral", s6, |l| {
            assert!(mn(l, 2).is_some_and(|d| d.is_valid() && d.is_evo()));
        }),
    ]
}

/// Session keys and operator keys are all distinct, and no image masternode holds one.
#[test]
fn session_keys_are_distinct_and_not_the_images() {
    let mut pkhs = std::collections::BTreeSet::new();
    for n in 0..SESSIONS {
        let k = session(n);
        for key in [k.owner, k.voting, k.collateral] {
            assert!(pkhs.insert(keys::pubkey_hash(&key)), "session {n}");
        }
    }
    let points: std::collections::BTreeSet<Vec<u8>> =
        (0..2 * SESSIONS).map(|j| operator_key(j).to_bytes().to_vec()).collect();
    assert_eq!(points.len(), 2 * SESSIONS as usize);
    for schedule in [Schedule::S3, Schedule::S3is] {
        let Some(mut w) = world(schedule) else {
            return;
        };
        let tip = w.tip;
        let l = list(&mut w, tip);
        assert!(!l.is_empty());
        assert!(l.iter().all(|d| session_of(d).is_none() && operator_of(d).is_none()));
        assert_eq!(fresh_session(&l, &[]), Some(0));
        assert_eq!(fresh_session(&l, &[0, 1]), Some(2));
        assert_eq!(fresh_operator(&l, &[1]), Some(3));
    }
}

/// The payload version follows V24 at the block (S3's activation height, 1250): 2 with a
/// legacy service before it, 3 with an ExtNetInfo from it, and the evo's platform ports
/// move into the ExtNetInfo.
#[test]
fn payload_versions_follow_v24_at_the_block() {
    let Some(w) = world(Schedule::S3) else {
        return;
    };
    assert_eq!(version_at(&w, 1_249), 2);
    assert_eq!(version_at(&w, 1_250), 3);
    assert_eq!(version_at(&w, w.blocks[w.tip].height + 1), 3);
    assert!(matches!(net_info(0, 2, true, false), NetInfo::Legacy(_)));
    assert!(matches!(net_info(0, 3, true, false), NetInfo::Extended(_)));
    assert!(matches!(net_info(0, 3, false, true), NetInfo::Extended(_)));
    assert_eq!(platform_ports(0, 2, true), (Some(22_000), Some(23_000)));
    assert_eq!(platform_ports(0, 3, true), (None, None));
}

/// The model alone: each step's block is sealed on the model, and its list after holds what the
/// step says, on S3 and S3is.
#[test]
fn the_model_applies_each_valid_protx_op() {
    for schedule in [Schedule::S3, Schedule::S3is] {
        let Some(mut w) = world(schedule) else {
            return;
        };
        for (name, step, check) in steps() {
            let parent = w.tip;
            let height = w.blocks[parent].height + 1;
            let before = list(&mut w, parent);
            let body = step(&w, parent, height, &before, &mut Vec::new())
                .unwrap_or_else(|e| panic!("{} {name}: {e}", schedule.name()));
            let (id, _) = mine(&mut w, parent, body, true);
            w.tip = id;
            let after = list(&mut w, id);
            check(&after);
        }
    }
}

/// Each payload is one base-sdk reads back whole, with the inputs hash of its transaction.
#[test]
fn the_payloads_decode_and_carry_their_inputs_hash() {
    let Some(w) = world(Schedule::S3) else {
        return;
    };
    let mut w = w;
    let parent = w.tip;
    let height = w.blocks[parent].height + 1;
    let l = list(&mut w, parent);
    let body = steps()[0].1(&w, parent, height, &l, &mut Vec::new()).expect("the body");
    for tx in &body {
        let p = <ProRegTx as BaseCodec>::decode(&mut tx.extra_payload.as_slice()).expect("decodes");
        assert!(p.to_bsdk().is_some(), "base-sdk reads it whole");
        assert_eq!(p.inputs_hash(), inputs_hash_of(tx));
    }
}

/// The valid ops on both sides on S3 (payload version 3) and on S5's and S5a's cut tips, below
/// V24 (payload version 2): each step's block is accepted by Core and the node with every plane
/// equal (post `mnl` included), and the model's list after it holds what the step says. Core's
/// acceptance also checks the model: its CbTx carries the model's `merkleRootMNList` and pays the
/// model's payee. MGR DEC-3259 (2): S5 once more with V24 crossed after the two `ProReg` steps
/// (empty blocks to 1249), so the version 2 registrations are updated at version 3, one of them
/// by a `ProUpReg` that keeps its operator key.
#[cfg(feature = "sut")]
#[test]
fn valid_protx_ops_are_accepted_on_both_sides() {
    use dash_oracle_sys::{ChainOp, Pin};

    use crate::chain::core::CoreSut;
    use crate::chain::diff::{Judgement, judge};
    use crate::chain::node::NodeSide;
    use crate::chain::step::ReplyClass;

    for (schedule, cross) in [
        (Schedule::S3, None),
        (Schedule::S5, None),
        (Schedule::S5a, None),
        (Schedule::S5, Some(1_249)),
    ] {
        let name = schedule.name();
        let img = match load_cut(name) {
            Ok(img) => img,
            Err(LoadError::MissingDefault(_)) => return,
            Err(e) => panic!("{name}: {e}"),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut node, _) = NodeSide::start(Pin::V24_0, schedule, dir.path()).expect("node");
        let (mut core, _) = CoreSut::start(Pin::V24_0, schedule).expect("core");
        let n = node.restore(img.input_clock()).expect("node restore");
        let c = core.restore(img.input_clock()).expect("core restore");
        assert!(matches!(judge(&c.step, &n, &[]), Judgement::Same(_)), "{name} restore");
        let mut w = img.world(schedule);
        w.loaded();
        let mut block = |w: &mut World, body: Vec<TxPlan>, step_name: &str| {
            let parent = w.tip;
            let (id, bytes) = mine(w, parent, body, true);
            let op = ChainOp::Block(bytes);
            let c = core.step(&op).expect("Core's step");
            let n = node.step(&op).expect("served");
            assert!(!c.tainted, "a tie decided Core's step");
            let j = judge(&c.step, &n, &[]);
            assert_eq!(c.step.class(&op), ReplyClass::Ok, "{name} {step_name}");
            assert!(matches!(j, Judgement::Same(_)), "{name} {step_name}: {j:?}");
            w.tip = id;
            w.blocks[id].held = Held::Data;
            list(w, id)
        };
        for (i, (step_name, step, check)) in steps().into_iter().enumerate() {
            while cross.is_some_and(|to| i == 2 && w.blocks[w.tip].height < to) {
                block(&mut w, Vec::new(), "an empty block");
            }
            let parent = w.tip;
            let height = w.blocks[parent].height + 1;
            let before = list(&mut w, parent);
            let body = step(&w, parent, height, &before, &mut Vec::new())
                .unwrap_or_else(|e| panic!("{name} {step_name}: {e}"));
            let after = block(&mut w, body, step_name);
            check(&after);
            if cross.is_some() && i < 3 {
                let want = if i < 2 {
                    2
                } else {
                    3
                };
                assert_eq!(version_at(&w, height), want as u16, "{name} {step_name} at {height}");
                assert_eq!(mn(&after, 0).expect("session 0").cold.version, want, "{step_name}");
            }
            // Past V24, a version 3 ProUpReg that keeps session 1's operator key takes its
            // version 2 registration to 3, the higher of the two; the pre-V24 rule keeps 2.
            if cross.is_some() && i == 2 {
                let parent = w.tip;
                let height = w.blocks[parent].height + 1;
                let l = list(&mut w, parent);
                let coin = fee(&w, parent, height, &mut Vec::new()).expect("a fee coin");
                let upreg =
                    pro_up_reg(&w, height, &l, pro_tx(&l, 1), None, &coin).expect("ProUpReg");
                let after = block(&mut w, vec![upreg], "ProUpReg of 1, its operator key kept");
                let d = mn(&after, 1).expect("session 1");
                assert_eq!(operator_of(&d), operator_of(&mn(&l, 1).expect("session 1")));
                assert_eq!(d.cold.version, 3, "{name}: the higher version");
            }
        }
    }
}

/// The block the generator builds on `w`'s tip before an operator: the coinbase and the due
/// commitments, sealed. Its coinbase tag.
fn generated(w: &mut World) -> (BlockPlan, u64) {
    let tip = w.tip;
    let height = w.blocks[tip].height + 1;
    let mut txs = vec![TxPlan::simple(Vec::new(), Vec::new())];
    txs.extend(due_commitments(w, tip, height));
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
    (plan, w.tag)
}

/// Valid operation `v` mined on `w`'s tip, which it becomes; its body ([`ops::valid_body`]).
fn keep(w: &mut World, v: ops::Valid) -> Vec<TxPlan> {
    let parent = w.tip;
    let before = list(w, parent);
    let body = ops::valid_body(w, &before, parent, v, &Default::default())
        .unwrap_or_else(|e| panic!("{}: {e}", v.name()));
    let (id, _) = mine(w, parent, body.clone(), true);
    w.tip = id;
    body
}

/// A plain block mined on `w`'s tip, which it becomes.
fn plain_block(w: &mut World) {
    let tip = w.tip;
    let (id, _) = mine(w, tip, Vec::new(), true);
    w.tip = id;
}

/// Each operator on S3's generated block: it changes the block (a body, or the coinbase alone
/// for the coinbase operators) and keeps what the generator's invariant keeps. The tip first
/// carries what the later operators build on (two regular session masternodes and a spent
/// collateral on a P2SH), and the next block is off the budget window.
#[test]
fn each_operator_changes_its_generated_block() {
    use crate::chain::mutate::{EvoCx, Site};
    use crate::chain::quorum::check_evo_apply;

    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    for v in
        [ops::Valid::TwoRegOneBlock, ops::Valid::RegInternal, ops::Valid::CollateralSpendRemove]
    {
        keep(&mut w, v);
    }
    while Site::BW.holds(w.blocks[w.tip].height + 1) {
        plain_block(&mut w);
    }
    let mut failed = Vec::new();
    for op in ops::OPS {
        let (mut plan, tag) = generated(&mut w);
        let before = plan.clone();
        let tip = w.tip;
        if let Err(e) = ops::apply(op, &mut plan, &EvoCx::new(&mut w, tip, tag)) {
            failed.push(format!("{}: {e}", op.name()));
            continue;
        }
        let body = plan.txs.len() - before.txs.len();
        let coinbase = plan.txs[0] != before.txs[0];
        if op.cb_edit().is_some() != (body == 0) || (coinbase && body > 0) {
            failed.push(format!("{}: body {body}, coinbase changed {coinbase}", op.name()));
        }
        if plan == before {
            failed.push(format!("{}: the block is unchanged", op.name()));
        }
        if let Err(e) = check_evo_apply(&before.txs, &plan.txs, &[]) {
            failed.push(format!("{}: {e}", op.name()));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// MGR DEC-3247 (N-r1-3): on S5's and S5a's cut tips, below V24, the seven operators that reach
/// their reject only under V24 build nothing ([`ops::PRE_V24`]).
#[test]
fn v24_only_operators_build_nothing_before_v24() {
    use crate::chain::mutate::EvoCx;
    use ops::Op::*;

    for schedule in [Schedule::S5, Schedule::S5a] {
        let Some(mut w) = world(schedule) else {
            return;
        };
        let tip = w.tip;
        assert!(version_at(&w, w.blocks[tip].height + 1) < 3, "{}: below V24", schedule.name());
        for op in [
            RegDupNetinfo,
            UpservDupNetinfo,
            RegNetinfoBad,
            RegVersionDisallowed,
            VersionDowngrade,
            UpregDupKey,
            UpregDupKeyBlock,
        ] {
            let (mut plan, tag) = generated(&mut w);
            let built = ops::apply(op, &mut plan, &EvoCx::new(&mut w, tip, tag));
            assert_eq!(built, Err(ops::PRE_V24.into()), "{} {}", schedule.name(), op.name());
        }
    }
}

/// The bank's ProTx block is the family's builders, in [`ops::OPS`]' order.
#[test]
fn the_bank_holds_each_protx_operator() {
    use crate::chain::mutate::EVO_BANK;

    let names: Vec<_> = EVO_BANK.iter().map(|r| r.op.name).take(ops::OPS.len()).collect();
    let want: Vec<_> = ops::OPS.iter().map(|op| op.name()).collect();
    assert_eq!(names, want);
    for (r, op) in EVO_BANK.iter().zip(ops::OPS) {
        assert_eq!(r.op.rejects, [op.reject()]);
        assert!(op.occurrence().ends_with(&format!(":{}", op.reject())), "{}", op.name());
    }
}

/// MGR DEC-3117: `protx_reg_netinfo_bad` (a domain entry under Core P2P) is refused with
/// `bad-protx-netinfo-entry` at the site found at the oracle pin (dash-oracle-sys/pins.txt):
/// providertx.cpp:223, CheckNetInfo's `NetInfoStatus::BadInput` case. The design's
/// specialtxman.cpp :1308 is not reached, since `Validate()` refuses a malformed entry first.
/// `seeds::protx_reg_netinfo_bad` checks the same reject and occurrence on both sides.
#[test]
fn reg_netinfo_bad_is_refused_at_check_netinfo() {
    let op = ops::Op::RegNetinfoBad;
    assert_eq!(op.reject(), "bad-protx-netinfo-entry");
    assert_eq!(op.occurrence(), "providertx.cpp:CheckNetInfo#6:bad-protx-netinfo-entry");
}

/// A LegacyBLS ProUpRevTx's payload decodes back to itself: the version-1 placeholder
/// signature is written in the legacy scheme.
#[test]
fn a_legacy_payload_reads_back() {
    let p = rev_payload(1, [7; 32]);
    let bytes = p.to_bytes();
    let back = <ProUpRevTx as BaseCodec>::decode(&mut bytes.as_slice()).expect("decodes");
    assert_eq!(back.to_bytes(), bytes);
}

/// `track_collaterals` takes a session collateral key's output, and a P2SH of `OP_TRUE` only at
/// exactly a collateral amount outside the coinbase; the same amount under any other script, or
/// in the coinbase, and another amount under that P2SH are not tracked. What it tracks, it
/// reserves.
#[test]
fn track_collaterals_takes_a_p2sh_of_op_true_only_at_a_collateral_amount() {
    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    let p2sh_true = Lock::P2shTrue.script_pubkey();
    let mut other_p2sh = vec![0xa9, 0x14];
    other_p2sh.extend([0x42; 20]);
    other_p2sh.push(0x87);
    let session_key = keys::p2pkh_script(&keys::pubkey_hash(&session(5).collateral));
    let outputs = vec![
        (REGULAR_COLLATERAL, p2sh_true.clone()),
        (EVO_COLLATERAL, p2sh_true.clone()),
        (REGULAR_COLLATERAL, session_key),
        (REGULAR_COLLATERAL + 1, p2sh_true.clone()),
        (REGULAR_COLLATERAL, other_p2sh),
        (REGULAR_COLLATERAL, Lock::True.script_pubkey()),
        (REGULAR_COLLATERAL, keys::p2pkh_script(&[0x42; 20])),
    ];
    let plan = BlockPlan {
        prev: [0; 32],
        version: VERSION_BITS_TOP,
        time: 0,
        bits: REGTEST_BITS,
        txs: vec![
            TxPlan::simple(Vec::new(), vec![(REGULAR_COLLATERAL, p2sh_true)]),
            TxPlan::simple(Vec::new(), outputs),
        ],
        merkle_override: None,
    };
    let built = plan.build();
    let mut creates = Vec::new();
    track_collaterals(&mut w, &plan, &built, 7, &mut creates);
    let tracked: Vec<_> = creates.iter().map(|c| (c.outpoint, c.lock)).collect();
    let tx = built.txids[1];
    let want = vec![
        ((tx, 0), Lock::P2shTrue),
        ((tx, 1), Lock::P2shTrue),
        ((tx, 2), Lock::P2pkh(keys::pubkey_hash(&session(5).collateral))),
    ];
    assert_eq!(tracked, want);
    assert!(creates.iter().all(|c| evo::reserved(&w, c)), "tracked coins are reserved");
}

/// The valid operations on the model, in turn on S3 and S3is: each builds, and the model's list
/// after it changes as it says: how many session masternodes it holds, and how many of them are
/// valid (a collateral spend takes the first one in list order, banned or not: `None`).
#[test]
fn the_model_applies_each_valid_op_in_turn() {
    use ops::Valid::*;

    let counts = |l: &MnList| {
        let sessions: Vec<_> = l.iter().filter(|d| session_of(d).is_some()).collect();
        (sessions.len() as i64, sessions.iter().filter(|d| d.is_valid()).count() as i64)
    };
    let turns = [
        (RegInternal, 1, Some(1)),
        (RegExternal, 1, Some(1)),
        (RegEvo, 1, Some(1)),
        (RegEmptyNetinfoBan, 1, Some(0)),
        (UpservRevive, 0, Some(1)),
        (UpregOpkeyBan, 0, Some(-1)),
        (UprevBan, 0, Some(-1)),
        (CollateralSpendRemove, -1, None),
        (CollateralMove, -1, None),
        (CollateralRereg, 1, Some(1)),
        (TwoRegOneBlock, 2, Some(2)),
    ];
    assert_eq!(turns.map(|(v, ..)| v), ops::VALID);
    for schedule in [Schedule::S3, Schedule::S3is] {
        let Some(mut w) = world(schedule) else {
            return;
        };
        for (v, sessions, valid) in turns {
            let tip = w.tip;
            let before = counts(&list(&mut w, tip));
            let body = keep(&mut w, v);
            let tip = w.tip;
            let after = list(&mut w, tip);
            let (s, ok) = counts(&after);
            let name = format!("{} {}", schedule.name(), v.name());
            assert_eq!(s - before.0, sessions, "{name}: session masternodes");
            match valid {
                Some(d) => assert_eq!(ok - before.1, d, "{name}: valid ones"),
                None => assert!([0, -1].contains(&(ok - before.1)), "{name}: valid ones"),
            }
            if v == TwoRegOneBlock {
                let ids: Vec<_> = body.iter().map(TxPlan::txid).collect();
                assert!(ids[0] > ids[1], "{name}: descending txid order");
            }
            if v == CollateralRereg {
                assert!(mn(&after, SESSIONS - 1).is_some(), "{name}: the last session took it");
            }
        }
    }
}

/// On the image alone, the updates and the collateral spends find no session masternode, the
/// registration after a move no moved output, and the two operators that build on them nothing:
/// their preconditions are false there, so the generator leaves the block plain.
#[test]
fn ops_on_kept_state_cannot_build_on_the_image() {
    use crate::chain::mutate::EvoCx;
    use ops::Valid::*;

    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    let tip = w.tip;
    let l = list(&mut w, tip);
    for v in [
        UpservRevive,
        UpregOpkeyBan,
        UprevBan,
        CollateralSpendRemove,
        CollateralMove,
        CollateralRereg,
    ] {
        assert!(ops::valid_body(&w, &l, tip, v, &Default::default()).is_err(), "{}", v.name());
    }
    for op in [ops::Op::RegCollateralPkh, ops::Op::UpservDupNetinfoBlock] {
        let (mut plan, tag) = generated(&mut w);
        assert!(ops::apply(op, &mut plan, &EvoCx::new(&mut w, tip, tag)).is_err(), "{}", op.name());
    }
}

/// `cb_amount_high` builds only on a block off the budget window, where Core takes no more than
/// the reward.
#[test]
fn cb_amount_high_builds_only_off_the_budget_window() {
    use crate::chain::mutate::{EvoCx, Site};

    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    for inside in [true, false] {
        while Site::BW.holds(w.blocks[w.tip].height + 1) != inside {
            plain_block(&mut w);
        }
        let (mut plan, tag) = generated(&mut w);
        let tip = w.tip;
        let built = ops::apply(ops::Op::CbAmountHigh, &mut plan, &EvoCx::new(&mut w, tip, tag));
        assert_eq!(built.is_err(), inside, "at {}", w.blocks[tip].height + 1);
    }
}

/// `cb_amount` on each side of the budget window's edges: in the window the generator drops it,
/// counted as avoided, and the plain block is accepted; off it Core and the node both refuse the
/// block with `bad-cb-amount`. Each case is the operator's height, whether that is in the window,
/// and the blocks from the image's tip to it.
#[cfg(feature = "sut")]
#[test]
fn cb_amount_is_dropped_only_in_the_budget_window() {
    use crate::chain::intent::{Encoding, Program};
    use crate::chain::mutate::CB_AMOUNT_IN_WINDOW;
    use crate::chain::run::{End, Mode, Runner};

    type Case<'a> = (u32, bool, &'a [u8]);
    let cases: [(Schedule, &[Case<'_>]); 3] = [
        (Schedule::S3, &[(1399, false, &[1, 1]), (1400, true, &[1, 2])]),
        (
            Schedule::S5,
            &[
                (1248, false, &[1, 6]),
                (1249, false, &[1, 7]),
                (1250, true, &[1, 8]),
                (1259, true, &[1, 8, 8, 1]),
                (1260, false, &[1, 8, 8, 2]),
            ],
        ),
        (Schedule::S5a, &[(999, false, &[1, 7]), (1000, true, &[1, 8])]),
    ];
    for (schedule, heights) in cases {
        let Some(w) = world(schedule) else {
            return;
        };
        let mut runner =
            Runner::with_mode(dash_oracle_sys::Pin::V24_0, schedule, Mode::Diff).expect("a runner");
        runner.encoding = Encoding::Evo1;
        for &(height, inside, before) in heights {
            let at = format!("{} at {height}", schedule.name());
            let blocks: u32 = before.iter().map(|&n| u32::from(n)).sum();
            assert_eq!(w.blocks[w.tip].height + blocks + 1, height, "{at}");
            let mut text = String::new();
            for (i, n) in before.iter().enumerate() {
                text += &format!(
                    "extend main {n}{}\n",
                    if i == 0 {
                        " tx=spends"
                    } else {
                        ""
                    }
                );
            }
            text += "mutate cb_amount\nextend main 1\nextend main 1\n";
            let program = Program::parse(&text).unwrap_or_else(|e| panic!("{at}: {e}"));
            let run = runner.run(&program).expect("no shim fault");
            assert!(matches!(run.end, End::Done), "{at}: {:?}", run.end);
            assert!(run.census.unexpected.is_empty(), "{at}: {:?}", run.census.unexpected);
            let dropped = run.census.avoided.get(CB_AMOUNT_IN_WINDOW).copied().unwrap_or(0);
            assert_eq!(dropped, u64::from(inside), "{at}");
            let rejects: Vec<_> =
                run.census.rejects.iter().map(|(k, n)| (k.as_str(), *n)).collect();
            let want: &[(&str, u64)] = if inside {
                &[]
            } else {
                &[("bad-cb-amount", 1)]
            };
            assert_eq!(rejects, want, "{at}");
        }
    }
}

/// The bank's ProTx block holds the valid operations after the operators, with no reject, and
/// `EVO_KEPT` declares each with its census row.
#[test]
fn the_bank_keeps_each_valid_protx_op() {
    use crate::chain::mutate::{EVO_BANK, EVO_KEPT};

    let rows: Vec<_> = EVO_BANK.iter().skip(ops::OPS.len()).take(ops::VALID.len()).collect();
    assert_eq!(rows.iter().map(|r| r.op.name).collect::<Vec<_>>(), ops::VALID.map(|v| v.name()));
    assert!(rows.iter().all(|r| r.op.rejects.is_empty()));
    for v in ops::VALID {
        let kept = EVO_KEPT.iter().find(|k| k.name == v.name()).expect("declared kept");
        assert_eq!(kept.row, v.row(), "{}", v.name());
    }
}

/// MGR DEC-3247 (N-r1-1): a collateral move's new output, reserved and backing no masternode,
/// is keyed by a session key outside the image's ring, so it is no pool coin. With the move's
/// output sorting before every pool coin of its amount, an external registration still takes
/// a pool coin and builds.
#[test]
fn a_moved_collateral_is_no_pool_coin() {
    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    keep(&mut w, ops::Valid::RegInternal);
    let parent = w.tip;
    let height = w.blocks[parent].height + 1;
    let l = list(&mut w, parent);
    let first = pool_collateral(&w, parent, height, &l, false, &[]).expect("a pool coin");
    let mut tried = Vec::new();
    let (body, moved) = loop {
        let body = ops::valid_body(
            &w,
            &l,
            parent,
            ops::Valid::CollateralMove,
            &tried.iter().copied().collect(),
        )
        .expect("a collateral move");
        let moved = (body[0].txid(), 0);
        if moved < first.outpoint {
            break (body, moved);
        }
        tried.push(fee_coin(&w, parent, height, &tried).expect("a fee coin").outpoint);
        assert!(tried.len() < 512, "no move whose output sorts first");
    };
    let (id, _) = mine(&mut w, parent, body, true);
    w.tip = id;
    let coins = keyed_coins(&w, id, height + 1, &[]);
    let at = |o: Outpoint| coins.iter().position(|c| c.outpoint == o).expect("a keyed coin");
    assert!(at(moved) < at(first.outpoint), "the moved output sorts first");
    assert!(evo::reserved(&w, &coins[at(moved)]), "the moved output is reserved");
    keep(&mut w, ops::Valid::RegExternal);
}

/// `op`'s seed on S3 (`evo.reject.<name>`): the run ends with both sides equal at every step, and
/// Core refused one block with the operator's reject at its occurrence (the census's inventory
/// key, MGR DEC-3112). The miss, if any.
#[cfg(feature = "sut")]
fn seed_reaches(op: ops::Op) -> Option<String> {
    use crate::chain::intent::{Encoding, Program};
    use crate::chain::run::{End, Mode, Runner};

    world(Schedule::S3)?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("tests/chain_seeds/diff_chain_evo_s3/evo.reject.{}.prog", op.name()));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let program = Program::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", op.name()));
    let mut runner =
        Runner::with_mode(dash_oracle_sys::Pin::V24_0, Schedule::S3, Mode::Diff).expect("a runner");
    runner.encoding = Encoding::Evo1;
    let run = runner.run(&program).expect("no shim fault");
    let got: Vec<_> = run.census.rejects.iter().collect();
    if !matches!(run.end, End::Done) {
        return Some(format!("{}: {:?}, rejects {got:?}", op.name(), run.end));
    }
    if run.census.rejects.get(op.reject()) != Some(&1) || got.len() != 1 {
        return Some(format!("{}: want one {}, got {got:?}", op.name(), op.reject()));
    }
    let at = run.census.inventory.get(op.occurrence());
    (at != Some(&1)).then(|| {
        format!(
            "{}: {} credited {at:?}, inventory {:?}",
            op.name(),
            op.occurrence(),
            run.census.inventory
        )
    })
}

/// The seed tests: one per operator, at most [`seeds::LANES`] at once (each starts Core and the
/// node).
#[cfg(feature = "sut")]
mod seeds {
    use std::sync::Mutex;

    use super::*;

    const LANES: usize = 6;
    static LANE: [Mutex<()>; LANES] = [const { Mutex::new(()) }; LANES];

    macro_rules! seed_tests {
        ($($name:ident: $op:ident,)*) => {
            $(
                #[doc = concat!("[`ops::Op::", stringify!($op), "`]'s seed reaches its reject on S3, both sides equal.")]
                #[test]
                fn $name() {
                    let op = ops::Op::$op;
                    let _lane = LANE[op as usize % LANES].lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(miss) = seed_reaches(op) {
                        panic!("{miss}");
                    }
                }
            )*
        };
    }

    seed_tests! {
        protx_reg_dup_key_list: RegDupKeyList,
        protx_reg_dup_key_block: RegDupKeyBlock,
        protx_reg_dup_netinfo: RegDupNetinfo,
        protx_reg_netinfo_bad: RegNetinfoBad,
        protx_reg_dup_netinfo_block: RegDupNetinfoBlock,
        protx_reg_dup_platformnodeid: RegDupPlatformnodeid,
        protx_reg_collateral_missing: RegCollateralMissing,
        protx_reg_collateral_amount: RegCollateralAmount,
        protx_reg_collateral_index: RegCollateralIndex,
        protx_reg_collateral_nodest: RegCollateralNodest,
        protx_reg_collateral_reuse: RegCollateralReuse,
        protx_reg_payee_reuse_key: RegPayeeReuseKey,
        protx_reg_payee_reuse_collateral: RegPayeeReuseCollateral,
        protx_reg_sig_external: RegSigExternal,
        protx_reg_sig_internal_nonempty: RegSigInternalNonempty,
        protx_reg_version_disallowed: RegVersionDisallowed,
        protx_reg_payload_version: RegPayloadVersion,
        protx_reg_inputs_hash: RegInputsHash,
        protx_reg_operator_reward: RegOperatorReward,
        protx_reg_shares_evo: RegSharesEvo,
        protx_reg_payouts_evo: RegPayoutsEvo,
        protx_upserv_hash: UpservHash,
        protx_upserv_type_mismatch: UpservTypeMismatch,
        protx_upserv_dup_netinfo: UpservDupNetinfo,
        protx_upserv_dup_platformnodeid: UpservDupPlatformnodeid,
        protx_upserv_operator_payee: UpservOperatorPayee,
        protx_upserv_sig: UpservSig,
        protx_upreg_hash: UpregHash,
        protx_upreg_dup_key: UpregDupKey,
        protx_upreg_collateral_reuse: UpregCollateralReuse,
        protx_upreg_payee_reuse_key: UpregPayeeReuseKey,
        protx_upreg_sig: UpregSig,
        protx_upreg_dup_key_block: UpregDupKeyBlock,
        protx_uprev_hash: UprevHash,
        protx_uprev_sig: UprevSig,
        protx_version_downgrade: VersionDowngrade,
        protx_payload_garbage: PayloadGarbage,
        cb_payee_wrong: CbPayeeWrong,
        cbtx_mnmerkleroot: CbtxMnmerkleroot,
        cb_amount_high: CbAmountHigh,
        protx_reg_collateral_pkh: RegCollateralPkh,
        protx_upserv_dup_netinfo_block: UpservDupNetinfoBlock,
    }

    /// Every operator has a seed file in the S3 seed directory the evo families share, and every
    /// `evo.reject.protx_` seed there is an operator's.
    #[test]
    fn every_operator_has_a_seed() {
        use std::collections::BTreeSet;

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/chain_seeds/diff_chain_evo_s3");
        let names: BTreeSet<_> = std::fs::read_dir(&dir)
            .expect("the seeds")
            .map(|e| e.expect("an entry").file_name().into_string().expect("utf-8"))
            .collect();
        let want: BTreeSet<_> =
            ops::OPS.iter().map(|op| format!("evo.reject.{}.prog", op.name())).collect();
        let missing: Vec<_> = want.difference(&names).collect();
        assert!(missing.is_empty(), "no seed: {missing:?}");
        let stray: Vec<_> = names
            .iter()
            .filter(|n| n.starts_with("evo.reject.protx_") && !want.contains(*n))
            .collect();
        assert!(stray.is_empty(), "no operator: {stray:?}");
    }
}

/// The named-row seed tests: each row's seed on S3 reaches its row on both sides, at most
/// [`rows::LANES`] at once; a Core-only run credits none (MGR DEC-3126).
#[cfg(feature = "sut")]
mod rows {
    use std::sync::Mutex;

    use super::*;
    use crate::chain::credit::tests::{core_only_leaves_out, rows_reach};

    const LANES: usize = 4;
    static LANE: [Mutex<()>; LANES] = [const { Mutex::new(()) }; LANES];

    fn reaches(lane: usize, row: &str) {
        let _lane = LANE[lane % LANES].lock().unwrap_or_else(|e| e.into_inner());
        let misses = rows_reach(Schedule::S3, &[row]);
        assert!(misses.is_empty(), "{misses:#?}");
    }

    macro_rules! row_tests {
        ($($name:ident: $lane:literal $row:expr,)*) => {
            $(
                #[doc = concat!("`", $row, "`'s seed reaches it on S3, both sides equal.")]
                #[test]
                fn $name() {
                    reaches($lane, $row);
                }
            )*
        };
    }

    row_tests! {
        reg_internal: 0 "evo.protx.reg.internal",
        reg_external: 1 "evo.protx.reg.external",
        reg_evo: 2 "evo.protx.reg.evo",
        reg_empty_netinfo_ban: 3 "evo.protx.reg.empty_netinfo_ban",
        upserv_revive: 0 "evo.protx.upserv.revive",
        upreg_opkey_ban: 1 "evo.protx.upreg.opkey_ban",
        uprev_ban: 2 "evo.protx.uprev.ban",
        collateral_spend_remove: 3 "evo.protx.collateral.spend_remove",
        collateral_move_rereg: 0 "evo.protx.collateral.move_rereg",
        two_reg_one_block: 1 "evo.protx.two_reg_one_block",
        payee_next: 2 "evo.payee.next",
    }

    /// Every valid operation's row has a seed test above, by the row's seed file.
    #[test]
    fn every_named_row_has_a_seed() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/chain_seeds/diff_chain_evo_s3");
        let rows = ops::VALID.iter().filter_map(|v| v.row()).chain([super::payee::PAYEE_NEXT]);
        let missing: Vec<_> = rows.filter(|r| !dir.join(format!("{r}.prog")).is_file()).collect();
        assert!(missing.is_empty(), "no seed: {missing:?}");
    }

    /// A Core-only run of a kept row's seed and of the run-level row's credits neither.
    #[test]
    fn core_only_runs_credit_no_protx_row() {
        let _lane = LANE[3].lock().unwrap_or_else(|e| e.into_inner());
        core_only_leaves_out(Schedule::S3, "evo.protx.reg.internal");
        core_only_leaves_out(Schedule::S3, super::payee::PAYEE_NEXT);
    }
}
