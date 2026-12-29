//! O2b-5d phase 1 [OPUS-ONLY]: each operator's apply on Core's recorded blocks
//! (`test-vectors/evo-v24`), the rotation-index chooser and the census rows.

use std::collections::{BTreeSet, HashMap};

use dash_pkc::bls::{BlsPublicKey, BlsScIetf, BlsSignature};
use dash_testkit::keys::derive_basic_bls_key;

use super::*;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{EvoImage, LoadError, load_cut};
use crate::chain::world::{Block, Seq, display_hash};

struct Fixture {
    img: EvoImage,
    world: World,
    keys: HashMap<Hash, BasicSk>,
    sk: BasicSk,
    other: BasicSk,
}

#[allow(clippy::print_stdout)]
fn fixture(cut: &str, schedule: Schedule) -> Option<Fixture> {
    let img = match load_cut(cut) {
        Ok(img) => img,
        Err(LoadError::MissingDefault(path)) => {
            println!("evo-v24 images not present at {}: skipped", path.display());
            return None;
        }
        Err(LoadError::Invalid(msg)) => panic!("load_cut({cut}) failed: {msg}"),
    };
    let keys = img
        .keys
        .mns
        .iter()
        .map(|mn| (display_hash(&mn.protx).expect("a proTxHash"), mn.operator_sk.clone()))
        .collect();
    let world = img.world(schedule);
    Some(Fixture {
        img,
        world,
        keys,
        sk: test_sk(1),
        other: test_sk(2),
    })
}

fn test_sk(seed: u8) -> BasicSk {
    BasicSk::try_from(derive_basic_bls_key(&[seed; 32], 0).sk).expect("a key")
}

impl Fixture {
    fn plan_at(&self, height: u32) -> BlockPlan {
        BlockPlan::from_block(&self.img.blocks[height as usize - 1].bytes)
            .expect("a recorded block")
    }

    /// The newest `keys.json` quorum of `t` with members: its mining height and its due.
    fn mined(&self, t: LlmqType, index: i16) -> (u32, Due) {
        let row = self
            .img
            .quorums
            .rows
            .iter()
            .filter(|r| r.llmq_type == t && r.quorum_index == index && r.members.is_some())
            .max_by_key(|r| r.mined_height)
            .expect("a recorded quorum with members");
        let due = Due {
            llmq_type: t,
            quorum_hash: row.quorum_hash,
            quorum_index: index,
            members: row.members.clone().expect("members"),
        };
        (row.mined_height, due)
    }

    fn cx<'a>(&'a self, parent: usize, due: &'a [Due], salt: u64) -> QcCx<'a> {
        QcCx {
            world: &self.world,
            parent,
            due,
            pick: 0,
            keys: &self.keys,
            quorum_sk: &self.sk,
            other_sk: &self.other,
            salt,
            delivered: None,
        }
    }
}

fn op(name: &str) -> &'static QcOp {
    QC_OPS.iter().find(|op| op.name == name).expect("an operator")
}

fn qf(name: &str) -> &'static QfOp {
    QF_OPS.iter().find(|op| op.name == name).expect("a QFCOMMIT operator")
}

fn qc_count(plan: &BlockPlan) -> usize {
    plan.txs.iter().filter(|tx| tx.tx_type == qc_tx_type()).count()
}

/// The decoded commitment at `due`'s slot.
fn at(plan: &BlockPlan, due: &Due) -> (u32, Qc) {
    let i = slot_of(plan, due).expect("the due's slot");
    read_qc_payload(&plan.txs[i].extra_payload).expect("a commitment payload")
}

fn verifies(pk: &[u8; 48], msg: &[u8; 32], sig: &[u8; 96]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        BlsPublicKey::<BlsScIetf>::try_from(BlsPkBytes::from(*pk)),
        BlsSignature::<BlsScIetf>::try_from(BlsSigBytes::from(*sig)),
    ) else {
        return false;
    };
    pk.verify_with(msg, &sig, BlsSigId::Basic).is_ok()
}

fn size(t: LlmqType) -> usize {
    usize::from(params(t).expect("configured").size)
}

/// The block's payload bytes that differ, by transaction index and offset.
fn payload_diff(a: &BlockPlan, b: &BlockPlan) -> Vec<(usize, usize)> {
    a.txs
        .iter()
        .zip(&b.txs)
        .enumerate()
        .flat_map(|(i, (x, y))| {
            x.extra_payload
                .iter()
                .zip(&y.extra_payload)
                .enumerate()
                .filter(|(_, (p, q))| p != q)
                .map(move |(o, _)| (i, o))
        })
        .collect()
}

/// Each of §1.2's commitment operators that rewrites a due commitment, on the recorded block
/// that mined an LLMQ_TEST quorum of S3: the target's commitment is as the operator's row says,
/// and nothing else in the block changes.
#[test]
fn each_plain_target_operator_rewrites_its_commitment_as_its_row_says() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let t = LlmqType::LlmqTest;
    let (h, due) = f.mined(t, 0);
    let parent = h as usize - 1;
    let dues = [due.clone()];
    let base = f.plan_at(h);
    let interval = interval(t);
    let base_height = f.world.blocks[f.world.id(&due.quorum_hash).expect("the base")].height;
    for salt in 0..2 {
        let cx = f.cx(parent, &dues, salt);
        let null_version = null(&cx, &due).version;
        let target = slot_of(&base, &due).expect("a slot");
        let run = |name: &str| {
            let mut plan = base.clone();
            (op(name).apply)(&mut plan, &cx).unwrap_or_else(|s| panic!("{name}: {s:?}"));
            assert_eq!(plan.txs.len(), base.txs.len(), "{name}: one commitment rewritten");
            for (i, (a, b)) in plan.txs.iter().zip(&base.txs).enumerate() {
                assert!(i == target || a == b, "{name}: transaction {i} changed");
            }
            plan
        };

        let (_, qc) = at(&run("qc_previous_interval_base"), &due);
        assert!(qc.is_null());
        assert_eq!(qc.quorum_hash, f.world.blocks[base_height as usize - interval as usize].hash);

        let plan = run("qc_payload_height");
        let (height, qc) = at(&plan, &due);
        assert!([h + 1, h + 2].contains(&height), "payload height {height}");
        assert_eq!(qc, at(&base, &due).1, "only the height");

        let (_, qc) = at(&run("qc_quorum_hash_unknown"), &due);
        assert!(
            qc.is_null() && qc.quorum_hash == UNKNOWN_HASH && f.world.id(&UNKNOWN_HASH).is_none()
        );

        let (_, qc) = at(&run("qc_quorum_hash_not_base"), &due);
        let p = &f.world.blocks[parent];
        assert!(!qc.is_null() && qc.quorum_hash == p.hash && p.height % interval != 0);
        assert!(verifies(&qc.public_key, &qc.commitment_hash(), &qc.quorum_sig));

        let (_, qc) = at(&run("qc_invalid_null"), &due);
        assert!(qc.is_null());
        assert_ne!((qc.signers.len(), qc.valid_members.len()), (size(t), size(t)));

        let (_, qc) = at(&run("qc_members_sig"), &due);
        let right = real(&cx, &due, &due.members, [7; 32]).expect("built");
        let elsewhere = real(&cx, &due, &due.members, [8; 32]).expect("built");
        assert_eq!(
            Qc {
                members_sig: right.members_sig,
                ..qc.clone()
            },
            right
        );
        assert_eq!(qc.members_sig, elsewhere.members_sig);
        assert_ne!(qc.members_sig, right.members_sig);

        let (_, qc) = at(&run("qc_quorum_sig"), &due);
        assert_eq!(
            Qc {
                quorum_sig: right.quorum_sig,
                ..qc.clone()
            },
            right
        );
        assert!(!verifies(&qc.public_key, &qc.commitment_hash(), &qc.quorum_sig));
        let other = BlsPkBytes::from(f.other.public_key()).to_bytes();
        assert!(verifies(&other, &qc.commitment_hash(), &qc.quorum_sig));

        let (_, qc) = at(&run("qc_signers_size"), &due);
        assert!(
            !qc.is_null() && qc.signers.len() == size(t) + 1 && qc.valid_members.len() == size(t)
        );

        let (_, qc) = at(&run("qc_too_few_signers"), &due);
        let count = |b: &[bool]| b.iter().filter(|b| **b).count();
        let min = usize::from(params(t).expect("configured").min_size);
        let (s, v) = (count(&qc.signers), count(&qc.valid_members));
        assert!(!qc.is_null() && s.min(v) == 1 && s.max(v) == size(t) && 1 < min, "{s} {v}");

        let plan = run("qc_tx_version");
        let i = slot_of(&plan, &due).expect("a slot");
        let v = u16::from_le_bytes(plan.txs[i].extra_payload[..2].try_into().expect("2 bytes"));
        assert!(v == 0 || v == 2, "version {v}");
        assert_eq!(payload_diff(&base, &plan).into_iter().map(|(_, o)| o).max(), Some(0));

        let (_, qc) = at(&run("qc_commitment_version"), &due);
        assert!(!qc.is_null());
        assert_eq!((null_version, qc.version), (3, 4), "non-rotated 3 → rotated 4");

        let mut plan = base.clone();
        (op("qc_commitment_type").apply)(&mut plan, &cx).expect("applies");
        let types: Vec<u8> =
            plan.txs.iter().filter_map(|tx| qc_slot(&tx.extra_payload)).map(|(t, _)| t).collect();
        assert!(types.contains(&UNDEFINED_TYPE) && !types.contains(&t.to_base()), "{types:?}");
        assert!(params(LlmqType::from_base(UNDEFINED_TYPE)).is_none(), "undefined on regtest");

        let mut plan = base.clone();
        (op("qc_payload").apply)(&mut plan, &cx).expect("applies");
        let i = slot_of(&base, &due).expect("a slot");
        assert_eq!(plan.txs[i].extra_payload.len() + 1, base.txs[i].extra_payload.len());
        assert!(read_qc_payload(&plan.txs[i].extra_payload).is_none());
        assert_eq!(qc_slot(&plan.txs[i].extra_payload), qc_slot(&base.txs[i].extra_payload));
    }
}

/// The operators that drop, add or flip outside a due commitment, and those that need a fork
/// block, on S3's recorded blocks.
#[test]
fn block_shape_operators_drop_add_or_flip_as_their_rows_say() {
    let Some(mut f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let t = LlmqType::LlmqTest;
    let (h, due) = f.mined(t, 0);
    let dues = [due.clone()];
    let base = f.plan_at(h);

    let mut plan = base.clone();
    (op("qc_missing").apply)(&mut plan, &f.cx(h as usize - 1, &dues, 0)).expect("applies");
    assert_eq!(qc_count(&plan) + 1, qc_count(&base));
    assert!(slot_of(&plan, &due).is_err(), "the due's commitment is gone");

    let mut plan = base.clone();
    (op("cbtx_quorummerkleroot").apply)(&mut plan, &f.cx(h as usize - 1, &dues, 0))
        .expect("applies");
    assert_eq!(payload_diff(&base, &plan), [(0, CBTX_QUORUM_ROOT)]);

    // Out of every plain window: a null for a plain type at its last base.
    let out = (h..).find(|x| x % 24 == 21).expect("a height");
    let cx = f.cx(out as usize - 1, &[], 0);
    let before = f.plan_at(out);
    let mut plan = before.clone();
    (op("qc_not_allowed").apply)(&mut plan, &cx).expect("applies");
    assert_eq!(plan.txs.len(), before.txs.len() + 1);
    let (height, qc) = read_qc_payload(&plan.txs[1].extra_payload).expect("a payload");
    let p = params(LlmqType::from_base(qc.llmq_type)).expect("an enabled type");
    assert!(qc.is_null() && height == out && !mining_phase(&p, out) && !p.use_rotation);
    assert_eq!(qc.quorum_hash, f.world.blocks[out as usize - out as usize % 24].hash);

    // The block after the one that mined the quorum, in the same window: re-mine it.
    let next = h + 1;
    assert!(mining_phase(&params(t).expect("configured"), next), "still in the window");
    let cx = f.cx(h as usize, &[], 0);
    let before = f.plan_at(next);
    let mut plan = before.clone();
    (op("qc_remine_same_chain").apply)(&mut plan, &cx).expect("applies");
    let (_, qc) = read_qc_payload(&plan.txs[1].extra_payload).expect("a payload");
    assert!(qc.is_null());
    let mined = LlmqType::from_base(qc.llmq_type);
    assert!(f.world.quorums.has_mined(&f.world, h as usize, mined, &qc.quorum_hash));

    // No fork block in the image: skipped; one stored as a header: its hash.
    let cx = f.cx(h as usize - 1, &dues, 0);
    assert!((op("qc_quorum_hash_offchain").apply)(&mut base.clone(), &cx).is_err());
    add_fork(&mut f, h);
    let cx = f.cx(h as usize - 1, &dues, 0);
    let mut plan = base.clone();
    (op("qc_quorum_hash_offchain").apply)(&mut plan, &cx).expect("applies");
    let (_, qc) = at(&plan, &due);
    assert!(qc.is_null() && qc.quorum_hash == [0xcd; 32]);
}

/// §1.3's rotation operators on S4's recorded blocks: each rewrites a rotated commitment as its
/// row says, and each refuses a non-rotated due (and the plain-only operators a rotated one).
#[test]
fn rotation_operators_rewrite_a_rotated_commitment_as_their_rows_say() {
    let Some(f) = fixture("S4", Schedule::S4) else {
        return;
    };
    let t = LlmqType::LlmqTestDip0024;
    for index in [0, 1] {
        let (h, due) = f.mined(t, index);
        let dues = [due.clone()];
        let base = f.plan_at(h);
        for salt in 0..4 {
            let cx = f.cx(h as usize - 1, &dues, salt);
            let run = |name: &str| {
                let mut plan = base.clone();
                (op(name).apply)(&mut plan, &cx).unwrap_or_else(|s| panic!("{name}: {s:?}"));
                assert_eq!(plan.txs.len(), base.txs.len(), "{name}");
                plan
            };
            let plan = run("rot_wrong_quorum_index");
            let i = slot_of(&base, &due).expect("a slot");
            let (_, qc) = read_qc_payload(&plan.txs[i].extra_payload).expect("a payload");
            let carried: BTreeSet<i16> = base
                .txs
                .iter()
                .filter_map(|tx| qc_slot(&tx.extra_payload))
                .filter(|(ty, _)| *ty == t.to_base())
                .map(|(_, i)| i)
                .collect();
            assert!((2..24).contains(&qc.quorum_index) && !carried.contains(&qc.quorum_index));
            assert!(!qc.is_null() && qc.quorum_hash == due.quorum_hash && qc.version == 4);

            let (_, qc) = at(&run("rot_signer_bit_false"), &due);
            let falses = qc.signers.iter().chain(&qc.valid_members).filter(|b| !**b).count();
            assert_eq!(falses, 1, "one false bit");
            assert_eq!(qc.signers.len(), size(t));

            if index == 0 {
                let plan = run("qc_commitment_version");
                let (_, qc) = read_qc_payload(&plan.txs[i].extra_payload).expect("a payload");
                assert_eq!((null(&cx, &due).version, qc.version), (4, 3), "rotated 4 → 3");
                assert!(!qc.is_null() && qc.quorum_hash == due.quorum_hash);
            } else {
                let skipped = (op("qc_commitment_version").apply)(&mut base.clone(), &cx);
                assert_eq!(skipped, Err(Skip("version 3 names no quorum index")));
            }

            let plain = (op("qc_too_few_signers").apply)(&mut base.clone(), &cx);
            assert_eq!(plain, Err(Skip("a rotated due")));
        }
        let cx = f.cx(h as usize - 1, &dues, 0);
        let old = f
            .img
            .quorums
            .rows
            .iter()
            .find(|r| {
                r.llmq_type == t
                    && r.quorum_index == index
                    && r.base_height + 24
                        == f.world.blocks[f.world.id(&due.quorum_hash).expect("a base")].height
            })
            .and_then(|r| r.members.clone());
        let mut plan = base.clone();
        let applied = (op("rot_members_from_old_cycle").apply)(&mut plan, &cx);
        match old {
            Some(old) if !old.iter().all(|m| due.members.contains(m)) => {
                applied.expect("applies");
                let (_, qc) = at(&plan, &due);
                assert_eq!(qc, real(&cx, &due, &old, [7; 32]).expect("built"));
                assert_ne!(
                    qc.members_sig,
                    real(&cx, &due, &due.members, [7; 32]).expect("built").members_sig
                );
            }
            _ => assert_eq!(applied, Err(Skip("no other members of the previous cycle"))),
        }
    }
    // A cycle base: the CbTx's merkleRootMNList flipped; elsewhere refused.
    let (h, _) = f.mined(t, 0);
    let base_height = h - h % 24;
    let mut plan = f.plan_at(base_height);
    let before = plan.clone();
    (op("rot_cycle_base_fail_late").apply)(&mut plan, &f.cx(base_height as usize - 1, &[], 0))
        .expect("applies at a base");
    assert_eq!(payload_diff(&before, &plan), [(0, CBTX_MN_ROOT)]);
    let off =
        (op("rot_cycle_base_fail_late").apply)(&mut f.plan_at(h), &f.cx(h as usize - 1, &[], 0));
    assert_eq!(off, Err(Skip("not a cycle base")));

    // The rotation operators refuse a plain due.
    let (h, due) = f.mined(LlmqType::LlmqTest, 0);
    let dues = [due];
    let cx = f.cx(h as usize - 1, &dues, 0);
    for name in ["rot_wrong_quorum_index", "rot_members_from_old_cycle", "rot_signer_bit_false"] {
        assert_eq!(
            (op(name).apply)(&mut f.plan_at(h), &cx),
            Err(Skip("a non-rotated due")),
            "{name}"
        );
    }
}

/// Every operator needing a due skips a block with none.
#[test]
fn operators_skip_a_block_with_no_due_quorum() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (h, _) = f.mined(LlmqType::LlmqTest, 0);
    let cx = f.cx(h as usize - 1, &[], 0);
    let free = [
        "qc_not_allowed",
        "qc_remine_same_chain",
        "cbtx_quorummerkleroot",
        "rot_cycle_base_fail_late",
    ];
    for op in QC_OPS.iter().filter(|op| !free.contains(&op.name)) {
        assert_eq!((op.apply)(&mut f.plan_at(h), &cx), Err(Skip("no due quorum")), "{}", op.name);
    }
    for op in QF_OPS
        .iter()
        .filter(|op| op.name != "qfcommit_existing_pool_entry" && op.name != "qfcommit_mined")
    {
        assert!((op.build)(&cx).is_err(), "{}", op.name);
    }
}

/// A row is ready exactly where its apply builds, on S4's recorded block that mined a rotated
/// quorum, with and without its due: there `qc_missing` is ready only with the due, and the cycle
/// base row is not, though a due is its aim, until its block is a cycle base.
#[test]
fn a_row_is_ready_exactly_where_its_apply_builds() {
    let Some(f) = fixture("S4", Schedule::S4) else {
        return;
    };
    let (h, due) = f.mined(LlmqType::LlmqTestDip0024, 0);
    assert_ne!(h % 24, 0, "the mining block is not a cycle base");
    let dues = [due];
    let plan = f.plan_at(h);
    for (due, salt) in [(&dues[..], 0), (&dues[..], 1), (&[][..], 0)] {
        let cx = f.cx(h as usize - 1, due, salt);
        for op in QC_OPS {
            let built = (op.apply)(&mut plan.clone(), &cx).is_ok();
            assert_eq!(
                op.ready(&plan, &cx),
                built,
                "{} ({} dues, salt {salt})",
                op.name,
                due.len()
            );
        }
    }
    let with = f.cx(h as usize - 1, &dues, 0);
    let without = f.cx(h as usize - 1, &[], 0);
    assert!(op("qc_missing").ready(&plan, &with));
    assert!(!op("qc_missing").ready(&plan, &without));
    let base = op("rot_cycle_base_fail_late");
    assert!(with.aimed(base.aim).is_ok());
    assert!(!base.ready(&plan, &with), "off a cycle base");
    let base_height = h - h % 24;
    assert!(base.ready(&f.plan_at(base_height), &f.cx(base_height as usize - 1, &[], 0)));
}

/// The QFCOMMIT operators build the commitment of their class from the target's: each differs
/// from it only where its class says.
#[test]
fn qfcommit_operators_build_their_class_commitment() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let t = LlmqType::LlmqTest;
    let (h, due) = f.mined(t, 0);
    let dues = [due.clone()];
    let cx = f.cx(h as usize - 1, &dues, 0);
    let good = real(&cx, &due, &due.members, [7; 32]).expect("built");
    let build = |name: &str, cx: &QcCx<'_>| {
        (qf(name).build)(cx).unwrap_or_else(|s| panic!("{name}: {s:?}"))
    };

    let qc = build("qfcommit_null", &cx);
    assert!(qc.is_null() && qc.quorum_hash == due.quorum_hash);
    assert_eq!(
        build("qfcommit_unknown_type", &cx),
        Qc {
            llmq_type: UNDEFINED_TYPE,
            ..good.clone()
        }
    );
    assert_eq!(
        build("qfcommit_unknown_block", &cx),
        Qc {
            quorum_hash: UNKNOWN_HASH,
            ..good.clone()
        }
    );
    let tip = f.world.blocks[h as usize - 1].hash;
    assert_eq!(
        build("qfcommit_not_first_block", &cx),
        Qc {
            quorum_hash: tip,
            ..good.clone()
        }
    );
    let base = f.world.blocks[f.world.id(&due.quorum_hash).expect("a base")].height;
    let old = f.world.blocks[base as usize - 48].hash;
    assert_eq!(
        build("qfcommit_too_old", &cx),
        Qc {
            quorum_hash: old,
            ..good.clone()
        }
    );
    let bad = build("qfcommit_bad_sig", &cx);
    assert_eq!(
        Qc {
            members_sig: good.members_sig,
            ..bad.clone()
        },
        good
    );
    assert_ne!(bad.members_sig, good.members_sig);
    assert!((qf("qfcommit_offchain").build)(&cx).is_err(), "no fork block in the image");
    assert!((qf("qfcommit_existing_pool_entry").build)(&cx).is_err(), "nothing delivered");
    let delivered = QcCx {
        delivered: Some(&good),
        ..f.cx(h as usize - 1, &dues, 0)
    };
    assert_eq!(build("qfcommit_existing_pool_entry", &delivered), good);
    // After the mining block: the mined quorum's hash.
    let after = f.cx(h as usize, &[], 0);
    let mined = build("qfcommit_mined", &after);
    assert!(!mined.is_null());
    assert!(f.world.quorums.has_mined(
        &f.world,
        h as usize,
        LlmqType::from_base(mined.llmq_type),
        &mined.quorum_hash
    ));
}

/// The rotation-index chooser: a rotated index 2–23 that no carried commitment names, each free
/// one reachable by some salt; none when all are carried.
#[test]
fn wrong_index_picks_each_free_rotated_index_and_none_when_all_are_carried() {
    let t = LlmqType::LlmqTestDip0024;
    let carried = [0, 1, 5];
    let picked: BTreeSet<i16> =
        (0..64).map(|salt| wrong_index(&carried, t, salt).expect("a free index")).collect();
    let want: BTreeSet<i16> = (2..24).filter(|i| *i != 5).collect();
    assert_eq!(picked, want);
    let lone: BTreeSet<i16> =
        (0..64).map(|salt| wrong_index(&[5], t, salt).expect("a free index")).collect();
    assert_eq!(lone, want, "never 0 or 1: a carried index of their own");
    let all: Vec<i16> = (0..24).collect();
    assert_eq!(wrong_index(&all, t, 3), None);
}

/// The PoSe op: the target's commitment with one member's valid bit false; refused for a
/// non-member and a rotated due. Two plain dues sharing a member name it.
#[test]
fn pose_commitment_clears_only_the_punished_members_valid_bit() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (h, due) = f.mined(LlmqType::LlmqTest, 0);
    let dues = [due.clone()];
    let cx = f.cx(h as usize - 1, &dues, 0);
    for (i, m) in due.members.iter().enumerate() {
        let qc = pose_commitment(&cx, m).expect("built");
        let valid: Vec<usize> =
            qc.valid_members.iter().enumerate().filter(|(_, b)| !**b).map(|(j, _)| j).collect();
        assert_eq!(valid, [i]);
        assert_eq!(qc.signers, qc.valid_members);
        assert!(verifies(&qc.public_key, &qc.commitment_hash(), &qc.quorum_sig));
    }
    assert_eq!(pose_commitment(&cx, &[0x11; 32]), Err(Skip("not a member")));
    let b = Due {
        members: vec![[0x22; 32], due.members[1]],
        ..due.clone()
    };
    assert_eq!(common_member(&due, &b), Some(due.members[1]));
    let none = Due {
        members: vec![[0x33; 32]],
        ..due.clone()
    };
    assert_eq!(common_member(&due, &none), None);
}

/// One census row per operator and named row, none twice; the rotation rows count on S4.
#[test]
fn census_rows_name_every_operator_once() {
    assert_eq!(QC_OPS.len(), 22, "§1.2's 18 and §1.3's 4");
    assert_eq!(QF_OPS.len(), 9, "classes 2–10");
    let rows = census_rows();
    let names: BTreeSet<&str> = rows.iter().map(|(r, _)| r.as_str()).collect();
    let pairs: BTreeSet<(&str, bool)> =
        rows.iter().map(|(r, p)| (r.as_str(), *p == Profile::S4)).collect();
    assert_eq!(pairs.len(), rows.len(), "unique per profile");
    assert!(names.iter().all(|r| !r.starts_with("evo.reject.")), "DEC-3112: no reject names");
    let occurrences: BTreeSet<(&str, bool)> =
        QC_OPS.iter().map(|op| (op.occurrence, op.name.starts_with("rot_"))).collect();
    assert_eq!(rows.len(), NAMED_ROWS.len() + occurrences.len() + 10);
    for op in QC_OPS {
        let s4 = op.name.starts_with("rot_");
        assert!(pairs.contains(&(op.occurrence, s4)), "{}: {}", op.name, op.occurrence);
        assert!(op.reject.starts_with("bad-") && op.site.contains(".cpp:"), "{}", op.name);
    }
    let qf: Vec<&str> = names.iter().filter_map(|r| r.strip_prefix("evo.qfcommit.")).collect();
    assert_eq!(qf.len(), 10, "classes 2–11: {qf:?}");
    for op in QF_OPS {
        let (_, row) =
            QF_CLASS_ROWS.iter().find(|(class, _)| *class == op.class).expect("its class's row");
        assert!(qf.contains(row), "{}", op.name);
    }
    for row in ["not_on_active_chain", "already_mined", "existing_pool_entry", "invalid", "added"] {
        assert!(qf.contains(&row), "{row}");
    }
    for row in ["evo.pose.punish", "evo.pose.ban", "evo.pose.decay"] {
        assert!(names.contains(row), "{row}");
    }
}

/// The rows' declarations are MGR DEC-3103's: `qc_missing` alone drops, `qc_commitment_type` and
/// `rot_wrong_quorum_index` alone change a slot, and the rows that only add a commitment or
/// touch the coinbase declare nothing.
#[test]
fn the_rows_declare_dec_3103s_carries() {
    let rows = |c: Carry| -> Vec<&str> {
        QC_OPS.iter().filter(|op| op.carry == c).map(|op| op.name).collect()
    };
    assert_eq!(rows(Carry::Drop), ["qc_missing"]);
    assert_eq!(rows(Carry::RewriteSlot), ["qc_commitment_type", "rot_wrong_quorum_index"]);
    assert_eq!(
        rows(Carry::Exact),
        [
            "qc_not_allowed",
            "qc_remine_same_chain",
            "cbtx_quorummerkleroot",
            "rot_cycle_base_fail_late"
        ]
    );
    assert_eq!(rows(Carry::Rewrite).len(), 15);
}

/// A fork block Core holds as a header ([0xcd; 32]), off the chain of the block at `h`.
fn add_fork(f: &mut Fixture, h: u32) {
    let fork_parent = h as usize - 3;
    f.world.add(Block {
        hash: [0xcd; 32],
        parent: Some(fork_parent),
        height: f.world.blocks[fork_parent].height + 1,
        time: f.world.blocks[fork_parent].time + 1,
        built: None,
        creates: Vec::new(),
        spends: Vec::new(),
        held: Held::Header,
        invalid: false,
        mutation: None,
        seq: Seq::Arrived,
        durable: None,
    });
}

/// A recorded block that mines a commitment of `t`, its parent's transactions and the due.
fn recorded(f: &Fixture, t: LlmqType, index: i16) -> (u32, Due, BlockPlan, Vec<TxPlan>) {
    let (h, due) = f.mined(t, index);
    (h, due, f.plan_at(h), f.plan_at(h - 1).txs)
}

/// Each row's apply on a recorded block passes the check under its own declaration, and a row
/// that declares a carry is refused without it: the declaration is what lets it through.
#[test]
fn each_row_passes_the_check_under_its_declaration_and_only_under_it() {
    let (Some(mut s3), Some(s4)) = (fixture("S3", Schedule::S3), fixture("S4", Schedule::S4))
    else {
        return;
    };
    let h = s3.mined(LlmqType::LlmqTest, 0).0;
    add_fork(&mut s3, h);
    let mut applied = BTreeSet::new();
    for (f, t, index) in [
        (&s3, LlmqType::LlmqTest, 0),
        (&s4, LlmqType::LlmqTestDip0024, 0),
        (&s4, LlmqType::LlmqTestDip0024, 1),
    ] {
        let (h, due, base, parent) = recorded(f, t, index);
        let dues = [due];
        for salt in 0..2 {
            let cx = f.cx(h as usize - 1, &dues, salt);
            for op in QC_OPS {
                let mut plan = base.clone();
                if (op.apply)(&mut plan, &cx).is_err() {
                    continue;
                }
                applied.insert(op.name);
                let declared = op.declared(&cx);
                assert_eq!(declared.is_some(), op.carry != Carry::Exact, "{}", op.name);
                check_qc_apply(declared, &base.txs, &plan.txs, &parent)
                    .unwrap_or_else(|e| panic!("{} declared: {e}", op.name));
                if declared.is_some() {
                    assert!(
                        check_qc_apply(None, &base.txs, &plan.txs, &parent).is_err(),
                        "{}: passes undeclared",
                        op.name
                    );
                }
            }
        }
    }
    // `rot_members_from_old_cycle` needs a previous cycle with other members, which the
    // recorded images need not hold (its rotation test); the paired S4 run reaches it.
    for op in QC_OPS.iter().filter(|op| op.carry != Carry::Exact) {
        if op.name == "rot_members_from_old_cycle" {
            continue;
        }
        assert!(applied.contains(op.name), "{} never applied", op.name);
    }
}

/// A special transaction of `tx_type` that is not a commitment, shaped as `like`.
fn other_special(like: &TxPlan, tx_type: u16, byte: u8) -> TxPlan {
    TxPlan {
        tx_type,
        extra_payload: vec![byte; 40],
        ..like.clone()
    }
}

/// S3's recorded LLMQ_TEST block with two commitments and a special transaction that is not
/// one, the LLMQ_TEST slot's rewrite declaration, its position and the parent's transactions.
fn rewrite_case(f: &Fixture) -> (Vec<TxPlan>, Declared, usize, Vec<TxPlan>) {
    let (_, due, base, parent) = recorded(f, LlmqType::LlmqTest, 0);
    let slot = (due.llmq_type.to_base(), due.quorum_index);
    let mut before = base.txs;
    let at = before
        .iter()
        .position(|tx| tx.tx_type == qc_tx_type() && qc_slot(&tx.extra_payload) == Some(slot))
        .expect("the slot");
    let special = other_special(&before[at], 1, 1);
    before.push(special);
    assert!(before.iter().filter(|tx| tx.tx_type == qc_tx_type()).count() >= 2, "two commitments");
    assert!(parent.iter().any(|tx| tx.tx_type == qc_tx_type()), "a parent commitment");
    (before, Declared::new(Carry::Rewrite, slot), at, parent)
}

/// `before` with a plain (type 0) transaction appended, and its position.
fn with_plain(before: &[TxPlan]) -> (Vec<TxPlan>, usize) {
    let plain = TxPlan {
        tx_type: 0,
        extra_payload: Vec::new(),
        ..before[0].clone()
    };
    let mut out = before.to_vec();
    out.push(plain);
    let at = out.len() - 1;
    (out, at)
}

/// The target's commitment with a payload byte changed: a rewrite in place, in its slot.
fn rewritten(tx: &TxPlan) -> TxPlan {
    let mut tx = tx.clone();
    tx.extra_payload[2] ^= 1;
    tx
}

/// With or without a declaration, the check refuses a copy of a parent's special transaction,
/// a special transaction repeated, and one moved (the coinbase included).
#[test]
fn the_check_refuses_a_copy_a_repeat_and_a_move_declared_or_not() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (before, d, at, parent) = rewrite_case(&f);
    let from_parent = parent.iter().find(|tx| tx.tx_type == qc_tx_type()).expect("one").clone();
    let other = (1..before.len())
        .find(|&i| i != at && before[i].tx_type == qc_tx_type())
        .expect("another commitment");
    for declared in [None, Some(d)] {
        let target = |after: &mut Vec<TxPlan>| {
            if declared.is_some() {
                after[at] = rewritten(&before[at]);
            }
        };
        let mut copy = before.clone();
        target(&mut copy);
        copy.push(from_parent.clone());
        let mut repeat = before.clone();
        target(&mut repeat);
        repeat.push(before[other].clone());
        let mut moved = before.clone();
        target(&mut moved);
        let last = moved.len() - 1;
        moved.swap(other, last);
        let mut cb_moved = before.clone();
        target(&mut cb_moved);
        let cb = cb_moved.remove(0);
        cb_moved.insert(1, cb);
        for (what, after) in
            [("copy", copy), ("repeat", repeat), ("move", moved), ("coinbase", cb_moved)]
        {
            assert!(
                check_qc_apply(declared, &before, &after, &parent).is_err(),
                "{what} passes, declared {declared:?}"
            );
        }
    }
    // The declared commitment itself rewritten into a copy of the parent's, or of the block's other.
    for copy in [from_parent, before[other].clone()] {
        let mut after = before.clone();
        after[at] = copy;
        assert!(
            check_qc_apply(Some(d), &before, &after, &parent).is_err(),
            "a rewrite into a copy"
        );
    }
    let mut after = before.clone();
    after[at] = rewritten(&before[at]);
    assert_eq!(check_qc_apply(Some(d), &before, &after, &parent), Ok(()), "the rewrite alone");
}

/// With or without a declaration, a plain transaction replaced by a copy of the parent's
/// commitment or by a repeat of the block's other commitment, or swapped with the coinbase, is
/// refused by `check_evo_apply` with its own message: the count stays a rewrite's, so no
/// guard of the declared path refuses it first.
#[test]
fn the_check_refuses_a_same_length_copy_repeat_and_coinbase_swap_declared_or_not() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (before, d, at, parent) = rewrite_case(&f);
    let (before, plain) = with_plain(&before);
    let from_parent = parent.iter().find(|tx| tx.tx_type == qc_tx_type()).expect("one").clone();
    let other = (1..before.len())
        .find(|&i| i != at && before[i].tx_type == qc_tx_type())
        .expect("another commitment");
    let copied = format!("special transaction type {} taken from the parent", from_parent.tx_type);
    for declared in [None, Some(d)] {
        let base = || {
            let mut after = before.clone();
            if declared.is_some() {
                after[at] = rewritten(&before[at]);
            }
            after
        };
        let mut copy = base();
        copy[plain] = from_parent.clone();
        let mut repeat = base();
        repeat[plain] = before[other].clone();
        let mut swap = base();
        swap.swap(0, plain);
        for (what, after, refusal) in [
            ("copy", copy, copied.as_str()),
            ("repeat", repeat, "a special transaction dropped, repeated or moved"),
            ("coinbase", swap, "the special coinbase moved"),
        ] {
            assert_eq!(
                check_qc_apply(declared, &before, &after, &parent),
                Err(refusal.to_owned()),
                "{what}, declared {}",
                declared.is_some()
            );
        }
    }
}

/// Without a declaration, or with one for another due, a rewritten or dropped commitment is
/// refused as `check_evo_apply` refuses it.
#[test]
fn an_undeclared_rewrite_or_drop_of_a_commitment_is_refused() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (before, d, at, parent) = rewrite_case(&f);
    let other = (1..before.len())
        .find(|&i| i != at && before[i].tx_type == qc_tx_type())
        .expect("another commitment");
    let elsewhere = Declared::new(d.carry, qc_slot(&before[other].extra_payload).expect("a slot"));
    let mut rewrite = before.clone();
    rewrite[at] = rewritten(&before[at]);
    let mut drop = before.clone();
    drop.remove(at);
    for declared in [None, Some(elsewhere), Some(Declared::new(Carry::Exact, d.slot))] {
        assert!(check_qc_apply(declared, &before, &rewrite, &parent).is_err(), "{declared:?}");
        assert!(check_qc_apply(declared, &before, &drop, &parent).is_err(), "{declared:?}");
    }
    let drop_elsewhere = Declared::new(Carry::Drop, elsewhere.slot);
    assert!(check_qc_apply(Some(drop_elsewhere), &before, &drop, &parent).is_err());
}

/// A declared drop covers exactly the declared commitment: two dropped, or another transaction
/// dropped in its place (the coinbase), is refused.
#[test]
fn a_declared_drop_of_two_or_of_another_is_refused() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (before, d, at, parent) = rewrite_case(&f);
    let d = Declared::new(Carry::Drop, d.slot);
    let other = (1..before.len())
        .find(|&i| i != at && before[i].tx_type == qc_tx_type())
        .expect("another commitment");
    let mut one = before.clone();
    one.remove(at);
    assert_eq!(check_qc_apply(Some(d), &before, &one, &parent), Ok(()), "the declared one");
    let mut two = before.clone();
    two.remove(at.max(other));
    two.remove(at.min(other));
    assert!(check_qc_apply(Some(d), &before, &two, &parent).is_err(), "two");
    let mut cb = before.clone();
    cb.remove(0);
    assert!(check_qc_apply(Some(d), &before, &cb, &parent).is_err(), "the coinbase");
    let mut special = before.clone();
    special.pop();
    assert!(check_qc_apply(Some(d), &before, &special, &parent).is_err(), "another special");
    // The declared commitment rewritten in place and a plain transaction dropped: the count is
    // a drop's, the declared txid is gone, and `check_evo_apply` reads no type-0 transaction.
    let (before, _) = with_plain(&before);
    let mut refill = before.clone();
    refill[at] = rewritten(&before[at]);
    refill.pop();
    assert_eq!(
        check_qc_apply(Some(d), &before, &refill, &parent),
        Err("a declared drop that changes more than the declared commitment".into()),
        "a rewrite under a drop"
    );
}

/// A declared rewrite covers only the declared commitment: a special transaction that is not
/// a commitment, rewritten beside it or in its place, is refused.
#[test]
fn a_declared_rewrite_of_a_special_transaction_not_a_commitment_is_refused() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (before, d, at, parent) = rewrite_case(&f);
    let last = before.len() - 1;
    for declared in [Some(d), Some(Declared::new(Carry::RewriteSlot, d.slot))] {
        let mut beside = before.clone();
        beside[at] = rewritten(&before[at]);
        beside[last] = other_special(&before[last], 1, 2);
        assert!(check_qc_apply(declared, &before, &beside, &parent).is_err(), "beside");
        let mut only = before.clone();
        only[last] = other_special(&before[last], 1, 2);
        assert!(check_qc_apply(declared, &before, &only, &parent).is_err(), "only it");
        let mut into = before.clone();
        into[at] = other_special(&before[at], 1, 3);
        assert!(check_qc_apply(declared, &before, &into, &parent).is_err(), "into another type");
    }
}

/// A declared rewrite keeps the commitment's (type, quorumIndex) unless the row declares a slot
/// change.
#[test]
fn a_declared_rewrite_keeps_its_slot_unless_the_row_declares_a_change() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (before, d, at, parent) = rewrite_case(&f);
    let (_, mut qc) = read_qc_payload(&before[at].extra_payload).expect("a commitment");
    qc.llmq_type = UNDEFINED_TYPE;
    let mut after = before.clone();
    after[at] = qc_tx(f.mined(LlmqType::LlmqTest, 0).0, &qc);
    assert!(check_qc_apply(Some(d), &before, &after, &parent).is_err(), "a slot change");
    let slot = Declared::new(Carry::RewriteSlot, d.slot);
    assert_eq!(check_qc_apply(Some(slot), &before, &after, &parent), Ok(()), "declared");
}

/// `qc_not_allowed` and `rot_wrong_quorum_index` read the commitments' slots only, so a CbTx
/// whose payload reads as a commitment of type 100 or 106 (or 103 at the index the rotation row
/// picks) changes nothing either builds.
#[test]
fn a_cbtx_that_reads_as_a_commitment_changes_no_rows_block() {
    let Some(f) = fixture("S3", Schedule::S3) else {
        return;
    };
    let (h, _) = f.mined(LlmqType::LlmqTest, 0);
    let out = (h..).find(|x| x % 24 == 21).expect("a height");
    let cx = f.cx(out as usize - 1, &[], 0);
    let added = |before: &BlockPlan| {
        let mut plan = before.clone();
        (op("qc_not_allowed").apply)(&mut plan, &cx).map(|()| plan.txs[1].clone())
    };
    let clean = added(&f.plan_at(out)).expect("applies");
    for t in [LlmqType::LlmqTest, LlmqType::LlmqTestPlatform] {
        let mut before = f.plan_at(out);
        before.txs[0].extra_payload[8] = t.to_base();
        assert_eq!(qc_slot(&before.txs[0].extra_payload).map(|s| s.0), Some(t.to_base()));
        assert_eq!(added(&before), Ok(clean.clone()), "a CbTx read as type {}", t.to_base());
    }

    let Some(f) = fixture("S4", Schedule::S4) else {
        return;
    };
    let t = LlmqType::LlmqTestDip0024;
    let (h, due) = f.mined(t, 0);
    let dues = [due.clone()];
    let cx = f.cx(h as usize - 1, &dues, 0);
    let index = |before: &BlockPlan| {
        let i = slot_of(before, &due).expect("the due's slot");
        let mut plan = before.clone();
        (op("rot_wrong_quorum_index").apply)(&mut plan, &cx)
            .map(|()| read_qc_payload(&plan.txs[i].extra_payload).expect("a payload").1)
    };
    let base = f.plan_at(h);
    let picked = index(&base).expect("applies").quorum_index;
    let mut before = base.clone();
    let payload = &mut before.txs[0].extra_payload;
    payload[6..8].copy_from_slice(&4u16.to_le_bytes());
    payload[8] = t.to_base();
    payload[41..43].copy_from_slice(&picked.to_le_bytes());
    assert_eq!(qc_slot(payload), Some((t.to_base(), picked)));
    assert_eq!(index(&before).map(|qc| qc.quorum_index), Ok(picked));
}
