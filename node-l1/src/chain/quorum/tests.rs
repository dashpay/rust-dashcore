//! O2b-5q phase 1 [OPUS-ONLY]: the quorum model, the builder and the helper against Core's own
//! recorded chain (`test-vectors/evo-v24`), and the generator invariant.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};

use dash_consensus::hash::sha256d;
use dash_evo::locks::chainlock_request_id;
use dash_params::LlmqType;
use dash_pkc::bls::{BlsPublicKey, BlsScIetf, BlsSigBytes, BlsSigId, BlsSignature};
use dash_testkit::keys::derive_basic_bls_key;

use super::*;
use crate::chain::build::{BlockPlan, Input, Lock, TxPlan, coinbase};
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{EvoImage, LoadError, load_cut};
use crate::chain::generate::{Gen, bip30_priors};
use crate::chain::intent::{Encoding, Program};

const CUTS: [&str; 5] = ["S5a", "S5", "S4", "S3", "S3is"];

#[allow(clippy::print_stdout)]
fn images() -> Vec<EvoImage> {
    CUTS.iter()
        .filter_map(|cut| match load_cut(cut) {
            Ok(img) => Some(img),
            Err(LoadError::MissingDefault(path)) => {
                println!("evo-v24 images not present at {}: skipped", path.display());
                None
            }
            Err(LoadError::Invalid(msg)) => panic!("load_cut({cut}) failed: {msg}"),
        })
        .collect()
}

fn world_of(img: &EvoImage) -> World {
    img.world(Schedule::S3)
}

/// The recorded block at `height`'s transactions as plans.
fn txs_at(img: &EvoImage, height: u32) -> Vec<TxPlan> {
    let b = &img.blocks[height as usize - 1];
    assert_eq!(b.height, height);
    BlockPlan::from_block(&b.bytes).expect("a recorded block").txs
}

fn operator_keys(img: &EvoImage) -> HashMap<Hash, BasicSk> {
    img.keys
        .mns
        .iter()
        .map(|mn| (display_hash(&mn.protx).expect("a proTxHash"), mn.operator_sk.clone()))
        .collect()
}

/// R7: every `keys.json` quorum is a mined commitment of its image, its sk was written and
/// signs under the commitment's key; a record whose sk is another quorum's is not written.
#[test]
fn imported_quorum_sks_sign_under_their_quorum_keys() {
    for img in images() {
        let cut = &img.manifest.cut;
        assert!(img.quorum_keys.refused.is_empty(), "{cut}: refused {:?}", img.quorum_keys.refused);
        let with_sk = img.keys.quorums.iter().filter(|q| q.sk.is_some()).count();
        assert!(with_sk >= 6, "{cut}: R4/R5 quorums with sks");
        assert_eq!(img.quorum_keys.imported, with_sk, "{cut}");
        let msg = sha256d(cut.as_bytes());
        for rec in &img.keys.quorums {
            let hash = display_hash(&rec.hash).expect("a hash");
            let row = img
                .quorums
                .rows
                .iter()
                .find(|r| r.llmq_type.to_base() == rec.llmq_type && r.quorum_hash == hash)
                .expect("a mined quorum");
            let sk = row.sk.as_ref().expect("an imported sk");
            let sig = sk.sign_with(&msg, BlsSigId::Basic);
            let key = BlsPublicKey::<BlsScIetf>::try_from(row.public_key).expect("a key");
            key.verify_with(&msg, &sig, BlsSigId::Basic).expect("verifies under the quorum key");
            assert_eq!(row.members.as_ref().map(Vec::len), Some(rec.members.len()), "{cut}");
        }

        let mut swapped = img.keys.quorums.clone();
        let (a, b) = (0, swapped.iter().rposition(|q| q.sk.is_some()).expect("two sks"));
        let sk_a = swapped[a].sk.take();
        swapped[a].sk = swapped[b].sk.replace(sk_a.expect("an sk"));
        let mut table = img.quorums.clone();
        for r in &mut table.rows {
            r.sk = None;
        }
        let report = table.import_keys(&swapped).expect("records of mined quorums");
        assert_eq!(report.refused.len(), 2, "{cut}: both swapped sks refused");
        assert_eq!(report.imported, with_sk - 2, "{cut}");
        for (t, h) in &report.refused {
            let row =
                table.rows.iter().find(|r| r.llmq_type.to_base() == *t && r.quorum_hash == *h);
            assert!(row.expect("a row").sk.is_none(), "{cut}: a refused sk is not written");
        }
    }
}

/// The model's due slots at every recorded height from DIP3 enforcement to T are the
/// commitments Core mined there (types, quorum hashes and indexes, in order), no block and no
/// slot names `LLMQ_TEST_V17` or `LLMQ_TEST_INSTANTSEND`, and the builder's null commitment
/// is byte for byte each null commitment Core mined.
#[test]
fn due_slots_and_null_builder_match_every_recorded_window_block() {
    for img in images() {
        let cut = &img.manifest.cut;
        let w = world_of(&img);
        let keys = HashMap::new();
        let (mut nulls, mut reals) = (0, 0);
        for height in 500..=img.manifest.tip.height {
            let slots = w.quorums.due_slots(&w, height as usize - 1, height);
            assert!(
                slots.iter().all(|s| enabled_types().contains(&s.llmq_type)),
                "{cut} h{height}: a disabled type is due"
            );
            let recorded: Vec<TxPlan> =
                txs_at(&img, height).into_iter().filter(|tx| tx.tx_type == qc_tx_type()).collect();
            let qcs: Vec<Qc> = recorded
                .iter()
                .map(|tx| {
                    let (h, qc) = read_qc_payload(&tx.extra_payload).expect("a payload");
                    assert_eq!(h, height, "{cut}: the payload height");
                    qc
                })
                .collect();
            assert!(
                qcs.iter().all(|qc| ![102, 104].contains(&qc.llmq_type)),
                "{cut} h{height}: Core mined a disabled type"
            );
            let mined: Vec<(u8, Hash, i16)> =
                qcs.iter().map(|qc| (qc.llmq_type, qc.quorum_hash, qc.quorum_index)).collect();
            let due: Vec<(u8, Hash, i16)> = slots
                .iter()
                .map(|s| (s.llmq_type.to_base(), s.quorum_hash, s.quorum_index))
                .collect();
            assert_eq!(due, mined, "{cut} h{height}: due slots");
            for ((slot, qc), tx) in slots.iter().zip(&qcs).zip(&recorded) {
                if !qc.is_null() {
                    reals += 1;
                    continue;
                }
                let built = build_commitments(&[Due::from(*slot)], height, &[Pick::Null], &keys)
                    .expect("a null");
                assert_eq!(&built[0], tx, "{cut} h{height}: the null commitment");
                nulls += 1;
            }
        }
        assert!(nulls >= 50 && reals >= 50, "{cut}: {nulls} nulls, {reals} real");
    }
}

/// The builder rebuilds each real commitment Core mined, byte for byte, from its bitsets, vvec
/// hash, the members' operator keys and the imported quorum sk: the commitment hash, the
/// quorum signature, the members' secure aggregate and the serialization are Core's.
#[test]
fn real_builder_rebuilds_every_recorded_commitment_with_keys() {
    for img in images() {
        let cut = &img.manifest.cut;
        let keys = operator_keys(&img);
        let mut rebuilt = 0;
        for row in img.quorums.rows.iter().filter(|r| r.sk.is_some()) {
            let tx = txs_at(&img, row.mined_height)
                .into_iter()
                .find(|tx| {
                    tx.tx_type == qc_tx_type()
                        && read_qc_payload(&tx.extra_payload).is_some_and(|(_, qc)| {
                            qc.llmq_type == row.llmq_type.to_base()
                                && qc.quorum_hash == row.quorum_hash
                        })
                })
                .expect("the row's commitment");
            let (_, qc) = read_qc_payload(&tx.extra_payload).expect("a payload");
            let due = Due {
                llmq_type: row.llmq_type,
                quorum_hash: row.quorum_hash,
                quorum_index: row.quorum_index,
                members: row.members.clone().expect("members"),
            };
            let pick = Pick::Real(Real {
                valid_members: qc.valid_members.clone(),
                signers: qc.signers.clone(),
                quorum_sk: row.sk.as_ref().expect("an sk"),
                vvec_hash: qc.vvec_hash,
            });
            let built = build_commitments(&[due], row.mined_height, &[pick], &keys).expect("built");
            assert_eq!(
                built,
                [tx],
                "{cut}: type {} base {}",
                row.llmq_type.to_base(),
                row.base_height
            );
            rebuilt += 1;
        }
        assert!(rebuilt >= 6, "{cut}: {rebuilt} rebuilt");
    }
}

/// The coinbase's best ChainLock: `(height, signature)`, from a version ≥ 3 CbTx payload with a
/// non-null signature.
fn cbtx_best_cl(img: &EvoImage, height: u32) -> Option<(u32, [u8; 96])> {
    let cb = txs_at(img, height).swap_remove(0);
    let p = &cb.extra_payload;
    let version = u16::from_le_bytes(p.get(..2)?.try_into().ok()?);
    if version < 3 {
        return None;
    }
    let at = 2 + 4 + 32 + 32;
    let diff = u32::from(*p.get(at)?);
    assert!(diff < 253, "a one-byte compact size");
    let sig: [u8; 96] = p.get(at + 1..at + 97)?.try_into().ok()?;
    (sig != [0; 96]).then(|| (height - 1 - diff, sig))
}

/// The signing-quorum helper's ChainLock pick, signed with the imported sk, is every recorded
/// coinbase ChainLock whose pick has an sk: the scan, the selection and the sign hash are
/// Core's.
#[test]
fn signing_helper_reproduces_every_recorded_coinbase_chainlock() {
    for img in images() {
        let cut = &img.manifest.cut;
        let w = world_of(&img);
        let cls: BTreeSet<(u32, [u8; 96])> =
            (500..=img.manifest.tip.height).filter_map(|h| cbtx_best_cl(&img, h)).collect();
        let (mut checked, mut without_sk) = (0, 0);
        for (cl_height, sig) in cls {
            let id = chainlock_request_id(cl_height as i32);
            let row = w
                .quorums
                .signing_quorum(
                    &w,
                    w.tip,
                    LlmqType::LlmqTest,
                    &id,
                    cl_height as i32,
                    SignSite::ChainLock,
                )
                .expect("a ChainLock quorum");
            let msg = w.blocks[cl_height as usize].hash;
            match w.quorums.sign(row, &id, &msg) {
                Some(ours) => {
                    assert_eq!(ours, BlsSigBytes::from(sig), "{cut}: the ChainLock at {cl_height}");
                    checked += 1;
                }
                None => without_sk += 1,
            }
        }
        assert!(checked >= 5, "{cut}: {checked} checked, {without_sk} picks without an sk");
    }
}

/// The cycle table and the scan of a rotated type: each index's newest commitment first, then
/// each index's previous; a cycle whose index 1 is mined after index 0 is read per index
/// (`GetMinedCommitmentsIndexedUntilBlock`), not per cycle. A non-rotated scan is the newest
/// mined commitments.
#[test]
fn rotated_scan_reads_each_index_newest_first() {
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    let w = world_of(&img);
    let t = LlmqType::LlmqTestDip0024;
    let cycles = w.quorums.cycles(&w, w.tip, t);
    let [c0, c1, ..] = cycles.as_slice() else {
        panic!("two DIP0024 cycles (R5)");
    };
    let row = |c: &Cycle, i: usize| c.quorums[i].expect("both indexes mined");
    let (a0, a1, b0, b1) = (row(c0, 0), row(c0, 1), row(c1, 0), row(c1, 1));
    let rows = &w.quorums.rows;
    assert_eq!(rows[a1].base_height, c0.start + 1);
    let mined = rows[a0].mined_height.max(rows[a1].mined_height);
    assert_eq!(w.quorums.scan(&w, mined as usize, t, 4), [a0, a1, b0, b1]);
    assert_eq!(w.quorums.scan(&w, mined as usize, t, 2), [a0, a1]);
    let before = c0.start + 11;
    assert_eq!(w.quorums.scan(&w, before as usize, t, 2), [b0, b1], "before the window");

    let mut late = w.clone();
    late.quorums.rows[a1].mined = mined as usize + 2;
    late.quorums.rows[a1].mined_height = mined + 2;
    assert_eq!(
        late.quorums.scan(&late, mined as usize, t, 3),
        [a0, b1, b0],
        "index 1 not yet mined"
    );
    assert_eq!(late.quorums.scan(&late, mined as usize + 2, t, 4), [a0, a1, b0, b1]);

    let tip_scan = w.quorums.scan(&w, w.tip - SIGN_HEIGHT_OFFSET as usize, t, 2);
    let mut picked = BTreeSet::new();
    for i in 0..32u32 {
        let id = sha256d(&i.to_le_bytes());
        let word = u64::from_le_bytes(id[24..].try_into().expect("8 bytes"));
        let signer = (word >> 62) & 1;
        let row = w
            .quorums
            .signing_quorum(&w, w.tip, t, &id, -1, SignSite::ChainLock)
            .expect("a rotated pick");
        assert!(tip_scan.contains(&row), "a pick from the start block's scan");
        assert_eq!(rows[row].quorum_index as u64, signer, "the index the selection hash names");
        picked.insert(row);
    }
    assert_eq!(picked.len(), 2, "both indexes picked");

    let test = w.quorums.cycles(&w, w.tip, LlmqType::LlmqTest);
    assert!(test.iter().all(|c| c.quorums.len() == 1));
    let newest: Vec<usize> = test.iter().take(2).map(|c| c.quorums[0].expect("mined")).collect();
    assert_eq!(w.quorums.scan(&w, w.tip, LlmqType::LlmqTest, 2), newest);
    assert!(w.quorums.scan(&w, w.tip, LlmqType::LlmqTestV17, 2).is_empty());
}

/// R1-1: an ISLOCK's first pass selects from the tip itself (`signOffset` 0), not 8 blocks
/// back. At tip = c+15, with cycle c's two DIP0024 quorums mined by then, the first pass picks
/// one of cycle c's quorums; the ChainLock offset starts at c+7, below cycle c's window, and
/// picks from the cycle before.
#[test]
fn islock_first_pass_selects_from_the_tip_not_eight_back() {
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    let w = world_of(&img);
    let t = LlmqType::LlmqTestDip0024;
    let rows = &w.quorums.rows;
    let cycle = w
        .quorums
        .cycles(&w, w.tip, t)
        .into_iter()
        .find(|c| {
            c.start + 15 <= w.blocks[w.tip].height
                && c.quorums.iter().all(|q| q.is_some_and(|i| rows[i].mined_height <= c.start + 15))
        })
        .expect("a cycle with both indexes mined by c+15");
    let ours: BTreeSet<usize> = cycle.quorums.iter().flatten().copied().collect();
    assert_eq!(ours.len(), 2);
    let tip = w.ancestor(w.tip, cycle.start + 15).expect("c+15 on the chain");
    for i in 0..8u32 {
        let id = sha256d(&[b"islock".as_slice(), &i.to_le_bytes()].concat());
        let pick = |site| w.quorums.signing_quorum(&w, tip, t, &id, -1, site);
        let first = pick(SignSite::IslockFirst).expect("a first-pass pick");
        assert!(ours.contains(&first), "id {i}: the first pass picks cycle c's quorum");
        let eight = pick(SignSite::ChainLock).expect("an offset-8 pick");
        assert!(!ours.contains(&eight), "id {i}: offset 8 reads the cycle before");
        assert_ne!(first, eight, "id {i}");
    }
}

struct Counting<'a>(&'a HashMap<Hash, BasicSk>, &'a Cell<usize>);

impl OperatorKeys for Counting<'_> {
    fn operator_sk(&self, pro_tx_hash: &Hash) -> Option<&BasicSk> {
        self.1.set(self.1.get() + 1);
        self.0.get(pro_tx_hash)
    }
}

/// A2-2: a due naming `LLMQ_TEST_V17` is refused before any commitment is built, wherever it
/// sits; a disabled type and a second due for one (type, index) are refused too.
#[test]
fn builder_refuses_an_llmq_test_v17_due_before_building() {
    let member = |i: u32| sha256d(&i.to_le_bytes());
    let keys: HashMap<Hash, BasicSk> = (0..3)
        .map(|i| {
            (member(i), BasicSk::try_from(derive_basic_bls_key(&[7; 32], i).sk).expect("an sk"))
        })
        .collect();
    let quorum = BasicSk::try_from(derive_basic_bls_key(&[9; 32], 0).sk).expect("an sk");
    let calls = Cell::new(0);
    let counting = Counting(&keys, &calls);
    let due = |t: LlmqType, i: i16| Due {
        llmq_type: t,
        quorum_hash: [i as u8 + 1; 32],
        quorum_index: i,
        members: (0..3).map(member).collect(),
    };
    let real = || {
        Pick::Real(Real {
            valid_members: vec![true; 3],
            signers: vec![true; 3],
            quorum_sk: &quorum,
            vvec_hash: [1; 32],
        })
    };
    let ok = build_commitments(&[due(LlmqType::LlmqTest, 0)], 1500, &[real()], &counting);
    assert_eq!(ok.expect("a real commitment").len(), 1);
    assert_eq!(calls.replace(0), 3, "the probe sees each signer's key read");

    for dues in [
        vec![due(LlmqType::LlmqTest, 0), due(LlmqType::LlmqTestV17, 0)],
        vec![due(LlmqType::LlmqTestV17, 0), due(LlmqType::LlmqTest, 0)],
    ] {
        let got = build_commitments(&dues, 1500, &[real(), real()], &counting);
        assert_eq!(got, Err(QcBuildError::V17Due));
        assert_eq!(calls.get(), 0, "nothing built");
    }
    let got =
        build_commitments(&[due(LlmqType::LlmqTestInstantsend, 0)], 1500, &[Pick::Null], &counting);
    assert_eq!(got, Err(QcBuildError::DisabledType(104)));
    let two = [due(LlmqType::LlmqTestDip0024, 1), due(LlmqType::LlmqTestDip0024, 1)];
    let got = build_commitments(&two, 1500, &[Pick::Null, Pick::Null], &counting);
    assert_eq!(got, Err(QcBuildError::Duplicate(103, 1)));
    assert_eq!(calls.get(), 0);
}

/// A real commitment from the builder verifies as Core verifies it: the quorum signature under
/// the quorum key, the members' signature as the signers' secure aggregate, over the
/// commitment hash; a rotated one carries its index, a non-rotated one none.
#[test]
fn a_built_commitment_verifies_under_its_signers_and_quorum_key() {
    let member = |i: u32| sha256d(&(i + 100).to_le_bytes());
    let sks: Vec<BasicSk> = (0..4)
        .map(|i| BasicSk::try_from(derive_basic_bls_key(&[3; 32], i).sk).expect("an sk"))
        .collect();
    let keys: HashMap<Hash, BasicSk> =
        (0..4).map(|i| (member(i), sks[i as usize].clone())).collect();
    let quorum = BasicSk::try_from(derive_basic_bls_key(&[4; 32], 1).sk).expect("an sk");
    for (t, size, index, signers) in [
        (LlmqType::LlmqTest, 3, 0, vec![true, false, true]),
        (LlmqType::LlmqTestDip0024, 4, 1, vec![true; 4]),
    ] {
        let due = Due {
            llmq_type: t,
            quorum_hash: [5; 32],
            quorum_index: index,
            members: (0..size).map(member).collect(),
        };
        let pick = Pick::Real(Real {
            valid_members: vec![true; size as usize],
            signers: signers.clone(),
            quorum_sk: &quorum,
            vvec_hash: [6; 32],
        });
        let tx = build_commitments(&[due], 1400, &[pick], &keys).expect("built").swap_remove(0);
        assert_eq!((tx.version, tx.tx_type), (3, qc_tx_type()));
        assert!(tx.inputs.is_empty() && tx.outputs.is_empty());
        let (height, qc) = read_qc_payload(&tx.extra_payload).expect("reads back");
        assert_eq!(height, 1400);
        assert_eq!(qc_slot(&tx.extra_payload), Some((t.to_base(), index)));
        assert_eq!(
            qc.version,
            if t == LlmqType::LlmqTestDip0024 {
                4
            } else {
                3
            }
        );
        assert!(!qc.is_null());
        let hash = qc.commitment_hash();
        let qpk =
            BlsPublicKey::<BlsScIetf>::try_from(BlsPkBytes::from(qc.public_key)).expect("a key");
        let qsig =
            BlsSignature::<BlsScIetf>::try_from(BlsSigBytes::from(qc.quorum_sig)).expect("a sig");
        qpk.verify_with(&hash, &qsig, BlsSigId::Basic).expect("the quorum signature");
        let pks: Vec<BlsPublicKey<BlsScIetf>> = (0..size)
            .filter(|i| signers[*i as usize])
            .map(|i| sks[i as usize].public_key())
            .collect();
        let msig =
            BlsSignature::<BlsScIetf>::try_from(BlsSigBytes::from(qc.members_sig)).expect("a sig");
        msig.secure_verify_aggregates_digest(&hash, &pks.iter().collect::<Vec<_>>())
            .expect("the members' secure aggregate");
    }
}

fn qc_tx_for(t: u8, hash: u8, index: i16) -> TxPlan {
    let version = if t == 103 {
        4
    } else {
        3
    };
    let size = if t == 103 {
        4
    } else {
        3
    };
    qc_tx(
        1400,
        &Qc {
            version,
            llmq_type: t,
            quorum_hash: [hash; 32],
            quorum_index: index,
            signers: vec![false; size],
            valid_members: vec![false; size],
            public_key: [0; 48],
            vvec_hash: [0; 32],
            quorum_sig: [0; 96],
            members_sig: [0; 96],
        },
    )
}

/// DEC-1666: the evo plan check accepts one commitment per (type, quorumIndex) and refuses a
/// second, or a special transaction twice; a plan with such a block is refused.
#[test]
fn evo_plan_check_refuses_a_second_commitment_for_a_quorum() {
    let cb = coinbase(1400, 0, 1);
    let good = vec![
        cb.clone(),
        qc_tx_for(100, 1, 0),
        qc_tx_for(103, 2, 0),
        qc_tx_for(103, 3, 1),
        qc_tx_for(106, 1, 0),
    ];
    check_evo_block(&good).expect("one per quorum");
    let second = vec![cb.clone(), qc_tx_for(100, 1, 0), qc_tx_for(100, 4, 0)];
    assert!(check_evo_block(&second).is_err(), "two LLMQ_TEST commitments");
    let rotated = vec![cb.clone(), qc_tx_for(103, 2, 1), qc_tx_for(103, 3, 1)];
    assert!(check_evo_block(&rotated).is_err(), "two index-1 commitments");
    let repeated = vec![cb.clone(), qc_tx_for(100, 1, 0), qc_tx_for(100, 1, 0)];
    assert!(check_evo_block(&repeated).is_err(), "one special transaction twice");
    let mut truncated = qc_tx_for(100, 5, 0);
    truncated.extra_payload.truncate(20);
    check_evo_block(&[cb.clone(), qc_tx_for(100, 1, 0), truncated]).expect("names no slot");
    let plan = [good.as_slice(), second.as_slice()];
    assert!(check_evo_plan(plan).is_err(), "the rejected-plan fixture");
}

fn special(n: u8, tx_type: u16) -> TxPlan {
    let mut tx = TxPlan::simple(
        vec![Input::new(([n; 32], 0), Vec::new())],
        vec![(1_000, Lock::True.script_pubkey())],
    );
    tx.version = 3;
    tx.tx_type = tx_type;
    tx.extra_payload = vec![n];
    tx
}

fn plain(n: u8) -> TxPlan {
    TxPlan::simple(
        vec![Input::new(([n; 32], 1), Vec::new())],
        vec![(1_000, Lock::True.script_pubkey())],
    )
}

/// R1-2: a BIP30 repeat never takes a special transaction of the parent, even one whose
/// outputs the parent leaves unspent.
#[test]
fn a_special_parent_transaction_is_never_a_bip30_prior() {
    let cb = coinbase(1400, 0, 1);
    let parent = [cb, special(1, 1), plain(2), special(3, 6)];
    assert_eq!(bip30_priors(&parent), [plain(2)]);
}

/// R1-2, DEC-1666: an operator's apply keeps the block's special transactions, once each and in
/// their order, and takes none from the parent; it may rewrite the coinbase in place and add a
/// special transaction of its own.
#[test]
fn an_operator_that_repeats_or_moves_a_special_transaction_is_refused() {
    let mut cb = coinbase(1400, 0, 1);
    (cb.version, cb.tx_type) = (3, 5);
    let (a, b, p) = (special(1, 6), special(2, 1), plain(3));
    let parent = [coinbase(1399, 0, 1), special(9, 1)];
    let before = vec![cb.clone(), a.clone(), p.clone(), b.clone()];
    let ok = |after: &[TxPlan]| check_evo_apply(&before, after, &parent);
    ok(&before).expect("no change");
    ok(&[cb.clone(), plain(4), a.clone(), p.clone(), b.clone()]).expect("a plain insert");
    ok(&[before.clone(), vec![special(5, 1)]].concat()).expect("a new special transaction");
    let mut rewritten = before.clone();
    rewritten[0].outputs[0].0 += 1;
    ok(&rewritten).expect("the coinbase rewritten in place");
    for (after, what) in [
        ([before.clone(), vec![a.clone()]].concat(), "repeated"),
        (vec![cb.clone(), b.clone(), p.clone(), a.clone()], "moved"),
        (vec![cb.clone(), a.clone(), p.clone()], "dropped"),
        (vec![a.clone(), cb.clone(), p.clone(), b.clone()], "moved to the coinbase's place"),
        ([before.clone(), vec![cb.clone()]].concat(), "the coinbase repeated"),
        ([before.clone(), vec![special(9, 1)]].concat(), "copied from the parent"),
    ] {
        assert!(ok(&after).is_err(), "{what}");
    }
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// DEC-1666: generated plans keep one commitment per quorum per block on every schedule (the
/// generator refuses a block that would not, and every built block passes the plan check). The
/// evo cuts S3, S3is and S4 are generated on; S5 and S5a have no V24 era, and the S3 path
/// refuses them. On each evo cut generated on, the plans carry commitments (R1 M1), so the check
/// is not vacuous; on S0–S2 and S0p they carry none.
#[test]
fn generated_plans_keep_one_commitment_per_quorum_on_every_schedule() {
    let mut seed = 0x0002_b55a_u64;
    let pre: Vec<(String, Schedule, Option<&EvoImage>)> =
        [Schedule::S0, Schedule::S1, Schedule::S2, Schedule::S0p]
            .into_iter()
            .map(|s| (s.name().to_owned(), s, None))
            .collect();
    let imgs = images();
    let evo = imgs.iter().map(|img| {
        let schedule = match img.manifest.cut.as_str() {
            "S3is" => Schedule::S3is,
            "S4" => Schedule::S4,
            _ => Schedule::S3,
        };
        (img.manifest.cut.clone(), schedule, Some(img))
    });
    for (cut, schedule, img) in pre.into_iter().chain(evo) {
        let (base, era, encoding) = match img {
            Some(img) => match img.require_s3_era() {
                Ok(era) => (img.world(schedule), Some(era), Encoding::Evo1),
                Err(e) => {
                    assert!(["S5", "S5a"].contains(&cut.as_str()), "{cut}: {e}");
                    assert!(e.contains("null v24_activation"), "{cut}: {e}");
                    continue;
                }
            },
            None => (schedule.world(), None, Encoding::V2),
        };
        let (mut blocks, mut commitments) = (0, 0);
        for _ in 0..24 {
            let bytes: Vec<u8> = (0..48).map(|_| splitmix(&mut seed) as u8).collect();
            let program = Program::decode(&bytes, encoding);
            let mut w = base.clone();
            w.loaded();
            let mut g = Gen::for_schedule(encoding, schedule, era);
            let mut census = Census::default();
            for intent in &program.intents {
                g.resolve(&mut w, intent, &mut census);
            }
            let plans: Vec<Vec<TxPlan>> = g
                .built
                .iter()
                .map(|&id| BlockPlan::from_block(&w.blocks[id].built_bytes()).expect("built").txs)
                .collect();
            check_evo_plan(plans.iter().map(Vec::as_slice)).expect("one commitment per quorum");
            blocks += plans.len();
            commitments += plans.iter().flatten().filter(|t| t.tx_type == qc_tx_type()).count();
        }
        assert!(blocks > 0, "{cut}: no block generated");
        if img.is_some() {
            assert!(commitments > 0, "{cut}: no commitment in {blocks} generated blocks");
        } else {
            assert_eq!(commitments, 0, "{cut}: a commitment before DIP3");
        }
    }
    let cb = coinbase(1400, 0, 1);
    let rejected = [cb.clone(), qc_tx_for(103, 2, 1), qc_tx_for(103, 3, 1)];
    assert!(check_evo_plan([&rejected[..]]).is_err(), "the rejected-plan fixture");
}

/// The `llmq_due` consumer reads Core's slots and members as [`Due`]s (`None`: no members) and
/// refuses a list that is not the model's due slots, in order.
#[test]
fn dues_hold_core_llmq_due_to_the_model_slots() {
    use dash_oracle_sys::{ChainHash, LlmqDue};
    let post = vec![
        LlmqDue(100, ChainHash([1; 32]), 0, Some(vec![ChainHash([7; 32]), ChainHash([8; 32])])),
        LlmqDue(103, ChainHash([2; 32]), 1, None),
    ];
    let slot = |t, h: u8, i| Slot {
        llmq_type: t,
        quorum_hash: [h; 32],
        quorum_index: i,
    };
    let model = vec![slot(LlmqType::LlmqTest, 1, 0), slot(LlmqType::LlmqTestDip0024, 2, 1)];
    let got = dues(&post, &model).expect("the model's slots");
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].llmq_type, got[0].quorum_index), (LlmqType::LlmqTest, 0));
    assert_eq!(got[0].members, vec![[7; 32], [8; 32]]);
    assert_eq!(got[1].quorum_hash, [2; 32]);
    assert!(got[1].members.is_empty(), "Core predicted none");
    let swapped = vec![model[1], model[0]];
    assert!(dues(&post, &swapped).is_err(), "another order");
    assert!(dues(&post, &model[..1]).is_err(), "a slot the model lacks");
    assert!(dues(&post[..1], &model).is_err(), "a slot Core lacks");
    let other_hash = vec![slot(LlmqType::LlmqTest, 9, 0), model[1]];
    assert!(dues(&post, &other_hash).is_err(), "another quorum");
}

/// The PoSe-punish pick clears only the punished member's bits, on LLMQ_TEST and
/// LLMQ_TEST_PLATFORM only, and builds a commitment that keeps the rest valid and signing.
#[test]
fn pose_punish_clears_only_the_punished_members_bits() {
    let member = |i: u32| sha256d(&(i + 200).to_le_bytes());
    let sks: Vec<BasicSk> = (0..3)
        .map(|i| BasicSk::try_from(derive_basic_bls_key(&[5; 32], i).sk).expect("an sk"))
        .collect();
    let keys: HashMap<Hash, BasicSk> =
        (0..3).map(|i| (member(i), sks[i as usize].clone())).collect();
    let quorum = BasicSk::try_from(derive_basic_bls_key(&[6; 32], 0).sk).expect("an sk");
    let due = |t| Due {
        llmq_type: t,
        quorum_hash: [5; 32],
        quorum_index: 0,
        members: (0..3).map(member).collect(),
    };
    let real = pose_punish(&due(LlmqType::LlmqTest), 1, &quorum, [6; 32]).expect("LLMQ_TEST");
    assert_eq!(real.valid_members, vec![true, false, true]);
    assert_eq!(real.signers, vec![true, false, true]);
    let tx = build_commitments(&[due(LlmqType::LlmqTest)], 1400, &[Pick::Real(real)], &keys)
        .expect("built")
        .swap_remove(0);
    let (_, qc) = read_qc_payload(&tx.extra_payload).expect("reads back");
    assert_eq!(qc.valid_members, vec![true, false, true]);
    assert_eq!(qc.signers, vec![true, false, true]);
    assert!(pose_punish(&due(LlmqType::LlmqTestPlatform), 0, &quorum, [6; 32]).is_ok());
    assert!(matches!(
        pose_punish(&due(LlmqType::LlmqTestDip0024), 0, &quorum, [6; 32]),
        Err(QcBuildError::DisabledType(103))
    ));
    assert!(matches!(
        pose_punish(&due(LlmqType::LlmqTest), 3, &quorum, [6; 32]),
        Err(QcBuildError::Bits)
    ));
}

/// R1 n4: the PoSe-punish pick refuses a quorum whose members are no more than its type's
/// `minSize` (2 on LLMQ_TEST): punishing one would leave too few valid, which Core rejects.
#[test]
fn pose_punish_refuses_a_quorum_at_its_minimum_size() {
    let quorum = BasicSk::try_from(derive_basic_bls_key(&[6; 32], 0).sk).expect("an sk");
    let due = |n: u32| Due {
        llmq_type: LlmqType::LlmqTest,
        quorum_hash: [5; 32],
        quorum_index: 0,
        members: (0..n).map(|i| sha256d(&(i + 300).to_le_bytes())).collect(),
    };
    for n in [1, 2] {
        assert!(
            matches!(pose_punish(&due(n), 0, &quorum, [6; 32]), Err(QcBuildError::UnderMinSize)),
            "{n} members"
        );
    }
    assert!(pose_punish(&due(3), 0, &quorum, [6; 32]).is_ok(), "3 members leave minSize");
}

/// R1 m1: the helper reads `sign_height` -1 as the tip's own height (`SelectQuorumForSigningStartBlock`):
/// at every tip of S3's image, for each type and site, the pick at -1 is the pick at the tip's
/// height, a start block at the tip itself picks, and one past it is Core's null.
#[test]
fn sign_height_minus_one_is_the_tips_height() {
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    let w = world_of(&img);
    let (mut differs, mut reached) = (0, 0);
    for tip in 500..=w.blocks[w.tip].height {
        let tip_id = w.ancestor(w.tip, tip).expect("on the chain");
        let tip_h = tip as i32;
        for (t, site) in [
            (LlmqType::LlmqTest, SignSite::ChainLock),
            (LlmqType::LlmqTestDip0024, SignSite::IslockFirst),
        ] {
            let offset = site.sign_offset(&params(t).expect("enabled"));
            for i in 0..2u32 {
                let id = sha256d(&[tip.to_le_bytes(), i.to_le_bytes()].concat());
                let pick = |h| w.quorums.signing_quorum(&w, tip_id, t, &id, h, site);
                let at_tip = pick(tip_h);
                assert_eq!(pick(-1), at_tip, "{tip} {t:?}: -1 is the tip's height");
                reached += usize::from(pick(tip_h + offset).is_some());
                assert_eq!(pick(tip_h + offset + 1), None, "{tip} {t:?}: a start past the tip");
                differs += usize::from(pick(tip_h - 1) != at_tip);
            }
        }
    }
    assert!(reached > 0, "no pick from a start block at the tip");
    assert!(differs > 0, "no tip where a start one block lower picks another quorum");
}
