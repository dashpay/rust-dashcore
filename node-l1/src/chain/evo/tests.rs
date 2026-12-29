//! O2b-5c [OPUS-ONLY]: the evo model against Core's own recorded chain (`test-vectors/evo-v24`),
//! and the blocks the generator builds on it.

use dash_consensus::script::sighash::TxSigData;
use dash_consensus::script::{
    DirectVerifier, ScriptFlags, TransactionSignatureChecker, verify_script,
};

use super::*;
use crate::chain::build::{Input, Lock, TxPlan};
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use std::collections::{HashMap, HashSet};

use crate::chain::evo_image::{
    COLLATERAL_ROLE, EvoImage, LoadError, PoolUtxo, dash_to_duffs, load_cut,
};
use crate::chain::generate::Gen;
use crate::chain::intent::{Encoding, Intent};
use crate::chain::world::display_hash;

const CUTS: [&str; 5] = ["S5a", "S5", "S4", "S3", "S3is"];

/// Core's standard flags a P2PKH spend's signature is checked under.
const SIG_FLAGS: ScriptFlags = ScriptFlags::P2SH
    .union(ScriptFlags::STRICTENC)
    .union(ScriptFlags::DERSIG)
    .union(ScriptFlags::LOW_S);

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

fn rpc_hex(bytes: &[u8]) -> String {
    bytes.iter().rev().map(|b| format!("{b:02x}")).collect()
}

/// Every cut's mirror: each recorded block's CbTx (list and quorum roots, credit balance,
/// asset-unlock root, version) and masternode payment are the mirror's ([`Mirror::of_image`]
/// checks each), and its tip is the manifest's: the roots, the registered and valid counts and
/// the credit pool `getcreditpoolinfo` gave.
#[test]
fn the_mirror_reproduces_every_recorded_cbtx_and_payment() {
    let imgs = images();
    for img in &imgs {
        let cut = &img.manifest.cut;
        let mirror = img.mirror().unwrap_or_else(|e| panic!("{cut}: {e}"));
        let tip = mirror.at(img.manifest.tip.height).expect("the tip's state");
        let expect = &img.manifest.expect;
        let list_root = merkle_root_mn_list_full(&tip.list).expect("a root");
        assert_eq!(rpc_hex(list_root.as_bytes()), expect_str(img, "cbtx_merkle_root_mn_list"));
        let last = img.blocks.last().expect("a tip");
        let cbtx = block_cbtx(&decode_block(&mut &last.bytes[..]).expect("a block").into_value())
            .expect("the tip's CbTx");
        let quorums = cbtx.merkle_root_quorums().expect("a quorum root");
        assert_eq!(rpc_hex(quorums.as_bytes()), expect_str(img, "cbtx_merkle_root_quorums"));
        assert_eq!(tip.list.counts().total() as usize, expect_count(img, "mn_registered"), "{cut}");
        assert_eq!(tip.list.iter_valid().count(), expect_count(img, "mn_valid"), "{cut}");
        assert_eq!(tip.pool.locked, expect.credit_pool_balance as i64, "{cut}");
        let pool = &final_state(img)["credit_pool"];
        assert_eq!(tip.pool.current_limit, duffs(&pool["currentlimit"]), "{cut}");
        assert_eq!(tip.pool.lately_unlocked, duffs(&pool["window"]["unlocked"]), "{cut}");
    }
    assert!(imgs.is_empty() || imgs.len() == CUTS.len());
}

fn manifest_json(img: &EvoImage) -> serde_json::Value {
    let (dir, _) = crate::chain::evo_image::resolve_dir();
    let path = dir.join(&img.manifest.cut).join("manifest.json");
    serde_json::from_slice(&std::fs::read(path).expect("the manifest")).expect("json")
}

fn expect_str(img: &EvoImage, key: &str) -> String {
    manifest_json(img)["expect"][key].as_str().expect("a string").to_owned()
}

fn expect_count(img: &EvoImage, key: &str) -> usize {
    manifest_json(img)["expect"][key].as_u64().expect("a count") as usize
}

fn final_state(img: &EvoImage) -> serde_json::Value {
    manifest_json(img)["final_state"].clone()
}

fn duffs(v: &serde_json::Value) -> i64 {
    dash_to_duffs(v.as_f64().expect("an amount")).expect("duffs") as i64
}

/// An image output's block height, value and script.
type ImageOutput = (u32, i64, Vec<u8>);

/// The image's outputs and the outpoints its blocks spend, read from the recorded bytes.
fn image_outputs(img: &EvoImage) -> (HashMap<Outpoint, ImageOutput>, HashSet<Outpoint>) {
    let (mut outputs, mut spent) = (HashMap::new(), HashSet::new());
    for r in &img.blocks {
        let block = decode_block(&mut &r.bytes[..]).expect("a block").into_value();
        for tx in block.txs() {
            for i in tx.inputs() {
                spent.insert((*i.prevout().txid().as_bytes(), i.prevout().index()));
            }
            for (n, o) in tx.outputs().iter().enumerate() {
                let key = (*tx.txid().as_bytes(), n as u32);
                let script = o.script_pubkey().as_bytes().to_vec();
                outputs.insert(key, (r.height, o.value(), script));
            }
        }
    }
    (outputs, spent)
}

/// Every pool coin of the world is an output of the image's recorded blocks, read here from
/// their bytes: at its height, with its value and its key's P2PKH script, and spent by no
/// image block. Its key is in the ring, and it is reserved exactly when R6 sized it for a
/// collateral.
#[test]
fn the_key_ring_holds_every_image_key_and_the_pool_is_spendable() {
    for img in images() {
        let w = img.world(Schedule::S3);
        let evo = w.evo.as_ref().expect("an evo model");
        let (outputs, spent) = image_outputs(&img);
        let coins: Vec<Coin> = w.blocks.iter().flat_map(|b| b.creates.iter().copied()).collect();
        assert_eq!(img.keys.pool.len(), 84);
        assert_eq!(coins.len(), 84, "the world's coins are the pool's");
        for coin in &coins {
            let (height, value, script) = &outputs[&coin.outpoint];
            assert_eq!((*height, *value), (coin.height, coin.value), "{}", img.manifest.cut);
            assert!(!spent.contains(&coin.outpoint), "{}: a spent pool coin", img.manifest.cut);
            let Lock::P2pkh(pkh) = coin.lock else {
                panic!("a pool coin is P2PKH");
            };
            assert_eq!(*script, keys::p2pkh_script(&pkh));
            assert!(evo.mirror().keys.get(&pkh).is_some(), "its key is held");
            let p = img
                .keys
                .pool
                .iter()
                .find(|p| {
                    (display_hash(&p.txid), p.vout) == (Some(coin.outpoint.0), coin.outpoint.1)
                })
                .expect("its pool entry");
            assert_eq!(evo.reserved().contains(&coin.outpoint), p.role == COLLATERAL_ROLE);
        }
        let keys = img.keys.pool.len() + 4 * img.keys.mns.len();
        assert!(evo.mirror().keys.len() <= keys + 10 && evo.mirror().keys.len() >= 84);
    }
}

/// A pool entry that differs from the image is refused at load: another value, another vout,
/// another height, or an output an image block spends.
#[test]
fn a_pool_entry_the_image_does_not_hold_is_refused() {
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    assert!(img.pool_coins().is_ok());
    let refused = |edit: &dyn Fn(&mut PoolUtxo)| {
        let mut img = load_cut("S3").expect("S3");
        edit(&mut img.keys.pool[0]);
        img.pool_coins().expect_err("refused")
    };
    assert!(refused(&|p| p.value += 1).contains("duffs in the image"));
    assert!(refused(&|p| p.vout += 1).contains("pool coin"));
    assert!(refused(&|p| p.vout = 10_000).contains("no output of the image"));
    assert!(refused(&|p| p.height -= 1).contains("made at"));
    let (outputs, spent) = image_outputs(&img);
    let (&(txid, vout), &(height, value, _)) = outputs
        .iter()
        .find(|(op, (_, v, _))| spent.contains(*op) && *v > 0)
        .expect("a spent image output");
    let msg = refused(&|p| {
        (p.txid, p.vout, p.height, p.value) = (rpc_hex(&txid), vout, height, value as u64);
    });
    assert!(msg.contains("spent in image block"), "{msg}");
}

/// A non-null commitment one of whose members has left the list builds the next list, as Core
/// builds it: the member is skipped.
#[test]
fn a_commitment_whose_member_left_the_list_still_builds() {
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    let mirror = img.mirror().expect("the mirror");
    let chain = ChainPath {
        base: &mirror.headers,
        top: Vec::new(),
    };
    let mut tried = 0;
    for r in &img.blocks {
        let block = decode_block(&mut &r.bytes[..]).expect("a block").into_value();
        let Some(qc) = block_qcs(&block).into_iter().find_map(|(_, qc)| qc) else {
            continue;
        };
        let Some(members) = img
            .quorums
            .rows
            .iter()
            .find(|q| {
                q.llmq_type == LlmqType::from_base(qc.llmq_type) && q.quorum_hash == qc.quorum_hash
            })
            .and_then(|q| q.members.clone())
        else {
            continue;
        };
        let parent = mirror.at(r.height - 1).expect("the parent");
        let gone = members
            .iter()
            .map(|m| ProTxHash::from(*m))
            .find(|m| parent.list.get(m).is_some())
            .expect("a member in the parent's list");
        let mut list = MnList::clone(&parent.list);
        list.remove(&gone).expect("a member of the parent's list");
        let left = EvoAt {
            list: Arc::new(list),
            ..EvoAt::clone(parent)
        };
        let window = window_start(r.height).map(|h| mirror.at[h as usize].credit);
        let at = mirror
            .apply(&chain, r.height, r.hash, &left, window, &block, &img.quorums)
            .unwrap_or_else(|e| panic!("block {}: {e}", r.height));
        assert!(at.list.get(&gone).is_none());
        tried += 1;
        if tried == 3 {
            break;
        }
    }
    assert_eq!(tried, 3, "image blocks with a non-null commitment");
}

/// An asset unlock pays the coinbase the fee its payload names, as Core's `CheckTxInputs`
/// takes it (`GetAssetUnlockFee`), not its inputs less its outputs: a block carrying an unlock
/// whose payload fee is `FEE` seals the coinbase outputs of a block carrying a plain spend that
/// leaves `FEE`, and pays `FEE` more than an empty block.
#[test]
fn a_sealed_unlock_block_pays_the_coinbase_its_payload_fee() {
    use crate::chain::build::{BlockPlan, REGTEST_BITS, VERSION_BITS_TOP, coinbase};

    const FEE: u32 = 12_345;
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    let mut w = img.world(Schedule::S3);
    let parent = w.image_tip;
    let height = w.blocks[parent].height + 1;
    let p2pkh = [&[0x76, 0xa9, 0x14][..], &[0x22; 20], &[0x88, 0xac]].concat();
    let unlock = TxPlan {
        version: 3,
        tx_type: 9,
        inputs: Vec::new(),
        outputs: vec![(50_000_000, p2pkh)],
        lock_time: 0,
        extra_payload: [
            &[1][..],
            &1_000_000_u64.to_le_bytes(),
            &FEE.to_le_bytes(),
            &height.to_le_bytes(),
            &[0x33; 32],
            &[0; 96],
        ]
        .concat(),
    };
    let coin =
        w.utxos(parent).into_values().find(|c| !reserved(&w, c)).expect("an unreserved pool coin");
    let spend = TxPlan::simple(
        vec![Input::new(coin.outpoint, Vec::new())],
        vec![(coin.value - i64::from(FEE), Lock::True.script_pubkey())],
    );
    let mut sealed = |body: Vec<TxPlan>| {
        let mut plan = BlockPlan {
            prev: w.blocks[parent].hash,
            version: VERSION_BITS_TOP,
            time: w.blocks[parent].time + 1,
            bits: REGTEST_BITS,
            txs: [vec![coinbase(height, 0, 0)], body].concat(),
            merkle_override: None,
        };
        seal(&mut w, parent, &mut plan, 0, |_| {}).expect("sealed");
        plan.txs[0].outputs.clone()
    };
    let by_unlock = sealed(vec![unlock]);
    let by_spend = sealed(vec![spend]);
    let empty = sealed(Vec::new());
    assert_eq!(by_unlock, by_spend, "an unlock's payload fee pays as a spend's fee does");
    let paid = |outs: &[(i64, Vec<u8>)]| outs.iter().map(|o| o.0).sum::<i64>();
    assert_eq!(paid(&by_unlock) - paid(&empty), i64::from(FEE));
}

/// A spend of each pool coin, signed by the ring, verifies under Core's flags with the
/// transaction checker; the same signature over another output does not.
#[test]
fn ring_signatures_verify_and_bind_the_transaction() {
    let Some(img) = images().into_iter().find(|i| i.manifest.cut == "S3") else {
        return;
    };
    let w = img.world(Schedule::S3);
    let ring = &w.evo.as_ref().expect("an evo model").mirror().keys;
    let flags = SIG_FLAGS;
    for coin in img.pool_coins().expect("the pool") {
        let Lock::P2pkh(pkh) = coin.lock else {
            panic!("P2PKH");
        };
        let mut tx = TxPlan::simple(
            vec![Input::new(coin.outpoint, Vec::new())],
            vec![(coin.value - 1_000, Lock::True.script_pubkey())],
        );
        ring.sign(&mut tx, 0, &pkh).expect("signed");
        let verify = |tx: &TxPlan| {
            let tx = tx.tx();
            let data = TxSigData::new(tx.raw());
            let checker = TransactionSignatureChecker::new(&data, 0, &DirectVerifier);
            let input = &tx.raw().inputs()[0];
            verify_script(
                input.script_sig().as_bytes(),
                &coin.lock.script_pubkey(),
                flags,
                &checker,
            )
        };
        assert_eq!(verify(&tx), Ok(()), "a signed pool spend");
        let mut other = tx.clone();
        other.outputs[0].0 -= 1;
        assert!(verify(&other).is_err(), "the signature binds the outputs");
    }
}

/// The blocks the generator builds on S3 and S3is pass the mirror's own check of a recorded
/// block (the CbTx and payments it drafts, with the fees read back from the coinbase): the
/// same draft the generator sealed with, so this proves the fee and payment wiring, not
/// agreement with Core, which is the (b) run's. Every input that spends a keyed coin verifies
/// under Core's flags with the transaction checker, and plain spends leave the reserved coins
/// alone.
#[test]
fn generated_evo_blocks_carry_the_mirrors_cbtx() {
    for img in images().into_iter().filter(|i| i.manifest.cut.starts_with("S3")) {
        let schedule = if img.manifest.cut == "S3is" {
            Schedule::S3is
        } else {
            Schedule::S3
        };
        let mut w = img.world(schedule);
        w.loaded();
        let era = img.require_s3_era().expect("an S3 era");
        let mut g = Gen::for_schedule(Encoding::Evo1, schedule, Some(era));
        let mut census = Census::default();
        let flags = [0u8, 1 << 3, 2 << 3, 3 << 3];
        for f in flags.iter().cycle().take(40) {
            let intent = Intent::Extend {
                branch: 0,
                n: 1,
                flags: *f,
            };
            g.resolve(&mut w, &intent, &mut census);
            // Core's tip as the step would report it: the block just built.
            w.tip = w.blocks.len() - 1;
        }
        let mirror = Arc::clone(&w.evo.as_ref().expect("an evo model").mirror);
        let generated: Vec<usize> = (w.image_tip + 1..w.blocks.len()).collect();
        assert!(generated.len() >= 30, "{}: {} blocks", img.manifest.cut, generated.len());
        let mut keyed = 0;
        for &id in &generated {
            let b = &w.blocks[id];
            let bytes = b.built.as_ref().expect("built").bytes.clone();
            let block = decode_block(&mut &bytes[..]).expect("a block").into_value();
            let parent_id = b.parent.expect("a parent");
            let height = b.height;
            let parent = state(&mut w, parent_id).expect("its parent's state");
            let evo = w.evo.as_ref().expect("an evo model");
            let chain = evo.path(&w, parent_id).expect("a path");
            mirror
                .check_block(&chain, height, &parent, &block, &w.quorums, cbcl::overpay(height))
                .unwrap_or_else(|e| panic!("generated block {id}: {e}"));
            let utxos = w.utxos(parent_id);
            for tx in block.txs().iter().skip(1) {
                let data = TxSigData::new(tx.raw());
                for (n, input) in tx.inputs().iter().enumerate() {
                    let prevout = (*input.prevout().txid().as_bytes(), input.prevout().index());
                    assert!(!evo.reserved().contains(&prevout), "a reserved coin spent");
                    let keyed_coin =
                        utxos.get(&prevout).filter(|c| matches!(c.lock, Lock::P2pkh(_)));
                    let Some(coin) = keyed_coin else {
                        continue;
                    };
                    let checker = TransactionSignatureChecker::new(&data, n, &DirectVerifier);
                    let script = coin.lock.script_pubkey();
                    verify_script(input.script_sig().as_bytes(), &script, SIG_FLAGS, &checker)
                        .unwrap_or_else(|e| panic!("block {id}, input {n}: {e:?}"));
                    keyed += 1;
                }
            }
        }
        assert!(keyed >= 4, "{}: {keyed} keyed spends", img.manifest.cut);
    }
}

/// DEC-2293 (b): a generated S3 and S3is run of 40 blocks, past a mining window of every enabled
/// type, which Core and the node both accept block by block (the run ends `Done`, each block op
/// `ok`, no reject), with Core's `llmq_due` held to the model's due slots before each block
/// (DEC-2293 (a), in the run loop). Each enabled type's commitments are in the blocks.
#[cfg(all(feature = "sut", feature = "l3"))]
#[test]
fn a_generated_evo_run_passes_every_mining_window_on_both_sides() {
    use crate::chain::intent::Program;
    use crate::chain::run::{End, Mode, Runner};
    use dash_oracle_sys::{ChainOp, Pin};

    if images().iter().all(|i| !i.manifest.cut.starts_with("S3")) {
        return;
    }
    let flags = [0u8, 1 << 3, 2 << 3, 3 << 3];
    let program = Program {
        old: false,
        w_hold: false,
        intents: flags
            .iter()
            .cycle()
            .take(40)
            .map(|&flags| Intent::Extend {
                branch: 0,
                n: 1,
                flags,
            })
            .collect(),
    };
    for schedule in [Schedule::S3, Schedule::S3is] {
        let name = schedule.name();
        let mut runner = Runner::with_mode(Pin::V24_0, schedule, Mode::Diff).expect("a runner");
        runner.encoding = Encoding::Evo1;
        runner.trace(true);
        let run = runner.run(&program).expect("no shim fault");
        assert!(matches!(run.end, End::Done), "{name}: {:?} {:?}", run.end, run.census.rejects);
        assert!(run.census.rejects.is_empty(), "{name}: {:?}", run.census.rejects);
        let blocks: Vec<_> =
            run.census.ops.iter().filter(|((kind, _), _)| *kind == "block").collect();
        assert_eq!(blocks.len(), 1, "{name}: {blocks:?}");
        assert_eq!(*blocks[0].0, ("block", "ok"), "{name}");
        assert_eq!(*blocks[0].1, 40, "{name}");
        let mut mined = BTreeSet::new();
        for t in &run.trace {
            let ChainOp::Block(bytes) = &t.op else {
                continue;
            };
            let block = decode_block(&mut &bytes[..]).expect("a block").into_value();
            for tx in block.txs().iter().skip(1) {
                if tx.is_special_tx_version() && tx.tx_type() == TxType::QuorumCommitment {
                    let (_, qc) =
                        quorum::read_qc_payload(tx.raw().extra_payload()).expect("a QC payload");
                    mined.insert(qc.llmq_type);
                }
            }
        }
        let enabled: BTreeSet<u8> = quorum::enabled_types().iter().map(|t| t.to_base()).collect();
        assert_eq!(mined, enabled, "{name}: the types mined");
    }
}

/// DEC-2293 (a)'s check ([`hold_due`]): a generated block on Core's tip whose model due slots
/// Core's `llmq_due` names is held; Core naming one fewer, another order or another index ends
/// the check in an error; a block on another tip, a POST without `llmq_due`, an image block or
/// another op is not checked.
#[test]
fn hold_due_holds_cores_llmq_due_to_the_model_before_a_generated_block() {
    use crate::chain::generate::What;
    use crate::chain::run::{CoreDue, hold_due};
    use dash_oracle_sys::{BlockAt, ChainHash, LlmqDue};

    for img in images().into_iter().filter(|i| i.manifest.cut == "S3") {
        let mut w = img.world(Schedule::S3);
        w.loaded();
        let image_blocks = w.blocks.len();
        let era = img.require_s3_era().expect("an S3 era");
        let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
        let mut census = Census::default();
        let mut checked = 0;
        for _ in 0..30 {
            let parent = w.tip;
            let height = w.blocks[parent].height + 1;
            let slots = w.quorums.due_slots(&w, parent, height);
            g.resolve(
                &mut w,
                &Intent::Extend {
                    branch: 0,
                    n: 1,
                    flags: 0,
                },
                &mut census,
            );
            let id = w.blocks.len() - 1;
            w.tip = id;
            let tip = Some(BlockAt(height as i32 - 1, ChainHash(w.blocks[parent].hash)));
            let core = |due: Vec<LlmqDue>| CoreDue {
                tip,
                due: Some(due),
            };
            let due: Vec<LlmqDue> = slots
                .iter()
                .map(|s| {
                    LlmqDue(
                        s.llmq_type.to_base(),
                        ChainHash(s.quorum_hash),
                        s.quorum_index.into(),
                        None,
                    )
                })
                .collect();
            let block = What::Block(id);
            assert_eq!(hold_due(&w, image_blocks, &block, &core(due.clone())), Ok(()));
            assert_eq!(hold_due(&w, image_blocks, &What::Ok, &core(Vec::new())), Ok(()));
            let elsewhere = CoreDue {
                tip: Some(BlockAt(0, ChainHash([7; 32]))),
                due: Some(Vec::new()),
            };
            assert_eq!(hold_due(&w, image_blocks, &block, &elsewhere), Ok(()));
            assert_eq!(
                hold_due(
                    &w,
                    image_blocks,
                    &block,
                    &CoreDue {
                        tip,
                        due: None
                    }
                ),
                Ok(())
            );
            assert_eq!(hold_due(&w, id + 1, &block, &core(Vec::new())), Ok(()));
            if due.is_empty() {
                assert!(
                    hold_due(
                        &w,
                        image_blocks,
                        &block,
                        &core(vec![LlmqDue(100, ChainHash([1; 32]), 0, None)])
                    )
                    .is_err()
                );
                continue;
            }
            checked += 1;
            assert!(hold_due(&w, image_blocks, &block, &core(due[1..].to_vec())).is_err());
            let mut moved = due.clone();
            moved[0].2 += 1;
            assert!(hold_due(&w, image_blocks, &block, &core(moved)).is_err());
            if due.len() > 1 {
                let mut turned = due.clone();
                turned.reverse();
                assert!(hold_due(&w, image_blocks, &block, &core(turned)).is_err());
            }
        }
        assert!(checked >= 3, "{checked} blocks with due quorums");
    }
}

/// B-r1-1: the run loop's [`hold_due`](crate::chain::run::hold_due) call is live. With the
/// model's due slots one slot longer than Core's, the first generated block of an S3 run ends
/// it loud with "DEC-2293 (a)".
#[test]
fn a_model_due_that_is_not_cores_ends_the_s3_run_loud() {
    use crate::chain::intent::Program;
    use crate::chain::run::{Mode, Runner, SKEWED_DUES};
    use dash_oracle_sys::Pin;

    match load_cut("S3") {
        Err(LoadError::MissingDefault(_)) => return,
        r => drop(r.expect("the S3 image")),
    }
    let mut runner = Runner::with_mode(Pin::V24_0, Schedule::S3, Mode::CoreOnly).expect("a runner");
    runner.encoding = Encoding::Evo1;
    let extend = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 0,
    };
    let program = Program {
        old: false,
        w_hold: false,
        intents: vec![extend],
    };
    SKEWED_DUES.set(true);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runner.run(&program)));
    SKEWED_DUES.set(false);
    let Err(payload) = caught else {
        panic!("the S3 run ended without the DEC-2293 (a) panic");
    };
    let msg = payload.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(msg.contains("DEC-2293 (a)"), "{msg}");
}

/// Every evo schedule turns on the reopen guard and the in-run `llmq_due` check, and no other
/// schedule does. The match fails to compile for a schedule it does not name, so a new one is
/// listed here when it lands.
#[test]
fn every_evo_schedule_guards_reopens_and_holds_llmq_due() {
    use crate::chain::run::checks_due;

    let all = [
        Schedule::S0,
        Schedule::S1,
        Schedule::S2,
        Schedule::S0p,
        Schedule::S3,
        Schedule::S3is,
        Schedule::S4,
        Schedule::S5,
        Schedule::S5a,
    ];
    for s in all {
        let encoding = match s {
            Schedule::S0 | Schedule::S1 | Schedule::S2 | Schedule::S0p => Encoding::V2,
            Schedule::S3 | Schedule::S3is | Schedule::S4 | Schedule::S5 | Schedule::S5a => {
                Encoding::Evo1
            }
        };
        let g = Gen::for_schedule(encoding, s, None);
        assert_eq!(g.guards_reopens(), s.is_evo(), "{}", s.name());
        assert_eq!(checks_due(s), s.is_evo(), "{}", s.name());
    }
    assert!(Schedule::S3.is_evo() && Schedule::S3is.is_evo() && Schedule::S4.is_evo());
    assert!(Schedule::S5.is_evo() && Schedule::S5a.is_evo());
}
