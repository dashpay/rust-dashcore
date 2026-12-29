//! The InstantSend family (O2b-5 §1.6) on S3is: the `isdlock`s ISLOCK steps send, the model of
//! Core's IS database they are built from, and the family's census rows, read off Core's step.

use std::collections::{BTreeMap, BTreeSet};

use dash_consensus::hash::sha256d;
use dash_evo::locks::{IsdLock, isdlock_bytes, islock_request_id};
use dash_oracle_sys::{ChainOp, IsLockTx};
use dash_params::LlmqType;
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{BlockHash, OutPoint, TxHash};
use serde_json::Value;

use super::build::{self, BlockPlan, Input, Lock as Script, TxPlan};
use super::evo;
use super::generate::{MIN_COIN, Planned, What};
use super::mutate::chain_operator;
use super::quorum::rows::has_fx;
use super::step::{ReplyClass, Step};
use super::world::{Coin, Hash, Outpoint, World};

pub mod ops;
#[cfg(all(test, feature = "sut"))]
mod paired;
pub mod sign;

const FEE: i64 = 1_000;
pub const REJECT: &str = "conflict-tx-lock";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub inputs: Vec<Outpoint>,
    pub txid: Hash,
    pub cycle: Hash,
}

impl Lock {
    fn outpoints(&self) -> Vec<OutPoint> {
        self.inputs.iter().map(|(txid, n)| OutPoint::new(TxHash::from(*txid), *n)).collect()
    }

    pub fn request_id(&self) -> [u8; 32] {
        islock_request_id(&self.outpoints())
    }

    pub fn bytes(&self, sig: &BlsSigBytes) -> Vec<u8> {
        let (txid, cycle) = (TxHash::from(self.txid), BlockHash::from(self.cycle));
        isdlock_bytes(&IsdLock::new(1, self.outpoints(), txid, cycle, *sig))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockSig {
    Valid,
    Bad(u8),
}

pub type Signer = fn(&World, &Lock, LockSig) -> Option<BlsSigBytes>;

pub fn is_llmq() -> (LlmqType, u32) {
    let t = build::regtest().consensus.llmq_type_dip0024_instant_send;
    (t, super::quorum::params(t).map_or(0, |p| u32::from(p.dkg_interval)))
}

pub fn cycle_base(w: &World, tip: usize) -> Option<usize> {
    let h = w.blocks[tip].height;
    w.ancestor(tip, h - h.checked_rem(is_llmq().1)?)
}

#[derive(Clone, Debug)]
pub struct Sent {
    pub lock: Lock,
    pub bytes: Vec<u8>,
    pub tx: IsLockTx,
    pub op: Option<&'static ops::IsOp>,
}

#[derive(Clone, Debug, Default)]
pub struct IsState {
    pub sent: BTreeMap<Hash, Sent>,
    pub stored: BTreeMap<Hash, Option<i32>>,
    pub pending: BTreeSet<Hash>,
    /// Every lock hash any post's `is_locks` has listed.
    pub listed: BTreeSet<Hash>,
    pub ibd: bool,
}

pub fn class(step: &Step) -> Option<&str> {
    step.reply.outcome.as_ref().ok()?.get("class")?.as_str()
}

impl IsState {
    pub fn observe(&mut self, op: &ChainOp, step: &Step) {
        match op {
            ChainOp::IsLock {
                lock,
                ..
            } if class(step) == Some("pending") => {
                self.pending.insert(sha256d(lock));
            }
            ChainOp::Restart(_) => self.pending.clear(),
            _ => {}
        }
        if let Some(rows) = &step.post.is_locks {
            self.stored = rows.iter().map(|r| (r.0.0, r.2)).collect();
            self.listed.extend(self.stored.keys());
        }
        self.ibd = step.post.ibd.unwrap_or(self.ibd);
    }

    pub fn locks(&self) -> impl Iterator<Item = (&Hash, &Sent)> {
        self.sent.iter().filter(|(h, _)| self.stored.contains_key(*h))
    }

    pub fn spends_locked(&self, plan: &BlockPlan) -> bool {
        plan.txs.iter().skip(1).any(|tx| {
            let txid = tx.txid();
            let listed = self.sent.iter().filter(|(h, _)| self.listed.contains(*h));
            let locked =
                |o| listed.clone().any(|(_, s)| s.lock.txid != txid && s.lock.inputs.contains(o));
            tx.inputs.iter().any(|i| locked(&i.prevout))
        })
    }
}

pub fn reserve(w: &mut World, inputs: &[Outpoint]) {
    if let Some(evo) = w.evo.as_mut() {
        inputs.iter().for_each(|o| evo.reserve(*o));
    }
}

pub fn spent_elsewhere(w: &World, inputs: &[Outpoint], txid: &Hash) -> bool {
    w.blocks.iter().any(|b| {
        b.spends.iter().any(|o| inputs.contains(o))
            && b.built.as_ref().is_none_or(|b| !b.txids.contains(txid))
    })
}

pub fn coins(w: &World) -> Vec<Coin> {
    let height = w.blocks[w.tip].height + 1;
    let mut taken: BTreeSet<Outpoint> =
        w.is.sent.values().flat_map(|s| s.lock.inputs.iter().copied()).collect();
    taken.extend(w.blocks.iter().flat_map(|b| b.spends.iter().copied()));
    let free = |c: &Coin| !evo::reserved(w, c) && !taken.contains(&c.outpoint);
    let utxos = w.utxos(w.tip).into_values();
    utxos.filter(|c| c.mature_at(height) && c.value >= MIN_COIN && free(c)).collect()
}

/// `coin` less `fee`, to one `P2shTrue` output: 83 bytes or more, over Core's 65-byte floor.
// Core: src/validation.cpp:885-887, src/policy/policy.h:29 at v24.0.0
pub fn spend(coin: &Coin, fee: i64) -> TxPlan {
    let input = Input::new(coin.outpoint, coin.lock.script_sig());
    TxPlan::simple(vec![input], vec![(coin.value - fee, Script::P2shTrue.script_pubkey())])
}

pub fn fresh(w: &World, coin: &Coin) -> Option<(TxPlan, Lock)> {
    let mut tx = spend(coin, FEE);
    evo::signer(w)(&mut tx, std::slice::from_ref(coin));
    let cycle = w.blocks[cycle_base(w, w.tip)?].hash;
    let lock = Lock {
        inputs: vec![coin.outpoint],
        txid: tx.txid(),
        cycle,
    };
    Some((tx, lock))
}

pub fn tx_bytes(tx: &TxPlan) -> Vec<u8> {
    dash_consensus::primitives::core_serialize(&*tx.tx())
}

#[derive(Debug, Default)]
pub struct Rows {
    locks: BTreeMap<Hash, Option<i32>>,
}

impl Rows {
    pub fn see(&mut self, w: &World, p: &Planned, step: &Step, rows: &mut Vec<&'static str>) {
        let class = class(step);
        if let ChainOp::IsLock {
            lock,
            tx,
        } = &p.op
        {
            rows.extend(match (class, tx) {
                (Some("pending"), IsLockTx::None) => Some("evo.is.lock_unknown_pending"),
                (Some("written"), IsLockTx::Unmined(_)) => Some("evo.is.lock_known_unmined"),
                (
                    Some("written"),
                    IsLockTx::Mined {
                        ..
                    },
                ) => Some("evo.is.lock_mined"),
                (Some("disabled"), _) => Some("evo.is.spork2_off"),
                _ => None,
            });
            let conflicts = step.reply.outcome.as_ref().ok().and_then(|r| r.get("conflicts"));
            let listed = conflicts.and_then(Value::as_array).is_some_and(|c| !c.is_empty());
            let op = w.is.sent.get(&sha256d(lock)).and_then(|s| s.op);
            if let Some(op) = op.filter(|op| class == Some(op.class))
                && (op.class != "conflicting" || listed)
            {
                rows.push(op.row);
            }
        }
        if matches!(step.class(&p.op), ReplyClass::Reject(r) if r.starts_with(REJECT)) {
            rows.push("evo.is.conflict_reject");
        }
        if has_fx(step, None, "is_rm") {
            rows.push("evo.is.conflict_cl_remove");
        }
        let Some(now) = &step.post.is_locks else {
            return;
        };
        let now: BTreeMap<Hash, Option<i32>> = now.iter().map(|r| (r.0.0, r.2)).collect();
        for (hash, height) in &self.locks {
            match (height, now.get(hash)) {
                (Some(_), None) => rows.push("evo.is.mined_then_cl_confirmed"),
                (Some(_), Some(None)) => rows.push("evo.is.reorg_unmine"),
                _ => {}
            }
        }
        self.locks = now;
    }
}

/// Whether an `is_conflict_block` reject is a child of the tip: no block has connected since.
pub fn conflict_reject_on_tip(w: &World) -> bool {
    w.children(w.tip).any(|c| {
        let b = &w.blocks[c];
        b.invalid && b.mutation.is_some_and(|m| chain_operator(m).name == ops::CONFLICT_BLOCK)
    })
}

pub fn conflicting_ops(w: &World, out: &[Planned]) -> bool {
    out.iter().any(|p| {
        let (ChainOp::Block(bytes) | ChainOp::Proposal(bytes)) = &p.op else {
            return false;
        };
        // A block `BlockPlan::from_block` cannot parse is answered "no conflict".
        if !BlockPlan::from_block(bytes).is_ok_and(|plan| w.is.spends_locked(&plan)) {
            return false;
        }
        let What::Block(id) = p.what else {
            return true;
        };
        let op = w.blocks[id].mutation.map(chain_operator);
        !(op.is_some_and(|op| op.name == ops::CONFLICT_BLOCK)
            && matches!(p.op, ChainOp::Block(_))
            && w.is_ancestor(w.tip, id)
            && !w.is.ibd)
    })
}

#[cfg(test)]
mod tests {
    use dash_oracle_sys::Reply;
    use serde_json::json;

    use super::build::{BlockPlan, Input, TxPlan};
    use super::*;

    /// Every transaction the family builds, all through [`spend`] (`fresh`'s, the conflict's), is
    /// 65 bytes or more, from a coin whose spend pushes nothing.
    #[test]
    fn every_is_transaction_is_65_bytes_or_more() {
        for lock in [Script::True, Script::Cltv(0), Script::Csv(0)] {
            assert!(lock.script_sig().is_empty(), "{lock:?}");
            let coin = Coin {
                outpoint: ([1; 32], 0),
                value: 5 * MIN_COIN,
                lock,
                height: 1,
                coinbase: false,
            };
            for fee in [0, FEE, 2 * FEE] {
                assert!(tx_bytes(&spend(&coin, fee)).len() >= 65, "{lock:?}, fee {fee}");
            }
        }
    }

    /// Each coin of the S3is image the family may spend, spent as [`fresh`] spends it, passes
    /// Core's mandatory script flags against its prevout. It prints how many spends it checked.
    #[test]
    #[allow(clippy::print_stdout)]
    fn every_fresh_spend_passes_the_mandatory_script_flags() {
        use dash_consensus::script::sighash::TxSigData;
        use dash_consensus::script::{
            DirectVerifier, ScriptFlags, TransactionSignatureChecker, verify_script,
        };

        use crate::chain::core::Schedule;
        use crate::chain::evo_image::load_cut;

        let img = load_cut("S3is").unwrap_or_else(|e| panic!("S3is: {e}"));
        let w = img.world(Schedule::S3is);
        let coins = coins(&w);
        let keyed = coins.iter().filter(|c| matches!(c.lock, Script::P2pkh(_))).count();
        println!("checked {} fresh spends, {keyed} of keyed coins", coins.len());
        assert!(keyed >= 1, "no keyed coin among {}", coins.len());
        for coin in coins {
            let tx = fresh(&w, &coin).expect("a cycle base").0.tx();
            let data = TxSigData::new(tx.raw());
            let checker = TransactionSignatureChecker::new(&data, 0, &DirectVerifier);
            let script_sig = tx.inputs()[0].script_sig().as_bytes();
            let flags = ScriptFlags::MANDATORY_V24_0;
            verify_script(script_sig, &coin.lock.script_pubkey(), flags, &checker)
                .unwrap_or_else(|e| panic!("{coin:?}: {e:?}"));
        }
    }

    /// (f): a lock a post's `is_locks` listed, then no longer lists (as once removed as confirmed),
    /// still filters a block spending its input in another transaction.
    #[test]
    fn a_lock_no_longer_listed_still_filters_a_spend_of_its_input() {
        let input = ([1; 32], 0);
        let lock = Lock {
            inputs: vec![input],
            txid: [2; 32],
            cycle: [3; 32],
        };
        let mut is = IsState::default();
        let sent = Sent {
            lock,
            bytes: Vec::new(),
            tx: IsLockTx::None,
            op: None,
        };
        is.sent.insert([7; 32], sent);
        let spend = TxPlan::simple(vec![Input::new(input, Vec::new())], vec![(1, Vec::new())]);
        let plan = BlockPlan {
            prev: [0; 32],
            version: 1,
            time: 0,
            bits: 0,
            txs: vec![spend.clone(), spend],
            merkle_override: None,
        };
        let listed = json!([["07".repeat(32), "02".repeat(32), null]]);
        for (rows, filtered) in [(json!([]), false), (listed, true), (json!([]), true)] {
            let post = json!({"down": false, "flush_delta": {"full": {}, "index_only": {}},
                              "tie": [], "is_locks": rows});
            let step = Step {
                reply: Reply {
                    checked: Vec::new(),
                    outcome: Ok(Value::Null),
                },
                records: Vec::new(),
                events: Vec::new(),
                post: serde_json::from_value(post).expect("a post"),
            };
            is.observe(&ChainOp::SetTime(0), &step);
            assert_eq!(is.spends_locked(&plan), filtered, "{:?}", is.stored);
        }
        assert_eq!(is.locks().count(), 0, "no longer stored");
    }
}
