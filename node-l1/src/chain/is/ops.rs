//! The family's ISLOCK steps (§1.6): three valid locks and the ten op-level operators, each with
//! the class Core gives it, and the block operator `is_conflict_block`.

use dash_consensus::hash::sha256d;
use dash_evo::locks::ISLOCK_MAX_INPUTS;
use dash_oracle_sys::IsLockTx;

use super::*;
use crate::chain::mutate::{
    Carrier, Cx, EvoCx, EvoRow, Expect, Mode, Operator, Par, Site, Stage, Variant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Skip(pub &'static str);

pub struct IsCx<'a> {
    pub w: &'a World,
    pub pick: u8,
    pub sign: Signer,
}

#[derive(Debug)]
pub struct IsOp {
    pub name: &'static str,
    pub class: &'static str,
    pub row: &'static str,
    pub build: fn(&IsCx<'_>) -> Result<Sent, Skip>,
}

impl IsCx<'_> {
    fn pick<'b, T>(&self, items: &'b [T]) -> Result<&'b T, Skip> {
        items.get(usize::from(self.pick) % items.len().max(1)).ok_or(Skip("nothing to pick"))
    }

    fn sig(&self, lock: &Lock, sig: LockSig) -> Result<BlsSigBytes, Skip> {
        (self.sign)(self.w, lock, sig).ok_or(Skip("no quorum key signs the lock"))
    }

    fn signed(&self, lock: Lock, sig: LockSig, tx: IsLockTx) -> Result<Sent, Skip> {
        let sig = self.sig(&lock, sig)?;
        Ok(sent(lock, &sig, tx))
    }

    fn fresh(&self) -> Result<(TxPlan, Lock), Skip> {
        fresh(self.w, self.pick(&coins(self.w))?).ok_or(Skip("no cycle base"))
    }

    fn fresh_with(&self, found: bool) -> Result<Sent, Skip> {
        let (tx, lock) = self.fresh()?;
        let tx = if found {
            IsLockTx::Unmined(tx_bytes(&tx))
        } else {
            IsLockTx::None
        };
        self.signed(lock, LockSig::Valid, tx)
    }

    fn mined(&self, locked: bool) -> Result<Sent, Skip> {
        let w = self.w;
        let cl = w.best_cl.filter(|&cl| w.blocks[cl].indexed());
        let has_cl =
            |id: usize| cl.is_some_and(|cl| w.ancestor(cl, w.blocks[id].height) == Some(id));
        let sent = |t: &TxPlan| w.is.sent.values().any(|s| s.lock.txid == t.txid());
        let mut txs = Vec::new();
        let active = w.ancestry(w.tip).take_while(|&id| id > w.image_tip);
        for id in active.filter(|&id| has_cl(id) == locked) {
            let built = w.blocks[id].built.as_ref();
            let Some(plan) = built.and_then(|b| BlockPlan::from_block(&b.bytes).ok()) else {
                continue;
            };
            let plain = plan.txs.into_iter().skip(1).filter(|t| t.tx_type == 0 && !sent(t));
            txs.extend(plain.map(|t| (id, t)));
        }
        let cycle = w.blocks[cycle_base(w, w.tip).ok_or(Skip("no cycle base"))?].hash;
        let (id, tx) = self.pick(&txs)?;
        let lock = Lock {
            inputs: tx.inputs.iter().map(|i| i.prevout).collect(),
            txid: tx.txid(),
            cycle,
        };
        if spent_elsewhere(w, &lock.inputs, &lock.txid) {
            return Err(Skip("another block spends an input"));
        }
        let found = IsLockTx::Mined {
            block: w.blocks[*id].hash,
            tx: tx_bytes(tx),
        };
        self.signed(lock, LockSig::Valid, found)
    }

    fn stored(&self) -> Result<&Sent, Skip> {
        let locks: Vec<&Sent> = self.w.is.locks().map(|(_, s)| s).collect();
        self.pick(&locks).copied()
    }

    fn edited(&self, edit: impl FnOnce(&mut Lock)) -> Result<Sent, Skip> {
        let (_, mut lock) = self.fresh()?;
        let sig = self.sig(&lock, LockSig::Valid)?;
        edit(&mut lock);
        Ok(sent(lock, &sig, IsLockTx::None))
    }
}

fn sent(lock: Lock, sig: &BlsSigBytes, tx: IsLockTx) -> Sent {
    Sent {
        bytes: lock.bytes(sig),
        lock,
        tx,
        op: None,
    }
}

macro_rules! is_op {
    ($name:literal, $class:literal, $row:literal, $build:expr) => {
        IsOp {
            name: $name,
            class: $class,
            row: $row,
            build: $build,
        }
    };
}

pub const VALID: &[IsOp] = &[
    is_op!("is_lock_unmined", "written", "evo.is.lock_known_unmined", |cx| cx.fresh_with(true)),
    is_op!("is_lock_mined", "written", "evo.is.lock_mined", |cx| cx.mined(false)),
    is_op!("is_lock_no_tx", "pending", "evo.is.lock_unknown_pending", |cx| cx.fresh_with(false)),
];

pub const IS_OPS: &[IsOp] = &[
    is_op!("is_lock_oversized", "oversized", "evo.islock.oversized", |cx| {
        cx.edited(|l| l.inputs = (0..=ISLOCK_MAX_INPUTS as u32).map(|n| (l.txid, n)).collect())
    }),
    is_op!("is_lock_malformed", "malformed", "evo.islock.malformed", |cx| {
        cx.edited(|l| l.inputs.push(l.inputs[0]))
    }),
    is_op!("is_lock_unknown_cycle", "unknown-cycle", "evo.islock.unknown_cycle", |cx| {
        cx.edited(|l| l.cycle = sha256d(&l.txid))
    }),
    is_op!("is_lock_cycle_not_base", "cycle-not-base", "evo.islock.cycle_not_base", |cx| {
        let (_, interval) = is_llmq();
        let w = cx.w;
        let id = w.ancestry(w.tip).find(|&id| w.blocks[id].height % interval != 0);
        let cycle = w.blocks[id.ok_or(Skip("no block off the cycle"))?].hash;
        cx.edited(|l| l.cycle = cycle)
    }),
    is_op!("is_lock_bad_sig", "bad-sig", "evo.islock.bad_sig", |cx| {
        cx.signed(cx.fresh()?.1, LockSig::Bad(cx.pick / 2), IsLockTx::None)
    }),
    is_op!("is_lock_known", "known", "evo.islock.known", |cx| {
        let pending: Vec<&Sent> =
            cx.w.is.pending.iter().filter_map(|h| cx.w.is.sent.get(h)).collect();
        match (cx.pick % 2, cx.stored()) {
            (0, Ok(s)) => Ok(s.clone()),
            (_, s) => cx.pick(&pending).copied().or(s).cloned(),
        }
    }),
    is_op!("is_lock_same_txid", "same-txid", "evo.islock.same_txid", |cx| {
        let txid = cx.stored()?.lock.txid;
        let lock = cx.fresh()?.1;
        cx.signed(
            Lock {
                txid,
                ..lock
            },
            LockSig::Valid,
            IsLockTx::None,
        )
    }),
    is_op!("is_lock_conflicting_input", "conflicting", "evo.islock.conflicting_input", |cx| {
        let first = cx.stored()?.lock.inputs[0];
        let mut lock = cx.fresh()?.1;
        lock.inputs.insert(0, first);
        cx.signed(lock, LockSig::Valid, IsLockTx::None)
    }),
    is_op!("is_lock_inputs_mismatch", "inputs-mismatch", "evo.islock.inputs_mismatch", |cx| {
        let coins = coins(cx.w);
        let other = coins.get((usize::from(cx.pick) + 1) % coins.len().max(1));
        let (tx, lock) = cx.fresh()?;
        let other = other.filter(|c| lock.inputs != [c.outpoint]).ok_or(Skip("one coin"))?;
        let lock = Lock {
            inputs: vec![other.outpoint],
            ..lock
        };
        cx.signed(lock, LockSig::Valid, IsLockTx::Unmined(tx_bytes(&tx)))
    }),
    is_op!("is_lock_cl_dropped", "cl-dropped", "evo.islock.cl_dropped", |cx| cx.mined(true)),
];

pub fn class_key(class: &str) -> Option<&'static str> {
    let classes = VALID.iter().chain(IS_OPS).map(|op| op.class);
    classes.chain(["disabled"]).find(|c| *c == class)
}

pub const CONFLICT_BLOCK: &str = "is_conflict_block";
pub const CONFLICT_OCCURRENCE: &str = "validation.cpp:ConnectBlock#8:conflict-tx-lock";

fn conflict(w: &World, parent: usize) -> Result<(TxPlan, Coin), String> {
    if w.is.ibd || !w.is_ancestor(w.tip, parent) {
        return Err("not on the active chain outside IBD".into());
    }
    let utxos = w.utxos(parent);
    let unmined = |(h, s): &(&Hash, &Sent)| {
        w.is.stored.get(*h) == Some(&None) && matches!(s.tx, IsLockTx::Unmined(_))
    };
    let coin =
        w.is.locks()
            .filter(unmined)
            .find_map(|(_, s)| utxos.get(&s.lock.inputs[0]))
            .ok_or("no stored lock's input is unspent")?;
    Ok((spend(coin, 2 * FEE), *coin))
}

fn add_conflict(plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let (mut tx, coin) = conflict(&cx.world(), cx.parent)?;
    cx.sign(&mut tx, &[coin])?;
    let mut out = plan.clone();
    out.txs.push(tx);
    cx.seal(&mut out, |_| {})?;
    *plan = out;
    Ok(())
}

fn can_conflict(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
    cx.evo.is_some_and(|evo| add_conflict(&mut plan.clone(), evo).is_ok())
}

fn apply_conflict(plan: &mut BlockPlan, cx: &Cx<'_>) {
    let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
    if let Err(e) = built.and_then(|evo| add_conflict(plan, evo)) {
        panic!("{CONFLICT_BLOCK} past its precondition: {e}");
    }
}

pub const CONFLICT_ROW: EvoRow = EvoRow::new(Operator {
    name: CONFLICT_BLOCK,
    rejects: &[REJECT],
    stage: Stage::Connect,
    par: false,
    apply: apply_conflict,
    variants: &[Variant {
        name: "reg",
        sites: &[Site::Reg],
        expect: |_: Mode, _: Par, _: Site| Expect::Reject {
            reason: REJECT,
            occurrence: CONFLICT_OCCURRENCE,
        },
        carrier: Carrier::OpReturn,
        full_only: false,
    }],
})
.when(can_conflict);
