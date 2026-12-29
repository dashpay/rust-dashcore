//! The credit family's operators: each a block body on `parent` built from the valid lock or
//! unlock with one change, and the reject Core gives the block. The CbTx operators change the
//! sealed coinbase instead ([`Op::cb_edit`], [`Op::after_seal`]).

use std::collections::BTreeSet;

use dash_consensus::block::asset_unlocks_merkle_root;
use dash_consensus::primitives::decode_block;

use super::*;
use crate::chain::build::{Built, Lock, OP_1};
use crate::chain::evo::EvoAt;
use crate::chain::mutate::{
    Carrier, Cx, EvoCx, EvoRow, Expect, Kept, Mode, Operator, Par, Site, Stage, Variant,
};
use crate::chain::quorum;
use crate::chain::world::Outpoint;

/// The credit family's operators (asset lock and unlock, the CbTx's credit fields and the
/// coinbase's type).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    LockNoReturn,
    LockMultipleReturn,
    LockReturnNonempty,
    LockReturnAmount,
    LockCreditamount,
    LockEmptyCredit,
    LockCreditScript,
    LockVersion,
    UnlockHaveInput,
    UnlockTooManyOuts,
    UnlockDupIndexBlock,
    UnlockDupIndexEarlier,
    UnlockReuseOldIndex,
    UnlockTooMuch,
    UnlockQuorumHash,
    UnlockTooOldQuorum,
    UnlockTooLate,
    UnlockSig,
    UnlockFee,
    CbtxAssetlockedAmount,
    CbtxAssetunlockRoot,
    CbtxVersion,
    CbTypeNotCbtx,
    CbV3WrongType,
}

/// Every operator, in the design's order.
pub const OPS: [Op; 24] = [
    Op::LockNoReturn,
    Op::LockMultipleReturn,
    Op::LockReturnNonempty,
    Op::LockReturnAmount,
    Op::LockCreditamount,
    Op::LockEmptyCredit,
    Op::LockCreditScript,
    Op::LockVersion,
    Op::UnlockHaveInput,
    Op::UnlockTooManyOuts,
    Op::UnlockDupIndexBlock,
    Op::UnlockDupIndexEarlier,
    Op::UnlockReuseOldIndex,
    Op::UnlockTooMuch,
    Op::UnlockQuorumHash,
    Op::UnlockTooOldQuorum,
    Op::UnlockTooLate,
    Op::UnlockSig,
    Op::UnlockFee,
    Op::CbtxAssetlockedAmount,
    Op::CbtxAssetunlockRoot,
    Op::CbtxVersion,
    Op::CbTypeNotCbtx,
    Op::CbV3WrongType,
];

impl Op {
    pub const fn name(self) -> &'static str {
        match self {
            Op::LockNoReturn => "lock_no_return",
            Op::LockMultipleReturn => "lock_multiple_return",
            Op::LockReturnNonempty => "lock_return_nonempty",
            Op::LockReturnAmount => "lock_return_amount",
            Op::LockCreditamount => "lock_creditamount",
            Op::LockEmptyCredit => "lock_empty_credit",
            Op::LockCreditScript => "lock_credit_script",
            Op::LockVersion => "lock_version",
            Op::UnlockHaveInput => "unlock_have_input",
            Op::UnlockTooManyOuts => "unlock_too_many_outs",
            Op::UnlockDupIndexBlock => "unlock_dup_index_block",
            Op::UnlockDupIndexEarlier => "unlock_dup_index_earlier",
            Op::UnlockReuseOldIndex => "unlock_reuse_old_index",
            Op::UnlockTooMuch => "unlock_too_much",
            Op::UnlockQuorumHash => "unlock_quorum_hash",
            Op::UnlockTooOldQuorum => "unlock_too_old_quorum",
            Op::UnlockTooLate => "unlock_too_late",
            Op::UnlockSig => "unlock_sig",
            Op::UnlockFee => "unlock_fee",
            Op::CbtxAssetlockedAmount => "cbtx_assetlocked_amount",
            Op::CbtxAssetunlockRoot => "cbtx_assetunlock_root",
            Op::CbtxVersion => "cbtx_version",
            Op::CbTypeNotCbtx => "cb_type_not_cbtx",
            Op::CbV3WrongType => "cb_v3_wrong_type",
        }
    }

    /// The reject Core gives the block on `parent` at `height` (V24 at the block decides the
    /// lock version and credit script variants).
    pub const fn reject(self, v24: bool) -> &'static str {
        match self {
            Op::LockNoReturn => "bad-assetlocktx-no-return",
            Op::LockMultipleReturn => "bad-assetlocktx-multiple-return",
            Op::LockReturnNonempty => "bad-assetlocktx-non-empty-return",
            Op::LockReturnAmount => "bad-assetlocktx-opreturn-outofrange",
            Op::LockCreditamount => "bad-assetlocktx-creditamount",
            Op::LockEmptyCredit => "bad-assetlocktx-emptycreditoutputs",
            Op::LockCreditScript if v24 => "bad-assetlocktx-script-pubkey",
            Op::LockCreditScript => "bad-assetlocktx-pubKeyHash",
            Op::LockVersion if v24 => "bad-assetlocktx-version",
            Op::LockVersion => "bad-assetlocktx-version-2",
            Op::UnlockHaveInput => "bad-assetunlocktx-have-input",
            Op::UnlockTooManyOuts => "bad-assetunlocktx-too-many-outs",
            Op::UnlockDupIndexBlock => "failed-creditpool-unlock-duplicated-index",
            Op::UnlockDupIndexEarlier | Op::UnlockReuseOldIndex => {
                "bad-assetunlock-duplicated-index"
            }
            Op::UnlockTooMuch => "failed-creditpool-unlock-too-much",
            Op::UnlockQuorumHash => "bad-assetunlock-quorum-hash",
            Op::UnlockTooOldQuorum => "bad-assetunlock-too-old-quorum",
            Op::UnlockTooLate => "bad-assetunlock-too-late",
            Op::UnlockSig => "bad-assetunlock-not-verified",
            Op::UnlockFee => "bad-txns-assetunlock-fee-outofrange",
            Op::CbtxAssetlockedAmount => "bad-cbtx-assetlocked-amount",
            Op::CbtxAssetunlockRoot => "bad-cbtx-assetunlockmerkleroot",
            Op::CbtxVersion => "bad-cbtx-version",
            Op::CbTypeNotCbtx => "bad-cb-type",
            Op::CbV3WrongType => "bad-txns-cb-type",
        }
    }

    /// The census occurrence of [`Op::reject`]: `<file>:<function>#<ordinal>:<template>`, the
    /// ordinal counting the function's literal rejects in source order.
    pub const fn occurrence(self, v24: bool) -> &'static str {
        match self {
            Op::LockNoReturn => "assetlocktx.cpp:CheckAssetLockTx#5:bad-assetlocktx-no-return",
            Op::LockMultipleReturn => {
                "assetlocktx.cpp:CheckAssetLockTx#4:bad-assetlocktx-multiple-return"
            }
            Op::LockReturnNonempty => {
                "assetlocktx.cpp:CheckAssetLockTx#2:bad-assetlocktx-non-empty-return"
            }
            Op::LockReturnAmount => {
                "assetlocktx.cpp:CheckAssetLockTx#3:bad-assetlocktx-opreturn-outofrange"
            }
            Op::LockCreditamount => {
                "assetlocktx.cpp:CheckAssetLockTx#13:bad-assetlocktx-creditamount"
            }
            Op::LockEmptyCredit => {
                "assetlocktx.cpp:CheckAssetLockTx#9:bad-assetlocktx-emptycreditoutputs"
            }
            Op::LockCreditScript if v24 => {
                "assetlocktx.cpp:CheckAssetLockTx#11:bad-assetlocktx-script-pubkey"
            }
            Op::LockCreditScript => {
                "assetlocktx.cpp:CheckAssetLockTx#12:bad-assetlocktx-pubKeyHash"
            }
            Op::LockVersion if v24 => "assetlocktx.cpp:CheckAssetLockTx#7:bad-assetlocktx-version",
            Op::LockVersion => "assetlocktx.cpp:CheckAssetLockTx#8:bad-assetlocktx-version-2",
            Op::UnlockHaveInput => {
                "assetlocktx.cpp:CheckAssetUnlockTxImpl#2:bad-assetunlocktx-have-input"
            }
            Op::UnlockTooManyOuts => {
                "assetlocktx.cpp:CheckAssetUnlockTxImpl#3:bad-assetunlocktx-too-many-outs"
            }
            Op::UnlockDupIndexBlock => {
                "creditpool.cpp:CCreditPoolDiff::Unlock#2:failed-creditpool-unlock-duplicated-index"
            }
            Op::UnlockDupIndexEarlier | Op::UnlockReuseOldIndex => {
                "assetlocktx.cpp:CheckAssetUnlockTxImpl#7:bad-assetunlock-duplicated-index"
            }
            Op::UnlockTooMuch => {
                "creditpool.cpp:CCreditPoolDiff::Unlock#1:failed-creditpool-unlock-too-much"
            }
            Op::UnlockQuorumHash => {
                "assetlocktx.cpp:CheckAssetUnlockTxImpl#8:bad-assetunlock-quorum-hash"
            }
            Op::UnlockTooOldQuorum => {
                "assetlocktx.cpp:VerifyAssetUnlockSig#1:bad-assetunlock-too-old-quorum"
            }
            Op::UnlockTooLate => "assetlocktx.cpp:VerifyAssetUnlockSig#2:bad-assetunlock-too-late",
            Op::UnlockSig => "assetlocktx.cpp:VerifyAssetUnlockSig#4:bad-assetunlock-not-verified",
            Op::UnlockFee => {
                "assetlocktx.cpp:GetAssetUnlockFee#2:bad-txns-assetunlock-fee-outofrange"
            }
            Op::CbtxAssetlockedAmount => {
                "specialtxman.cpp:CheckCreditPoolDiffForBlock#1:bad-cbtx-assetlocked-amount"
            }
            Op::CbtxAssetunlockRoot => {
                "validation.cpp:CheckMerkleRoot#3:bad-cbtx-assetunlockmerkleroot"
            }
            Op::CbtxVersion => "cbtx.cpp:CheckCbTx#5:bad-cbtx-version",
            Op::CbTypeNotCbtx => "validation.cpp:ContextualCheckBlock#5:bad-cb-type",
            Op::CbV3WrongType => "validation.cpp:ContextualCheckTransaction#2:bad-txns-cb-type",
        }
    }

    /// Whether V24 at the block picks between two rejects ([`Op::reject`]).
    pub const fn two_rejects(self) -> bool {
        matches!(self, Op::LockCreditScript | Op::LockVersion)
    }

    /// Where Core finds the fault: the unlock root in `CheckBlock` (`CheckMerkleRoot`), the
    /// coinbase's type in `ContextualCheckBlock`, the rest in `ConnectBlock`'s special
    /// transaction processing.
    pub const fn stage(self) -> Stage {
        match self {
            Op::CbtxAssetunlockRoot => Stage::Check,
            Op::CbTypeNotCbtx | Op::CbV3WrongType => Stage::Contextual,
            _ => Stage::Connect,
        }
    }

    /// Whether the operator needs V24 at the block (it changes what only a version 2 unlock
    /// keeps out of its txid).
    pub fn needs_v24(self) -> bool {
        self == Op::CbtxAssetunlockRoot
    }

    /// The change to the sealed CbTx's fields, for the CbTx operators that make one.
    pub fn cb_edit(self) -> Option<fn(&mut CbDraft)> {
        match self {
            Op::CbtxAssetlockedAmount => Some(|d| d.balance += 1),
            Op::CbtxVersion => Some(|d| {
                d.version = if d.version == 4 {
                    3
                } else {
                    4
                }
            }),
            _ => None,
        }
    }

    /// The change to the sealed block's transactions (after [`evo::seal`]), for the operators that
    /// rewrite the coinbase's type or what a version 2 unlock's txid leaves out.
    pub fn after_seal(self, txs: &mut [TxPlan]) {
        match self {
            Op::CbTypeNotCbtx => {
                let cb = &mut txs[0];
                cb.version = 2;
                cb.tx_type = 0;
                cb.extra_payload.clear();
            }
            Op::CbV3WrongType => txs[0].tx_type = unlock_type(),
            Op::CbtxAssetunlockRoot => {
                let unlock =
                    txs.iter_mut().find(|t| t.tx_type == unlock_type()).expect("an unlock");
                let p = AssetUnlock::decode(&mut &unlock.extra_payload[..]).expect("its payload");
                let moved = AssetUnlock::new(
                    p.version(),
                    p.index(),
                    p.fee(),
                    p.requested_height() - 1,
                    p.quorum_hash(),
                    p.quorum_sig(),
                );
                unlock.extra_payload.clear();
                moved.encode(&mut unlock.extra_payload);
            }
            _ => {}
        }
    }
}

/// The unlock indexes `tip`'s chain mined, oldest first.
pub fn mined_indexes(w: &World, tip: usize) -> Vec<u64> {
    let mut out = Vec::new();
    for id in w.ancestry(tip) {
        let Some(built) = &w.blocks[id].built else {
            continue;
        };
        let Ok(plan) = BlockPlan::from_block(&built.bytes) else {
            continue;
        };
        for tx in plan.txs.iter().rev().filter(|t| t.tx_type == unlock_type()) {
            if let Ok(p) = AssetUnlock::decode(&mut &tx.extra_payload[..]) {
                out.push(p.index());
            }
        }
    }
    out.reverse();
    out
}

/// A lock's credits in a generated operator body: three of one DASH to `coin`'s own script.
fn credits(coin: &Coin) -> Vec<(i64, Vec<u8>)> {
    vec![(100_000_000, coin.lock.script_pubkey()); 3]
}

/// An unlock in a block on `parent`, with each field an operator may change.
struct Spec {
    version: u8,
    index: u64,
    fee: u32,
    requested: u32,
    quorum_hash: [u8; 32],
    withdrawals: Vec<(i64, Vec<u8>)>,
    /// The quorum that signs it.
    row: usize,
    /// Sign a message hash one bit off the unlock's.
    wrong_msg: bool,
}

impl Spec {
    /// The valid unlock of `amount` on `parent` (whose state is `at`) at a fresh index past
    /// `taken`.
    fn valid(
        w: &World,
        at: &EvoAt,
        parent: usize,
        taken: &[u64],
        amount: i64,
    ) -> Result<Spec, String> {
        Spec::at(w, parent, fresh_index(&at.pool, taken), amount)
    }

    /// The valid unlock of `amount` on `parent` at `index`.
    fn at(w: &World, parent: usize, index: u64, amount: i64) -> Result<Spec, String> {
        let height = w.blocks[parent].height + 1;
        let row =
            unlock_quorum(w, parent, index).ok_or("no platform quorum signs at the parent")?;
        Ok(Spec {
            version: version_at(w, height),
            index,
            fee: UNLOCK_FEE,
            requested: height - 1,
            quorum_hash: w.quorums.rows[row].quorum_hash,
            withdrawals: vec![(amount, Lock::True.script_pubkey())],
            row,
            wrong_msg: false,
        })
    }

    /// What `GetDataFromUnlockTx` reads it to unlock: its fee and its withdrawals.
    fn total(&self) -> i64 {
        i64::from(self.fee) + self.withdrawals.iter().map(|(v, _)| v).sum::<i64>()
    }

    fn build(self, w: &World) -> Result<TxPlan, String> {
        let (mut tx, _) = asset_unlock(
            self.version,
            self.index,
            self.requested,
            self.quorum_hash,
            self.withdrawals,
        );
        let payload = |sig| {
            AssetUnlock::new(
                self.version,
                self.index,
                self.fee,
                self.requested,
                QuorumHash::from(self.quorum_hash),
                sig,
            )
        };
        let unsigned = payload(BlsSigBytes::from([0; 96]));
        tx.extra_payload.clear();
        unsigned.encode(&mut tx.extra_payload);
        let id = *unsigned.request_id().as_bytes();
        let mut msg = unlock_msg_hash(&tx);
        msg[0] ^= u8::from(self.wrong_msg);
        let sig = w.quorums.sign(self.row, &id, &msg).ok_or("the platform quorum has no sk")?;
        tx.extra_payload.clear();
        payload(sig).encode(&mut tx.extra_payload);
        Ok(tx)
    }
}

/// The amount a plain operator unlock withdraws.
pub(in crate::chain) const SMALL: i64 = 1_000_000;

/// `Ok` where an unlock sum of `total` (withdrawals and fees, as `GetDataFromUnlockTx` reads
/// them) fits the parent pool's `currentLimit`, which `CCreditPoolDiff::Unlock` holds a block's
/// running sum to before its duplicate-index check and the fee's own check.
fn fits(at: &EvoAt, total: i64) -> Result<(), String> {
    if total > at.pool.current_limit {
        return Err(format!("an unlock sum of {total} passes the limit {}", at.pool.current_limit));
    }
    Ok(())
}

/// The body of a block on `parent` (whose state is `at`) carrying `op`: the valid lock or
/// unlock with `op`'s change, or for the CbTx operators the valid transaction they change around
/// (an unlock where they need one, else none). A lock spends no coin in `spent`. `Err` where the
/// world cannot carry it (no coin, no quorum, no mined index).
pub fn body(
    w: &World,
    at: &EvoAt,
    parent: usize,
    op: Op,
    spent: &BTreeSet<Outpoint>,
) -> Result<Vec<TxPlan>, String> {
    let height = w.blocks[parent].height + 1;
    let v24 = version_at(w, height) == LOCK_V2;
    let unlock = |change: fn(&mut Spec)| -> Result<Vec<TxPlan>, String> {
        let mut s = Spec::valid(w, at, parent, &[], SMALL)?;
        change(&mut s);
        Ok(vec![s.build(w)?])
    };
    match op {
        Op::LockNoReturn
        | Op::LockMultipleReturn
        | Op::LockReturnNonempty
        | Op::LockReturnAmount
        | Op::LockCreditamount
        | Op::LockEmptyCredit
        | Op::LockCreditScript
        | Op::LockVersion => {
            let coin = lock_coin(w, parent, height, spent)?;
            let mut credits = credits(&coin);
            let mut version = version_at(w, height);
            match op {
                Op::LockCreditScript if v24 => credits[0].1 = vec![OP_1],
                Op::LockCreditScript => credits[0].1 = Lock::P2shTrue.script_pubkey(),
                Op::LockVersion if v24 => version = 0,
                Op::LockVersion => version = LOCK_V2,
                _ => {}
            }
            let mut tx = asset_lock(&coin, &credits, version);
            match op {
                Op::LockNoReturn => tx.outputs[0].1 = Lock::True.script_pubkey(),
                Op::LockMultipleReturn => {
                    tx.outputs[1].0 -= 1;
                    tx.outputs.push((1, EMPTY_RETURN.to_vec()));
                }
                Op::LockReturnNonempty => tx.outputs[0].1 = vec![0x6a, 0x01, 0x00],
                Op::LockReturnAmount => {
                    tx.outputs[1].0 += tx.outputs[0].0;
                    tx.outputs[0].0 = 0;
                }
                Op::LockCreditamount => {
                    tx.outputs[0].0 -= 1;
                    tx.outputs[1].0 += 1;
                }
                Op::LockEmptyCredit => {
                    let empty = asset_lock(&coin, &[], version);
                    tx.extra_payload = empty.extra_payload;
                }
                _ => {}
            }
            let ring = w.evo.as_ref().map(|e| &e.mirror().keys);
            evo::sign_spends(ring, &mut tx, std::slice::from_ref(&coin))?;
            Ok(vec![tx])
        }
        Op::UnlockHaveInput => {
            let coin = lock_coin(w, parent, height, spent)?;
            let mut txs = unlock(|_| {})?;
            txs[0].inputs.push(Input::new(coin.outpoint, Vec::new()));
            Ok(txs)
        }
        Op::UnlockTooManyOuts => unlock(|s| {
            s.withdrawals = vec![(SMALL, Lock::True.script_pubkey()); MAXIMUM_WITHDRAWALS + 1];
        }),
        Op::UnlockDupIndexBlock => {
            let first = Spec::valid(w, at, parent, &[], SMALL)?;
            let second = Spec::at(w, parent, first.index, SMALL + 1)?;
            fits(at, first.total() + second.total())?;
            Ok(vec![first.build(w)?, second.build(w)?])
        }
        Op::UnlockDupIndexEarlier | Op::UnlockReuseOldIndex => {
            let mined = mined_indexes(w, parent);
            let index = if op == Op::UnlockDupIndexEarlier {
                mined.last()
            } else {
                mined.first()
            };
            let index = *index.ok_or("no unlock mined on the parent's chain")?;
            Ok(vec![Spec::at(w, parent, index, SMALL)?.build(w)?])
        }
        Op::UnlockTooMuch => {
            let amount = to_limit_amount(at.pool.current_limit).ok_or("no limit to pass")? + 1;
            Ok(vec![Spec::valid(w, at, parent, &[], amount)?.build(w)?])
        }
        Op::UnlockQuorumHash => unlock(|s| s.quorum_hash = [0xa5; 32]),
        Op::UnlockTooOldQuorum => {
            let old = inactive_platform_quorum(w, parent).ok_or("no inactive platform quorum")?;
            let mut s = Spec::valid(w, at, parent, &[], SMALL)?;
            s.quorum_hash = old;
            Ok(vec![s.build(w)?])
        }
        Op::UnlockTooLate => unlock(|s| s.requested += 1),
        Op::UnlockSig => unlock(|s| s.wrong_msg = true),
        Op::UnlockFee => {
            let mut s = Spec::valid(w, at, parent, &[], SMALL)?;
            s.fee = 0;
            fits(at, s.total())?;
            Ok(vec![s.build(w)?])
        }
        Op::CbtxAssetunlockRoot => unlock(|_| {}),
        Op::CbtxAssetlockedAmount | Op::CbtxVersion | Op::CbTypeNotCbtx | Op::CbV3WrongType => {
            Ok(Vec::new())
        }
    }
}

/// Seals `plan` through `cx` with `op`'s change: its first `bare` transactions are the block's
/// own (the coinbase, the commitments and any spends), the rest `op`'s body. A body the model's
/// credit diff refuses is sealed as if absent but for the unlock merkle root, which holds the
/// body's unlocks: Core checks that root first, and rejects the body's transaction before the
/// CbTx's other fields.
pub fn seal(cx: &EvoCx<'_>, plan: &mut BlockPlan, bare: usize, op: Op) -> Result<(), String> {
    let edit = |d: &mut CbDraft| op.cb_edit().into_iter().for_each(|e| e(d));
    if cx.seal(plan, edit).is_err() {
        let mut own = plan.clone();
        own.txs.truncate(bare);
        let mut d = cx.seal(&mut own, edit)?;
        let full = decode_block(&mut &plan.build().bytes[..])
            .map_err(|e| format!("the block decodes: {e:?}"))?
            .into_value();
        d.unlocks_root = asset_unlocks_merkle_root(&full);
        plan.txs[0] = d.coinbase(cx.tag);
    }
    op.after_seal(&mut plan.txs);
    Ok(())
}

/// `op`'s body added to the block `plan` the generator built on `cx`'s parent, and the block
/// sealed ([`seal`]). `plan` is left as it was where the world cannot carry `op`, or where `op`
/// needs V24 at the block and it is not active there.
pub fn apply(op: Op, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let at = cx.state()?;
    let spent: BTreeSet<Outpoint> =
        plan.txs.iter().flat_map(|t| t.inputs.iter().map(|i| i.prevout)).collect();
    let body = {
        let w = cx.world();
        let height = w.blocks[cx.parent].height + 1;
        if op.needs_v24() && version_at(&w, height) != LOCK_V2 {
            return Err(format!("{} needs V24 at {height}", op.name()));
        }
        body(&w, &at, cx.parent, op, &spent)?
    };
    let mut out = plan.clone();
    let bare = out.txs.len();
    out.txs.extend(body);
    seal(cx, &mut out, bare, op)?;
    *plan = out;
    Ok(())
}

/// The reject and census occurrence of lock operator `name`'s block at `height` where V24 at
/// the block picks between two ([`Op::two_rejects`]): the generator names this site, not the V24
/// one [`Bank`]'s variant expects. `None` for every other operator.
pub fn era_site(w: &World, name: &str, height: u32) -> Option<(&'static str, &'static str)> {
    let op = OPS.into_iter().find(|op| op.two_rejects() && op.name() == name)?;
    let v24 = version_at(w, height) == LOCK_V2;
    Some((op.reject(v24), op.occurrence(v24)))
}

/// `OPS[N]`'s `EVO_BANK` row ([`Bank::ROW`]): its body on the generated block, one `@Reg`
/// variant expecting its reject at V24, and both rejects where V24 picks between two (the
/// generator names the block's era's site, [`era_site`]). It builds where [`apply`] succeeds on
/// a copy of the block.
pub struct Bank<const N: u8>;

impl<const N: u8> Bank<N> {
    const OP: Op = OPS[N as usize];
    const BOTH: [&'static str; 2] = [Self::OP.reject(true), Self::OP.reject(false)];
    const REJECTS: &'static [&'static str] = Self::BOTH
        .split_at(if Self::OP.two_rejects() {
            2
        } else {
            1
        })
        .0;

    pub const ROW: EvoRow = EvoRow::new(Self::OPERATOR).when(Self::can_build);

    const OPERATOR: Operator = Operator {
        name: Self::OP.name(),
        rejects: Self::REJECTS,
        stage: Self::OP.stage(),
        par: false,
        apply: Self::apply,
        variants: &[Variant {
            name: "reg",
            sites: &[Site::Reg],
            expect: Self::expect,
            carrier: Carrier::OpReturn,
            full_only: false,
        }],
    };

    fn can_build(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
        cx.evo.is_some_and(|evo| apply(Self::OP, &mut plan.clone(), evo).is_ok())
    }

    fn apply(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
        if let Err(e) = built.and_then(|evo| apply(Self::OP, plan, evo)) {
            panic!("{} past its precondition: {e}", Self::OP.name());
        }
    }

    fn expect(_: Mode, _: Par, _: Site) -> Expect {
        Expect::Reject {
            reason: Self::OP.reject(true),
            occurrence: Self::OP.occurrence(true),
        }
    }
}

/// The valid credit operations the evo bank keeps like plain blocks: a lock, an unlock, and an
/// unlock of everything the parent pool's limit leaves past the fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Valid {
    Lock,
    Unlock,
    UnlockToLimit,
}

/// Every valid operation, in the bank's order.
pub const VALID: [Valid; 3] = [Valid::Lock, Valid::Unlock, Valid::UnlockToLimit];

impl Valid {
    pub const fn name(self) -> &'static str {
        match self {
            Valid::Lock => "credit_lock",
            Valid::Unlock => "credit_unlock",
            Valid::UnlockToLimit => "credit_unlock_to_limit",
        }
    }

    /// The census row a block carrying it credits when both sides accept the block.
    pub const fn row(self) -> &'static str {
        match self {
            Valid::Lock => "evo.credit.lock",
            Valid::Unlock => "evo.credit.unlock",
            Valid::UnlockToLimit => "evo.credit.unlock_to_limit",
        }
    }
}

/// The body of a block on `parent` (whose state is `at`) carrying `v`: a lock of three DASH
/// from a keyed coin not in `spent`, an unlock of [`SMALL`] at a fresh index, or one of all the
/// parent pool's `currentLimit` leaves past the fee. `Err` where the world cannot carry it, or
/// where the unlock would pass the limit.
pub(super) fn valid_body(
    w: &World,
    at: &EvoAt,
    parent: usize,
    v: Valid,
    spent: &BTreeSet<Outpoint>,
) -> Result<Vec<TxPlan>, String> {
    let height = w.blocks[parent].height + 1;
    let amount = match v {
        Valid::Lock => {
            let coin = lock_coin(w, parent, height, spent)?;
            let mut tx = asset_lock(&coin, &credits(&coin), version_at(w, height));
            let ring = w.evo.as_ref().map(|e| &e.mirror().keys);
            evo::sign_spends(ring, &mut tx, std::slice::from_ref(&coin))?;
            return Ok(vec![tx]);
        }
        Valid::Unlock => SMALL,
        Valid::UnlockToLimit => {
            to_limit_amount(at.pool.current_limit).ok_or("no limit to unlock")?
        }
    };
    if amount + i64::from(UNLOCK_FEE) > at.pool.current_limit {
        return Err(format!("an unlock of {amount} passes the limit {}", at.pool.current_limit));
    }
    Ok(vec![Spec::valid(w, at, parent, &[], amount)?.build(w)?])
}

/// `v`'s body added to the block `plan` the generator built on `cx`'s parent, and the block
/// sealed. `plan` is left as it was where the world cannot carry `v`.
pub fn apply_valid(v: Valid, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let at = cx.state()?;
    let spent: BTreeSet<Outpoint> =
        plan.txs.iter().flat_map(|t| t.inputs.iter().map(|i| i.prevout)).collect();
    let body = valid_body(&cx.world(), &at, cx.parent, v, &spent)?;
    let mut out = plan.clone();
    out.txs.extend(body);
    cx.seal(&mut out, |_| {})?;
    *plan = out;
    Ok(())
}

/// A kept credit block's keyed outputs, which the plain effects miss: each lock's change, back
/// to its coin's key.
pub fn track(_: &mut World, plan: &BlockPlan, built: &Built, height: u32, creates: &mut Vec<Coin>) {
    for (tx, txid) in plan.txs.iter().zip(&built.txids) {
        if tx.tx_type != lock_type() {
            continue;
        }
        for (o, (value, script)) in tx.outputs.iter().enumerate() {
            if let Some(pkh) = p2pkh_hash(script) {
                creates.push(Coin {
                    outpoint: (*txid, o as u32),
                    value: *value,
                    lock: Lock::P2pkh(pkh),
                    height,
                    coinbase: false,
                });
            }
        }
    }
}

/// The key hash a P2PKH `script` pays.
fn p2pkh_hash(script: &[u8]) -> Option<[u8; 20]> {
    let pkh: [u8; 20] = script.get(3..23)?.try_into().ok()?;
    (evo::keys::p2pkh_script(&pkh) == script).then_some(pkh)
}

/// `VALID[N]`'s `EVO_BANK` row ([`Keep::ROW`]) and its `EVO_KEPT` declaration ([`Keep::KEPT`]):
/// its body on the generated block, accepted. It builds where [`apply_valid`] succeeds on a
/// copy of the block.
pub struct Keep<const N: u8>;

impl<const N: u8> Keep<N> {
    const V: Valid = VALID[N as usize];

    pub const ROW: EvoRow = EvoRow::new(Operator {
        name: Self::V.name(),
        rejects: &[],
        stage: Stage::Connect,
        par: false,
        apply: Self::apply,
        variants: &[Variant {
            name: "reg",
            sites: &[Site::Reg],
            expect: |_, _, _| Expect::Accept,
            carrier: Carrier::OpReturn,
            full_only: false,
        }],
    })
    .when(Self::can_build);

    pub const KEPT: Kept = Kept {
        name: Self::V.name(),
        row: Some(Self::V.row()),
        track,
    };

    fn can_build(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
        cx.evo.is_some_and(|evo| apply_valid(Self::V, &mut plan.clone(), evo).is_ok())
    }

    fn apply(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
        if let Err(e) = built.and_then(|evo| apply_valid(Self::V, plan, evo)) {
            panic!("{} past its precondition: {e}", Self::V.name());
        }
    }
}

/// Each operator's `EVO_BANK` row as a constant, for the bank's credit-pool block.
pub mod bank {
    use super::{Bank, EvoRow, Keep, Kept, Op};

    macro_rules! bank {
        ($($name:ident: $op:ident,)*) => {
            $(
                #[doc = concat!("[`Op::", stringify!($op), "`]'s `EVO_BANK` row.")]
                pub const $name: EvoRow = Bank::<{ Op::$op as u8 }>::ROW;
            )*
        };
    }

    bank! {
        LOCK_NO_RETURN: LockNoReturn,
        LOCK_MULTIPLE_RETURN: LockMultipleReturn,
        LOCK_RETURN_NONEMPTY: LockReturnNonempty,
        LOCK_RETURN_AMOUNT: LockReturnAmount,
        LOCK_CREDITAMOUNT: LockCreditamount,
        LOCK_EMPTY_CREDIT: LockEmptyCredit,
        LOCK_CREDIT_SCRIPT: LockCreditScript,
        LOCK_VERSION: LockVersion,
        UNLOCK_HAVE_INPUT: UnlockHaveInput,
        UNLOCK_TOO_MANY_OUTS: UnlockTooManyOuts,
        UNLOCK_DUP_INDEX_BLOCK: UnlockDupIndexBlock,
        UNLOCK_DUP_INDEX_EARLIER: UnlockDupIndexEarlier,
        UNLOCK_REUSE_OLD_INDEX: UnlockReuseOldIndex,
        UNLOCK_TOO_MUCH: UnlockTooMuch,
        UNLOCK_QUORUM_HASH: UnlockQuorumHash,
        UNLOCK_TOO_OLD_QUORUM: UnlockTooOldQuorum,
        UNLOCK_TOO_LATE: UnlockTooLate,
        UNLOCK_SIG: UnlockSig,
        UNLOCK_FEE: UnlockFee,
        CBTX_ASSETLOCKED_AMOUNT: CbtxAssetlockedAmount,
        CBTX_ASSETUNLOCK_ROOT: CbtxAssetunlockRoot,
        CBTX_VERSION: CbtxVersion,
        CB_TYPE_NOT_CBTX: CbTypeNotCbtx,
        CB_V3_WRONG_TYPE: CbV3WrongType,
    }

    /// The valid operations' rows, after the operators'.
    pub const LOCK: EvoRow = Keep::<0>::ROW;
    pub const UNLOCK: EvoRow = Keep::<1>::ROW;
    pub const UNLOCK_TO_LIMIT: EvoRow = Keep::<2>::ROW;

    /// The valid operations' `EVO_KEPT` declarations.
    pub const KEPT_LOCK: Kept = Keep::<0>::KEPT;
    pub const KEPT_UNLOCK: Kept = Keep::<1>::KEPT;
    pub const KEPT_UNLOCK_TO_LIMIT: Kept = Keep::<2>::KEPT;
}

/// The largest keyed coin on `parent`'s chain mature in a block at `height` and not in `spent`,
/// for a lock to spend: more than its credits of 3 DASH.
pub(in crate::chain) fn lock_coin(
    w: &World,
    parent: usize,
    height: u32,
    spent: &BTreeSet<Outpoint>,
) -> Result<Coin, String> {
    w.utxos(parent)
        .into_values()
        .filter(|c| evo::keyed(c) && !evo::reserved(w, c) && c.mature_at(height))
        .filter(|c| !spent.contains(&c.outpoint))
        .max_by_key(|c| c.value)
        .filter(|c| c.value > 4 * 100_000_000)
        .ok_or_else(|| "no keyed coin for a lock".to_owned())
}

/// The newest platform quorum mined on `parent`'s chain that Core's unlock check no longer
/// scans (`signingActiveQuorumCount + 1` quorums at the parent): its hash.
fn inactive_platform_quorum(w: &World, parent: usize) -> Option<[u8; 32]> {
    let p = quorum::params(PLATFORM)?;
    let scanned =
        w.quorums.scan(w, parent, PLATFORM, usize::from(p.signing_active_quorum_count) + 1);
    let all = w.quorums.scan(w, parent, PLATFORM, usize::MAX);
    all.into_iter().find(|i| !scanned.contains(i)).map(|i| w.quorums.rows[i].quorum_hash)
}
