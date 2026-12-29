//! Asset locks and unlocks on the evo schedules: the transactions a generated block carries to
//! lock credit into the pool or to unlock it, built against the model's credit pool (the
//! mirror's [`EvoAt::pool`](super::evo::EvoAt)) as Core's `CheckAssetLockTx`,
//! `CheckAssetUnlockTx` and `CCreditPoolDiff` read them.
//!
//! An unlock is signed by the platform quorum the signing-quorum helper names for its request
//! id, at the parent's height: the call site selects nothing itself.

use dash_consensus::hash::sha256d;
use dash_consensus::primitives::core_serialize;
use dash_dml::creditpool::CreditPool;
use dash_params::LlmqType;
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{AssetLock, AssetUnlock, QuorumHash, TxOut, TxType};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;

use super::build::{BlockPlan, Input, TxPlan};
use super::evo::{self, CbDraft};
use super::generate::{Planned, What};
use super::quorum::SignSite;
use super::world::{Coin, World};

/// A special transaction's version.
const SPECIAL_TX_VERSION: i16 = 3;
/// `CAssetLockPayload::INITIAL_VERSION` and `CURRENT_VERSION` (V24's).
pub const LOCK_V1: u8 = 1;
pub const LOCK_V2: u8 = 2;
/// `CAssetUnlockPayload::INITIAL_VERSION` and `CURRENT_VERSION` (V24's).
pub const UNLOCK_V1: u8 = 1;
pub const UNLOCK_V2: u8 = 2;
/// `CAssetUnlockPayload::HEIGHT_DIFF_EXPIRING`: an unlock is valid while its block's parent is
/// below `requestedHeight` plus this.
pub const HEIGHT_DIFF_EXPIRING: u32 = 48;
/// `CAssetUnlockPayload::MAXIMUM_WITHDRAWALS`.
pub const MAXIMUM_WITHDRAWALS: usize = 32;
/// The fee every generated unlock pays (`GetAssetUnlockFee` takes it as the unlock's fee).
pub const UNLOCK_FEE: u32 = 1_000;
/// What a lock's change leaves its block as fee.
pub const LOCK_FEE: i64 = 10_000;
/// `OP_RETURN` with an empty push: the only return script a lock may carry.
pub const EMPTY_RETURN: [u8; 2] = [0x6a, 0x00];
/// The platform quorum type (`llmqTypePlatform` on regtest).
pub const PLATFORM: LlmqType = LlmqType::LlmqTestPlatform;

/// The type of an asset lock and of an asset unlock.
pub fn lock_type() -> u16 {
    TxType::AssetLock.to_base()
}

pub fn unlock_type() -> u16 {
    TxType::AssetUnlock.to_base()
}

/// The payload version a valid lock or unlock takes in a block at `height`: version 2 once V24
/// is active at the block, version 1 before.
pub fn version_at(w: &World, height: u32) -> u8 {
    let v24 = w.evo.as_ref().is_some_and(|e| e.mirror().eras(height).v24);
    if v24 {
        LOCK_V2
    } else {
        LOCK_V1
    }
}

/// A lock of `credits` (each an amount and its P2PKH script) spending `coin`, its return output
/// paying their sum, its change back to `coin`'s own script, at payload `version`. Unsigned: the
/// caller signs its input ([`evo::sign_spends`]).
pub fn asset_lock(coin: &Coin, credits: &[(i64, Vec<u8>)], version: u8) -> TxPlan {
    let total: i64 = credits.iter().map(|(v, _)| v).sum();
    let payload = AssetLock::new(
        version,
        credits.iter().map(|(v, s)| TxOut::from_duffs(*v, s.clone().into())).collect(),
    );
    let mut extra_payload = Vec::new();
    payload.encode(&mut extra_payload);
    TxPlan {
        version: SPECIAL_TX_VERSION,
        tx_type: lock_type(),
        inputs: vec![Input::new(coin.outpoint, Vec::new())],
        outputs: vec![
            (total, EMPTY_RETURN.to_vec()),
            (coin.value - total - LOCK_FEE, coin.lock.script_pubkey()),
        ],
        lock_time: 0,
        extra_payload,
    }
}

/// A valid lock in a block at `height`: `count` credit outputs (1 to 4) of `amount` each,
/// paid to `coin`'s own key, spending and signed for `coin`.
pub fn valid_lock(
    w: &World,
    height: u32,
    coin: &Coin,
    count: usize,
    amount: i64,
) -> Result<TxPlan, String> {
    if !evo::keyed(coin) {
        return Err("a lock spends a keyed coin".to_owned());
    }
    let credits = vec![(amount, coin.lock.script_pubkey()); count.clamp(1, 4)];
    let mut tx = asset_lock(coin, &credits, version_at(w, height));
    if tx.outputs[1].0 <= 0 {
        return Err(format!("coin of {} too small for a lock of {}", coin.value, amount));
    }
    let ring = w.evo.as_ref().map(|e| &e.mirror().keys);
    evo::sign_spends(ring, &mut tx, std::slice::from_ref(coin))?;
    Ok(tx)
}

/// The smallest unlock index neither the pool nor `taken` (the block's earlier unlocks) holds:
/// indexes are never freed (`CRangesSet` carried from genesis).
pub fn fresh_index(pool: &CreditPool, taken: &[u64]) -> u64 {
    (0..).find(|i| !pool.indexes.contains(*i) && !taken.contains(i)).expect("a free index")
}

/// An unsigned unlock: no inputs, `withdrawals` as its outputs, payload `version` with
/// `index`, [`UNLOCK_FEE`], `requested_height` and `quorum_hash`, and a null signature.
pub fn asset_unlock(
    version: u8,
    index: u64,
    requested_height: u32,
    quorum_hash: [u8; 32],
    withdrawals: Vec<(i64, Vec<u8>)>,
) -> (TxPlan, AssetUnlock) {
    let payload = AssetUnlock::new(
        version,
        index,
        UNLOCK_FEE,
        requested_height,
        QuorumHash::from(quorum_hash),
        BlsSigBytes::from([0; 96]),
    );
    let mut extra_payload = Vec::new();
    payload.encode(&mut extra_payload);
    let tx = TxPlan {
        version: SPECIAL_TX_VERSION,
        tx_type: unlock_type(),
        inputs: Vec::new(),
        outputs: withdrawals,
        lock_time: 0,
        extra_payload,
    };
    (tx, payload)
}

/// The hash Core's unlock check verifies the quorum signature over: the whole transaction with a
/// null signature (`SerializeHash`, not the version 2 txid, which leaves out the signing info).
pub fn unlock_msg_hash(unsigned: &TxPlan) -> [u8; 32] {
    sha256d(&core_serialize(&*unsigned.tx()))
}

/// `unsigned` (from [`asset_unlock`]) signed by `row` of the model's quorum table, or by the
/// quorum the signing-quorum helper names when `row` is `None`: its payload's signature set to
/// that quorum's recovered signature over the unlock's request id and message hash.
pub fn sign_unlock(
    w: &World,
    parent: usize,
    unsigned: (TxPlan, AssetUnlock),
    row: Option<usize>,
) -> Result<TxPlan, String> {
    let (mut tx, payload) = unsigned;
    let id = *payload.request_id().as_bytes();
    let row = match row {
        Some(r) => r,
        None => w
            .quorums
            .signing_quorum(w, parent, PLATFORM, &id, -1, SignSite::AssetUnlock)
            .ok_or("no platform quorum signs at the parent")?,
    };
    let msg = unlock_msg_hash(&tx);
    let sig = w.quorums.sign(row, &id, &msg).ok_or("the platform quorum has no sk")?;
    let signed = AssetUnlock::new(
        payload.version(),
        payload.index(),
        payload.fee(),
        payload.requested_height(),
        payload.quorum_hash(),
        sig,
    );
    tx.extra_payload.clear();
    signed.encode(&mut tx.extra_payload);
    Ok(tx)
}

/// The platform quorum the signing-quorum helper names for an unlock of `index` in a block on
/// `parent`: its row in the model's quorum table.
pub fn unlock_quorum(w: &World, parent: usize, index: u64) -> Option<usize> {
    let (_, payload) = asset_unlock(UNLOCK_V1, index, 0, [0; 32], Vec::new());
    let id = *payload.request_id().as_bytes();
    w.quorums.signing_quorum(w, parent, PLATFORM, &id, -1, SignSite::AssetUnlock)
}

/// A valid unlock in a block on `parent` at the block's payload version: `index`, `amount`
/// withdrawn to `script` (the fee on top), requested at the parent's height and signed by the
/// quorum the helper names.
pub fn valid_unlock(
    w: &World,
    parent: usize,
    index: u64,
    amount: i64,
    script: Vec<u8>,
) -> Result<TxPlan, String> {
    let height = w.blocks[parent].height + 1;
    let row = unlock_quorum(w, parent, index).ok_or("no platform quorum signs at the parent")?;
    let quorum_hash = w.quorums.rows[row].quorum_hash;
    let unsigned =
        asset_unlock(version_at(w, height), index, height - 1, quorum_hash, vec![(amount, script)]);
    sign_unlock(w, parent, unsigned, Some(row))
}

/// What a block on `parent` may unlock in all (fees included): the parent pool's
/// `currentLimit`, which `CCreditPoolDiff::Unlock` holds the block's running sum to.
pub fn limit(w: &mut World, parent: usize) -> Result<i64, String> {
    Ok(evo::state(w, parent)?.pool.current_limit)
}

/// The withdrawal an unlock to the limit pays on `parent`: everything the limit leaves past the
/// fee, so that the block's sum equals the limit exactly (`*total > currentLimit` refuses one
/// duff more).
pub fn to_limit_amount(limit: i64) -> Option<i64> {
    Some(limit - i64::from(UNLOCK_FEE)).filter(|&a| a > 0)
}

/// The credit pool of `parent` and a fresh index for an unlock in the block after it.
pub fn next_index(w: &mut World, parent: usize, taken: &[u64]) -> Result<u64, String> {
    Ok(fresh_index(&evo::state(w, parent)?.pool, taken))
}

/// The credit family's run-level census rows, read off the world as each step left it.
#[derive(Debug, Default)]
pub struct Rows {
    /// The tip the previous step left.
    tip: Option<usize>,
}

impl Rows {
    /// The rows this step makes, both off kept blocks and so only where `both` sides accepted
    /// the step (MGR DEC-3126):
    /// - `evo.credit.reorg_unlock`: the tip moved off a chain that carried an unlock;
    /// - `evo.credit.limit_v22_to_v24`: an unlock to the limit at a block whose parent V24 is
    ///   active at (`UnlockLimitV24`), on a chain with a block above the image's tip that V24 is
    ///   not active at (`LimitAmountV22`'s).
    pub fn see(&mut self, w: &World, p: &Planned, both: bool, rows: &mut Vec<&'static str>) {
        let old = self.tip.replace(w.tip).unwrap_or(w.image_tip);
        if !both {
            return;
        }
        if disconnected(w, old, w.tip).any(|id| carries(w, id, unlock_type())) {
            rows.push("evo.credit.reorg_unlock");
        }
        let What::Block(id) = p.what else {
            return;
        };
        if w.kept.get(&id) != Some(&Some(ops::Valid::UnlockToLimit.row())) {
            return;
        }
        let v24 =
            |id: usize| w.evo.as_ref().is_some_and(|e| e.mirror().eras(w.blocks[id].height).v24);
        let cut = w.blocks[w.image_tip].height;
        let mut below = w.ancestry(id).skip(1);
        if below.next().is_some_and(v24) && below.any(|b| w.blocks[b].height > cut && !v24(b)) {
            rows.push("evo.credit.limit_v22_to_v24");
        }
    }
}

/// The blocks a move of the tip from `old` to `new` disconnects: `old`'s chain above the two
/// chains' fork, none where `old` is `new`'s ancestor.
pub fn disconnected(w: &World, old: usize, new: usize) -> impl Iterator<Item = usize> + '_ {
    w.ancestry(old).take_while(move |&id| !w.is_ancestor(id, new))
}

/// Whether block `id` carries a transaction of special type `tx_type`.
pub fn carries(w: &World, id: usize, tx_type: u16) -> bool {
    w.blocks[id]
        .built
        .as_ref()
        .and_then(|b| BlockPlan::from_block(&b.bytes).ok())
        .is_some_and(|b| b.txs.iter().skip(1).any(|t| t.tx_type == tx_type))
}

pub mod ops;

#[cfg(test)]
pub(crate) mod tests;
