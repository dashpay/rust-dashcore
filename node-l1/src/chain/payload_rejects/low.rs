//! The rejects only a low chain reaches (PLAN M5 exit 4), on one both sides build from genesis:
//! no recorded cut is below DIP0003's enforcement height, or at the first block of a deployment.
//!
//! Stock regtest activates DIP0003, V20 and MN_RR at 432 and enforces DIP0003 from 500, which the
//! model reads. Two options move what it does not: DIP0024 activates at `DIP0024`, so that
//! `LLMQ_TEST_INSTANTSEND` is enabled up to there, and testdummy starts at the median time of the
//! block after `SIGNAL`. The blocks:
//!
//! - up to `PLAIN`, `plain_blocks`: [`Tip::LowPlain`], whose next block may carry a coinbase
//!   payload and need not, and where DIP0008 is active and V20 is not;
//! - 431 pays the pool: masternode collaterals and fees, locked to a key of its own;
//! - 432 registers three masternodes, [`Tip::Low`]'s `Cx::added`, so that each quorum of three
//!   members has them all;
//! - 457 is [`Tip::LowCycle`]: the next block is outside every mining window, and the quorum type
//!   its cycle began with is off;
//! - `SIGNAL` is [`Tip::LowSignal`], the first block that may mine that cycle's LLMQ_TEST quorum.
//!   It stays below the first DIP0024 window, whose dues differ from the model's.

use std::sync::LazyLock;

use dash_params::LlmqType;
use dash_pkc::bls::{BlsSigBytes, BlsSigId};
use secp256k1::SecretKey;

use super::super::build::{GENESIS_TIME, Input, TESTDUMMY_BIT};
use super::super::core::{TESTDUMMY_NO_TIMEOUT, image_op, plain_blocks};
use super::super::evo::keys::KeyRing;
use super::super::evo::{EvoWorld, Mirror};
use super::super::mnhf::{MNHF_VERSION, V24_BIT, sign_signal, unsigned_signal};
use super::super::protx::{EVO_COLLATERAL, FEE, session_of};
use super::super::quorum::ops::bank::qc_keys;
use super::super::quorum::qc_tx;
use super::list::{added_mn, spend_pool};
use super::parts::{due, real};
use super::*;

/// The last block of the plain chain, two below DIP0003.
const PLAIN: u32 = 430;
/// The first block with DIP0024 active: the one after a cycle's base.
const DIP0024: u32 = 457;
/// The first block in LLMQ_TEST's mining window of that cycle.
pub(super) const SIGNAL: u32 = 466;
/// How far a block's median time is behind its own, in blocks.
pub(super) const MEDIAN: u32 = 5;
/// The masternodes registered.
const MASTERNODES: usize = 3;
/// The pool's coins: a collateral for each masternode and a case's, then fees.
const COLLATERALS: usize = MASTERNODES + 1;
const FEES: usize = 8;

cases! {
    /// The coinbase payload's version where V24 is not active, and its best ChainLock fields after
    /// a block that has them null.
    COINBASE Coinbase:
    Coinbase LowPlain {
        "cbtx_without_quorums_root" "cbtx.cpp:CheckCbTx#3:bad-cbtx-version" |d| d.version = 1;
    }
    Coinbase Low {
        "cbtx_without_chainlock" "cbtx.cpp:CheckCbTx#4:bad-cbtx-version" |d| d.version = 2;
        "cbtx_cl_below_genesis" "specialtxman.cpp:CheckCbTxBestChainlock#3:bad-cbtx-cldiff"
            |d| d.cl = Some((d.height.into(), any_sig()));
        "cbtx_cl_null_with_height" "specialtxman.cpp:CheckCbTxBestChainlock#6:bad-cbtx-cldiff"
            |d| d.cl = Some((1, [0; 96]));
    }
}

cases! {
    /// The rejects of the low chain.
    CASES One:
    Reg Low {
        "reg_voting_key_unenforced" "specialtxman.cpp:CheckProRegTx#19:bad-protx-key-not-same"
            |cx| reg(cx, false, |_, _| {});
    }
    UpReg Low {
        "upreg_voting_key_unenforced" "specialtxman.cpp:CheckProUpRegTx#8:bad-protx-key-not-same"
            |cx| upreg_added(cx, |_, _| {});
    }
    Commitment LowCycle {
        "qc_type_disabled_since_base" "blockprocessor.cpp:ProcessCommitment#5:bad-qc-height"
            |cx| { let qc = real(cx, &last_instantsend(cx)?)?; Ok(qc_tx(cx.b.height, &qc)) };
    }
    Signal LowSignal {
        "signal_testdummy_starting" "mnhftx.cpp:ProcessBlock#2:bad-mnhf-non-mn-fork"
            |cx| signal(cx, TESTDUMMY_BIT as u8);
    }
}

/// The builder's transactions with no defect on `tip`, for the cases here. [`Tip::LowCycle`] has
/// none: no commitment is valid in its block. [`Tip::LowSignal`] is reached by one built alike.
pub(super) fn shapes(builder: Builder, tip: Tip) -> &'static [Shape] {
    match (tip, builder) {
        (Tip::Low, Builder::Reg) => &[("voting as owner", |cx| reg(cx, false, same_key), None)],
        (Tip::Low, Builder::UpReg) => &[(
            "voting as owner",
            |cx| upreg_added(cx, |p, owner| p.key_id_voting = owner.into()),
            None,
        )],
        (Tip::LowPlain, Builder::Coinbase) => &[("pool", fund, None)],
        (Tip::Low, Builder::Coinbase) => &[("pool coin", spend_pool, None)],
        (Tip::LowSignal, Builder::Signal) => &[("v24's bit", |cx| signal(cx, V24_BIT), None)],
        _ => &[],
    }
}

/// The key the pool's coins are locked to, which no session has.
fn pool_key() -> &'static SecretKey {
    static KEY: LazyLock<SecretKey> =
        LazyLock::new(|| SecretKey::from_secret_bytes([0x5c; 32]).expect("a key in range"));
    &KEY
}

pub(super) fn pool_lock() -> Lock {
    Lock::P2pkh(keys::pubkey_hash(pool_key()))
}

pub(super) fn chain_args() -> Vec<String> {
    let start = GENESIS_TIME + (SIGNAL + 1 - MEDIAN) * SPACING;
    vec![
        format!("-testactivationheight=dip0024@{DIP0024}"),
        format!("-vbparams=testdummy:{start}:{TESTDUMMY_NO_TIMEOUT}"),
    ]
}

/// The low chain's clock: an hour past its image.
fn low_clock() -> i64 {
    i64::from(GENESIS_TIME + PLAIN * SPACING) + 3600
}

impl Session {
    /// Both sides on [`Tip::LowPlain`].
    pub(super) fn open_low() -> Result<Session, String> {
        let blocks = plain_blocks(PLAIN);
        let clock = low_clock();
        let mut world = World::from_chain(blocks, clock);
        let mirror = Mirror::of_world(&world, KeyRing::of(*pool_key(), "pool"))?;
        world.evo = Some(EvoWorld::new(Arc::new(mirror), world.image_tip));

        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let args = chain_args();
        let name = Start::Low.name();
        let node = NodeSide::start_on(Pin::V24_0, name, &args, &world, clock, dir.path())?;
        let (core, world) = CoreSut::start_on(Pin::V24_0, &args, world, clock)?;
        Session::restored(core, node, None, world, Tip::LowPlain, dir)
    }

    /// [`Start::Low`]'s arguments, clock and blocks, for a node that builds the image itself.
    pub fn low_image(&self) -> (Vec<String>, i64, Vec<ChainOp>) {
        let blocks = self.world.blocks[1..=PLAIN as usize].iter().map(image_op).collect();
        (chain_args(), low_clock(), blocks)
    }

    /// [`Tip::Low`].
    pub(super) fn low_tip(&mut self) -> Result<(), String> {
        self.add(|cx| Ok(vec![fund(cx)?]))?;
        self.add(|cx| (0..MASTERNODES).map(|_| reg(cx, false, same_key)).collect())
    }

    /// [`Tip::LowCycle`]: [`DIP0024`].
    pub(super) fn cycle_tip(&mut self) -> Result<(), String> {
        self.extend_to(DIP0024)
    }

    /// [`Tip::LowSignal`]: [`SIGNAL`], mining the LLMQ_TEST quorum [`real`] makes.
    pub(super) fn signal_tip(&mut self) -> Result<(), String> {
        self.extend_to(SIGNAL - 1)?;
        let qc = self.built(|cx| real(cx, &due(cx)?))?;
        self.extend(&[qc_tx(SIGNAL, &qc)])?;
        let row = self.world.quorums.rows.last_mut().ok_or("no quorum mined")?;
        row.sk = Some(qc_keys().0);
        Ok(())
    }
}

/// The pool's coins, paid from the chain's unkeyed ones.
fn fund(cx: &mut Cx<'_>) -> Result<TxPlan, String> {
    let lock = pool_lock().script_pubkey();
    let mut outputs = vec![(REGULAR_COLLATERAL, lock.clone()); COLLATERALS];
    outputs.extend(vec![(COIN, lock); FEES]);
    from_chain(cx, outputs)
}

/// `outputs` paid from the chain's unkeyed coins, then the change.
pub(super) fn from_chain(cx: &Cx<'_>, mut outputs: Vec<(i64, Vec<u8>)>) -> Result<TxPlan, String> {
    let paid: i64 = outputs.iter().map(|(value, _)| value).sum();
    let mut left = paid + FEE;
    let mut inputs = Vec::new();
    for c in cx.b.w.utxos(cx.b.parent).into_values() {
        if left > 0 && c.lock == Lock::True && c.mature_at(cx.b.height) {
            left -= c.value;
            inputs.push(Input::new(c.outpoint, Vec::new()));
        }
    }
    if left > 0 {
        return Err(format!("the chain's coins are {left} short"));
    }
    outputs.push((-left, Lock::True.script_pubkey()));
    Ok(TxPlan::simple(inputs, outputs))
}

/// `plan`'s outputs to the pool's key, the collaterals kept out of plain spends.
pub(super) fn pool_coins(
    w: &mut World,
    plan: &BlockPlan,
    txids: &[[u8; 32]],
    height: u32,
) -> Vec<Coin> {
    let (lock, mut coins) = (pool_lock(), Vec::new());
    let script = lock.script_pubkey();
    for (tx, txid) in plan.txs.iter().zip(txids) {
        for (i, (value, _)) in (0..).zip(&tx.outputs).filter(|(_, o)| o.1 == script) {
            if let Some(evo) = w.evo.as_mut().filter(|_| collateral(*value)) {
                evo.reserve((*txid, i));
            }
            coins.push(Coin {
                outpoint: (*txid, i),
                value: *value,
                lock,
                height,
                coinbase: false,
            });
        }
    }
    coins
}

fn collateral(value: i64) -> bool {
    [REGULAR_COLLATERAL, EVO_COLLATERAL].contains(&value)
}

/// A signature that decodes, of no ChainLock: Core checks the height before it verifies one.
fn any_sig() -> [u8; 96] {
    BlsSigBytes::from(qc_keys().0.sign_with(&[0; 32], BlsSigId::Basic)).to_bytes()
}

/// What a registration below the enforcement height must have.
pub(super) fn same_key(p: &mut ProRegTx, _: u32) {
    p.key_id_voting = (*p.key_id_owner.as_bytes()).into();
}

/// A registrar update of the first masternode, after `edit`, which gets its owner key's hash.
fn upreg_added(
    cx: &mut Cx<'_>,
    edit: impl FnOnce(&mut ProUpRegTx, [u8; 20]),
) -> Result<TxPlan, String> {
    let dmn = added_mn(cx, 0)?;
    let key = session(session_of(dmn).ok_or("not a session's masternode")?).owner;
    cx.b.upreg(dmn, |p| edit(p, keys::pubkey_hash(&key)), Some(key))
}

/// The `LLMQ_TEST_INSTANTSEND` quorum of the tip's cycle: the type is enabled at its base and not
/// at the tip, so the block need not carry a commitment for it.
fn last_instantsend(cx: &Cx<'_>) -> Result<Due, String> {
    let w = cx.b.w;
    let base = w.ancestor(cx.b.parent, DIP0024 - 1).ok_or("no base block")?;
    Ok(Due {
        llmq_type: LlmqType::LlmqTestInstantsend,
        quorum_hash: w.blocks[base].hash,
        quorum_index: 0,
        members: cx.added.to_vec(),
    })
}

/// A signal of `bit` against the quorum the tip mined.
fn signal(cx: &mut Cx<'_>, bit: u8) -> Result<TxPlan, String> {
    let w = cx.b.w;
    let row = w.quorums.rows.len().checked_sub(1).ok_or("no quorum mined")?;
    let unsigned = unsigned_signal(MNHF_VERSION, bit, w.quorums.rows[row].quorum_hash);
    sign_signal(w, unsigned, row)
}
