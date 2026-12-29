//! The masternode CoinJoin server runtime.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

use dash_coinjoin::collateral::{MAX_RAW_TX_FEE, MempoolAccept, is_collateral_valid};
use dash_coinjoin::denom::{COIN, PROMOTION_RATIO};
use dash_coinjoin::dstx::{PoolLimits, txid};
use dash_coinjoin::inouts::{CoinView, ViewCoin};
use dash_coinjoin::pool::{ENTRY_MAX_SIZE, PoolMessage, PoolState, PoolStatusUpdate};
use dash_coinjoin::queue::{DsqOutcome, MixingCounters, MixingMeta};
use dash_coinjoin::server::{ServerEffect, ServerEnv, ServerSession, SigVerifier, SignedInputs};
use dash_p2p::policy::Throw;
use dash_p2p::{CommandString, OutMsg, PeerHandle, ProtocolVersion, Service};
use dash_p2p_core::{
    DsAccept, DsEntry, DsQueue, DsSignedInputs, DsStatusUpdate, InvType, Inventory,
};
use dash_primitives::{OutPoint, Transaction, TxHash};
use dash_types::CompactSize;
use dash_types::codec::BaseCodec;
use dash_types::{Hashable, Numeric};
use dashd_p2p::processing::logic::out_msg;
use dashd_p2p::processing::registry::{CoreHandler, HandlerResult, PostRegion};
use dashd_p2p::processing::seams::Interrupted;
use dashd_p2p::{HandlerCx, NetHandler, PeerLogic};

use crate::dstx::DstxRuntime;
use crate::env::{
    ActiveMn, Answer, AsyncMempool, ChainView, Mempool, MnLists, PeerSink, Pending, Unavailable,
    Wanted,
};

const DSA: CommandString = CommandString::from_static("dsa");
const DSI: CommandString = CommandString::from_static("dsi");
const DSS: CommandString = CommandString::from_static("dss");
const DSQ: CommandString = CommandString::from_static("dsq");
const DSSU: CommandString = CommandString::from_static("dssu");
const DSF: CommandString = CommandString::from_static("dsf");
const DSC: CommandString = CommandString::from_static("dsc");
// Core v24.0.0: coinjoin/server.cpp:481, the final-transaction priority bump.
const FINAL_TX_PRIORITY_DELTA: i64 = COIN / 10;
/// The most runs of one message. A run stops at its first unanswered read, which is awaited
/// before the next run: a `dsi` misses its collateral's coin (read with the entry's, and followed by
/// the collateral's test-accept), then that test-accept if the coin is in the mempool, then the
/// lock of each entry input whose coin is in the mempool in turn; a `dss` that completes the
/// signatures misses only the final transaction's commit. The last run refuses whatever it still
/// misses.
const MAX_RUNS: usize = 3 + ENTRY_READS;
/// The most entry inputs whose coins a `dsi` reads: no session takes a larger entry (the standard
/// cap, or a promotion's inputs), and a larger one is refused before any coin is read.
const ENTRY_READS: usize = PROMOTION_RATIO as usize;
const _: () = assert!(ENTRY_READS >= ENTRY_MAX_SIZE);

/// The clock used by the server (Core's seconds units).
pub trait ServerClock {
    /// `GetTime()`.
    fn now(&self) -> i64;
    /// `GetAdjustedTime()`.
    fn adjusted_time(&self) -> i64;
}

/// Injectable source for Core's `GetRand<int>` calls.
pub trait RandomSource {
    /// Draw below `upper`.
    fn below(&mut self, upper: u32) -> u32;
}

/// Host-backed implementation of the pure session environment.
struct RuntimeEnv<'a, C, M, A, P, S, Cl, R> {
    chain: &'a C,
    mns: &'a M,
    active: &'a mut A,
    mempool: &'a mut P,
    peers: &'a S,
    dstx: &'a DstxRuntime,
    clock: &'a Cl,
    random: &'a mut R,
    answered: Option<&'a mut Answered>,
    /// The first admission of this step the mempool could not answer.
    unavailable: RefCell<Option<Unavailable>>,
    /// Whether that admission was the final transaction's commit.
    commit_fault: Cell<bool>,
}

impl<P: Mempool, C, M, A, S, Cl, R> RuntimeEnv<'_, C, M, A, P, S, Cl, R> {
    /// `answer`, or `refused` once the step is marked [`Unavailable`].
    fn answer<T>(&self, answer: Answer<T>, refused: T) -> T {
        answer.unwrap_or_else(|what| {
            self.unavailable.borrow_mut().get_or_insert(what);
            refused
        })
    }
}

/// The mempool and coins answers a continuation awaited for one message, and the clock and draws
/// its runs share, so that each rerun takes the path the last one took.
#[derive(Default)]
struct Answered {
    coins: BTreeMap<OutPoint, Option<ViewCoin>>,
    locks: BTreeMap<TxHash, bool>,
    accepts: BTreeMap<TxHash, Option<i64>>,
    commits: BTreeMap<TxHash, Option<bool>>,
    draws: Vec<u32>,
    drawn: usize,
    now: i64,
    adjusted: i64,
    missing: RefCell<Missing>,
}

/// What a run asked for that its [`Answered`] did not have.
#[derive(Default)]
struct Missing {
    coins: Vec<OutPoint>,
    accepts: Vec<Transaction>,
    commits: Vec<Transaction>,
}

impl Missing {
    fn is_empty(&self) -> bool {
        self.coins.is_empty() && self.accepts.is_empty() && self.commits.is_empty()
    }
}

impl Answered {
    /// A mempool coin is answered once its lock was read too.
    fn coin(&self, outpoint: &OutPoint) -> Option<ViewCoin> {
        let coin = self.coins.get(outpoint).filter(|coin| {
            coin.as_ref().is_none_or(|c| !c.in_mempool || self.locks.contains_key(&outpoint.txid()))
        });
        if coin.is_none() {
            self.missing.borrow_mut().coins.push(*outpoint);
        }
        coin.cloned().flatten()
    }

    /// A mempool coin's lock, read with the coin; unread, it is not locked.
    fn is_locked(&self, txid: &TxHash) -> bool {
        self.locks.get(txid).copied().unwrap_or(false)
    }

    fn test_accept(&self, tx: &Transaction) -> Option<i64> {
        let fee = self.accepts.get(&txid(tx));
        if fee.is_none() {
            self.missing.borrow_mut().accepts.push(tx.clone());
        }
        fee.copied().flatten()
    }

    fn commit(&self, tx: &Transaction, txid: &TxHash) -> Option<bool> {
        let committed = self.commits.get(txid);
        if committed.is_none() {
            self.missing.borrow_mut().commits.push(tx.clone());
        }
        committed.copied().unwrap_or(Some(false))
    }

    /// Awaits what the last run missed: a coin and, in the mempool, its lock; then the missing
    /// test-accepts. A collateral's coin is read with the entry's and followed by the collateral's
    /// test-accept, so that the validation thread is woken once for all of them. `None` when the
    /// node stopped, [`Unavailable`] at the first lock read or test-accept the mempool could not
    /// answer.
    // Core: coinjoin/coinjoin.cpp:480-486 (IsCollateralValid), :377-393 (IsValidInOuts)
    async fn fetch(&mut self, admit: &Admit, mempool: &dyn AsyncMempool) -> Option<Answer<()>> {
        let missing = self.missing.take();
        for outpoint in missing.coins {
            if !self.coins.contains_key(&outpoint) {
                let outpoints = admit.read_with(outpoint);
                let coins = match admit.collateral_spending(outpoint) {
                    Some(tx) => {
                        let wanted = reaches_test_accept(tx.clone());
                        let asked = outpoints.clone();
                        let (coins, fee) =
                            mempool.coins_then_test_accept(asked, tx.clone(), wanted).await?;
                        match fee {
                            Some(Ok(fee)) => drop(self.accepts.insert(txid(tx), fee)),
                            Some(Err(what)) => return Some(Err(what)),
                            None => {}
                        }
                        coins
                    }
                    None => mempool.coins(outpoints.clone()).await?,
                };
                self.coins.extend(outpoints.into_iter().zip(coins));
            }
            if let Err(what) = self.read_lock(outpoint, mempool).await? {
                return Some(Err(what));
            }
        }
        for tx in missing.accepts {
            match mempool.test_accept(tx.clone()).await? {
                Ok(fee) => self.accepts.insert(txid(&tx), fee),
                Err(what) => return Some(Err(what)),
            };
        }
        Some(Ok(()))
    }

    /// Reads the InstantSend lock of `outpoint`'s transaction if its coin is in the mempool. `None`
    /// when the node stopped.
    // Core: coinjoin/coinjoin.cpp:482-483
    async fn read_lock(
        &mut self,
        outpoint: OutPoint,
        mempool: &dyn AsyncMempool,
    ) -> Option<Answer<()>> {
        let txid = outpoint.txid();
        let in_mempool = self
            .coins
            .get(&outpoint)
            .is_some_and(|coin| coin.as_ref().is_some_and(|coin| coin.in_mempool));
        if in_mempool && !self.locks.contains_key(&txid) {
            match mempool.instantsend_locked(vec![txid]).await? {
                Ok(mut locked) => self.locks.insert(txid, locked.pop().unwrap_or(false)),
                Err(what) => return Some(Err(what)),
            };
        }
        Some(Ok(()))
    }
}

/// Whether [`is_collateral_valid`] gets as far as `tx`'s test-accept, by the first coin read, its
/// input's. A coin in the mempool also needs its lock, which is read later.
fn reaches_test_accept(tx: Transaction) -> Wanted {
    struct Collateral {
        coin: Option<ViewCoin>,
        reached: Cell<bool>,
    }
    impl CoinView for Collateral {
        fn coin(&self, _: &OutPoint) -> Option<ViewCoin> {
            self.coin.clone()
        }
        fn is_instantsend_locked(&self, _: &TxHash) -> bool {
            false
        }
    }
    impl MempoolAccept for Collateral {
        fn test_accept(&self, _: &Transaction) -> Option<i64> {
            self.reached.set(true);
            None
        }
    }
    Box::new(move |coins| {
        let collateral = Collateral {
            coin: coins.first().cloned().flatten(),
            reached: Cell::new(false),
        };
        is_collateral_valid(&collateral, &tx);
        collateral.reached.get()
    })
}

/// `CommitFinalTransaction`'s mempool half: the priority bump, then the submission.
// Core: coinjoin/server.cpp:452-454
async fn commit_if_sane_fee(mempool: &dyn AsyncMempool, tx: Transaction) -> Option<Answer<bool>> {
    mempool.prioritise(txid(&tx), FINAL_TX_PRIORITY_DELTA).await?;
    mempool.submit_if_sane_fee(tx).await
}

/// [`AsyncMempool::submit_if_sane_fee`] on a mempool that never waits.
fn submit_if_sane_fee_now<P: Mempool + ?Sized>(mempool: &mut P, tx: &Transaction) -> Answer<bool> {
    let fee = mempool.checked_test_accept(tx)?;
    if !fee.is_some_and(|fee| fee <= MAX_RAW_TX_FEE) {
        return Ok(false);
    }
    mempool.checked_submit(tx)
}

/// The one line a step ends with when an admission in it met [`Unavailable`].
fn log_unavailable(step: &str, what: &Unavailable) {
    tracing::info!(
        target: "coinjoin",
        "CoinJoin server: {step} dropped, the mempool could not answer: {}",
        what.what
    );
}

impl<C, M, A, P, S, Cl, R> ServerEnv for RuntimeEnv<'_, C, M, A, P, S, Cl, R>
where
    C: ChainView,
    M: MnLists,
    A: ActiveMn,
    P: Mempool,
    S: PeerSink,
    Cl: ServerClock,
    R: RandomSource,
{
    type Peer = Service;
    fn now(&self) -> i64 {
        self.answered.as_ref().map_or_else(|| self.clock.now(), |a| a.now)
    }
    fn adjusted_time(&self) -> i64 {
        self.answered.as_ref().map_or_else(|| self.clock.adjusted_time(), |a| a.adjusted)
    }
    fn rand_below(&mut self, n: u32) -> u32 {
        let Some(a) = self.answered.as_deref_mut() else {
            return self.random.below(n);
        };
        if a.drawn == a.draws.len() {
            a.draws.push(self.random.below(n));
        }
        a.drawn += 1;
        a.draws[a.drawn - 1]
    }
    fn v24_active_at_tip(&self) -> bool {
        self.chain.v24_active_at_tip()
    }
    fn valid_self(&self) -> Option<TxHash> {
        self.mns.valid_by_collateral(&self.active.outpoint()).map(|mn| mn.pro_tx_hash)
    }
    fn self_outpoint(&self) -> dash_primitives::OutPoint {
        self.active.outpoint()
    }
    fn self_pro_tx_hash(&self) -> TxHash {
        self.active.pro_tx_hash()
    }
    fn enabled_count(&self) -> i32 {
        self.mns.enabled_count()
    }
    fn sign_basic(&mut self, hash: &dash_num::Hash256) -> Vec<u8> {
        self.active.sign_basic(hash)
    }
    fn sig_verifier(&self) -> &dyn SigVerifier {
        self.mempool.sig_verifier()
    }
    fn logs(&self) -> bool {
        tracing::event_enabled!(target: "coinjoin", tracing::Level::DEBUG)
    }
    fn is_connected(&self, peer: &Service) -> bool {
        self.peers.is_connected(peer)
    }
    fn commit_to_mempool(&mut self, tx: &Transaction, txid: &TxHash) -> Option<bool> {
        if let Some(a) = &self.answered {
            return a.commit(tx, txid);
        }
        self.mempool.prioritise(txid, FINAL_TX_PRIORITY_DELTA);
        let committed = submit_if_sane_fee_now(&mut *self.mempool, tx);
        self.commit_fault.set(committed.is_err());
        self.answer(committed.map(Some), None)
    }
    fn has_dstx(&self, txid: &TxHash) -> bool {
        self.dstx.contains(txid)
    }
}

impl<C, M, A, P, S, Cl, R> MempoolAccept for RuntimeEnv<'_, C, M, A, P, S, Cl, R>
where
    P: Mempool,
{
    fn test_accept(&self, tx: &Transaction) -> Option<i64> {
        match &self.answered {
            Some(a) => a.test_accept(tx),
            None => self.answer(self.mempool.checked_test_accept(tx), None),
        }
    }
}

impl<C, M, A, P, S, Cl, R> CoinView for RuntimeEnv<'_, C, M, A, P, S, Cl, R>
where
    P: Mempool,
{
    fn coin(&self, outpoint: &OutPoint) -> Option<ViewCoin> {
        match &self.answered {
            Some(a) => a.coin(outpoint),
            None => self.mempool.coin(outpoint),
        }
    }
    fn is_instantsend_locked(&self, txid: &TxHash) -> bool {
        match &self.answered {
            Some(a) => a.is_locked(txid),
            None => self.answer(self.mempool.checked_instantsend_locked(txid), false),
        }
    }
}

/// Runtime owner of a masternode's CoinJoin session.
pub struct CoinJoinServer<C, M, A, P, S, Cl, R, Meta = MixingCounters> {
    session: ServerSession<Service>,
    chain: C,
    mns: M,
    active: A,
    mempool: P,
    peers: S,
    clock: Cl,
    random: R,
    meta: Meta,
    dstx: Arc<DstxRuntime>,
    /// Whether this runtime is installed on a masternode.
    masternode: bool,
    /// The session whose final transaction's commit is in flight.
    committing: Option<i32>,
    /// Admission tails whose sender disconnected, for the next tick to finish.
    orphans: Arc<Mutex<Vec<Task>>>,
}

/// The server half of `getcoinjoininfo`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerInfo {
    pub queue_size: usize,
    pub denomination: i64,
    pub state: PoolState,
    pub entries_count: usize,
}

impl<C, M, A, P, S, Cl, R, Meta> CoinJoinServer<C, M, A, P, S, Cl, R, Meta>
where
    C: ChainView,
    M: MnLists,
    A: ActiveMn,
    P: Mempool,
    S: PeerSink,
    Cl: ServerClock,
    R: RandomSource,
    Meta: MixingMeta,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        limits: PoolLimits,
        chain: C,
        mns: M,
        active: A,
        mempool: P,
        peers: S,
        clock: Cl,
        random: R,
        meta: Meta,
        dstx: Arc<DstxRuntime>,
    ) -> Self {
        Self {
            session: ServerSession::new(limits),
            chain,
            mns,
            active,
            mempool,
            peers,
            clock,
            random,
            meta,
            dstx,
            masternode: true,
            committing: None,
            orphans: Arc::default(),
        }
    }

    /// `f`'s result, its first admission the mempool could not answer, and if that was the commit.
    fn with_env<T>(
        &mut self,
        answered: Option<&mut Answered>,
        f: impl FnOnce(
            &mut ServerSession<Service>,
            &mut RuntimeEnv<'_, C, M, A, P, S, Cl, R>,
            &Meta,
        ) -> T,
    ) -> (T, Option<Unavailable>, bool) {
        let mut env = RuntimeEnv {
            chain: &self.chain,
            mns: &self.mns,
            active: &mut self.active,
            mempool: &mut self.mempool,
            peers: &self.peers,
            dstx: &self.dstx,
            clock: &self.clock,
            random: &mut self.random,
            answered,
            unavailable: RefCell::new(None),
            commit_fault: Cell::new(false),
        };
        let out = f(&mut self.session, &mut env, &self.meta);
        (out, env.unavailable.into_inner(), env.commit_fault.get())
    }

    /// `f` as one step over the mempool directly. When an admission in it met [`Unavailable`],
    /// the step ends with one log line: its session is put back and its effects are dropped, but a
    /// failed commit keeps them, as Core's throw out of `CommitFinalTransaction` does (BL-1203).
    fn checked_step(
        &mut self,
        step: impl FnOnce() -> String,
        f: impl FnOnce(
            &mut ServerSession<Service>,
            &mut RuntimeEnv<'_, C, M, A, P, S, Cl, R>,
            &Meta,
        ) -> Vec<ServerEffect<Service>>,
    ) -> Option<Vec<ServerEffect<Service>>> {
        let before = self.session.clone();
        let (effects, unavailable, commit) = self.with_env(None, f);
        let Some(what) = unavailable else {
            return Some(effects);
        };
        log_unavailable(&step(), &what);
        if commit {
            return Some(effects);
        }
        self.session = before;
        None
    }

    fn status_msg(&self, message: PoolMessage) -> OutMsg {
        out_msg(
            DSSU,
            &DsStatusUpdate::new(
                self.session.session_id(),
                self.session.state() as i32,
                PoolStatusUpdate::Rejected as i32,
                message as i32,
            ),
        )
    }

    /// Applies `effects`, pushing a status for `cx`'s peer through `cx`. Each collateral to consume
    /// goes to `consumed` when given, otherwise it is submitted here.
    fn run_effects(
        &mut self,
        cx: Option<&HandlerCx<'_>>,
        effects: Vec<ServerEffect<Service>>,
        mut consumed: Option<&mut Vec<Charge>>,
    ) {
        let mut encoded: Option<(i32, Arc<Transaction>, OutMsg)> = None;
        // Core server.cpp:1311-1320: `is_connected` is the chosen disconnected-participant signal.
        for effect in effects {
            let reserved = matches!(effect, ServerEffect::ConsumeReservedCollateral(_));
            match effect {
                ServerEffect::Status {
                    peer,
                    update,
                } => {
                    let msg = out_msg(DSSU, &update);
                    if let Some(c) = cx.filter(|c| c.peer.addr().service == peer) {
                        c.push(msg);
                    } else {
                        self.peers.push_to_addr(&peer, msg);
                    }
                }
                ServerEffect::FinalTx {
                    peer,
                    session_id,
                    tx,
                } => {
                    let msg = match &encoded {
                        Some((id, of, msg)) if *id == session_id && Arc::ptr_eq(of, &tx) => {
                            msg.clone()
                        }
                        _ => {
                            let dsf =
                                dash_p2p_core::DsFinalTx::new(session_id, Transaction::clone(&tx));
                            let msg = out_msg(DSF, &dsf);
                            encoded = Some((session_id, tx, msg.clone()));
                            msg
                        }
                    };
                    self.peers.push_to_addr(&peer, msg);
                }
                ServerEffect::Complete {
                    peer,
                    session_id,
                    message,
                } => {
                    self.peers.push_to_addr(
                        &peer,
                        out_msg(DSC, &dash_p2p_core::DsComplete::new(session_id, message as i32)),
                    );
                }
                ServerEffect::RelayQueue(queue) => self.peers.relay_dsq(&queue),
                ServerEffect::ConsumeCollateral(tx)
                | ServerEffect::ConsumeReservedCollateral(tx) => {
                    let charge = Charge {
                        tx,
                        reserved,
                    };
                    match consumed.as_deref_mut() {
                        Some(consumed) => consumed.push(charge),
                        None => {
                            let taken = submit_if_sane_fee_now(&mut self.mempool, &charge.tx);
                            self.charged(&charge, Some(taken));
                        }
                    }
                }
                ServerEffect::AddDstx {
                    dstx,
                    ..
                } => self.dstx.on_accepted(dstx),
                ServerEffect::RelayDstxInv(hash) => {
                    self.peers.relay_tx_inv(Inventory::new(InvType::Dstx, hash.into()))
                }
                ServerEffect::Log(line) => tracing::debug!(target: "coinjoin", "{line}"),
            }
        }
    }

    /// `ConsumeCollateral` after `ATMPIfSaneFee`: the relay when the mempool took the collateral.
    /// Then the session drops a reserved one. No answer: the node stops.
    // Core: v24.0.7 coinjoin/server.cpp:592-612
    fn charged(&mut self, charge: &Charge, taken: Option<Answer<bool>>) {
        let id = txid(&charge.tx);
        match taken {
            Some(Ok(true)) => {
                self.peers.relay_transaction(&id);
                tracing::debug!(target: "coinjoin", "ConsumeCollateral -- Collateral was consumed");
            }
            Some(Ok(false)) => {
                tracing::debug!(target: "coinjoin", "ConsumeCollateral -- ATMPIfSaneFee failed")
            }
            Some(Err(what)) => log_unavailable(&format!("collateral {id} charge"), &what),
            None => {}
        }
        self.release(charge);
    }

    fn release(&mut self, charge: &Charge) {
        if charge.reserved {
            self.session.charge_done(&txid(&charge.tx));
        }
    }

    /// Applies effects returned by the pure session in their Core order.
    pub fn execute_effects(&mut self, effects: Vec<ServerEffect<Service>>) {
        self.run_effects(None, effects, None);
    }

    /// Runs `admit` with `answered`. Before the `last` run, a run that asks for the final
    /// transaction's commit restores the session and marks the commit in flight, and one that
    /// misses another answer restores it, leaving the miss for [`Answered::fetch`]. Otherwise the
    /// run keeps the session it left and applies its effects, returning the collaterals to
    /// consume. A refusal Core makes before reading anything is thus kept by the first run, which
    /// read nothing.
    fn try_admit(&mut self, admit: &Admit, answered: &mut Answered, last: bool) -> Run {
        answered.drawn = 0;
        let before = self.session.clone();
        let (effects, ..) =
            self.with_env(Some(&mut *answered), |session, env, meta| admit.run(session, env, meta));
        let missing = answered.missing.get_mut();
        if !last && !missing.is_empty() {
            self.session = before;
            let Some(tx) = missing.commits.pop() else {
                return Run::Missing;
            };
            debug_assert!(missing.is_empty(), "a commit run missed a read");
            debug_assert!(self.committing.is_none());
            self.committing = Some(self.session.session_id());
            answered.missing.take();
            return Run::Commit(tx);
        }
        debug_assert!(missing.is_empty(), "a message ran out of runs");
        answered.missing.take();
        let mut consumed = Vec::new();
        self.run_effects(None, effects, Some(&mut consumed));
        Run::Kept(consumed)
    }

    /// The `dss` run with its commit's answer, which ends the commit in flight.
    fn finish_commit(&mut self, admit: &Admit, answered: &mut Answered) -> Vec<Charge> {
        self.committing = None;
        match self.try_admit(admit, answered, true) {
            Run::Kept(consumed) => consumed,
            Run::Missing | Run::Commit(_) => Vec::new(),
        }
    }

    /// The gates, the pre-decode replies and the read of a server message. `dsq` is handled
    /// here; a `dsa`, `dsi` or `dss` is returned for its admission.
    fn admission(
        &mut self,
        cx: &mut HandlerCx<'_>,
        cmd: &CommandString,
        payload: &[u8],
    ) -> Result<Option<Admit>, Throw> {
        if !self.chain.blockchain_synced() || !self.masternode {
            return Ok(None);
        }
        let peer = cx.peer.addr().service.clone();
        let now = self.clock.now();
        let reply = match *cmd {
            DSA => self.session.pre_decode_dsa_reply(now),
            DSI => self.session.pre_decode_dsi_reply(now),
            DSS => self
                .session
                .pre_decode_dss_state_reply()
                .or_else(|| self.session.pre_decode_dss_participant_reply(&peer)),
            _ => None,
        };
        if let Some(reply) = reply {
            let (id, state) = (cx.peer.id(), self.session.state() as i32);
            match (*cmd, reply) {
                (DSA, _) => {
                    tracing::debug!(target: "coinjoin", "DSACCEPT -- queue is already full!")
                }
                (DSI, _) => tracing::debug!(target: "coinjoin", "DSVIN -- session not complete!"),
                (_, PoolMessage::ErrSession) => tracing::debug!(
                    target: "coinjoin",
                    "DSSIGNFINALTX -- wrong state, nState={state}, peer={id}"
                ),
                _ => tracing::debug!(
                    target: "coinjoin",
                    "DSSIGNFINALTX -- ignoring message from non-participant peer={id}"
                ),
            }
            cx.push(self.status_msg(reply));
            return Ok(None);
        }
        let mut data = payload;
        match *cmd {
            DSA => Ok(Some(Admit::Dsa(peer, cx.peer.common_version(), cx.read(&mut data)?))),
            DSI => Ok(Some(Admit::Dsi(peer, cx.read(&mut data)?))),
            DSS => {
                let mut count_data = payload;
                let count = CompactSize::decode(&mut count_data)
                    .map_err(|e| Throw::from_decode(&dash_p2p_core::P2pDecodeError::Consensus(e)))?
                    .to_base();
                let count = usize::try_from(count).unwrap_or(usize::MAX);
                if let Some(reply) = self.session.pre_decode_dss_count_reply(count) {
                    tracing::debug!(
                        target: "coinjoin",
                        "DSSIGNFINALTX -- too many inputs. max={}, peer={}",
                        self.session.limits().max_pool_in_outs(),
                        cx.peer.id()
                    );
                    cx.push(self.status_msg(reply));
                    return Ok(None);
                }
                let signed: DsSignedInputs = cx.read(&mut data)?;
                // Core's CheckPool skips its round while the commit holds cs_check_pool.
                if self.committing.is_some() {
                    return Ok(None);
                }
                Ok(Some(Admit::Dss(peer, SignedInputs::Inputs(signed.inputs().clone()))))
            }
            DSQ => {
                let queue: DsQueue = cx.read(&mut data)?;
                let inv = Inventory::new(InvType::Dsq, queue.hash());
                cx.received_response(inv);
                let outcome = self.session.process_dsq(
                    &mut self.meta,
                    &self.mns,
                    queue,
                    self.clock.adjusted_time(),
                );
                match outcome {
                    DsqOutcome::Misbehaving(score) => {
                        cx.misbehaving(score, "invalid CoinJoin queue");
                    }
                    DsqOutcome::Duplicate(collateral) => tracing::debug!(
                        target: "coinjoin",
                        "DSQUEUE -- Peer {} is sending WAY too many dsq messages for a masternode \
                         with collateral {}-{}",
                        cx.peer.id(),
                        collateral.txid(),
                        collateral.index()
                    ),
                    DsqOutcome::TooMany(pro_tx_hash) => tracing::debug!(
                        target: "coinjoin",
                        "DSQUEUE -- node sending too many dsq messages, masternode={pro_tx_hash}"
                    ),
                    DsqOutcome::Relay(hash) => {
                        self.peers.forget_object_request(inv);
                        if let Some(q) = self.session.queues().queue_from_hash(&hash) {
                            tracing::debug!(
                                target: "coinjoin",
                                "DSQUEUE -- new CoinJoin queue, masternode={}, queue={}",
                                q.dsq.pro_tx_hash(),
                                q.text()
                            );
                            self.peers.relay_dsq(&q.dsq);
                        }
                    }
                    DsqOutcome::Ignored | DsqOutcome::Added | DsqOutcome::Submitted => {}
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Whether the tick runs, once synced and not at shutdown. While a
    /// commit is in flight it skips the session's checks, as Core's tick skips `CheckPool` and
    /// `CheckTimeout` while the commit holds `cs_check_pool` (its queue expiry waits too).
    // Core: coinjoin/server.cpp:314-321, :712-719
    fn ticks(&self, shutdown_requested: bool) -> bool {
        self.chain.blockchain_synced() && !shutdown_requested && self.committing.is_none()
    }

    pub fn session(&self) -> &ServerSession<Service> {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut ServerSession<Service> {
        &mut self.session
    }

    pub fn chain(&self) -> &C {
        &self.chain
    }

    pub fn mns(&self) -> &M {
        &self.mns
    }

    pub fn mns_mut(&mut self) -> &mut M {
        &mut self.mns
    }

    pub fn active(&self) -> &A {
        &self.active
    }

    pub fn mempool(&self) -> &P {
        &self.mempool
    }

    pub fn mempool_mut(&mut self) -> &mut P {
        &mut self.mempool
    }

    pub fn peers(&self) -> &S {
        &self.peers
    }

    pub fn peers_mut(&mut self) -> &mut S {
        &mut self.peers
    }

    pub fn clock(&self) -> &Cl {
        &self.clock
    }

    pub fn random(&self) -> &R {
        &self.random
    }

    pub fn random_mut(&mut self) -> &mut R {
        &mut self.random
    }

    pub fn meta(&self) -> &Meta {
        &self.meta
    }

    pub fn meta_mut(&mut self) -> &mut Meta {
        &mut self.meta
    }

    pub fn dstx(&self) -> &Arc<DstxRuntime> {
        &self.dstx
    }

    pub fn masternode(&self) -> bool {
        self.masternode
    }

    pub fn set_masternode(&mut self, masternode: bool) {
        self.masternode = masternode;
    }

    pub fn process_dsq(&mut self, queue: DsQueue) -> DsqOutcome {
        self.session.process_dsq(&mut self.meta, &self.mns, queue, self.clock.adjusted_time())
    }

    /// Performs Core's final-transaction mempool admission sequence against the host mempool.
    pub fn commit_to_mempool(&mut self, tx: &Transaction) -> bool {
        let (committed, unavailable, _) =
            self.with_env(None, |_, env, _| env.commit_to_mempool(tx, &txid(tx)));
        if let Some(what) = unavailable {
            log_unavailable(&format!("final transaction {} commit", txid(tx)), &what);
        }
        committed.unwrap_or(false)
    }

    /// Processes a server accept outside the p2p handler, for scheduler or host integrations.
    pub fn process_dsa(
        &mut self,
        peer: Service,
        version: dash_p2p::ProtocolVersion,
        dsa: &DsAccept,
    ) {
        let step = || format!("dsa from {peer}");
        let effects = self.checked_step(step, |session, env, meta| {
            session.process_dsa(env, meta, &peer, version, dsa)
        });
        if let Some(effects) = effects {
            self.run_effects(None, effects, None);
        }
    }

    /// Processes an entry outside the p2p handler.
    pub fn process_dsi(&mut self, peer: Service, entry: DsEntry) {
        let step = || format!("dsi from {peer}");
        let effects =
            self.checked_step(step, |session, env, _| session.process_dsi(env, &peer, entry));
        if let Some(effects) = effects {
            self.run_effects(None, effects, None);
        }
    }

    /// Processes signed final-transaction inputs outside the p2p handler.
    pub fn process_dss(&mut self, peer: Service, inputs: SignedInputs) {
        let step = || format!("dss from {peer}");
        let effects =
            self.checked_step(step, |session, env, _| session.process_dss(env, &peer, inputs));
        if let Some(effects) = effects {
            self.run_effects(None, effects, None);
        }
    }

    /// Core's once-per-second scheduler body, with sync and shutdown gates.
    pub fn tick(&mut self, shutdown_requested: bool) {
        if !self.ticks(shutdown_requested) {
            return;
        }
        let before = self.session.clone();
        let (effects, unavailable, _) = self.with_env(None, |session, env, _| session.tick(env));
        let Some(what) = unavailable else {
            return self.run_effects(None, effects, None);
        };
        self.session = before;
        self.tick_failed(&what);
    }

    /// The tick's commit the mempool could not answer: nothing on Core's scheduler catches a
    /// thrown one (BL-1203), and the evo state's is logged.
    // Core: v24.0.6 src/coinjoin/server.cpp:349, :1366-1368
    fn tick_failed(&self, what: &Unavailable) {
        if what.thrown {
            return self.mempool.uncaught(what);
        }
        log_unavailable("tick", what);
    }

    /// Server data for `getcoinjoininfo`.
    pub fn info(&self) -> ServerInfo {
        ServerInfo {
            queue_size: self.session.queues().len(),
            denomination: dash_coinjoin::denom::denomination_to_amount(
                self.session.session_denom(),
            ),
            state: self.session.state(),
            entries_count: self.session.entries().len(),
        }
    }
}

impl<C, M, A, P, S, Cl, R, Meta> NetHandler for CoinJoinServer<C, M, A, P, S, Cl, R, Meta>
where
    C: ChainView + Send,
    M: MnLists + Send,
    A: ActiveMn + Send,
    P: Mempool + Send,
    S: PeerSink + Send,
    Cl: ServerClock + Send,
    R: RandomSource + Send,
    Meta: MixingMeta + Send,
{
    fn commands(&self) -> &'static [CommandString] {
        &[DSA, DSI, DSS, DSQ]
    }
    fn core_handler(&self) -> Option<CoreHandler> {
        Some(CoreHandler::CoinJoinServer)
    }

    /// Runs the admission in the peer region, calling the mempool under the server's state: for
    /// a host's own use and the tests. The node registers [`SharedServer`], whose admission waits
    /// outside the region.
    fn process_message(
        &mut self,
        cx: &mut HandlerCx<'_>,
        cmd: &CommandString,
        payload: &[u8],
    ) -> Result<(), Throw> {
        if let Some(admit) = self.admission(cx, cmd, payload)? {
            let effects = self
                .checked_step(|| admit.step(), |session, env, meta| admit.run(session, env, meta));
            if let Some(effects) = effects {
                self.run_effects(Some(cx), effects, None);
            }
        }
        Ok(())
    }

    fn already_have(&self, inv: &Inventory) -> bool {
        self.masternode
            && inv.inv_type() == InvType::Dsq
            && self.session.queues().has_queue(&inv.inv_hash())
    }

    fn process_getdata(&mut self, cx: &mut HandlerCx<'_>, inv: &Inventory) -> bool {
        if !self.masternode || inv.inv_type() != InvType::Dsq {
            return false;
        }
        let Some(queue) = self.session.queues().queue_from_hash(&inv.inv_hash()) else {
            return false;
        };
        cx.push(out_msg(DSQ, &queue.dsq));
        true
    }
}

/// A cloneable handle that runs the P2P handler, the scheduler tick and `getcoinjoininfo` on one
/// shared [`CoinJoinServer`] session.
pub struct SharedServer<T>(Arc<Mutex<T>>);

impl<T> Clone for SharedServer<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> SharedServer<T> {
    pub fn new(server: T) -> Self {
        Self(Arc::new(Mutex::new(server)))
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A decoded `dsa`, `dsi` or `dss` and its sender, or the tick, whose commit runs as a `dss`'s.
enum Admit {
    Dsa(Service, ProtocolVersion, DsAccept),
    Dsi(Service, DsEntry),
    Dss(Service, SignedInputs),
    Tick,
}

/// A collateral to consume.
struct Charge {
    tx: Transaction,
    /// The session keeps its coins out of a new `dsa` until the charge is done.
    reserved: bool,
}

/// What one run of an [`Admit`] did.
enum Run {
    /// It kept its session; these collaterals are to be consumed.
    Kept(Vec<Charge>),
    /// It asked for this final transaction's commit, now in flight.
    Commit(Transaction),
    /// It missed an answer.
    Missing,
}

impl Admit {
    /// The message's collateral when it spends `outpoint`.
    fn collateral_spending(&self, outpoint: OutPoint) -> Option<&Transaction> {
        let collateral = match self {
            Admit::Dsa(_, _, dsa) => dsa.collateral(),
            Admit::Dsi(_, entry) => entry.collateral(),
            Admit::Dss(..) | Admit::Tick => return None,
        };
        collateral.inputs().iter().any(|i| i.prevout() == outpoint).then_some(collateral)
    }

    /// The coins read in one call with `missed`: a `dsi`'s entry inputs, which Core reads after its
    /// collateral. An entry past [`ENTRY_READS`] inputs was refused before any read.
    // Core: coinjoin/coinjoin.cpp:377-393
    fn read_with(&self, missed: OutPoint) -> Vec<OutPoint> {
        let mut outpoints = vec![missed];
        if let Admit::Dsi(_, entry) = self {
            let inputs = entry.inputs().iter().take(ENTRY_READS).map(|i| i.prevout());
            outpoints.extend(inputs.filter(|prevout| *prevout != missed));
        }
        outpoints
    }

    /// The step's name in the server's log.
    fn step(&self) -> String {
        match self {
            Admit::Dsa(peer, ..) => format!("dsa from {peer}"),
            Admit::Dsi(peer, _) => format!("dsi from {peer}"),
            Admit::Dss(peer, _) => format!("dss from {peer}"),
            Admit::Tick => "tick".into(),
        }
    }

    fn run<E: ServerEnv<Peer = Service>, M: MixingMeta + ?Sized>(
        &self,
        session: &mut ServerSession<Service>,
        env: &mut E,
        meta: &M,
    ) -> Vec<ServerEffect<Service>> {
        match self {
            Admit::Dsa(peer, version, dsa) => session.process_dsa(env, meta, peer, *version, dsa),
            Admit::Dsi(peer, entry) => session.process_dsi(env, peer, entry.clone()),
            Admit::Dss(peer, inputs) => session.process_dss(env, peer, inputs.clone()),
            Admit::Tick => session.tick(env),
        }
    }
}

/// Work an admission issued and must finish.
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A `dsa`/`dsi`/`dss` admission outside the peer region, awaiting the mempool never under the
/// server's lock. A `dsa` or `dsi` runs until a run misses nothing: each earlier run is undone
/// and what it missed is awaited, so a refusal that reads nothing is kept by the first run. The
/// run that misses nothing keeps its session and applies its effects under one lock hold. A
/// `dss` that completes the signatures
/// asks for the final transaction's commit: that run is undone and the commit marked in flight,
/// and the tail prioritises and submits the transaction, then reruns the `dss` with the answer
/// to apply the completion. The tail also submits the consumed collaterals, relaying each the
/// mempool takes. A failed commit applies the signatures alone, for the tick's commit.
///
/// Core v24.0.x also leaves `cs_coinjoin` for the mempool work. It keeps the session consistent
/// with `session_id` re-checks, a `dss`'s signatures applied in one critical section, and
/// `cs_check_pool`, which makes the commit and the timeout single-flight. Here the session
/// cannot move between a `dss`'s two runs: the tick skips its pool and timeout checks while a
/// commit is in flight and a later `dss` is dropped (`cs_check_pool`), and the signatures are
/// kept with the commit and applied with its answer. A dropped admission leaves the session as
/// if the message never came, until its tail starts; a started tail goes to the server, and the
/// next tick finishes it.
// Core: coinjoin/server.cpp:266-294, :314-321, :453-470, :712-719
struct Admission {
    stage: Stage,
    orphans: Arc<Mutex<Vec<Task>>>,
}

enum Stage {
    Runs(Pin<Box<dyn Future<Output = Option<Task>> + Send>>),
    Tail(Task),
    Done,
}

impl PostRegion for Admission {
    fn poll(
        &mut self,
        _: &mut PeerLogic,
        _: &PeerHandle,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Interrupted>> {
        if let Stage::Runs(runs) = &mut self.stage {
            self.stage = match runs.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(tail)) => Stage::Tail(tail),
                Poll::Ready(None) => Stage::Done,
            };
        }
        if let Stage::Tail(tail) = &mut self.stage {
            if tail.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.stage = Stage::Done;
        }
        Poll::Ready(Ok(()))
    }

    fn tail(self: Box<Self>, _: &mut HandlerCx<'_>) -> Result<(), Throw> {
        Ok(())
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Stage::Tail(tail) = std::mem::replace(&mut self.stage, Stage::Done) {
            lock(&self.orphans).push(tail);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`AsyncMempool`] over a mempool that never waits ([`Mempool::awaitable`] is `None`), each call
/// made under the server's lock.
struct Locked<T>(SharedServer<T>);

impl<C, M, A, P, S, Cl, R, Meta> AsyncMempool for Locked<CoinJoinServer<C, M, A, P, S, Cl, R, Meta>>
where
    C: Send,
    M: Send,
    A: Send,
    P: Mempool + Send,
    S: Send,
    Cl: Send,
    R: Send,
    Meta: Send,
{
    fn coins(&self, outpoints: Vec<OutPoint>) -> Pending<Vec<Option<ViewCoin>>> {
        let server = self.0.lock();
        Box::pin(ready(Some(outpoints.iter().map(|o| server.mempool.coin(o)).collect())))
    }

    fn instantsend_locked(&self, txids: Vec<TxHash>) -> Pending<Answer<Vec<bool>>> {
        let server = self.0.lock();
        let locked = txids.iter().map(|t| server.mempool.checked_instantsend_locked(t)).collect();
        Box::pin(ready(Some(locked)))
    }

    fn test_accept(&self, tx: Transaction) -> Pending<Answer<Option<i64>>> {
        Box::pin(ready(Some(self.0.lock().mempool.checked_test_accept(&tx))))
    }

    fn coins_then_test_accept(
        &self,
        outpoints: Vec<OutPoint>,
        tx: Transaction,
        wanted: Wanted,
    ) -> Pending<(Vec<Option<ViewCoin>>, Option<Answer<Option<i64>>>)> {
        let server = self.0.lock();
        let coins: Vec<_> = outpoints.iter().map(|o| server.mempool.coin(o)).collect();
        let fee = wanted(&coins).then(|| server.mempool.checked_test_accept(&tx));
        Box::pin(ready(Some((coins, fee))))
    }

    fn submit_if_sane_fee(&self, tx: Transaction) -> Pending<Answer<bool>> {
        Box::pin(ready(Some(submit_if_sane_fee_now(&mut self.0.lock().mempool, &tx))))
    }

    fn prioritise(&self, txid: TxHash, fee_delta: i64) -> Pending<()> {
        self.0.lock().mempool.prioritise(&txid, fee_delta);
        Box::pin(ready(Some(())))
    }
}

/// Polls `f` to completion on this thread.
fn block_on<F: Future>(f: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(out) = f.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::park();
    }
}

impl<C, M, A, P, S, Cl, R, Meta> SharedServer<CoinJoinServer<C, M, A, P, S, Cl, R, Meta>>
where
    C: ChainView + Send + 'static,
    M: MnLists + Send + 'static,
    A: ActiveMn + Send + 'static,
    P: Mempool + Send + 'static,
    S: PeerSink + Send + 'static,
    Cl: ServerClock + Send + 'static,
    R: RandomSource + Send + 'static,
    Meta: MixingMeta + Send + 'static,
{
    /// [`CoinJoinServer::tick`] on the shared session. It first finishes the admission tails a
    /// disconnect left; then the collaterals it consumes are submitted after the lock is
    /// released, as is its commit, as a `dss`'s is. This thread may wait for both.
    pub fn tick(&self, shutdown_requested: bool) {
        let orphans = Arc::clone(&self.lock().orphans);
        let tails = std::mem::take(&mut *lock(&orphans));
        for tail in tails {
            block_on(tail);
        }
        let mut answered = Answered::default();
        let run = {
            let mut server = self.lock();
            if !server.ticks(shutdown_requested) {
                return;
            }
            (answered.now, answered.adjusted) = (server.clock.now(), server.clock.adjusted_time());
            server.try_admit(&Admit::Tick, &mut answered, false)
        };
        let mempool = self.awaitable();
        let consumed = match run {
            Run::Kept(consumed) => consumed,
            Run::Missing => Vec::new(),
            Run::Commit(tx) => {
                let id = txid(&tx);
                let committed = block_on(commit_if_sane_fee(&*mempool, tx));
                if let Some(Err(what)) = committed {
                    let mut server = self.lock();
                    server.committing = None;
                    return server.tick_failed(&what);
                }
                answered.commits.insert(id, Some(matches!(committed, Some(Ok(true)))));
                self.lock().finish_commit(&Admit::Tick, &mut answered)
            }
        };
        for charge in consumed {
            match block_on(mempool.submit_if_sane_fee(charge.tx.clone())) {
                // Nothing on Core's scheduler catches a thrown read (BL-1198).
                // Core: v24.0.6 src/coinjoin/server.cpp:1366-1368
                Some(Err(what)) if what.thrown => {
                    let mut server = self.lock();
                    server.release(&charge);
                    return server.mempool.uncaught(&what);
                }
                taken => self.lock().charged(&charge, taken),
            }
        }
    }

    /// [`CoinJoinServer::info`] on the shared session.
    pub fn info(&self) -> ServerInfo {
        self.lock().info()
    }

    fn awaitable(&self) -> Arc<dyn AsyncMempool> {
        let mempool = self.lock().mempool.awaitable();
        mempool.unwrap_or_else(|| Arc::new(Locked(self.clone())))
    }

    /// The runs of `admit`, returning the tail that finishes what they issued. The first run has
    /// no answers, and each later one has what the runs before it missed, so the reads follow
    /// Core's order and stop where Core's checks stop. `None` when the node stopped first.
    async fn admit(self, admit: Admit, now: i64, adjusted: i64) -> Option<Task> {
        let mempool = self.awaitable();
        let mut answered = Answered {
            now,
            adjusted,
            ..Answered::default()
        };
        let mut run = 1;
        loop {
            let outcome = self.lock().try_admit(&admit, &mut answered, run == MAX_RUNS);
            match outcome {
                Run::Kept(consumed) => return Some(Box::pin(self.consume(mempool, consumed))),
                Run::Commit(tx) => {
                    return Some(Box::pin(self.commit(mempool, admit, answered, tx)));
                }
                Run::Missing => {
                    if let Err(what) = answered.fetch(&admit, &*mempool).await? {
                        log_unavailable(&admit.step(), &what);
                        return None;
                    }
                }
            }
            run += 1;
        }
    }

    /// `CommitFinalTransaction`'s mempool half, then the `dss` run with its answer.
    // Core: coinjoin/server.cpp:477-489
    async fn commit(
        self,
        mempool: Arc<dyn AsyncMempool>,
        admit: Admit,
        mut answered: Answered,
        tx: Transaction,
    ) {
        let id = txid(&tx);
        let committed = match commit_if_sane_fee(&*mempool, tx).await {
            Some(Ok(committed)) => Some(committed),
            None => Some(false),
            // The signatures stay for the tick's commit (BL-1203).
            Some(Err(what)) => {
                log_unavailable(&admit.step(), &what);
                None
            }
        };
        answered.commits.insert(id, committed);
        let consumed = self.lock().finish_commit(&admit, &mut answered);
        self.consume(mempool, consumed).await;
    }

    /// Submits each collateral and hands the answer to [`CoinJoinServer::charged`].
    async fn consume(self, mempool: Arc<dyn AsyncMempool>, consumed: Vec<Charge>) {
        for charge in consumed {
            let taken = mempool.submit_if_sane_fee(charge.tx.clone()).await;
            self.lock().charged(&charge, taken);
        }
    }
}

impl<C, M, A, P, S, Cl, R, Meta> NetHandler
    for SharedServer<CoinJoinServer<C, M, A, P, S, Cl, R, Meta>>
where
    C: ChainView + Send + 'static,
    M: MnLists + Send + 'static,
    A: ActiveMn + Send + 'static,
    P: Mempool + Send + 'static,
    S: PeerSink + Send + 'static,
    Cl: ServerClock + Send + 'static,
    R: RandomSource + Send + 'static,
    Meta: MixingMeta + Send + 'static,
{
    fn commands(&self) -> &'static [CommandString] {
        self.lock().commands()
    }

    fn core_handler(&self) -> Option<CoreHandler> {
        self.lock().core_handler()
    }

    fn process_message(
        &mut self,
        _: &mut HandlerCx<'_>,
        _: &CommandString,
        _: &[u8],
    ) -> Result<(), Throw> {
        unreachable!("the registry calls process_message_result")
    }

    /// The gates, replies and read in the region; a `dsa`, `dsi` or `dss` continues outside it,
    /// waiting on the mempool.
    fn process_message_result(
        &mut self,
        cx: &mut HandlerCx<'_>,
        cmd: &CommandString,
        payload: &[u8],
    ) -> Result<HandlerResult, Throw> {
        let (admit, now, adjusted, orphans) = {
            let mut server = self.lock();
            let admit = server.admission(cx, cmd, payload)?;
            (admit, server.clock.now(), server.clock.adjusted_time(), Arc::clone(&server.orphans))
        };
        Ok(match admit {
            Some(admit) => HandlerResult::Continue(Box::new(Admission {
                stage: Stage::Runs(Box::pin(self.clone().admit(admit, now, adjusted))),
                orphans,
            })),
            None => HandlerResult::Done,
        })
    }

    fn already_have(&self, inv: &Inventory) -> bool {
        self.lock().already_have(inv)
    }

    fn process_getdata(&mut self, cx: &mut HandlerCx<'_>, inv: &Inventory) -> bool {
        self.lock().process_getdata(cx, inv)
    }
}
