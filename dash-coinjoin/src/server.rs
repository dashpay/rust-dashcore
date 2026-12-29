//! The mixing masternode's session follows Dash Core v24.0.0 (`CCoinJoinServer`): `dsa`
//! admission, `dsi` entries, the final transaction, `dss` signatures, fees, timeouts and resets.
//!
//! [`ServerSession`] holds Core's session state; each method is one of Core's handlers or
//! scheduler steps, run to completion (Core's interleavings between its message thread and its
//! scheduler, and the re-checks it makes for them, collapse: CJ0 notes D7). The node supplies
//! the clock, randomness, chain, mempool and signing key through [`ServerEnv`] and carries out the
//! returned [`ServerEffect`]s in order.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::script::sighash::TxSigData;
pub use dash_consensus::script::{DirectVerifier, SigVerifier};
use dash_consensus::script::{ScriptFlags, TransactionSignatureChecker, verify_script};
use dash_num::Hash256;
use dash_p2p_core::{DsAccept, DsEntry, DsQueue, DsStatusUpdate, DsTx, ProtocolVersion};
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use crate::collateral::{MempoolAccept, is_collateral_valid};
use crate::denom::{self, MixShape, MixSideCounts};
use crate::dstx::PoolLimits;
use crate::inouts::{CoinView, InOutsKind, is_valid_in_outs, sort_bip69, with_in_outs};
use crate::pool::{
    AcceptFlags, ENTRY_MAX_SIZE, PoolMessage, PoolState, PoolStatusUpdate, state_timeout,
};
use crate::queue::{
    DsqOutcome, MixingMeta, QueueEntry, QueueManager, TipMasternodes, server_process_dsq,
};

/// What the masternode's session reads from and asks of the node.
pub trait ServerEnv: CoinView + MempoolAccept {
    /// `GetTime()`, seconds.
    fn now(&self) -> i64;

    /// `GetAdjustedTime()`, seconds: a new queue's and DSTX's time.
    fn adjusted_time(&self) -> i64;

    /// `GetRand<int>(n)`: uniform in `0..n`, for `n >= 1`. The session reduces every answer it
    /// uses as an index or an id modulo `n`, so an answer outside the range cannot panic or
    /// overflow; it only skews the draw.
    fn rand_below(&mut self, n: u32) -> u32;

    /// `IsPromotionDemotionActive()`: V24 active at the tip.
    fn v24_active_at_tip(&self) -> bool;

    /// This masternode's ProRegTx hash, when it is a valid masternode in the tip list
    /// (`GetValidMNByCollateral(GetOutPoint())`).
    fn valid_self(&self) -> Option<TxHash>;

    /// This masternode's collateral outpoint (`m_mn_activeman.GetOutPoint()`).
    fn self_outpoint(&self) -> OutPoint;

    /// This masternode's ProRegTx hash (`m_mn_activeman.GetProTxHash()`).
    fn self_pro_tx_hash(&self) -> TxHash;

    /// `GetListAtChainTip().GetCounts().enabled()`.
    fn enabled_count(&self) -> i32;

    /// `m_mn_activeman.SignBasic(hash)`: the operator's basic-scheme signature bytes.
    fn sign_basic(&mut self, hash: &Hash256) -> Vec<u8>;

    /// Verifies the signatures of a `dss`. One that remembers them spares the final transaction's
    /// admission a second verification; Core verifies twice.
    // Core: v24.0.3 src/coinjoin/server.cpp:934 CCoinJoinServer::AddScriptSig
    fn sig_verifier(&self) -> &dyn SigVerifier {
        &DirectVerifier
    }

    /// Whether the node wants the [`ServerEffect::Log`] lines (`-debug=coinjoin`).
    fn logs(&self) -> bool {
        false
    }

    /// Whether the node is connected to `peer` (`connman.ForNode` finds it).
    fn is_connected(&self, peer: &Self::Peer) -> bool;

    /// The peers' identity (Core's `CService` of an entry).
    type Peer: Clone + Eq;

    /// The final transaction's commit: `PrioritiseTransaction(txid, 0.1 * COIN)`, then
    /// `ATMPIfSaneFee(tx)` (test-accept, the fee cap, then the submission). Whether the mempool
    /// took it; `None` when the commit threw, which leaves the session as its signatures left it.
    fn commit_to_mempool(&mut self, tx: &Transaction, txid: &TxHash) -> Option<bool>;

    /// Whether the node keeps a DSTX for `txid` (`m_dstxman.GetDSTX(txid)`).
    fn has_dstx(&self, txid: &TxHash) -> bool;
}

/// Adds a line for the node's log to the effects, if the node wants one.
macro_rules! log {
    ($logs:expr, $fx:expr, $($line:tt)+) => {
        if $logs {
            $fx.push(ServerEffect::Log(format!($($line)+)));
        }
    };
}

/// Something the node does for the session, in order.
#[derive(Clone, Debug)]
pub enum ServerEffect<P> {
    /// Send `dssu` to `peer`.
    Status {
        /// The recipient.
        peer: P,
        /// The update.
        update: DsStatusUpdate,
    },
    /// Send `dsf` (the session and the unsigned final transaction) to `peer`.
    FinalTx {
        /// The recipient.
        peer: P,
        /// The session.
        session_id: i32,
        /// The final transaction, the same for every participant.
        tx: Arc<Transaction>,
    },
    /// Send `dsc` to `peer`.
    Complete {
        /// The recipient.
        peer: P,
        /// The session.
        session_id: i32,
        /// The outcome.
        message: PoolMessage,
    },
    /// Relay a queue this masternode signed and added to its [`QueueManager`] (`RelayDSQ`).
    RelayQueue(DsQueue),
    /// `ConsumeCollateral`: `ATMPIfSaneFee(collateral)` and, when the mempool takes it, relay
    /// it.
    ConsumeCollateral(Transaction),
    /// `ConsumeReservedCollateral`: the same, then [`ServerSession::charge_done`], whatever the
    /// mempool answered. Until then no `dsa` that spends one of its inputs is accepted.
    ConsumeReservedCollateral(Transaction),
    /// Keep this signed DSTX (`AddDSTX`).
    AddDstx {
        /// The transaction's hash.
        txid: TxHash,
        /// The DSTX.
        dstx: DsTx,
    },
    /// Relay `MSG_DSTX` for the committed transaction (`PeerRelayInv`).
    RelayDstxInv(TxHash),
    /// A line Core's `coinjoin/server.cpp` logs under `coinjoin` at this point, but that a
    /// transaction is named by its hash, where Core prints all of it, and that the line for a `dsa`
    /// after a queue too recent has no peer. The lines of a consumed collateral come after the
    /// step's others.
    Log(String),
}

// Core: primitives/transaction.cpp:50 CTxIn::ToString
fn txin_text(txin: &TxIn) -> String {
    use std::fmt::Write as _;
    let (prevout, script) = (txin.prevout(), txin.script_sig().as_bytes());
    let mut text = format!("CTxIn(COutPoint({}, {})", prevout.txid(), prevout.index());
    let (what, shown) = if prevout.is_null() {
        ("coinbase ", script)
    } else {
        ("scriptSig=", &script[..script.len().min(12)])
    };
    let _ = write!(text, ", {what}");
    for byte in shown {
        let _ = write!(text, "{byte:02x}");
    }
    if txin.sequence() != u32::MAX {
        let _ = write!(text, ", nSequence={}", txin.sequence());
    }
    text.push(')');
    text
}

/// An input of an entry (Core's `CTxDSIn`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryInput {
    /// The input; its script is the participant's signature once signed.
    pub txin: TxIn,
    /// `prevPubKey`, memory only: retained from the coin view when the entry is admitted.
    pub prev_pub_key: Vec<u8>,
    /// `fHasSig`.
    pub has_sig: bool,
}

/// A participant's entry (Core's `CCoinJoinEntry` on the masternode).
#[derive(Clone, Debug)]
pub struct ServerEntry<P> {
    /// `vecTxDSIn`.
    pub inputs: Vec<EntryInput>,
    /// `vecTxOut`.
    pub outputs: Vec<TxOut>,
    /// `txCollateral`.
    pub collateral: Transaction,
    /// The collateral's hash.
    pub collateral_txid: TxHash,
    /// `addr`: the participant.
    pub peer: P,
}

impl<P> ServerEntry<P> {
    /// `GetMixShape()`.
    pub fn mix_shape(&self) -> MixShape {
        MixShape::of_entry(self.inputs.len(), self.outputs.len())
    }

    // Core: coinjoin/coinjoin.cpp:27 CCoinJoinEntry::AddScriptSig
    /// `AddScriptSig`: sign the unsigned input with `txin`'s outpoint and sequence.
    fn add_script_sig(&mut self, txin: &TxIn) -> bool {
        for input in &mut self.inputs {
            if input.txin.prevout() == txin.prevout() && input.txin.sequence() == txin.sequence() {
                if input.has_sig {
                    return false;
                }
                input.txin = dash_primitives::TxIn::new(
                    input.txin.prevout(),
                    txin.script_sig().clone(),
                    input.txin.sequence(),
                );
                input.has_sig = true;
                return true;
            }
        }
        false
    }
}

/// `dss` inputs as the node read them.
#[derive(Clone, Debug)]
pub enum SignedInputs {
    /// The inputs.
    Inputs(Vec<TxIn>),
    /// More than [`PoolLimits::max_pool_in_outs`] (BS9b's `DsSignedInputs::check_payload`).
    OverCap,
}

/// A transaction as Core's `CMutableTransaction()` makes it: version 2, normal, no lock time.
fn empty_transaction() -> Transaction {
    Transaction::new(2, TxType::Spend, Vec::new(), Vec::new(), 0, Vec::new())
}

/// The masternode's mixing session (Core's `CCoinJoinServer` state). A clone shares its entries,
/// transactions and queues until one of the two changes them.
#[derive(Clone, Debug)]
pub struct ServerSession<P> {
    limits: PoolLimits,
    state: PoolState,
    session_id: i32,
    session_denom: i32,
    entries: Vec<Arc<ServerEntry<P>>>,
    final_tx: Arc<Transaction>,
    time_last_successful_step: i64,
    collaterals: Vec<(TxHash, Arc<Transaction>)>,
    collateral_prevouts: BTreeSet<OutPoint>,
    rebalance_session: bool,
    has_legacy_participant: bool,
    declared_shapes: BTreeMap<TxHash, MixShape>,
    /// `m_collaterals_being_charged`: the collaterals chosen to be charged whose charge isn't
    /// done, with their inputs' coins. A reset keeps them.
    charging: Vec<(TxHash, Vec<OutPoint>)>,
    queues: Arc<QueueManager>,
}

impl<P: Clone + Eq> ServerSession<P> {
    /// An idle session for a chain with these pool limits.
    pub fn new(limits: PoolLimits) -> Self {
        Self {
            limits,
            state: PoolState::Idle,
            session_id: 0,
            session_denom: 0,
            entries: Vec::new(),
            final_tx: Arc::new(empty_transaction()),
            time_last_successful_step: 0,
            collaterals: Vec::new(),
            collateral_prevouts: BTreeSet::new(),
            rebalance_session: false,
            has_legacy_participant: false,
            declared_shapes: BTreeMap::new(),
            charging: Vec::new(),
            queues: Arc::default(),
        }
    }

    /// The pool's limits.
    pub fn limits(&self) -> &PoolLimits {
        &self.limits
    }

    /// `nState`.
    pub fn state(&self) -> PoolState {
        self.state
    }

    /// `nSessionID`, 0 without a session.
    pub fn session_id(&self) -> i32 {
        self.session_id
    }

    /// `nSessionDenom`.
    pub fn session_denom(&self) -> i32 {
        self.session_denom
    }

    /// `vecEntries`.
    pub fn entries(&self) -> &[Arc<ServerEntry<P>>] {
        &self.entries
    }

    /// The final transaction, as signed so far.
    pub fn final_tx(&self) -> &Transaction {
        &self.final_tx
    }

    /// `m_session_collaterals.size()`.
    pub fn collateral_count(&self) -> usize {
        self.collaterals.len()
    }

    /// The masternode's queue manager (`m_queueman`): its own queues and the ones it received.
    /// `AlreadyHave(MSG_DSQ)` and `getdata` read it.
    pub fn queues(&self) -> &QueueManager {
        &self.queues
    }

    // Core: coinjoin/server.cpp:128 CCoinJoinServer::ProcessDSQUEUE
    /// `ProcessDSQUEUE`: a queue received from a peer at the adjusted time `now`. It is checked
    /// against, and kept in, the same manager as the masternode's own queues, so a session reset
    /// clears it and a kept queue of this masternode's answers a `dsa` with
    /// [`PoolMessage::ErrRecent`], as in Core.
    pub fn process_dsq<T: TipMasternodes + ?Sized, M: MixingMeta + ?Sized>(
        &mut self,
        counters: &mut M,
        mns: &T,
        dsq: DsQueue,
        now: i64,
    ) -> DsqOutcome {
        server_process_dsq(Arc::make_mut(&mut self.queues), counters, mns, dsq, now)
    }

    // Core: coinjoin/server.cpp:297 CCoinJoinServer::SetNull
    fn set_null(&mut self, now: i64) {
        self.collaterals.clear();
        self.collateral_prevouts.clear();
        self.rebalance_session = false;
        self.has_legacy_participant = false;
        self.declared_shapes.clear();
        // Core: coinjoin/coinjoin.cpp:157 CCoinJoinBaseSession::SetNull
        self.state = PoolState::Idle;
        self.session_id = 0;
        self.session_denom = 0;
        self.entries.clear();
        self.final_tx = Arc::new(with_in_outs(&self.final_tx, Vec::new(), Vec::new()));
        self.time_last_successful_step = now;
        Arc::make_mut(&mut self.queues).clear();
    }

    // Core: coinjoin/server.cpp:1407 CCoinJoinServer::SetState
    fn set_state<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &E,
        state: PoolState,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        // Core refuses ERROR here; a masternode never enters it, and no caller asks for it.
        debug_assert_ne!(state, PoolState::Error);
        log!(
            env.logs(),
            fx,
            "CCoinJoinServer::SetState -- nState: {}, nStateNew: {}",
            self.state as i32,
            state as i32
        );
        self.time_last_successful_step = env.now();
        self.state = state;
    }

    fn status(&self, update: PoolStatusUpdate, message: PoolMessage) -> DsStatusUpdate {
        DsStatusUpdate::new(self.session_id, self.state as i32, update as i32, message as i32)
    }

    // Core: coinjoin/server.cpp:1325 CCoinJoinServer::PushStatus
    fn push_status(
        &self,
        fx: &mut Vec<ServerEffect<P>>,
        peer: &P,
        update: PoolStatusUpdate,
        message: PoolMessage,
    ) {
        fx.push(ServerEffect::Status {
            peer: peer.clone(),
            update: self.status(update, message),
        });
    }

    /// `PushStatus(peer, STATUS_REJECTED, message)`.
    fn reject(&self, fx: &mut Vec<ServerEffect<P>>, peer: &P, message: PoolMessage) {
        self.push_status(fx, peer, PoolStatusUpdate::Rejected, message);
    }

    // Core: coinjoin/server.cpp:687 CCoinJoinServer::HasTimedOut
    fn has_timed_out(&self, now: i64) -> bool {
        if self.state == PoolState::Idle {
            return false;
        }
        now.saturating_sub(self.time_last_successful_step) >= state_timeout(self.state)
    }

    // Core: coinjoin/server.cpp:1066 CCoinJoinServer::GetDeclaredSideCounts
    fn declared_side_counts(&self) -> MixSideCounts {
        self.declared_shapes.values().copied().collect()
    }

    /// `GetMixSideCountsLocked()`: the live entries' sides.
    fn entry_side_counts(&self) -> MixSideCounts {
        self.entries.iter().map(|entry| entry.mix_shape()).collect()
    }

    fn collateral_count_i32(&self) -> i32 {
        i32::try_from(self.collaterals.len()).unwrap_or(i32::MAX)
    }

    // Core: coinjoin/server.cpp:1282 CCoinJoinServer::IsSessionReady
    /// `IsSessionReady`: accepting entries, or queued with both sides covered and either the
    /// most participants or, timed out, the fewest.
    pub fn is_session_ready(&self, now: i64) -> bool {
        match self.state {
            PoolState::Queue => {
                // Privacy: never mix with a lone participant on a side.
                if !self.declared_side_counts().is_covered() {
                    return false;
                }
                let n = self.collateral_count_i32();
                n >= self.limits.max_participants
                    || (self.has_timed_out(now) && n >= self.limits.min_participants)
            }
            PoolState::AcceptingEntries => true,
            _ => false,
        }
    }

    /// Whether `peer` is one of the entries in this session.
    // Core: coinjoin/server.cpp:243-250 CCoinJoinServer::ProcessDSSIGNFINALTX
    pub fn is_session_participant(&self, peer: &P) -> bool {
        self.entries.iter().any(|entry| entry.peer == *peer)
    }

    /// The rejection code to send before decoding a `dsa`, if the session is already full.
    // Core: coinjoin/server.cpp:70-75 CCoinJoinServer::ProcessDSACCEPT
    pub fn pre_decode_dsa_reply(&self, now: i64) -> Option<PoolMessage> {
        self.is_session_ready(now).then_some(PoolMessage::ErrQueueFull)
    }

    /// The rejection code to send before decoding a `dsi`, if the session is not ready for entries.
    // Core: v24.0.3 coinjoin/server.cpp:174-179 CCoinJoinServer::ProcessDSVIN
    pub fn pre_decode_dsi_reply(&self, now: i64) -> Option<PoolMessage> {
        (!self.is_session_ready(now)).then_some(PoolMessage::ErrSession)
    }

    /// The wrong-state rejection code to send before reading a `dss` count or its items.
    // Core: coinjoin/server.cpp:230-241 CCoinJoinServer::ProcessDSSIGNFINALTX
    pub fn pre_decode_dss_state_reply(&self) -> Option<PoolMessage> {
        (self.state != PoolState::Signing).then_some(PoolMessage::ErrSession)
    }

    /// The non-participant rejection code to send before reading a `dss` count or its items.
    /// Check [`Self::pre_decode_dss_state_reply`] first.
    // Core: coinjoin/server.cpp:243-250 CCoinJoinServer::ProcessDSSIGNFINALTX
    pub fn pre_decode_dss_participant_reply(&self, peer: &P) -> Option<PoolMessage> {
        (!self.is_session_participant(peer)).then_some(PoolMessage::ErrInvalidInput)
    }

    /// The over-cap rejection code to send after reading a valid `dss` count, before its items.
    /// Check the state and participant gates first. Malformed CompactSize counts must fail
    /// decoding rather than reaching this gate.
    // Core: coinjoin/server.cpp:254-263 CCoinJoinServer::ProcessDSSIGNFINALTX
    pub fn pre_decode_dss_count_reply(&self, item_count: usize) -> Option<PoolMessage> {
        (item_count > self.limits.max_pool_in_outs()).then_some(PoolMessage::ErrMaximum)
    }

    /// `nSessionID: %d  nSessionDenom: %d (%s)`, as Core's log names a session.
    fn session_text(&self) -> String {
        let denom = self.session_denom;
        let text = denom::denomination_to_string(denom);
        format!("nSessionID: {}  nSessionDenom: {denom} ({text})", self.session_id)
    }

    /// Core's line for a session that got a participant; `what` is its start.
    fn log_participant<E: ServerEnv<Peer = P>>(
        &self,
        env: &E,
        what: &str,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        log!(
            env.logs(),
            fx,
            "CCoinJoinServer::{what}, {}  participants: {}  CoinJoin::GetMaxPoolParticipants(): {}",
            self.session_text(),
            self.collaterals.len(),
            self.limits.max_participants
        );
    }

    fn has_session_collateral(&self, txid: &TxHash) -> bool {
        self.collaterals.iter().any(|(id, _)| id == txid)
    }

    /// Reserves the chosen collateral and asks for its charge.
    fn charge(&mut self, collateral: Transaction, fx: &mut Vec<ServerEffect<P>>) {
        let prevouts = collateral.inputs().iter().map(|i| i.prevout()).collect();
        self.charging.push((crate::dstx::txid(&collateral), prevouts));
        fx.push(ServerEffect::ConsumeReservedCollateral(collateral));
    }

    // Core: v24.0.7 coinjoin/server.cpp:603 CCoinJoinServer::ConsumeReservedCollateral
    /// The charge of the collateral `txid` is done: from here on the mempool keeps a consumed one
    /// out of new sessions.
    pub fn charge_done(&mut self, txid: &TxHash) {
        if let Some(at) = self.charging.iter().position(|(id, _)| id == txid) {
            self.charging.remove(at);
        }
    }

    // Core: v24.0.7 coinjoin/server.cpp:614 CCoinJoinServer::SpendsCollateralBeingCharged
    fn spends_collateral_being_charged(&self, collateral: &Transaction) -> bool {
        let mut prevouts = self.charging.iter().flat_map(|(_, prevouts)| prevouts);
        prevouts.any(|prevout| collateral.inputs().iter().any(|i| i.prevout() == *prevout))
    }

    /// Sign, keep and relay a queue for the session's denomination (`CreateNewSession`,
    /// `CheckForCompleteQueue`).
    fn announce_queue<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        ready: bool,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        let (denom, pro_tx_hash, time) =
            (self.session_denom, env.self_pro_tx_hash(), env.adjusted_time());
        let unsigned = DsQueue::new(denom, pro_tx_hash, time, ready, Vec::new());
        let dsq = DsQueue::new(
            denom,
            pro_tx_hash,
            time,
            ready,
            env.sign_basic(&unsigned.signature_hash()),
        );
        let queue = QueueEntry::new(dsq, env.self_outpoint());
        if ready {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::CheckForCompleteQueue -- ready queue {} with {} participants",
                queue.text(),
                self.collaterals.len()
            );
        } else {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::CreateNewSession -- signing and relaying new queue: {}",
                queue.text()
            );
        }
        fx.push(ServerEffect::RelayQueue(queue.dsq.clone()));
        Arc::make_mut(&mut self.queues).add(queue);
    }

    // Core: coinjoin/server.cpp:66 CCoinJoinServer::ProcessDSACCEPT
    /// A `dsa` from `peer`, whose connection runs at `peer_version`.
    pub fn process_dsa<E: ServerEnv<Peer = P>, M: MixingMeta + ?Sized>(
        &mut self,
        env: &mut E,
        counters: &M,
        peer: &P,
        peer_version: ProtocolVersion,
        dsa: &DsAccept,
    ) -> Vec<ServerEffect<P>> {
        let mut fx = Vec::new();
        if self.is_session_ready(env.now()) {
            // Too many users in this session already.
            log!(env.logs(), fx, "DSACCEPT -- queue is already full!");
            self.reject(&mut fx, peer, PoolMessage::ErrQueueFull);
            return fx;
        }
        log!(
            env.logs(),
            fx,
            "DSACCEPT -- nDenom {} ({})  txCollateral {}",
            dsa.denom(),
            denom::denomination_to_string(dsa.denom()),
            crate::dstx::txid(dsa.collateral())
        );
        let Some(pro_tx_hash) = env.valid_self() else {
            self.reject(&mut fx, peer, PoolMessage::ErrMnList);
            return fx;
        };
        if self.collaterals.is_empty() {
            let recent = if self.queues.has_any_queue_from_masternode(&env.self_outpoint()) {
                Some("last dsq is still in queue, refuse to mix")
            } else {
                counters
                    .is_mixing_threshold_exceeded(&pro_tx_hash, env.enabled_count())
                    .then_some("last dsq too recent, must wait")
            };
            if let Some(recent) = recent {
                log!(env.logs(), fx, "DSACCEPT -- {recent}");
                self.reject(&mut fx, peer, PoolMessage::ErrRecent);
                return fx;
            }
        }

        let result = if self.session_id == 0 {
            self.create_new_session(env, dsa, peer_version, &mut fx)
        } else {
            self.add_user_to_existing_session(env, dsa, peer_version, &mut fx)
        };
        match result {
            Ok(message) => {
                log!(env.logs(), fx, "DSACCEPT -- is compatible, please submit!");
                self.push_status(&mut fx, peer, PoolStatusUpdate::Accepted, message);
            }
            Err(message) => {
                log!(env.logs(), fx, "DSACCEPT -- not compatible with existing transactions!");
                self.reject(&mut fx, peer, message);
            }
        }
        fx
    }

    // Core: coinjoin/server.cpp:1038 CCoinJoinServer::IsAcceptableDSA
    fn is_acceptable_dsa<E: ServerEnv<Peer = P>>(
        env: &E,
        dsa: &DsAccept,
        fx: &mut Vec<ServerEffect<P>>,
    ) -> Result<(), PoolMessage> {
        if !denom::is_valid_denomination(dsa.denom()) {
            log!(env.logs(), fx, "CCoinJoinServer::IsAcceptableDSA -- denom not valid!");
            return Err(PoolMessage::ErrDenom);
        }
        if !is_collateral_valid(env, dsa.collateral()) {
            log!(env.logs(), fx, "CCoinJoinServer::IsAcceptableDSA -- collateral not valid!");
            return Err(PoolMessage::ErrInvalidCollateral);
        }
        Ok(())
    }

    // Core: coinjoin/server.h:85 CCoinJoinServer::SessionCollaterals::Add
    fn commit_session_collateral(
        &mut self,
        txid: TxHash,
        collateral: &Transaction,
        shape: MixShape,
    ) {
        self.declared_shapes.entry(txid).or_insert(shape);
        self.collaterals.push((txid, Arc::new(collateral.clone())));
        self.collateral_prevouts.extend(collateral.inputs().iter().map(|i| i.prevout()));
    }

    // Core: coinjoin/server.cpp:1076 CCoinJoinServer::CreateNewSession
    fn create_new_session<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        dsa: &DsAccept,
        peer_version: ProtocolVersion,
        fx: &mut Vec<ServerEffect<P>>,
    ) -> Result<PoolMessage, PoolMessage> {
        // A new session only starts idle.
        if self.state != PoolState::Idle {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::CreateNewSession -- incompatible mode: nState={}",
                self.state as i32
            );
            return Err(PoolMessage::ErrMode);
        }
        Self::is_acceptable_dsa(env, dsa, fx)?;
        if !dsa.has_valid_flags() {
            log!(env.logs(), fx, "CCoinJoinServer::CreateNewSession -- malformed dsa flags");
            return Err(PoolMessage::ErrVersion);
        }
        // A rebalance needs V24 and a peer that speaks it; the session takes its capability
        // from what this dsa asks for.
        if dsa.is_rebalance()
            && (peer_version < ProtocolVersion::COINJOIN_REBALANCE || !env.v24_active_at_tip())
        {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::CreateNewSession -- rejecting rebalance dsa, promotion/demotion \
                 not active"
            );
            return Err(PoolMessage::ErrVersion);
        }

        if self.spends_collateral_being_charged(dsa.collateral()) {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::CreateNewSession -- collateral is being charged"
            );
            return Err(PoolMessage::ErrInvalidCollateral);
        }

        // Core: coinjoin/server.cpp:1128 GetRand<int>(999999) + 1. Reduced again here, so an
        // environment that breaks `rand_below`'s contract still gives an id in 1..=999_999.
        let draw = env.rand_below(999_999) % 999_999;
        self.session_id = i32::try_from(draw).unwrap_or(0) + 1;
        self.session_denom = dsa.denom();
        self.rebalance_session = dsa.is_rebalance();
        self.has_legacy_participant = peer_version < ProtocolVersion::COINJOIN_REBALANCE;
        self.set_state(env, PoolState::Queue, fx);
        let txid = crate::dstx::txid(dsa.collateral());
        self.commit_session_collateral(txid, dsa.collateral(), dsa.declared_shape());

        self.announce_queue(env, false, fx);
        self.log_participant(env, "CreateNewSession -- new session created", fx);
        Ok(PoolMessage::MsgNoErr)
    }

    // Core: coinjoin/server.cpp:1159 CCoinJoinServer::AddUserToExistingSession
    fn add_user_to_existing_session<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        dsa: &DsAccept,
        peer_version: ProtocolVersion,
        fx: &mut Vec<ServerEffect<P>>,
    ) -> Result<PoolMessage, PoolMessage> {
        if self.session_id == 0 || self.state != PoolState::Queue {
            return Err(PoolMessage::ErrMode);
        }
        if self.is_session_ready(env.now()) {
            return Err(PoolMessage::ErrQueueFull);
        }
        Self::is_acceptable_dsa(env, dsa, fx)?;
        // Core's lines for a refusal, all of this function.
        let refuse = |fx: &mut Vec<_>, why: &str| {
            log!(env.logs(), fx, "CCoinJoinServer::AddUserToExistingSession -- {why}");
        };
        if dsa.denom() != self.session_denom {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::AddUserToExistingSession -- incompatible denom {} ({}) != {} ({})",
                dsa.denom(),
                denom::denomination_to_string(dsa.denom()),
                self.session_denom,
                denom::denomination_to_string(self.session_denom)
            );
            return Err(PoolMessage::ErrDenom);
        }
        if !dsa.has_valid_flags() {
            refuse(fx, "malformed dsa flags");
            return Err(PoolMessage::ErrVersion);
        }
        let legacy = peer_version < ProtocolVersion::COINJOIN_REBALANCE;
        // A rebalance participant and a client that cannot check an unbalanced final
        // transaction never share a session; the first one to force the question decides.
        if dsa.is_rebalance() {
            if legacy || !env.v24_active_at_tip() {
                log!(
                    env.logs(),
                    fx,
                    "CCoinJoinServer::AddUserToExistingSession -- rejecting rebalance dsa from \
                     protocol={}, promotion/demotion not available",
                    peer_version.get()
                );
                return Err(PoolMessage::ErrVersion);
            }
            if self.has_legacy_participant {
                refuse(fx, "rejecting rebalance dsa, session holds a pre-rebalance participant");
                return Err(PoolMessage::ErrVersion);
            }
        } else if legacy && self.rebalance_session {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::AddUserToExistingSession -- rejecting peer with protocol={} \
                 from rebalance session",
                peer_version.get()
            );
            return Err(PoolMessage::ErrVersion);
        }
        if self.collateral_count_i32() >= self.limits.max_participants {
            refuse(fx, "session is full");
            return Err(PoolMessage::ErrQueueFull);
        }
        // Collaterals are only test-accepted: match on prevouts so a re-signed one is not a new
        // participant.
        let mut prevouts = dsa.collateral().inputs().iter().map(|i| i.prevout());
        if let Some(prevout) = prevouts.find(|prevout| self.collateral_prevouts.contains(prevout)) {
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::AddUserToExistingSession -- collateral {} spends prevout {}-{} \
                 already committed to this session",
                crate::dstx::txid(dsa.collateral()),
                prevout.txid(),
                prevout.index()
            );
            return Err(PoolMessage::ErrAlreadyHave);
        }
        if self.spends_collateral_being_charged(dsa.collateral()) {
            refuse(fx, "collateral is being charged");
            return Err(PoolMessage::ErrInvalidCollateral);
        }

        self.rebalance_session |= dsa.is_rebalance();
        self.has_legacy_participant |= legacy;
        let txid = crate::dstx::txid(dsa.collateral());
        self.commit_session_collateral(txid, dsa.collateral(), dsa.declared_shape());
        self.log_participant(env, "AddUserToExistingSession -- new user accepted", fx);
        Ok(PoolMessage::MsgNoErr)
    }

    // Core: coinjoin/server.cpp:200 CCoinJoinServer::ProcessDSVIN
    /// A `dsi` entry from `peer`.
    pub fn process_dsi<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        peer: &P,
        entry: DsEntry,
    ) -> Vec<ServerEffect<P>> {
        let mut fx = Vec::new();
        if !self.is_session_ready(env.now()) {
            log!(env.logs(), fx, "DSVIN -- session not complete!");
            self.reject(&mut fx, peer, PoolMessage::ErrSession);
            return fx;
        }
        log!(env.logs(), fx, "DSVIN -- txCollateral {}", crate::dstx::txid(entry.collateral()));
        match self.add_entry(env, peer, entry, &mut fx) {
            Ok(message) => {
                self.push_status(&mut fx, peer, PoolStatusUpdate::Accepted, message);
                self.check_pool(env, &mut fx);
                self.relay_status(env, PoolStatusUpdate::Accepted, PoolMessage::MsgNoErr, &mut fx);
            }
            Err(message) => self.reject(&mut fx, peer, message),
        }
        fx
    }

    // Core: v24.0.3 src/coinjoin/server.cpp:757 CCoinJoinServer::AddEntry
    /// Retains each admitted input's scriptPubKey as in Core v24.0.3
    /// `src/coinjoin/server.cpp:897-910` (dashpay/dash#7815).
    fn add_entry<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        peer: &P,
        entry: DsEntry,
        fx: &mut Vec<ServerEffect<P>>,
    ) -> Result<PoolMessage, PoolMessage> {
        let logs = env.logs();
        let error = |fx: &mut Vec<_>, why: std::fmt::Arguments<'_>| {
            log!(logs, fx, "CCoinJoinServer::AddEntry -- ERROR: {why}");
        };
        if self.session_id == 0 || self.state != PoolState::AcceptingEntries {
            error(fx, format_args!("not accepting entries, nState={}", self.state as i32));
            return Err(PoolMessage::ErrSession);
        }
        if self.entries.len() >= self.collaterals.len() {
            error(fx, format_args!("entries is full!"));
            return Err(PoolMessage::ErrEntriesFull);
        }
        // Entries are keyed one-to-one to the collaterals accepted with a dsa. Don't charge:
        // it may be a replay of someone else's collateral.
        let collateral_txid = crate::dstx::txid(entry.collateral());
        if !self.has_session_collateral(&collateral_txid) {
            error(
                fx,
                format_args!("collateral {collateral_txid} was not accepted into this session!"),
            );
            return Err(PoolMessage::ErrSession);
        }
        if self.entries.iter().any(|e| e.collateral_txid == collateral_txid) {
            error(fx, format_args!("already have an entry for collateral {collateral_txid}!"));
            return Err(PoolMessage::ErrAlreadyHave);
        }
        let declared =
            self.declared_shapes.get(&collateral_txid).copied().unwrap_or(MixShape::Standard);

        // The entry rules are the session's, fixed when it was created.
        let max_entry_size = if self.rebalance_session {
            denom::PROMOTION_RATIO_COUNT
        } else {
            ENTRY_MAX_SIZE
        };
        let (inputs, outputs) = (entry.inputs().len(), entry.outputs().len());
        if inputs > max_entry_size || outputs > max_entry_size {
            error(
                fx,
                format_args!(
                    "too many inputs or outputs! inputs={inputs}/{max_entry_size}, \
                     outputs={outputs}/{max_entry_size}"
                ),
            );
            self.charge(entry.collateral().clone(), fx);
            return Err(PoolMessage::ErrMaximum);
        }
        if !is_collateral_valid(env, entry.collateral()) {
            error(fx, format_args!("collateral not valid!"));
            return Err(PoolMessage::ErrInvalidCollateral);
        }
        let shape = MixShape::of_entry(inputs, outputs);
        if shape == MixShape::Unknown {
            error(
                fx,
                format_args!(
                    "entry occupies no side of the session denom! inputs={inputs}, \
                     outputs={outputs}"
                ),
            );
            self.charge(entry.collateral().clone(), fx);
            return Err(PoolMessage::ErrSizeMismatch);
        }
        // Admission counted on the declared shapes, so deviating costs the collateral.
        if self.rebalance_session && shape != declared {
            error(
                fx,
                format_args!(
                    "entry shape doesn't match the declared direction! inputs={inputs}, \
                     outputs={outputs}"
                ),
            );
            self.charge(entry.collateral().clone(), fx);
            return Err(PoolMessage::ErrSizeMismatch);
        }
        // The same input twice: can't tell who is malicious, so don't charge.
        for txin in entry.inputs() {
            log!(logs, fx, "CCoinJoinServer::AddEntry -- txin={}", txin_text(txin));
            let prevout = txin.prevout();
            let mut pooled = self.entries.iter().flat_map(|e| &e.inputs);
            if pooled.any(|i| i.txin.prevout() == prevout) {
                error(fx, format_args!("already have this txin in entries"));
                return Err(PoolMessage::ErrAlreadyHave);
            }
        }
        if let Err(rejection) = is_valid_in_outs(
            env,
            entry.inputs(),
            entry.outputs(),
            self.session_denom,
            self.rebalance_session,
            InOutsKind::Entry,
        ) {
            log!(
                logs,
                fx,
                "CCoinJoinServer::AddEntry -- ERROR! IsValidInOuts() failed: {}",
                rejection.message.text()
            );
            if rejection.consume_collateral {
                self.charge(entry.collateral().clone(), fx);
            }
            return Err(rejection.message);
        }

        let inputs = entry
            .inputs()
            .iter()
            .map(|txin| {
                let coin = env.coin(&txin.prevout()).ok_or(PoolMessage::ErrMissingTx)?;
                Ok(EntryInput {
                    txin: txin.clone(),
                    prev_pub_key: coin.out.script_pubkey().as_bytes().to_vec(),
                    has_sig: false,
                })
            })
            .collect::<Result<Vec<_>, PoolMessage>>()?;

        self.entries.push(Arc::new(ServerEntry {
            inputs,
            outputs: entry.outputs().clone(),
            collateral: entry.collateral().clone(),
            collateral_txid,
            peer: peer.clone(),
        }));
        log!(
            logs,
            fx,
            "CCoinJoinServer::AddEntry -- adding entry {} of {} required",
            self.entries.len(),
            self.limits.max_participants
        );
        Ok(PoolMessage::MsgEntriesAdded)
    }

    // Core: v24.0.3 src/coinjoin/server.cpp:202 CCoinJoinServer::ProcessDSSIGNFINALTX
    /// Passes a `dss` sender to signature admission as in Core v24.0.3
    /// `src/coinjoin/server.cpp:256` and `server.h:150` (dashpay/dash#7815).
    pub fn process_dss<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        peer: &P,
        inputs: SignedInputs,
    ) -> Vec<ServerEffect<P>> {
        let mut fx = Vec::new();
        // Only participants, and only while signing: otherwise anyone could abort the session.
        if self.state != PoolState::Signing {
            self.reject(&mut fx, peer, PoolMessage::ErrSession);
            return fx;
        }
        if !self.entries.iter().any(|e| e.peer == *peer) {
            self.reject(&mut fx, peer, PoolMessage::ErrInvalidInput);
            return fx;
        }
        let SignedInputs::Inputs(inputs) = inputs else {
            self.reject(&mut fx, peer, PoolMessage::ErrMaximum);
            return fx;
        };
        let (logs, count) = (env.logs(), inputs.len());
        log!(logs, fx, "DSSIGNFINALTX -- vecTxIn.size() {count}");
        let unsigned = Arc::clone(&self.final_tx);
        let data = TxSigData::new(&unsigned);
        let mut signed = unsigned.inputs().clone();
        let verifier = env.sig_verifier();
        let mut all = true;
        for (index, txin) in (1..).zip(&inputs) {
            let added = self.add_script_sig(txin, peer, &data, verifier, &mut signed);
            if let Err(wrong) = added {
                if wrong {
                    log!(logs, fx, "CCoinJoinServer::AddScriptSig -- Invalid scriptSig");
                }
                log!(
                    logs,
                    fx,
                    "DSSIGNFINALTX -- AddScriptSig() failed at {index}/{count}, session: {}",
                    self.session_id
                );
                all = false;
                break;
            }
            log!(logs, fx, "DSSIGNFINALTX -- AddScriptSig() {index}/{count} success");
        }
        if signed != *unsigned.inputs() {
            let outputs = unsigned.outputs().clone();
            self.final_tx = Arc::new(with_in_outs(&unsigned, signed, outputs));
        }
        if !all {
            self.relay_status(env, PoolStatusUpdate::Rejected, PoolMessage::MsgNoErr, &mut fx);
            return fx;
        }
        self.check_pool(env, &mut fx);
        fx
    }

    // Core: v24.0.3 src/coinjoin/server.cpp:934 CCoinJoinServer::AddScriptSig
    /// Verifies and records an input signature against the canonical final transaction as in Core
    /// v24.0.3 `src/coinjoin/server.cpp:934-964` (dashpay/dash#7815). `data` is that transaction's;
    /// `signed`, its inputs, gets the signature. The error says whether the signature was checked and
    /// is wrong.
    fn add_script_sig(
        &mut self,
        txin: &TxIn,
        sender: &P,
        data: &TxSigData<'_>,
        verifier: &dyn SigVerifier,
        signed: &mut [TxIn],
    ) -> Result<(), bool> {
        if self.state != PoolState::Signing {
            return Err(false);
        }
        let matches_input = |input: &EntryInput| {
            input.txin.prevout() == txin.prevout() && input.txin.sequence() == txin.sequence()
        };
        let Some(entry_index) = self
            .entries
            .iter()
            .position(|entry| &entry.peer == sender && entry.inputs.iter().any(matches_input))
        else {
            return Err(false);
        };
        let Some(input_index) = self.entries[entry_index].inputs.iter().position(matches_input)
        else {
            return Err(false);
        };
        let final_index = signed.iter().position(|input| {
            input.prevout() == txin.prevout() && input.sequence() == txin.sequence()
        });
        let Some(final_index) = final_index else {
            return Err(false);
        };
        let admitted = &self.entries[entry_index].inputs[input_index];
        if admitted.prev_pub_key.is_empty() {
            return Err(false);
        }
        if admitted.has_sig && admitted.txin.script_sig() == txin.script_sig() {
            return Ok(());
        }
        // The final transaction keeps the first signature, so another one is not to be remembered.
        let verifier = if admitted.has_sig {
            &DirectVerifier
        } else {
            verifier
        };
        let checker = TransactionSignatureChecker::new(data, final_index, verifier);
        if verify_script(
            txin.script_sig().as_bytes(),
            &admitted.prev_pub_key,
            ScriptFlags::STANDARD | ScriptFlags::SIGPUSHONLY,
            &checker,
        )
        .is_err()
        {
            return Err(true);
        }
        if admitted.has_sig {
            return Ok(());
        }
        if !Arc::make_mut(&mut self.entries[entry_index]).add_script_sig(txin) {
            return Err(false);
        }
        let input = &mut signed[final_index];
        *input = TxIn::new(input.prevout(), txin.script_sig().clone(), input.sequence());
        Ok(())
    }

    // Core: coinjoin/server.cpp:1029 CCoinJoinServer::IsSignaturesComplete
    fn is_signatures_complete(&self) -> bool {
        self.entries.iter().all(|e| e.inputs.iter().all(|i| i.has_sig))
    }

    // Core: coinjoin/server.cpp:313 CCoinJoinServer::CheckPool
    fn check_pool<E: ServerEnv<Peer = P>>(&mut self, env: &mut E, fx: &mut Vec<ServerEffect<P>>) {
        let (sides, logs) = (self.entry_side_counts(), env.logs());
        if !self.entries.is_empty() {
            log!(logs, fx, "CCoinJoinServer::CheckPool -- entries count {}", self.entries.len());
        }
        if self.state == PoolState::AcceptingEntries && self.entries.len() == self.collaterals.len()
        {
            if sides.is_covered() {
                log!(logs, fx, "CCoinJoinServer::CheckPool -- FINALIZE TRANSACTIONS");
                self.create_final_transaction(env, false, fx);
                return;
            }
            log!(
                logs,
                fx,
                "CCoinJoinServer::CheckPool -- all entries received but a session denom side is \
                 uncovered ({} in, {} out), resetting session",
                sides.inputs,
                sides.outputs
            );
            let (session_id, participants) = (self.session_id, self.participant_addrs());
            self.set_null(env.now());
            Self::relay_completed_transaction(
                env,
                session_id,
                &participants,
                PoolMessage::ErrSession,
                fx,
            );
            return;
        }
        // Timed out accepting entries: finish with the participants that sent one.
        if self.state == PoolState::AcceptingEntries
            && self.has_timed_out(env.now())
            && sides.is_covered()
            && self.entries.len() >= self.limits.min()
        {
            self.create_final_transaction(env, true, fx);
            return;
        }
        if self.state == PoolState::Signing && self.is_signatures_complete() {
            log!(logs, fx, "CCoinJoinServer::CheckPool -- SIGNING");
            self.commit_final_transaction(env, fx);
        }
    }

    // Core: coinjoin/server.cpp:390 CCoinJoinServer::CreateFinalTransaction
    fn create_final_transaction<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        charge_fees: bool,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        log!(env.logs(), fx, "CCoinJoinServer::CreateFinalTransaction -- FINALIZE TRANSACTIONS");
        if self.state != PoolState::AcceptingEntries
            || self.session_id == 0
            || self.entries.len() < self.limits.min()
            || !self.entry_side_counts().is_covered()
        {
            return;
        }
        let collateral_to_charge = if charge_fees {
            self.select_collateral_to_charge(env, fx)
        } else {
            None
        };
        let (mut inputs, mut outputs) = (Vec::new(), Vec::new());
        for entry in &self.entries {
            outputs.extend(entry.outputs.iter().cloned());
            inputs.extend(entry.inputs.iter().map(|i| i.txin.clone()));
        }
        let mut tx = with_in_outs(&empty_transaction(), inputs, outputs);
        sort_bip69(&mut tx);
        self.final_tx = Arc::new(tx);
        log!(
            env.logs(),
            fx,
            "CCoinJoinServer::CreateFinalTransaction -- finalMutableTransaction={}",
            crate::dstx::txid(&self.final_tx)
        );
        self.set_state(env, PoolState::Signing, fx);
        self.relay_final_transaction(env, fx);
        if let Some(collateral) = collateral_to_charge {
            self.charge(collateral, fx);
        }
    }

    // Core: coinjoin/server.cpp:453 CCoinJoinServer::CommitFinalTransaction
    fn commit_final_transaction<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        let tx = Arc::clone(&self.final_tx);
        let txid = crate::dstx::txid(&tx);
        let (session_id, participants) = (self.session_id, self.participant_addrs());
        let logs = env.logs();
        log!(logs, fx, "CCoinJoinServer::CommitFinalTransaction -- finalTransaction={txid}");
        let Some(committed) = env.commit_to_mempool(&tx, &txid) else {
            return;
        };
        if !committed {
            log!(
                logs,
                fx,
                "CCoinJoinServer::CommitFinalTransaction -- ATMPIfSaneFee() error: Transaction \
                 not valid"
            );
            Self::relay_completed_transaction(
                env,
                session_id,
                &participants,
                PoolMessage::ErrInvalidTx,
                fx,
            );
            self.set_null(env.now());
            return;
        }
        log!(logs, fx, "CCoinJoinServer::CommitFinalTransaction -- CREATING DSTX");
        if !env.has_dstx(&txid) {
            let (pro_tx_hash, sig_time) = (env.self_pro_tx_hash(), env.adjusted_time());
            let unsigned = DsTx::new(Transaction::clone(&tx), pro_tx_hash, Vec::new(), sig_time);
            let sig = env.sign_basic(&crate::dstx::dstx_signature_hash(&unsigned));
            let dstx = DsTx::new(unsigned.tx().clone(), pro_tx_hash, sig, sig_time);
            fx.push(ServerEffect::AddDstx {
                txid,
                dstx,
            });
        }
        log!(logs, fx, "CCoinJoinServer::CommitFinalTransaction -- TRANSMITTING DSTX");
        fx.push(ServerEffect::RelayDstxInv(txid));
        Self::relay_completed_transaction(
            env,
            session_id,
            &participants,
            PoolMessage::MsgSuccess,
            fx,
        );
        self.charge_random_fees(env, fx);
        log!(logs, fx, "CCoinJoinServer::CommitFinalTransaction -- COMPLETED -- RESETTING");
        self.set_null(env.now());
    }

    // Core: v24.0.3 src/coinjoin/server.cpp:508 CCoinJoinServer::SelectCollateralToCharge
    /// Select a random missing entry or signature to charge, unless all or nearly all are missing.
    fn select_collateral_to_charge<E: ServerEnv<Peer = P>>(
        &self,
        env: &mut E,
        fx: &mut Vec<ServerEffect<P>>,
    ) -> Option<Transaction> {
        if env.rand_below(100) > 33 {
            return None;
        }
        let logs = env.logs();
        let found = |fx: &mut Vec<_>, what: &str| {
            log!(
                logs,
                fx,
                "CCoinJoinServer::SelectCollateralToCharge -- found uncooperative node ({what}), \
                 found offence"
            );
        };
        let mut offenders: Vec<&Transaction> = Vec::new();
        if self.state == PoolState::AcceptingEntries {
            for (txid, collateral) in &self.collaterals {
                if !self.entries.iter().any(|e| e.collateral_txid == *txid) {
                    found(fx, "didn't send transaction");
                    offenders.push(collateral);
                }
            }
        }
        if self.state == PoolState::Signing {
            // Core: v24.0.3 src/coinjoin/server.cpp:535-545 counts each non-signing participant once.
            for entry in &self.entries {
                if entry.inputs.iter().any(|input| !input.has_sig) {
                    found(fx, "didn't sign");
                    offenders.push(&entry.collateral);
                }
            }
        }
        if offenders.is_empty() {
            return None;
        }
        let total = self.collaterals.len();
        if offenders.len() >= total.wrapping_sub(1) && env.rand_below(100) > 33 {
            return None;
        }
        if offenders.len() >= total {
            return None;
        }
        // Core shuffles and charges the first: one uniformly chosen offence.
        let pick =
            usize::try_from(env.rand_below(u32::try_from(offenders.len()).unwrap_or(u32::MAX)))
                .unwrap_or(0);
        let charged = offenders[pick % offenders.len()];
        log!(
            logs,
            fx,
            "CCoinJoinServer::SelectCollateralToCharge -- found uncooperative node (didn't {} \
             transaction), charging fees: {}",
            if self.state == PoolState::Signing {
                "sign"
            } else {
                "send"
            },
            crate::dstx::txid(charged)
        );
        Some(charged.clone())
    }

    // Core: coinjoin/server.cpp:607 CCoinJoinServer::ChargeRandomFees
    /// `ChargeRandomFees`: each collateral in turn with probability 11/100, stopping at the first
    /// that is spared.
    fn charge_random_fees<E: ServerEnv<Peer = P>>(
        &self,
        env: &mut E,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        for (txid, collateral) in &self.collaterals {
            if env.rand_below(100) > 10 {
                return;
            }
            log!(
                env.logs(),
                fx,
                "CCoinJoinServer::ChargeRandomFees -- charging random fees, txCollateral={txid}"
            );
            fx.push(ServerEffect::ConsumeCollateral(Transaction::clone(collateral)));
        }
    }

    // Core: coinjoin/server.cpp:1304 CCoinJoinServer::RelayFinalTransaction
    fn relay_final_transaction<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        log!(env.logs(), fx, "CCoinJoinServer::RelayFinalTransaction -- {}", self.session_text());
        for i in 0..self.entries.len() {
            let peer = self.entries[i].peer.clone();
            if !env.is_connected(&peer) {
                self.relay_status(env, PoolStatusUpdate::Rejected, PoolMessage::MsgNoErr, fx);
                return;
            }
            fx.push(ServerEffect::FinalTx {
                peer,
                session_id: self.session_id,
                tx: Arc::clone(&self.final_tx),
            });
        }
    }

    // Core: coinjoin/server.cpp:1331 CCoinJoinServer::RelayStatus
    fn relay_status<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        update: PoolStatusUpdate,
        message: PoolMessage,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        let mut disconnected = 0;
        for entry in &self.entries {
            if env.is_connected(&entry.peer) {
                self.push_status(fx, &entry.peer, update, message);
            } else {
                disconnected += 1;
            }
        }
        if disconnected == 0 {
            return;
        }
        // Someone left: tell the rest the session is over.
        log!(
            env.logs(),
            fx,
            "CCoinJoinServer::RelayStatus -- can't continue, {disconnected} client(s) \
             disconnected, {}",
            self.session_text()
        );
        for entry in &self.entries {
            if env.is_connected(&entry.peer) {
                self.reject(fx, &entry.peer, PoolMessage::MsgNoErr);
            }
        }
        if disconnected == self.entries.len() {
            // Probably our own connection: reset without charging.
            self.set_null(env.now());
        }
    }

    // Core: coinjoin/server.cpp:1368 CCoinJoinServer::RelayCompletedTransaction
    fn relay_completed_transaction<E: ServerEnv<Peer = P>>(
        env: &E,
        session_id: i32,
        participants: &[P],
        message: PoolMessage,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        log!(
            env.logs(),
            fx,
            "CCoinJoinServer::RelayCompletedTransaction -- nSessionID: {session_id}"
        );
        for peer in participants {
            if env.is_connected(peer) {
                fx.push(ServerEffect::Complete {
                    peer: peer.clone(),
                    session_id,
                    message,
                });
            } else {
                log!(
                    env.logs(),
                    fx,
                    "CCoinJoinServer::RelayCompletedTransaction -- participant disconnected before \
                     completion"
                );
            }
        }
    }

    // Core: coinjoin/server.cpp:1386 CCoinJoinServer::GetParticipantAddrs
    fn participant_addrs(&self) -> Vec<P> {
        self.entries.iter().map(|entry| entry.peer.clone()).collect()
    }

    // Core: coinjoin/server.cpp:758 CCoinJoinServer::CheckForCompleteQueue
    fn check_for_complete_queue<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        if self.state != PoolState::Queue || !self.is_session_ready(env.now()) {
            return;
        }
        self.set_state(env, PoolState::AcceptingEntries, fx);
        self.announce_queue(env, true, fx);
    }

    // Core: coinjoin/server.cpp:696 ShouldResetTimedOutSession
    fn should_reset_timed_out_session(&self, now: i64) -> bool {
        if !self.has_timed_out(now) {
            return false;
        }
        let can_advance = match self.state {
            PoolState::Queue => self.is_session_ready(now),
            PoolState::AcceptingEntries => {
                self.entries.len() == self.collaterals.len()
                    || (self.entries.len() >= self.limits.min()
                        && self.entry_side_counts().is_covered())
            }
            PoolState::Signing => self.is_signatures_complete(),
            _ => false,
        };
        !can_advance
    }

    // Core: coinjoin/server.cpp:712 CCoinJoinServer::CheckTimeout
    fn check_timeout<E: ServerEnv<Peer = P>>(
        &mut self,
        env: &mut E,
        fx: &mut Vec<ServerEffect<P>>,
    ) {
        Arc::make_mut(&mut self.queues).check_queue(env.adjusted_time());
        if !self.should_reset_timed_out_session(env.now()) {
            return;
        }
        log!(
            env.logs(),
            fx,
            "CCoinJoinServer::CheckTimeout -- {} timed out -- resetting",
            if self.state == PoolState::Signing {
                "Signing"
            } else {
                "Session"
            }
        );
        let collateral_to_charge = self.select_collateral_to_charge(env, fx);
        self.set_null(env.now());
        if let Some(collateral) = collateral_to_charge {
            self.charge(collateral, fx);
        }
    }

    // Core: coinjoin/server.cpp:1421 CCoinJoinServer::Schedule
    /// The once-a-second step (run only once the chain is synced): complete the queue, check the
    /// pool, check the timeouts.
    pub fn tick<E: ServerEnv<Peer = P>>(&mut self, env: &mut E) -> Vec<ServerEffect<P>> {
        let mut fx = Vec::new();
        self.check_for_complete_queue(env, &mut fx);
        self.check_pool(env, &mut fx);
        self.check_timeout(env, &mut fx);
        fx
    }
}
