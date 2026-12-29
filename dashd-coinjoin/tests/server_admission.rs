#![cfg(feature = "testing")]
//! CJ1-W6 (D17): `dsa`/`dsi`/`dss` admission through [`SharedServer`] awaits the mempool outside
//! the peer region and the server's lock, reading in Core's order (W6C).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use dash_coinjoin::collateral::MempoolAccept;
use dash_coinjoin::denom::{
    COLLATERAL_AMOUNT, PROMOTION_RATIO, SMALLEST_DENOMINATION, amount_to_denomination,
};
use dash_coinjoin::dstx::{PoolLimits, txid};
use dash_coinjoin::inouts::{CoinView, ViewCoin};
use dash_coinjoin::pool::{ENTRY_MAX_SIZE, FLAG_PROMOTION, PoolMessage, PoolState};
use dash_coinjoin::queue::{MixingCounters, MixingMasternode};
use dash_coinjoin::server::SignedInputs;
use dash_consensus::Block;
use dash_consensus::hash::hash160;
use dash_consensus::script::push_data;
use dash_consensus::script::sighash::signature_hash;
use dash_p2p::conn::Permissions;
use dash_p2p::{NetCore, PeerHandle, Service};
use dash_p2p_core::{DsAccept, DsComplete, DsEntry, DsSignedInputs, DsStatusUpdate};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_primitives::{BlockHash, OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;
use dashd_coinjoin::dstx::DstxRuntime;
use dashd_coinjoin::env::{Answer, AsyncMempool, ChainView, Mempool, Pending, Unavailable, Wanted};
use dashd_coinjoin::server::{CoinJoinServer, ServerClock, SharedServer};
use dashd_coinjoin::testing::{FakeActiveMn, FakeMnLists, FakePeerSink, FakeRandom, PeerCall};
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::logic::ProcessorOptions;
use dashd_p2p::processing::seams::{
    BlockOutcome, BlockSubmit, BlockWait, ChainAccess, Interrupted,
};
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimChain, SimPeer};
use dashd_p2p::{Registry, Seams};
use secp256k1::{Message, PublicKey, SecretKey};

const DSA: &str = "dsa";
const DSI: &str = "dsi";
const DSS: &str = "dss";
const COIN: i64 = 100_000_000;
const MAX_RAW_TX_FEE: i64 = COIN / 10;
/// The fake pool's relay floor on the modified fee.
const MIN_FEE: i64 = 1_000;
const COLLATERAL_FEE: i64 = 10_000;
const PATIENCE: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct HostChain;

impl ChainView for HostChain {
    fn tip(&self) -> Option<(i32, BlockHash)> {
        None
    }
    fn v24_active_at_tip(&self) -> bool {
        true
    }
    fn v24_active_after_tip(&self) -> bool {
        true
    }
    fn has_chain_lock(&self, _: i32, _: &BlockHash) -> bool {
        false
    }
    fn blockchain_synced(&self) -> bool {
        true
    }
}

#[derive(Clone, Default)]
struct Clock(Arc<AtomicI64>);

impl ServerClock for Clock {
    fn now(&self) -> i64 {
        SIM_START + self.0.load(Ordering::SeqCst)
    }
    fn adjusted_time(&self) -> i64 {
        self.now()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    Coins(Vec<OutPoint>),
    Locks(Vec<TxHash>),
    TestAccept(TxHash),
    Submit(TxHash),
    Prioritise(TxHash, i64),
    /// A blocking call, which the shared server never makes.
    Blocking(&'static str),
}

/// The fake pool: a transaction is accepted when it is not refused and its base fee plus its
/// priority delta reaches [`MIN_FEE`].
#[derive(Default)]
struct Book {
    coins: BTreeMap<OutPoint, ViewCoin>,
    fees: BTreeMap<TxHash, i64>,
    refused: BTreeSet<TxHash>,
    failing_submits: BTreeSet<TxHash>,
    deltas: BTreeMap<TxHash, i64>,
    /// The InstantSend-locked transactions.
    locked: BTreeSet<TxHash>,
    /// The transactions whose lock read fails, thrown.
    lock_faults: BTreeSet<TxHash>,
    /// The test-accepts that fail, thrown when `true`.
    failing_accepts: BTreeMap<TxHash, bool>,
    /// What [`Mempool::uncaught`] was given.
    uncaught: Vec<String>,
    pooled: Vec<TxHash>,
    calls: Vec<Call>,
    /// The next test-accept tells the first and waits for its answer from the second.
    gate: Option<(mpsc::Sender<()>, mpsc::Receiver<Option<i64>>)>,
    /// The next submit is taken, tells the first and answers once the second releases it.
    submit_gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
}

const THROWN: &str = "Fatal LevelDB error: injected read";

impl Book {
    fn locked(&self, id: &TxHash) -> Answer<bool> {
        if self.lock_faults.contains(id) {
            return Err(Unavailable::new(THROWN, true));
        }
        Ok(self.locked.contains(id))
    }

    fn accept(&self, id: &TxHash) -> Option<i64> {
        if self.refused.contains(id) {
            return None;
        }
        let fee = self.fees.get(id).copied().unwrap_or(0);
        (fee + self.deltas.get(id).copied().unwrap_or(0) >= MIN_FEE).then_some(fee)
    }

    fn submit(&mut self, id: TxHash) -> bool {
        let ok = !self.failing_submits.contains(&id) && self.accept(&id).is_some();
        if ok {
            self.pooled.push(id);
        }
        ok
    }
}

#[derive(Clone, Default)]
struct Pool(Arc<Mutex<Book>>);

impl Pool {
    fn book(&self) -> MutexGuard<'_, Book> {
        self.0.lock().unwrap()
    }

    fn take(&self, tx: Transaction) -> Pending<Answer<bool>> {
        let mut book = self.book();
        let id = txid(&tx);
        book.calls.push(Call::Submit(id));
        let taken = book.submit(id);
        let Some((asked, release)) = book.submit_gate.take() else {
            return now(Ok(taken));
        };
        later(asked, release, move |()| Ok(taken))
    }

    fn calls(&self) -> Vec<Call> {
        self.book().calls.clone()
    }
}

impl MempoolAccept for Pool {
    fn test_accept(&self, tx: &Transaction) -> Option<i64> {
        let mut book = self.book();
        book.calls.push(Call::Blocking("test_accept"));
        book.accept(&txid(tx))
    }
}

impl CoinView for Pool {
    fn coin(&self, outpoint: &OutPoint) -> Option<ViewCoin> {
        let mut book = self.book();
        book.calls.push(Call::Blocking("coin"));
        book.coins.get(outpoint).cloned()
    }
    fn is_instantsend_locked(&self, _: &TxHash) -> bool {
        false
    }
}

impl Mempool for Pool {
    fn submit(&mut self, tx: &Transaction) -> bool {
        let mut book = self.book();
        book.calls.push(Call::Blocking("submit"));
        book.submit(txid(tx))
    }
    fn checked_test_accept(&self, tx: &Transaction) -> Answer<Option<i64>> {
        let failing = self.book().failing_accepts.get(&txid(tx)).copied();
        match failing {
            Some(thrown) => Err(Unavailable::new(THROWN, thrown)),
            None => Ok(MempoolAccept::test_accept(self, tx)),
        }
    }
    fn prioritise(&mut self, txid: &TxHash, fee_delta: i64) {
        let mut book = self.book();
        book.calls.push(Call::Blocking("prioritise"));
        *book.deltas.entry(*txid).or_default() += fee_delta;
    }
    fn checked_instantsend_locked(&self, txid: &TxHash) -> Answer<bool> {
        let mut book = self.book();
        book.calls.push(Call::Blocking("lock"));
        book.locked(txid)
    }
    fn uncaught(&self, what: &Unavailable) {
        self.book().uncaught.push(what.what.clone());
    }
    fn awaitable(&self) -> Option<Arc<dyn AsyncMempool>> {
        Some(Arc::new(self.clone()))
    }
}

fn now<T: Send + 'static>(value: T) -> Pending<T> {
    Box::pin(std::future::ready(Some(value)))
}

struct Slot<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

/// An answer another thread sets; signals `asked` on its first poll after registering the waker.
struct Later<T> {
    slot: Arc<Mutex<Slot<T>>>,
    asked: Option<mpsc::Sender<()>>,
}

/// `f` of what `answer` receives, once it does; signals `asked` on the first poll.
fn later<A: Send + 'static, T: Send + 'static>(
    asked: mpsc::Sender<()>,
    answer: mpsc::Receiver<A>,
    f: impl FnOnce(A) -> T + Send + 'static,
) -> Pending<T> {
    let slot = Arc::new(Mutex::new(Slot {
        value: None,
        waker: None,
    }));
    let setter = Arc::clone(&slot);
    std::thread::spawn(move || {
        let Ok(value) = answer.recv() else {
            return;
        };
        let mut slot = setter.lock().unwrap();
        slot.value = Some(f(value));
        if let Some(waker) = slot.waker.take() {
            waker.wake();
        }
    });
    Box::pin(Later {
        slot,
        asked: Some(asked),
    })
}

impl<T> Future for Later<T> {
    type Output = Option<T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut slot = this.slot.lock().unwrap();
        match slot.value.take() {
            Some(value) => Poll::Ready(Some(value)),
            None => {
                slot.waker = Some(cx.waker().clone());
                drop(slot);
                if let Some(asked) = this.asked.take() {
                    asked.send(()).unwrap();
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncMempool for Pool {
    fn coins(&self, outpoints: Vec<OutPoint>) -> Pending<Vec<Option<ViewCoin>>> {
        let mut book = self.book();
        book.calls.push(Call::Coins(outpoints.clone()));
        now(outpoints.iter().map(|o| book.coins.get(o).cloned()).collect())
    }

    fn instantsend_locked(&self, txids: Vec<TxHash>) -> Pending<Answer<Vec<bool>>> {
        let mut book = self.book();
        book.calls.push(Call::Locks(txids.clone()));
        now(txids.iter().map(|t| book.locked(t)).collect())
    }

    fn test_accept(&self, tx: Transaction) -> Pending<Answer<Option<i64>>> {
        let mut book = self.book();
        let id = txid(&tx);
        book.calls.push(Call::TestAccept(id));
        if let Some(&thrown) = book.failing_accepts.get(&id) {
            return now(Err(Unavailable::new(THROWN, thrown)));
        }
        let Some((asked, answer)) = book.gate.take() else {
            return now(Ok(book.accept(&id)));
        };
        later(asked, answer, Ok)
    }

    fn coins_then_test_accept(
        &self,
        outpoints: Vec<OutPoint>,
        tx: Transaction,
        wanted: Wanted,
    ) -> Pending<(Vec<Option<ViewCoin>>, Option<Answer<Option<i64>>>)> {
        let pool = self.clone();
        Box::pin(async move {
            let coins = AsyncMempool::coins(&pool, outpoints).await?;
            let fee = match wanted(&coins) {
                true => Some(AsyncMempool::test_accept(&pool, tx).await?),
                false => None,
            };
            Some((coins, fee))
        })
    }

    /// The one admission's two steps, each recorded.
    fn submit_if_sane_fee(&self, tx: Transaction) -> Pending<Answer<bool>> {
        let pool = self.clone();
        Box::pin(async move {
            match AsyncMempool::test_accept(&pool, tx.clone()).await? {
                Ok(Some(fee)) if fee <= MAX_RAW_TX_FEE => pool.take(tx).await,
                Ok(_) => Some(Ok(false)),
                Err(what) => Some(Err(what)),
            }
        })
    }

    fn prioritise(&self, txid: TxHash, fee_delta: i64) -> Pending<()> {
        let mut book = self.book();
        book.calls.push(Call::Prioritise(txid, fee_delta));
        *book.deltas.entry(txid).or_default() += fee_delta;
        now(())
    }
}

type Server =
    CoinJoinServer<HostChain, FakeMnLists, FakeActiveMn, Pool, FakePeerSink, Clock, FakeRandom>;

fn script(tag: u8) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend([tag; 20]);
    s.extend([0x88, 0xac]);
    s
}

fn input_secret(tag: u8) -> SecretKey {
    SecretKey::from_secret_bytes([tag; 32]).unwrap()
}

fn input_script(tag: u8) -> Vec<u8> {
    let key = input_secret(tag);
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend(hash160(&PublicKey::from_secret_key(&key).serialize()));
    script.extend([0x88, 0xac]);
    script
}

fn entry_prevout(tag: u8) -> OutPoint {
    OutPoint::new(TxHash::from([50 + tag; 32]), 0)
}

fn signed_input(tx: &Transaction, tag: u8) -> TxIn {
    let prevout = entry_prevout(tag);
    let index = tx.inputs().iter().position(|i| i.prevout() == prevout).unwrap();
    let hash = signature_hash(&input_script(tag), tx, index, 0x81);
    let mut signature = secp256k1::ecdsa::sign(Message::from_digest(hash), &input_secret(tag))
        .serialize_der()
        .to_vec();
    signature.push(0x81);
    let mut script_sig = Vec::new();
    push_data(&mut script_sig, &signature);
    push_data(&mut script_sig, &PublicKey::from_secret_key(&input_secret(tag)).serialize());
    TxIn::new(prevout, script_sig.into(), tx.inputs()[index].sequence())
}

fn collateral(tag: u8) -> (Transaction, OutPoint) {
    let tx = collateral_of(tag, 1);
    let prevout = tx.inputs()[0].prevout();
    (tx, prevout)
}

/// A collateral spending `inputs` coins of `tag`'s funding transaction.
fn collateral_of(tag: u8, inputs: u32) -> Transaction {
    Transaction::new(
        2,
        TxType::Spend,
        (0..inputs)
            .map(|n| {
                TxIn::new(OutPoint::new(TxHash::from([tag; 32]), n), Vec::new().into(), u32::MAX)
            })
            .collect(),
        vec![TxOut::from_duffs(10_000, script(tag).into())],
        0,
        Vec::new(),
    )
}

fn entry(tag: u8, outputs: usize) -> DsEntry {
    DsEntry::new(
        vec![TxIn::new(entry_prevout(tag), Vec::new().into(), u32::MAX)],
        collateral(tag).0,
        (0..outputs)
            .map(|n| TxOut::from_duffs(SMALLEST_DENOMINATION, script(tag + 10 + n as u8).into()))
            .collect(),
    )
}

fn server(pool: Pool, clock: Clock) -> Server {
    let active = FakeActiveMn::default();
    let mut mns = FakeMnLists::default();
    let mn = MixingMasternode {
        pro_tx_hash: TxHash::from([9; 32]),
        collateral: active.outpoint,
        operator_key: dash_dml::testkit::numbered(7).cold.pub_key_operator.get(),
    };
    mns.by_collateral.insert(active.outpoint, mn.clone());
    mns.valid.insert(TxHash::from([9; 32]), mn);
    mns.enabled = 10;
    let limits = PoolLimits {
        min_participants: 2,
        max_participants: 2,
    };
    CoinJoinServer::new(
        limits,
        HostChain,
        mns,
        active,
        pool,
        FakePeerSink::default(),
        clock,
        FakeRandom::default(),
        MixingCounters::default(),
        Arc::new(DstxRuntime::new(limits)),
    )
}

fn encode(value: &impl BaseCodec) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

struct Rig {
    sim: Sim,
    shared: SharedServer<Server>,
    pool: Pool,
    clock: Clock,
    peers: Vec<SimPeer>,
}

/// A masternode's shared server on the sim with two peers; each tag's collateral and entry coin
/// are in the pool's view, and each collateral pays [`COLLATERAL_FEE`].
fn rig() -> Rig {
    let pool = Pool::default();
    for tag in 1..=2 {
        let (tx, prevout) = collateral(tag);
        let mut book = pool.book();
        book.coins.insert(
            prevout,
            ViewCoin {
                out: TxOut::from_duffs(20_000, script(tag).into()),
                in_mempool: false,
            },
        );
        book.coins.insert(
            entry_prevout(tag),
            ViewCoin {
                out: TxOut::from_duffs(SMALLEST_DENOMINATION, input_script(tag).into()),
                in_mempool: false,
            },
        );
        book.fees.insert(txid(&tx), COLLATERAL_FEE);
    }
    let clock = Clock::default();
    let shared = SharedServer::new(server(pool.clone(), clock.clone()));
    let params =
        Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let mut identity = local_identity(&params, &IdentityOptions::new()).unwrap();
    identity.masternode = true;
    let mut registry = Registry::new();
    registry.register(Box::new(shared.clone()));
    let mut sim = Sim::with(
        params,
        identity,
        ProcessorOptions::default(),
        registry,
        Seams::default(),
        |_| {},
    );
    sim.chain.set_ibd(false);
    let peers = (1..=2)
        .map(|n| {
            let p = sim
                .accept_from(n, dash_p2p::NetAddr::ipv4([10, 0, 0, n]), Permissions::NONE)
                .unwrap();
            sim.handshake(&p, PeerVersionMsg::v24(SIM_START));
            sim.pass();
            sim.sent(&p);
            shared.lock().peers_mut().connected.insert(p.handle.addr().service.clone());
            p
        })
        .collect();
    Rig {
        sim,
        shared,
        pool,
        clock,
        peers,
    }
}

impl Rig {
    fn service(&self, n: usize) -> Service {
        self.peers[n].handle.addr().service.clone()
    }

    fn send(&mut self, n: usize, cmd: &str, payload: Vec<u8>) {
        self.sim.admitted(&self.peers[n], cmd, payload).unwrap();
    }

    fn dsa(&mut self, n: usize) {
        let tag = n as u8 + 1;
        self.dsa_with(n, collateral(tag).0);
    }

    fn dsa_with(&mut self, n: usize, collateral: Transaction) {
        self.send(n, DSA, encode(&DsAccept::new(16, collateral, Some(0))));
    }

    /// A collateral with `inputs` usable coins, paying [`COLLATERAL_FEE`].
    fn fund_collateral(&self, tag: u8, inputs: u32) -> Transaction {
        let tx = collateral_of(tag, inputs);
        let mut book = self.pool.book();
        for input in tx.inputs() {
            let out = TxOut::from_duffs(20_000, script(tag).into());
            book.coins.insert(
                input.prevout(),
                ViewCoin {
                    out,
                    in_mempool: false,
                },
            );
        }
        book.fees.insert(txid(&tx), COLLATERAL_FEE);
        tx
    }

    /// An entry input of `tag`, its coin in the pool's view.
    fn fund_input(&self, tag: u8) -> TxIn {
        let out = TxOut::from_duffs(SMALLEST_DENOMINATION, input_script(tag).into());
        self.pool.book().coins.insert(
            entry_prevout(tag),
            ViewCoin {
                out,
                in_mempool: false,
            },
        );
        TxIn::new(entry_prevout(tag), Vec::new().into(), u32::MAX)
    }

    /// Peer `n`'s `dsc` messages.
    fn completions(&self, n: usize) -> Vec<i32> {
        let decode = |bytes: Vec<u8>| DsComplete::decode(&mut &bytes[..]).unwrap().message();
        self.pushed(n, "dsc").into_iter().map(decode).collect()
    }

    /// How often `MSG_DSTX` for `id` was relayed.
    fn dstx_invs(&self, id: TxHash) -> usize {
        let server = self.shared.lock();
        let calls = server.peers().calls.iter();
        calls
            .filter(|c| matches!(c, PeerCall::RelayTxInv(inv) if inv.inv_hash() == id.into()))
            .count()
    }

    /// The messages pushed to peer `n` with `command`.
    fn pushed(&self, n: usize, command: &str) -> Vec<Vec<u8>> {
        let to = self.service(n);
        let server = self.shared.lock();
        let calls = server.peers().calls.iter();
        calls
            .filter_map(|call| match call {
                PeerCall::PushToAddr(peer, msg)
                    if *peer == to && msg.command.as_str() == command =>
                {
                    Some(msg.payload.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// Peer `n`'s statuses as (`status_update`, `message_id`).
    fn statuses(&self, n: usize) -> Vec<(i32, i32)> {
        let decode = |bytes: Vec<u8>| DsStatusUpdate::decode(&mut &bytes[..]).unwrap();
        let pushed = self.pushed(n, "dssu").into_iter().map(decode);
        pushed.map(|s| (s.status_update(), s.message_id())).collect()
    }

    fn relayed(&self) -> Vec<TxHash> {
        let server = self.shared.lock();
        let calls = server.peers().calls.iter();
        calls
            .filter_map(|call| match call {
                PeerCall::RelayTransaction(id) => Some(*id),
                _ => None,
            })
            .collect()
    }

    /// Both peers' collaterals accepted, the queue completed and both entries added; returns
    /// each peer's signed input and the signed final transaction.
    fn signing(&mut self) -> (Vec<TxIn>, Transaction) {
        self.dsa(0);
        self.dsa(1);
        self.shared.tick(false);
        assert_eq!(self.shared.info().state, PoolState::AcceptingEntries);
        for n in 0..2 {
            self.send(n, DSI, encode(&entry(n as u8 + 1, 1)));
        }
        assert_eq!(self.shared.info().state, PoolState::Signing);
        let unsigned = self.shared.lock().session().final_tx().clone();
        let signed: Vec<TxIn> = (1..=2).map(|tag| signed_input(&unsigned, tag)).collect();
        let inputs = unsigned
            .inputs()
            .iter()
            .map(|i| signed.iter().find(|s| s.prevout() == i.prevout()).unwrap().clone())
            .collect();
        let final_tx = Transaction::new(
            unsigned.version(),
            unsigned.tx_type(),
            inputs,
            unsigned.outputs().clone(),
            unsigned.lock_time(),
            unsigned.extra_payload().clone(),
        );
        (signed, final_tx)
    }

    fn sign(&mut self, signed: Vec<TxIn>) {
        for (n, input) in signed.into_iter().enumerate() {
            self.send(n, DSS, encode(&DsSignedInputs::new(vec![input])));
        }
    }
}

const ACCEPTED: i32 = 1;
const REJECTED: i32 = 0;

fn assert_no_blocking_call(pool: &Pool) {
    let calls = pool.calls();
    assert!(!calls.iter().any(|c| matches!(c, Call::Blocking(_))), "{calls:?}");
}

#[test]
fn dsa_collateral_is_test_accepted_with_the_sane_fee_cap() {
    for (fee, expect) in [
        (Some(COLLATERAL_FEE), (ACCEPTED, PoolMessage::MsgNoErr)),
        (None, (REJECTED, PoolMessage::ErrInvalidCollateral)),
        (Some(MAX_RAW_TX_FEE + 1), (REJECTED, PoolMessage::ErrInvalidCollateral)),
    ] {
        let mut r = rig();
        let (tx, prevout) = collateral(1);
        let id = txid(&tx);
        match fee {
            Some(fee) => r.pool.book().fees.insert(id, fee).map(drop),
            None => r.pool.book().refused.insert(id).then_some(()),
        };
        r.dsa(0);
        assert_eq!(r.statuses(0), vec![(expect.0, expect.1 as i32)], "{fee:?}");
        assert_eq!(r.pool.calls(), vec![Call::Coins(vec![prevout]), Call::TestAccept(id)]);
        assert!(r.pool.book().pooled.is_empty());
        let state = if expect.0 == ACCEPTED {
            PoolState::Queue
        } else {
            PoolState::Idle
        };
        assert_eq!(r.shared.info().state, state);
    }
}

#[test]
fn final_mix_is_committed_only_after_its_priority_bump() {
    let mut r = rig();
    let (signed, final_tx) = r.signing();
    let id = txid(&final_tx);
    // The mix pays no fee: the pool refuses it below the relay floor.
    assert_eq!(r.pool.book().accept(&id), None);
    r.pool.book().calls.clear();
    r.sign(signed);
    let calls = r.pool.calls();
    assert_eq!(
        calls[..3],
        [Call::Prioritise(id, COIN / 10), Call::TestAccept(id), Call::Submit(id)]
    );
    assert_eq!(r.pool.book().pooled.first(), Some(&id));
    let of_mix = |c: &&Call| match c {
        Call::Prioritise(t, _) | Call::TestAccept(t) | Call::Submit(t) => *t == id,
        _ => false,
    };
    assert_eq!(calls.iter().filter(of_mix).count(), 3, "{calls:?}");
    assert!(r.shared.lock().dstx().contains(&id));
    assert_eq!(r.dstx_invs(id), 1);
    for n in 0..2 {
        assert_eq!(r.completions(n), vec![PoolMessage::MsgSuccess as i32]);
    }
    assert_eq!(r.shared.info().state, PoolState::Idle);
    r.shared.tick(false);
    assert_eq!(r.pool.calls().iter().filter(of_mix).count(), 3);
    assert_eq!(r.dstx_invs(id), 1);
    assert_no_blocking_call(&r.pool);
}

#[test]
fn final_mix_over_the_fee_cap_is_not_submitted() {
    let mut r = rig();
    let (signed, final_tx) = r.signing();
    let id = txid(&final_tx);
    r.pool.book().fees.insert(id, MAX_RAW_TX_FEE + 1);
    r.pool.book().calls.clear();
    r.sign(signed);
    let calls = r.pool.calls();
    assert_eq!(calls[..2], [Call::Prioritise(id, COIN / 10), Call::TestAccept(id)]);
    assert!(!calls.contains(&Call::Submit(id)), "{calls:?}");
    assert!(!r.pool.book().pooled.contains(&id));
    for n in 0..2 {
        let complete = r.pushed(n, "dsc").pop().expect("dsc");
        let complete = DsComplete::decode(&mut &complete[..]).unwrap();
        assert_eq!(complete.message(), PoolMessage::ErrInvalidTx as i32);
    }
}

#[test]
fn consumed_dsi_collateral_is_relayed_only_on_a_successful_submit() {
    for submit in [true, false] {
        let mut r = rig();
        r.dsa(0);
        r.dsa(1);
        r.shared.tick(false);
        let (tx, _) = collateral(1);
        let id = txid(&tx);
        if !submit {
            r.pool.book().failing_submits.insert(id);
        }
        r.pool.book().calls.clear();
        // One input and two outputs is no mix shape: the collateral is charged.
        r.send(0, DSI, encode(&entry(1, 2)));
        assert_eq!(r.statuses(0).pop(), Some((REJECTED, PoolMessage::ErrSizeMismatch as i32)));
        let calls = r.pool.calls();
        assert_eq!(&calls[calls.len() - 2..], [Call::TestAccept(id), Call::Submit(id)]);
        assert_eq!(
            r.relayed(),
            if submit {
                vec![id]
            } else {
                vec![]
            },
            "submit={submit}"
        );
        assert_no_blocking_call(&r.pool);
    }
}

#[test]
fn tick_consumes_a_timed_out_collateral_only_through_a_sane_fee_submit() {
    for (fee, submit, relay) in [
        (Some(COLLATERAL_FEE), true, true),
        (Some(COLLATERAL_FEE), false, false),
        (Some(MAX_RAW_TX_FEE + 1), true, false),
        (None, true, false),
    ] {
        let mut r = rig();
        r.dsa(0);
        r.dsa(1);
        r.shared.tick(false);
        r.send(1, DSI, encode(&entry(2, 1)));
        let (tx, _) = collateral(1);
        let id = txid(&tx);
        {
            let mut book = r.pool.book();
            match fee {
                Some(fee) => drop(book.fees.insert(id, fee)),
                None => drop(book.refused.insert(id)),
            }
            if !submit {
                book.failing_submits.insert(id);
            }
            book.calls.clear();
        }
        r.clock.0.store(31, Ordering::SeqCst);
        r.shared.tick(false);
        assert_eq!(r.shared.info().state, PoolState::Idle);
        let sane = fee.is_some_and(|fee| fee <= MAX_RAW_TX_FEE);
        let mut expect = vec![Call::TestAccept(id)];
        if sane {
            expect.push(Call::Submit(id));
        }
        assert_eq!(r.pool.calls(), expect, "{fee:?} {submit}");
        assert_eq!(
            r.relayed(),
            if relay {
                vec![id]
            } else {
                vec![]
            },
            "{fee:?} {submit}"
        );
        assert_no_blocking_call(&r.pool);
    }
}

fn submit(block: &Arc<Block>) -> BlockSubmit {
    BlockSubmit {
        block: Arc::clone(block),
        hash: block.hash(),
        force: false,
        from: -1,
        merkle_checked: false,
    }
}

/// Polls `w` until it is ready or `patience` passes.
fn ready_within(
    w: &mut BlockWait,
    patience: Duration,
) -> Option<Result<BlockOutcome, Interrupted>> {
    let deadline = Instant::now() + patience;
    loop {
        if let Poll::Ready(r) = w.0.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            return Some(r);
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Runs `f` on its own thread; `None` when it has not answered within `patience`.
fn within<T: Send + 'static>(
    patience: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || drop(tx.send(f())));
    rx.recv_timeout(patience).ok()
}

/// While an admission waits on its test-accept, V's block still completes (msghand drains its
/// signals) and the server's lock and the other peer's state are free. Other peers' messages
/// wait for the admission, as Core's msghand waits on its inline ATMP.
#[test]
fn a_pending_admission_lets_v_progress_and_frees_the_server_lock() {
    let mut r = rig();
    let (asked, asked_rx) = mpsc::channel();
    let (answer, answer_rx) = mpsc::channel();
    r.pool.book().gate = Some((asked, answer_rx));
    r.sim.chain.spawn_v();
    let (shared, chain, server) =
        (Arc::clone(&r.sim.shared), Arc::clone(&r.sim.chain), r.shared.clone());
    let other = r.peers[1].handle.clone();
    let (done_tx, done) = mpsc::channel();
    let msghand = std::thread::spawn(move || {
        r.dsa(0);
        done_tx.send(()).unwrap();
        r
    });
    asked_rx.recv_timeout(PATIENCE).expect("the collateral's test-accept was asked for");
    // V delivers a block: it waits until msghand has drained its `BlockChecked`.
    shared.block_checked(BlockHash::from_lendian([9; 32]), None, false);
    chain.republish();
    let block = &SimChain::build_blocks(&chain.genesis(), 1, 150, 3)[0];
    let mut wait = chain.process_block(submit(block)).unwrap();
    let delivered = ready_within(&mut wait, Duration::from_secs(10));
    let stats = within(Duration::from_secs(10), move || shared.node_state_stats(&other).is_some());
    let info = within(Duration::from_secs(10), move || server.info().state);
    let still_pending = done.try_recv().is_err();
    answer.send(Some(COLLATERAL_FEE)).unwrap();
    assert!(matches!(delivered, Some(Ok(o)) if o.new_block), "V stalled on msghand");
    assert_eq!(stats, Some(true), "the other peer's state was held");
    assert_eq!(info, Some(PoolState::Idle), "the server's lock was held");
    assert!(still_pending, "the admission finished before its answer");
    done.recv_timeout(PATIENCE).expect("the admission completed");
    let mut r = msghand.join().unwrap();
    assert_eq!(r.statuses(0), vec![(ACCEPTED, PoolMessage::MsgNoErr as i32)]);
    r.dsa(1);
    assert_eq!(r.statuses(1), vec![(ACCEPTED, PoolMessage::MsgNoErr as i32)]);
    assert_eq!(r.shared.info().state, PoolState::Queue);
}

/// Peer `n`'s last statuses are its entry's acceptance, then the session's relayed status.
fn assert_entry_added(r: &Rig, n: usize) {
    let added =
        [(ACCEPTED, PoolMessage::MsgEntriesAdded as i32), (ACCEPTED, PoolMessage::MsgNoErr as i32)];
    let statuses = r.statuses(n);
    assert!(statuses.ends_with(&added), "{statuses:?}");
}

#[test]
fn a_two_input_dsi_is_admitted() {
    let mut r = rig();
    let second = r.fund_input(3);
    r.dsa(0);
    r.dsa(1);
    r.shared.tick(false);
    let two = DsEntry::new(
        vec![TxIn::new(entry_prevout(1), Vec::new().into(), u32::MAX), second],
        collateral(1).0,
        entry(1, 2).outputs().clone(),
    );
    r.send(0, DSI, encode(&two));
    assert_entry_added(&r, 0);
}

/// An admitted entry's calls: its coins, the collateral's first (v24.0.6 coinjoin.cpp:483-505, then
/// :377-393), and the collateral's test-accept.
fn entry_calls(collateral: &Transaction, inputs: &[TxIn]) -> Vec<Call> {
    let outpoints = collateral.inputs().iter().chain(inputs).map(TxIn::prevout).collect();
    vec![Call::Coins(outpoints), Call::TestAccept(txid(collateral))]
}

#[test]
fn a_full_entry_and_its_collateral_are_read_in_one_call() {
    let mut r = rig();
    let collateral = r.fund_collateral(30, 1);
    let inputs: Vec<TxIn> = (10..10 + ENTRY_MAX_SIZE as u8).map(|tag| r.fund_input(tag)).collect();
    let outputs = (0..ENTRY_MAX_SIZE as u8)
        .map(|n| TxOut::from_duffs(SMALLEST_DENOMINATION, script(100 + n).into()))
        .collect();
    r.dsa_with(0, collateral.clone());
    r.dsa(1);
    r.shared.tick(false);
    assert_eq!(r.shared.info().state, PoolState::AcceptingEntries);
    r.pool.book().calls.clear();
    let full = DsEntry::new(inputs.clone(), collateral.clone(), outputs);
    r.send(0, DSI, encode(&full));
    assert_entry_added(&r, 0);
    assert_eq!(r.pool.calls(), entry_calls(&collateral, &inputs));
    r.send(1, DSI, encode(&entry(2, 1)));
    assert_eq!(r.shared.info().state, PoolState::Signing);
    assert_eq!(r.shared.lock().session().final_tx().inputs().len(), ENTRY_MAX_SIZE + 1);
}

/// A ten-input promotion fits the admission run bound, with its coins confirmed and with every one
/// of them in the mempool, whose locks are read one at a time after the test-accept.
// Core: v24.0.6 coinjoin.cpp:377-393
#[test]
fn a_ten_input_promotion_entry_is_admitted_within_the_run_bound() {
    let mut r = rig();
    let collaterals = [r.fund_collateral(30, 1), r.fund_collateral(31, 1)];
    let denom = amount_to_denomination(SMALLEST_DENOMINATION);
    for (peer, collateral) in collaterals.iter().enumerate() {
        let accept = DsAccept::new(denom, collateral.clone(), Some(FLAG_PROMOTION));
        r.send(peer, DSA, encode(&accept));
    }
    r.shared.tick(false);
    assert_eq!(r.shared.info().state, PoolState::AcceptingEntries);

    for (peer, collateral) in collaterals.into_iter().enumerate() {
        let first_tag = 10 + peer as u8 * PROMOTION_RATIO as u8;
        let inputs: Vec<_> =
            (first_tag..first_tag + PROMOTION_RATIO as u8).map(|tag| r.fund_input(tag)).collect();
        let mut read = entry_calls(&collateral, &inputs);
        if peer == 1 {
            inputs.iter().for_each(|input| pool_coin(&r, &input.prevout(), true));
            read.extend(inputs.iter().map(|input| Call::Locks(vec![input.prevout().txid()])));
        }
        let larger = SMALLEST_DENOMINATION * i64::from(PROMOTION_RATIO);
        let output = TxOut::from_duffs(larger, script(100 + peer as u8).into());

        r.pool.book().calls.clear();
        r.send(peer, DSI, encode(&DsEntry::new(inputs, collateral, vec![output])));
        assert_entry_added(&r, peer);
        assert_eq!(r.pool.calls(), read);
    }
    assert_eq!(r.shared.info().state, PoolState::Signing);
}

/// An entry input whose coin is missing, or in the mempool without a lock, is refused as Core
/// refuses it, after the collateral's test-accept.
// Core: v24.0.6 coinjoin.cpp:377-393
#[test]
fn an_entry_with_an_unusable_input_is_refused_after_its_collateral() {
    for pooled in [false, true] {
        let mut r = rig();
        let collateral = r.fund_collateral(30, 1);
        r.dsa_with(0, collateral.clone());
        r.dsa(1);
        r.shared.tick(false);
        let inputs = vec![r.fund_input(10), r.fund_input(11)];
        let unusable = inputs[1].prevout();
        let mut read = entry_calls(&collateral, &inputs);
        if pooled {
            pool_coin(&r, &unusable, false);
            read.push(Call::Locks(vec![unusable.txid()]));
        } else {
            r.pool.book().coins.remove(&unusable);
        }
        r.pool.book().calls.clear();
        let outputs = (0..2)
            .map(|n| TxOut::from_duffs(SMALLEST_DENOMINATION, script(100 + n).into()))
            .collect();
        r.send(0, DSI, encode(&DsEntry::new(inputs, collateral, outputs)));
        assert_eq!(r.pool.calls(), read, "{pooled}");
        assert_eq!(
            r.statuses(0).last(),
            Some(&(REJECTED, PoolMessage::ErrMissingTx as i32)),
            "{pooled}"
        );
        assert_eq!(r.shared.lock().session().entries().len(), 0, "{pooled}");
    }
}

/// A collateral with more than one input or output is refused before any coin is read
/// (v24.0.6 coinjoin.cpp:465), each one funded and otherwise valid.
#[test]
fn a_dsa_with_a_multi_input_or_multi_output_collateral_reads_no_coin() {
    let mut r = rig();
    let one = r.fund_collateral(31, 1);
    let mut outputs = one.outputs().clone();
    outputs.push(TxOut::from_duffs(0, script(31).into()));
    let two_outputs =
        Transaction::new(2, TxType::Spend, one.inputs().clone(), outputs, 0, Vec::new());
    r.pool.book().fees.insert(txid(&two_outputs), COLLATERAL_FEE);
    for (i, collateral) in
        [r.fund_collateral(30, 2), r.fund_collateral(32, 3), two_outputs].into_iter().enumerate()
    {
        r.dsa_with(0, collateral);
        assert_eq!(r.statuses(0).len(), i + 1);
        assert_eq!(
            r.statuses(0).last(),
            Some(&(REJECTED, PoolMessage::ErrInvalidCollateral as i32))
        );
        assert_eq!(r.pool.calls(), vec![]);
        assert_eq!(r.shared.info().state, PoolState::Idle);
    }
}

/// A `dsi` whose collateral is not one of the session's is refused before anything is read, as
/// Core's AddEntry refuses it under `cs_coinjoin` (server.cpp:867-875).
#[test]
fn a_dsi_from_a_non_participant_reads_no_coin() {
    let mut r = rig();
    r.dsa(0);
    r.dsa(1);
    r.shared.tick(false);
    assert_eq!(r.shared.info().state, PoolState::AcceptingEntries);
    let stranger = r.fund_collateral(40, 1);
    let input = r.fund_input(40);
    r.pool.book().calls.clear();
    let entry = DsEntry::new(vec![input], stranger, entry(1, 1).outputs().clone());
    r.send(0, DSI, encode(&entry));
    assert_eq!(r.statuses(0).last(), Some(&(REJECTED, PoolMessage::ErrSession as i32)));
    assert_eq!(r.pool.calls(), vec![]);
    assert_eq!(r.shared.lock().session().entries().len(), 0);
}

/// Core's collateral loop returns at a missing coin (v24.0.6 coinjoin.cpp:484-490): one read, and
/// no test-accept.
#[test]
fn a_collateral_whose_input_is_missing_reads_one_coin() {
    let mut r = rig();
    let collateral = r.fund_collateral(30, 1);
    let first = collateral.inputs()[0].prevout();
    r.pool.book().coins.remove(&first);
    r.dsa_with(0, collateral);
    assert_eq!(r.statuses(0), vec![(REJECTED, PoolMessage::ErrInvalidCollateral as i32)]);
    assert_eq!(r.pool.calls(), vec![Call::Coins(vec![first])]);
    assert_eq!(r.shared.info().state, PoolState::Idle);
}

/// A collateral whose coin leaves less than the least fee is refused before the test-accept.
// Core: v24.0.6 coinjoin.cpp:496-505
#[test]
fn a_collateral_that_pays_too_little_is_not_test_accepted() {
    for short in [0, 1] {
        let mut r = rig();
        let collateral = r.fund_collateral(30, 1);
        let (first, id) = (collateral.inputs()[0].prevout(), txid(&collateral));
        let value = collateral.outputs()[0].value() + COLLATERAL_AMOUNT - short;
        r.pool.book().coins.get_mut(&first).unwrap().out =
            TxOut::from_duffs(value, script(30).into());
        r.dsa_with(0, collateral);
        let mut read = vec![Call::Coins(vec![first])];
        let answer = if short == 0 {
            read.push(Call::TestAccept(id));
            (ACCEPTED, PoolMessage::MsgNoErr as i32)
        } else {
            (REJECTED, PoolMessage::ErrInvalidCollateral as i32)
        };
        assert_eq!(r.statuses(0), vec![answer], "{short}");
        assert_eq!(r.pool.calls(), read, "{short}");
    }
}

/// An entry that names its collateral's coin is admitted, and one that names a coin twice repeats
/// its script, which costs the collateral. The coins are read in one call either way.
// Core: v24.0.6 coinjoin.cpp:351-357
#[test]
fn an_entry_that_repeats_a_coin_is_read_in_one_call() {
    for of_collateral in [false, true] {
        let mut r = rig();
        let collateral = r.fund_collateral(30, 1);
        let spent = collateral.inputs()[0].prevout();
        r.dsa_with(0, collateral.clone());
        r.dsa(1);
        r.shared.tick(false);
        let input = r.fund_input(10);
        let (second, outpoints) = if of_collateral {
            r.pool.book().coins.get_mut(&spent).unwrap().out =
                TxOut::from_duffs(SMALLEST_DENOMINATION, script(30).into());
            (collateral.inputs()[0].clone(), vec![spent, input.prevout()])
        } else {
            (input.clone(), vec![spent, input.prevout(), input.prevout()])
        };
        r.pool.book().calls.clear();
        let outputs = (0..2)
            .map(|n| TxOut::from_duffs(SMALLEST_DENOMINATION, script(100 + n).into()))
            .collect();
        let id = txid(&collateral);
        r.send(0, DSI, encode(&DsEntry::new(vec![input, second], collateral, outputs)));
        let calls = r.pool.calls();
        assert_eq!(calls[..2], [Call::Coins(outpoints), Call::TestAccept(id)]);
        if of_collateral {
            assert_eq!(calls.len(), 2);
            assert_entry_added(&r, 0);
        } else {
            assert_eq!(calls[2..], [Call::TestAccept(id), Call::Submit(id)]);
            let refused = (REJECTED, PoolMessage::ErrAlreadyHave as i32);
            assert_eq!(r.statuses(0).last(), Some(&refused));
        }
    }
}

/// Moves `prevout`'s coin to the mempool, `locked` or not.
fn pool_coin(r: &Rig, prevout: &OutPoint, locked: bool) {
    let mut book = r.pool.book();
    book.coins.get_mut(prevout).unwrap().in_mempool = true;
    if locked {
        book.locked.insert(prevout.txid());
    }
}

/// A collateral spending `tag`'s single mempool coin, `locked` or not.
fn pooled_collateral(r: &Rig, tag: u8, locked: bool) -> Transaction {
    let collateral = r.fund_collateral(tag, 1);
    pool_coin(r, &collateral.inputs()[0].prevout(), locked);
    collateral
}

/// A collateral spending an InstantSend-locked mempool coin is valid; the lock is read with the
/// coin, before the test-accept (coinjoin.cpp:482-483).
#[test]
fn a_dsa_whose_collateral_spends_a_locked_pool_coin_is_accepted() {
    let mut r = rig();
    let collateral = pooled_collateral(&r, 30, true);
    let prevout = collateral.inputs()[0].prevout();
    r.dsa_with(0, collateral.clone());
    assert_eq!(r.statuses(0), vec![(ACCEPTED, PoolMessage::MsgNoErr as i32)]);
    let read = vec![
        Call::Coins(vec![prevout]),
        Call::Locks(vec![prevout.txid()]),
        Call::TestAccept(txid(&collateral)),
    ];
    assert_eq!(r.pool.calls(), read);
    assert_eq!(r.shared.info().state, PoolState::Queue);
}

/// A collateral spending an unlocked mempool coin is refused, with no test-accept.
// Core: coinjoin/coinjoin.cpp:480-486
#[test]
fn a_dsa_whose_collateral_spends_an_unlocked_pool_coin_is_refused() {
    let mut r = rig();
    let collateral = pooled_collateral(&r, 30, false);
    let prevout = collateral.inputs()[0].prevout();
    r.dsa_with(0, collateral);
    assert_eq!(r.statuses(0), vec![(REJECTED, PoolMessage::ErrInvalidCollateral as i32)]);
    assert_eq!(r.pool.calls(), vec![Call::Coins(vec![prevout]), Call::Locks(vec![prevout.txid()])]);
    assert_eq!(r.shared.info().state, PoolState::Idle);
}

/// BL-1198 G3: a collateral whose pool coin's lock read throws, read awaited or in a blocking
/// call: the `dsa` ends with no reply, no test-accept and nothing reported as uncaught.
// Core: v24.0.6 src/coinjoin/coinjoin.cpp:487; src/net_processing.cpp:5945
#[test]
fn a_dsa_whose_collateral_lock_read_throws_is_dropped() {
    for blocking in [false, true] {
        let mut r = rig();
        let collateral = pooled_collateral(&r, 30, false);
        let prevout = collateral.inputs()[0].prevout();
        r.pool.book().lock_faults.insert(prevout.txid());
        let read = if blocking {
            let dsa = DsAccept::new(16, collateral, Some(0));
            let from = r.service(0);
            r.shared.lock().process_dsa(from, dash_p2p::ProtocolVersion::V24_0, &dsa);
            vec![Call::Blocking("coin"), Call::Blocking("lock")]
        } else {
            r.dsa_with(0, collateral);
            vec![Call::Coins(vec![prevout]), Call::Locks(vec![prevout.txid()])]
        };
        assert_eq!(r.statuses(0), vec![], "{blocking}");
        assert_eq!(r.pool.calls(), read, "{blocking}");
        assert_eq!(r.shared.info().state, PoolState::Idle);
        assert!(r.pool.book().uncaught.is_empty());
    }
}

/// BL-1198 G4: a timed-out collateral the tick charges, whose test-accept meets a failed
/// InstantSend read: thrown, nothing on the scheduler catches it and the node ends once; the
/// evo state's answer keeps its log line.
// Core: v24.0.6 src/coinjoin/server.cpp:722, :1366-1368
#[test]
fn a_thrown_test_accept_in_the_ticks_charge_is_uncaught() {
    for thrown in [true, false] {
        let mut r = rig();
        r.dsa(0);
        r.dsa(1);
        r.shared.tick(false);
        r.send(1, DSI, encode(&entry(2, 1)));
        let id = txid(&collateral(1).0);
        {
            let mut book = r.pool.book();
            book.failing_accepts.insert(id, thrown);
            book.calls.clear();
        }
        r.clock.0.store(31, Ordering::SeqCst);
        r.shared.tick(false);
        assert_eq!(r.shared.info().state, PoolState::Idle);
        assert_eq!(r.pool.calls(), vec![Call::TestAccept(id)], "{thrown}");
        assert_eq!(r.relayed(), vec![], "{thrown}");
        let uncaught = if thrown {
            vec![THROWN.to_owned()]
        } else {
            vec![]
        };
        assert_eq!(r.pool.book().uncaught, uncaught);
        r.pool.book().failing_accepts.clear();
        r.dsa(0);
        assert_eq!(r.statuses(0).pop(), Some((ACCEPTED, PoolMessage::MsgNoErr as i32)));
    }
}

/// Whether the session's final transaction carries every signature.
fn signed_through(r: &Rig) -> bool {
    let server = r.shared.lock();
    server.session().final_tx().inputs().iter().all(|i| !i.script_sig().as_bytes().is_empty())
}

/// BL-1203 G1: the final commit's test-accept meets a failed read, thrown or the evo state's,
/// awaited or in a blocking call: the `dss` keeps its signatures, so the session stays signing
/// and complete, with no completion and nothing uncaught.
// Core: v24.0.6 src/coinjoin/server.cpp:241-266, :453-454; src/net_processing.cpp:5945
#[test]
fn a_dss_whose_commit_throws_keeps_its_signatures() {
    for (blocking, thrown) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut r = rig();
        let (signed, final_tx) = r.signing();
        r.pool.book().failing_accepts.insert(txid(&final_tx), thrown);
        if blocking {
            for (n, input) in signed.into_iter().enumerate() {
                let from = r.service(n);
                r.shared.lock().process_dss(from, SignedInputs::Inputs(vec![input]));
            }
        } else {
            r.sign(signed);
        }
        assert_eq!(r.shared.info().state, PoolState::Signing, "{blocking} {thrown}");
        assert!(signed_through(&r), "{blocking} {thrown}");
        assert!(r.completions(0).is_empty() && r.completions(1).is_empty());
        assert!(r.pool.book().uncaught.is_empty());
        assert!(r.pool.book().pooled.is_empty());
    }
}

/// A signing session whose last `dss` met a commit whose test-accept failed, thrown or the evo
/// state's; its final transaction's id.
fn dss_commit_failed(thrown: bool) -> (Rig, TxHash) {
    let mut r = rig();
    let (signed, final_tx) = r.signing();
    let id = txid(&final_tx);
    r.pool.book().failing_accepts.insert(id, thrown);
    r.sign(signed);
    (r, id)
}

/// The shared tick, or the host's own server's.
fn tick(r: &Rig, shared: bool) {
    if shared {
        r.shared.tick(false);
    } else {
        r.shared.lock().tick(false);
    }
}

/// BL-1203 G2: after a `dss` whose commit failed, the next shared tick commits with Core's second
/// priority bump, awaited outside the server's lock, and the mix completes.
// Core: v24.0.6 src/coinjoin/server.cpp:349, :453-454, :1366-1368
#[test]
fn the_tick_commits_a_session_whose_dss_commit_failed() {
    for thrown in [true, false] {
        let (r, id) = dss_commit_failed(thrown);
        r.pool.book().failing_accepts.clear();
        r.pool.book().calls.clear();
        r.shared.tick(false);
        let calls = r.pool.calls();
        assert_eq!(
            calls[..3],
            [Call::Prioritise(id, COIN / 10), Call::TestAccept(id), Call::Submit(id)]
        );
        assert_eq!(r.pool.book().deltas[&id], 2 * (COIN / 10));
        assert_eq!(r.pool.book().pooled.first(), Some(&id));
        assert!(r.shared.lock().dstx().contains(&id));
        for n in 0..2 {
            assert_eq!(r.completions(n), vec![PoolMessage::MsgSuccess as i32], "{thrown}");
        }
        assert_eq!(r.shared.info().state, PoolState::Idle);
        assert_no_blocking_call(&r.pool);
    }
}

/// BL-1203 G3: the tick's commit meets a thrown read, on the shared tick (awaited outside the
/// lock) or the host's own server: nothing on the scheduler catches it, the session is not reset,
/// and the commit is no longer in flight.
// Core: v24.0.6 src/coinjoin/server.cpp:349, :1366-1368; src/util/thread.cpp:16-25
#[test]
fn a_thrown_commit_on_the_tick_is_uncaught() {
    for shared in [true, false] {
        let (r, id) = dss_commit_failed(true);
        r.pool.book().calls.clear();
        tick(&r, shared);
        assert_eq!(r.pool.book().uncaught, vec![THROWN.to_owned()], "{shared}");
        let calls = if shared {
            vec![Call::Prioritise(id, COIN / 10), Call::TestAccept(id)]
        } else {
            vec![Call::Blocking("prioritise")]
        };
        assert_eq!(r.pool.calls(), calls, "{shared}");
        assert_eq!(r.shared.info().state, PoolState::Signing);
        assert!(signed_through(&r));
        r.pool.book().failing_accepts.clear();
        tick(&r, shared);
        assert_eq!(r.shared.info().state, PoolState::Idle, "{shared}");
    }
}

/// BL-1203 r1 m-1: the shared tick awaits its commit outside the server's lock: while the
/// commit's test-accept is pending the server answers, a `dss` sent meanwhile is dropped
/// (`cs_check_pool`), and the released answer completes the mix.
// Core: v24.0.6 src/coinjoin/server.cpp:292, :349, :1366-1368
#[test]
fn the_ticks_commit_is_awaited_outside_the_server_lock() {
    let (mut r, _) = dss_commit_failed(true);
    r.pool.book().failing_accepts.clear();
    let (asked, asked_rx) = mpsc::channel();
    let (answer, answer_rx) = mpsc::channel();
    r.pool.book().gate = Some((asked, answer_rx));
    let ticked = r.shared.clone();
    let tick = std::thread::spawn(move || ticked.tick(false));
    asked_rx.recv_timeout(PATIENCE).expect("the tick's commit test-accept was issued");
    let probe = r.shared.clone();
    assert_eq!(within(PATIENCE, move || probe.info().state), Some(PoolState::Signing));
    let resent = signed_input(r.shared.lock().session().final_tx(), 1);
    let statuses = r.statuses(0);
    r.pool.book().calls.clear();
    r.send(0, DSS, encode(&DsSignedInputs::new(vec![resent])));
    assert_eq!(r.pool.calls(), vec![]);
    assert_eq!(r.statuses(0), statuses);
    answer.send(Some(0)).unwrap();
    tick.join().unwrap();
    assert_eq!(r.completions(0), vec![PoolMessage::MsgSuccess as i32]);
    assert_eq!(r.shared.info().state, PoolState::Idle);
}

/// BL-1203 G4/G5: the tick's commit meets the evo state's failed read, past the signing timeout:
/// logged, the complete session is neither reset nor charged, and each tick retries until the
/// commit goes through. Core aborts on its scheduler there (DEC-2931 (2)).
// Core: v24.0.6 src/coinjoin/server.cpp:669-680, :705-711
#[test]
fn a_tick_commit_the_evo_state_cannot_answer_is_retried() {
    for shared in [true, false] {
        let (r, id) = dss_commit_failed(false);
        r.clock.0.store(1_000, Ordering::SeqCst);
        tick(&r, shared);
        tick(&r, shared);
        assert_eq!(r.shared.info().state, PoolState::Signing, "{shared}");
        assert!(signed_through(&r));
        assert!(r.relayed().is_empty() && r.pool.book().uncaught.is_empty());
        assert_eq!(r.pool.book().deltas[&id], 3 * (COIN / 10));
        r.pool.book().failing_accepts.clear();
        tick(&r, shared);
        assert_eq!(r.pool.book().pooled.first(), Some(&id), "{shared}");
        assert_eq!(r.completions(0), vec![PoolMessage::MsgSuccess as i32]);
        assert_eq!(r.shared.info().state, PoolState::Idle);
    }
}

/// After an honest commit the tick runs again: the next session opens, and the tick completes its
/// queue.
// Core: coinjoin/server.cpp:712-719 (the tick after `cs_check_pool` is released)
#[test]
fn the_tick_runs_again_after_an_honest_commit() {
    let mut r = rig();
    let (signed, _) = r.signing();
    r.sign(signed);
    assert_eq!(r.shared.info().state, PoolState::Idle);
    r.dsa(0);
    r.dsa(1);
    assert_eq!(r.shared.info().state, PoolState::Queue);
    r.shared.tick(false);
    assert_eq!(r.shared.info().state, PoolState::AcceptingEntries, "the tick still skips");
}

/// Gates the next submit; returns when it was issued and the release.
fn gate_submit(pool: &Pool) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (asked, asked_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    pool.book().submit_gate = Some((asked, release_rx));
    (asked_rx, release)
}

/// Peer `n` disconnects: the driver drops its pending admission once woken, and the server no
/// longer finds it.
fn disconnect(core: &NetCore, shared: &SharedServer<Server>, peer: &PeerHandle) {
    assert!(core.disconnect_by_id(peer.id()));
    shared.lock().peers_mut().connected.remove(&peer.addr().service);
}

#[test]
fn a_commit_whose_sender_disconnects_is_finished_by_the_next_tick() {
    let mut r = rig();
    let (signed, final_tx) = r.signing();
    let id = txid(&final_tx);
    r.send(1, DSS, encode(&DsSignedInputs::new(vec![signed[1].clone()])));
    let (issued, release) = gate_submit(&r.pool);
    let (core, shared, last) = (Arc::clone(&r.sim.core), r.shared.clone(), signed[0].clone());
    let sender = r.peers[0].handle.clone();
    let msghand = std::thread::spawn(move || {
        r.send(0, DSS, encode(&DsSignedInputs::new(vec![last])));
        r
    });
    issued.recv_timeout(PATIENCE).expect("the final transaction's submit was issued");
    disconnect(&core, &shared, &sender);
    release.send(()).unwrap();
    let r = msghand.join().unwrap();
    assert_eq!(r.pool.book().pooled.first(), Some(&id));
    assert_eq!(r.shared.info().state, PoolState::Signing, "the admission completed");
    assert!(r.completions(1).is_empty());
    r.shared.tick(false);
    assert!(r.shared.lock().dstx().contains(&id));
    assert_eq!(r.dstx_invs(id), 1);
    assert_eq!(r.completions(1), vec![PoolMessage::MsgSuccess as i32]);
    assert!(r.completions(0).is_empty());
    assert_eq!(r.shared.info().state, PoolState::Idle);
    assert_eq!(r.pool.calls().iter().filter(|c| **c == Call::Submit(id)).count(), 1);
}

#[test]
fn the_tick_neither_charges_nor_resets_a_session_whose_commit_is_in_flight() {
    let mut r = rig();
    let (signed, final_tx) = r.signing();
    let id = txid(&final_tx);
    r.send(1, DSS, encode(&DsSignedInputs::new(vec![signed[1].clone()])));
    let (issued, release) = gate_submit(&r.pool);
    let (shared, pool, clock, last) =
        (r.shared.clone(), r.pool.clone(), r.clock.clone(), signed[0].clone());
    let msghand = std::thread::spawn(move || {
        r.send(0, DSS, encode(&DsSignedInputs::new(vec![last])));
        r
    });
    issued.recv_timeout(PATIENCE).expect("the final transaction's submit was issued");
    clock.0.store(1_000, Ordering::SeqCst);
    pool.book().calls.clear();
    let ticked = shared.clone();
    let state = within(PATIENCE, move || {
        ticked.tick(false);
        ticked.info().state
    });
    let calls = pool.calls();
    release.send(()).unwrap();
    assert_eq!(state, Some(PoolState::Signing), "the tick reset the committing session");
    assert!(calls.is_empty(), "the tick charged a collateral: {calls:?}");
    let r = msghand.join().unwrap();
    for n in 0..2 {
        assert_eq!(r.completions(n), vec![PoolMessage::MsgSuccess as i32]);
    }
    assert_eq!(r.dstx_invs(id), 1);
    assert_eq!(r.shared.info().state, PoolState::Idle);
}

#[test]
fn a_consumed_collateral_whose_sender_disconnects_is_still_relayed() {
    let mut r = rig();
    r.dsa(0);
    r.dsa(1);
    r.shared.tick(false);
    let id = txid(&collateral(1).0);
    let (issued, release) = gate_submit(&r.pool);
    let (core, shared) = (Arc::clone(&r.sim.core), r.shared.clone());
    let sender = r.peers[0].handle.clone();
    let msghand = std::thread::spawn(move || {
        // One input and two outputs is no mix shape: the collateral is charged.
        r.send(0, DSI, encode(&entry(1, 2)));
        r
    });
    issued.recv_timeout(PATIENCE).expect("the collateral's submit was issued");
    disconnect(&core, &shared, &sender);
    release.send(()).unwrap();
    let r = msghand.join().unwrap();
    assert!(r.relayed().is_empty(), "the admission completed");
    r.shared.tick(false);
    assert_eq!(r.relayed(), vec![id]);
    assert_eq!(r.pool.book().pooled, vec![id]);
}

/// While the submit of a charged collateral waits, a `dsa` that spends its coin neither opens a
/// session nor joins one; once the mempool has answered, whatever it said, it does.
// Core: v24.0.7 src/coinjoin/server.cpp:603-623, :1058-1062, :1194-1198
#[test]
fn a_dsa_is_refused_while_its_collateral_is_being_charged() {
    let being_charged = (REJECTED, PoolMessage::ErrInvalidCollateral as i32);
    let joined = (ACCEPTED, PoolMessage::MsgNoErr as i32);
    for taken in [true, false] {
        let mut r = rig();
        r.dsa(0);
        r.dsa(1);
        r.shared.tick(false);
        r.send(1, DSI, encode(&entry(2, 1)));
        let id = txid(&collateral(1).0);
        if !taken {
            r.pool.book().failing_submits.insert(id);
        }
        let (issued, release) = gate_submit(&r.pool);
        r.clock.0.store(31, Ordering::SeqCst);
        let shared = r.shared.clone();
        let tick = std::thread::spawn(move || shared.tick(false));
        issued.recv_timeout(PATIENCE).expect("the collateral's submit was issued");
        assert_eq!(r.shared.info().state, PoolState::Idle);

        r.dsa(0);
        assert_eq!(r.statuses(0).pop(), Some(being_charged));
        assert_eq!(r.shared.info().state, PoolState::Idle, "the dsa opened a session");
        r.dsa(1);
        assert_eq!(r.statuses(1).pop(), Some(joined));
        r.dsa(0);
        assert_eq!(r.statuses(0).pop(), Some(being_charged));
        assert_eq!(r.shared.lock().session().collateral_count(), 1);

        release.send(()).unwrap();
        tick.join().unwrap();
        r.dsa(0);
        assert_eq!(r.statuses(0).pop(), Some(joined), "taken={taken}");
        assert_eq!(r.relayed().contains(&id), taken);
    }
}
