//! `mempool_model`: admissions submitted by several threads at once, with their script checks on
//! the check queue, give what one caller submitting them one by one in arrival order gets with
//! serial checks (A1 §2.12): each result, the event stream and the pool.
//!
//! Each round pauses the admission worker, lets the submitters race (every stage A runs then),
//! changes the chain or the pool under them (a block, a reorg, an InstantSend lock's removals),
//! and resumes the worker, so every stage B meets a state its stage A never saw. The serial twin
//! replays the round: the change, then the requests in the FIFO order the race produced.
//!
//! The chain here has no evo state, so provider and asset-unlock transactions are out of reach;
//! stage B decides those without any of what this slice added (`accept/stage_b_tests.rs`).

mod support;

use std::sync::{Arc, Barrier, Mutex, OnceLock};

use dash_consensus::TxRef;
use dash_consensus::primitives::{Block, OutPoint, Transaction, Tx, TxHash, TxIn, TxType};
use dashd_chainstate::chain::{
    ActorReply, Blocking, RecordingAbort, RemovalReason, SignalsThread, ValidationInterface,
    ValidationSignals,
};
use dashd_chainstate::checkqueue::CheckQueue;
use dashd_chainstate::checkqueue::script::MIN_FANNED_INPUTS;
use dashd_mempool::api::MempoolHandle;
use dashd_mempool::is::IsMempool as _;
use dashd_mempool::options::MemPoolOptions;
use dashd_mempool::pool::Mempool;
use dashd_mempool::types::{MempoolAcceptResult, MempoolAcceptResultType};
use dashd_mempool::{PoolSink, last_ticket};
use proptest::prelude::*;
use support::{MATURITY, Matured, OUTPUT_VALUE, V, op_true, params};

/// Mature coinbases at heights `1..=SPENDABLE`.
const SPENDABLE: u32 = 30;
const OP_RETURN: u8 = 0x6a;
const OP_1: u8 = 0x51;

#[derive(Default)]
struct Events(Mutex<Vec<String>>);

impl Events {
    fn push(&self, event: String) {
        self.0.lock().expect("events").push(event);
    }
}

impl ValidationInterface for Events {
    fn transaction_added_to_mempool(&self, tx: &TxRef, accept_time: i64, sequence: u64) {
        self.push(format!("added {} at {accept_time} #{sequence}", tx.txid()));
    }
    fn transaction_removed_from_mempool(&self, tx: &TxRef, reason: RemovalReason, sequence: u64) {
        self.push(format!("removed {} {reason:?} #{sequence}", tx.txid()));
    }
}

fn matured() -> &'static Matured {
    static CHAIN: OnceLock<Matured> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let mut m = Matured::new();
        for h in MATURITY + 1..MATURITY + SPENDABLE {
            let block = m.on(m.tip(), h, 0, &[]);
            m.chain.push(block);
        }
        m
    })
}

struct Rig {
    v: V,
    pool: Arc<Mempool>,
    events: Arc<Events>,
    signals: ValidationSignals,
    thread: SignalsThread,
}

impl Rig {
    fn start(max_size_bytes: i64, threads: usize) -> Rig {
        let p = params();
        let abort = Arc::new(RecordingAbort::default());
        let signals = ValidationSignals::default();
        let events = Arc::new(Events::default());
        signals.register(events.clone());
        let thread = signals.start(abort.clone()).expect("the signals thread");
        let options = MemPoolOptions {
            require_standard: false,
            check_ratio: 1,
            max_size_bytes,
            ..MemPoolOptions::default()
        };
        let pool = Arc::new(Mempool::with_signals(options, signals.clone()));
        let sink = Box::new(PoolSink::new(pool.clone(), p.clone()));
        let queue = CheckQueue::new(threads).expect("the check queue");
        let v = V::start_with_queue(&p, sink, queue, &signals, &abort);
        pool.set_clock(v.clock.clone());
        pool.attach_chain(v.v.clone()).expect("the admission worker");
        v.connect(&matured().chain[1..]);
        Rig {
            v,
            pool,
            events,
            signals,
            thread,
        }
    }

    fn change(&self, change: &Change) {
        match change {
            Change::Nothing => {}
            Change::Blocks(blocks) => {
                for block in blocks {
                    assert!(self.v.submit(block), "V stopped");
                }
            }
            Change::Lock(tx) => {
                let inputs: Vec<OutPoint> = tx.inputs().iter().map(TxIn::prevout).collect();
                self.pool.remove_conflicts_for_lock(&tx.txid(), &inputs);
            }
        }
    }

    /// The pool as every reader sees it, and what the listener saw since the last call.
    fn observe(&self) -> (String, Vec<String>) {
        self.signals.sync(&mut Blocking).expect("signals");
        let events = std::mem::take(&mut *self.events.0.lock().expect("events"));
        let state = self.pool.read();
        state.check();
        let entries: Vec<_> = state
            .get_sorted_depth_and_score()
            .into_iter()
            .map(|txid| {
                let entry = state.get_iter(&txid).expect("resident");
                (txid, entry.modified_fee(), entry.ancestors(), entry.descendants())
            })
            .map(|entry| format!("{entry:?}"))
            .collect();
        let pool = format!(
            "{entries:?} usage {} sequence {} updated {} deltas {:?} next {:?}",
            state.dynamic_memory_usage(),
            state.sequence(),
            state.transactions_updated(),
            state.deltas(),
            state.next_tx()
        );
        (pool, events)
    }

    fn stop(self) {
        self.v.v.shutdown();
        let exit = self.v.join.join().expect("an unmarked joiner").expect("V does not panic");
        assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
        assert_eq!(self.pool.detach_chain(), Ok(()));
        let _ = self.thread.stop();
    }
}

/// What happens between a round's stage A and its stage B.
enum Change {
    Nothing,
    Blocks(Vec<Arc<Block>>),
    Lock(TxRef),
}

#[derive(Clone)]
enum Request {
    Accept(TxRef),
    TestAccept(TxRef),
    Prioritise(TxHash, i64),
}

type Pending = (u64, Request, Option<ActorReply<MempoolAcceptResult>>);

fn submit(pool: &Mempool, request: &Request) -> Pending {
    let reply = match request {
        Request::Accept(tx) => Some(pool.accept_async(tx.clone(), None)),
        Request::TestAccept(tx) => Some(pool.test_accept_async(tx.clone())),
        Request::Prioritise(txid, delta) => {
            pool.post_prioritise(txid, *delta);
            None
        }
    };
    (last_ticket(), request.clone(), reply)
}

/// A transaction as generated: which outputs it spends, its fee and its scripts' faults.
#[derive(Clone, Debug)]
struct TxSpec {
    inputs: Vec<prop::sample::Index>,
    /// Duffs per kB, around the 1,000 floor.
    rate: i64,
    /// Inputs whose scriptSig is `OP_RETURN` (a mandatory failure).
    returns: Option<prop::sample::Index>,
    /// Inputs whose scriptSig leaves an extra stack item (`CLEANSTACK`, non-mandatory).
    dirty: Option<prop::sample::Index>,
}

#[derive(Clone, Copy, Debug)]
enum RequestSpec {
    Accept,
    TestAccept,
    Prioritise(i64),
}

#[derive(Clone, Debug)]
enum ChangeSpec {
    Nothing,
    /// A block with these of the round's earlier transactions, if they can be in one.
    Block(Vec<prop::sample::Index>),
    /// The tip replaced by two blocks, the first with these.
    Reorg(Vec<prop::sample::Index>),
    Lock(prop::sample::Index),
}

#[derive(Clone, Debug)]
struct Round {
    /// Each submitter's requests: which transaction, and what to do with it.
    submitters: Vec<Vec<(prop::sample::Index, RequestSpec)>>,
    change: ChangeSpec,
}

fn tx_spec() -> impl Strategy<Value = TxSpec> {
    let index = any::<prop::sample::Index>;
    (
        prop_oneof![
            3 => prop::collection::vec(index(), 1..4),
            2 => prop::collection::vec(index(), MIN_FANNED_INPUTS..MIN_FANNED_INPUTS + 6),
        ],
        prop_oneof![Just(900i64), Just(1_000), 1_001i64..20_000],
        prop::option::weighted(0.1, index()),
        prop::option::weighted(0.1, index()),
    )
        .prop_map(|(inputs, rate, returns, dirty)| TxSpec {
            inputs,
            rate,
            returns,
            dirty,
        })
}

fn round() -> impl Strategy<Value = Round> {
    let index = any::<prop::sample::Index>;
    let request = prop_oneof![
        6 => Just(RequestSpec::Accept),
        1 => Just(RequestSpec::TestAccept),
        1 => (-2_000i64..20_000).prop_map(RequestSpec::Prioritise),
    ];
    let submitter = prop::collection::vec((index(), request), 1..6);
    let some = || prop::collection::vec(index(), 0..4);
    (
        prop::collection::vec(submitter, 1..5),
        prop_oneof![
            2 => Just(ChangeSpec::Nothing),
            2 => some().prop_map(ChangeSpec::Block),
            1 => some().prop_map(ChangeSpec::Reorg),
            2 => index().prop_map(ChangeSpec::Lock),
        ],
    )
        .prop_map(|(submitters, change)| Round {
            submitters,
            change,
        })
}

/// The transactions `specs` describe, over the coinbases and one another's outputs, so double
/// spends and children arise by themselves, with the value each output pays.
fn build(specs: &[TxSpec]) -> Vec<TxRef> {
    let mut outputs: Vec<(OutPoint, i64)> =
        (1..=SPENDABLE as usize).map(|h| (matured().coin_at(h), OUTPUT_VALUE)).collect();
    let mut txs = Vec::new();
    for (n, spec) in specs.iter().enumerate() {
        let mut spent: Vec<(OutPoint, i64)> =
            spec.inputs.iter().map(|i| *i.get(&outputs)).collect();
        spent.sort();
        spent.dedup();
        let at = |i: &Option<prop::sample::Index>| i.map(|i| i.index(spent.len()));
        let (returns, dirty) = (at(&spec.returns), at(&spec.dirty));
        let inputs: Vec<TxIn> = spent
            .iter()
            .enumerate()
            .map(|(i, (prevout, _))| {
                let script_sig = if returns == Some(i) {
                    vec![OP_RETURN]
                } else if dirty == Some(i) {
                    vec![OP_1]
                } else {
                    vec![]
                };
                TxIn::new(*prevout, script_sig.into(), u32::MAX)
            })
            .collect();
        let size = 30 + 42 * inputs.len() as i64;
        let value = spent.iter().map(|(_, value)| value).sum::<i64>();
        let each = (value - spec.rate * size / 1_000) / 2;
        // The lock time only tells equal specs apart: every input is final.
        let tx = Arc::new(Tx::new(Transaction::new(
            2,
            TxType::new(0),
            inputs,
            vec![op_true(each); 2],
            n as u32,
            vec![],
        )));
        outputs.extend((0..2).map(|i| (OutPoint::new(tx.txid(), i), each)));
        txs.push(tx);
    }
    txs
}

/// The active chain the changes build on, and which transactions its blocks hold.
struct Chain {
    blocks: Vec<Arc<Block>>,
    mined: Vec<Vec<TxRef>>,
    tag: u8,
}

impl Chain {
    /// Those of `wanted` a block on the current tip can hold, in order: every input an unspent
    /// output of the chain or of an earlier one, and every script passing.
    fn mineable(&self, wanted: Vec<TxRef>) -> Vec<TxRef> {
        let mined: Vec<&TxRef> = self.mined.iter().flatten().collect();
        let mut chosen: Vec<TxRef> = Vec::new();
        for tx in wanted {
            let known = |txid: &TxHash| {
                mined.iter().any(|t| t.txid() == *txid) || chosen.iter().any(|t| t.txid() == *txid)
            };
            let spent = |outpoint: &OutPoint| {
                mined
                    .iter()
                    .copied()
                    .chain(&chosen)
                    .any(|t| t.inputs().iter().any(|i| i.prevout() == *outpoint))
            };
            // Mature in the next block, whose height is the number of blocks before it.
            let coinbase = |txid: &TxHash| {
                let mature = self.blocks.len() - MATURITY as usize;
                matured().chain[..=mature].iter().any(|b| b.txs()[0].txid() == *txid)
            };
            let fits = !known(&tx.txid())
                && tx.outputs().iter().all(|output| output.value() >= 0)
                && tx.inputs().iter().all(|input| {
                    let prevout = input.prevout();
                    (coinbase(&prevout.txid()) || known(&prevout.txid()))
                        && !spent(&prevout)
                        && !input.script_sig().as_bytes().contains(&OP_RETURN)
                });
            if fits {
                chosen.push(tx);
            }
        }
        chosen
    }

    fn extend(&mut self, wanted: Vec<TxRef>) -> Arc<Block> {
        let txs = self.mineable(wanted);
        self.tag += 1;
        let parent = self.blocks.last().expect("genesis");
        let block = matured().on(parent, self.blocks.len() as u32, self.tag, &txs);
        self.blocks.push(block.clone());
        self.mined.push(txs);
        block
    }

    fn change(&mut self, spec: &ChangeSpec, txs: &[TxRef]) -> Change {
        let pick = |of: &[prop::sample::Index]| of.iter().map(|i| i.get(txs).clone()).collect();
        match spec {
            ChangeSpec::Nothing => Change::Nothing,
            ChangeSpec::Block(of) => Change::Blocks(vec![self.extend(pick(of))]),
            ChangeSpec::Reorg(of) => {
                self.blocks.pop();
                self.mined.pop();
                Change::Blocks(vec![self.extend(pick(of)), self.extend(vec![])])
            }
            ChangeSpec::Lock(tx) => Change::Lock(tx.get(txs).clone()),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, max_shrink_iters: 200, ..ProptestConfig::default() })]

    #[test]
    fn concurrent_admissions_equal_the_serial_order(
        specs in prop::collection::vec(tx_spec(), 4..24),
        rounds in prop::collection::vec(round(), 1..5),
        // A pool a few entries fill, so the trim and the rolling minimum fee take part.
        small in any::<bool>(),
        threads in 1usize..4,
    ) {
        let txs = build(&specs);
        let max_size = if small { 12_000 } else { 500_000_000 };
        let (racing, serial) = (Rig::start(max_size, threads), Rig::start(max_size, 0));
        let start = &matured().chain;
        let mut chain =
            Chain { blocks: start.clone(), mined: vec![vec![]; start.len()], tag: 0 };
        let mut fanned = false;
        for (n, round) in rounds.iter().enumerate() {
            let change = chain.change(&round.change, &txs);
            let requests: Vec<Vec<Request>> = round
                .submitters
                .iter()
                .map(|requests| {
                    requests
                        .iter()
                        .map(|(tx, what)| {
                            let tx = tx.get(&txs).clone();
                            match what {
                                RequestSpec::Accept => Request::Accept(tx),
                                RequestSpec::TestAccept => Request::TestAccept(tx),
                                RequestSpec::Prioritise(d) => Request::Prioritise(tx.txid(), *d),
                            }
                        })
                        .collect()
                })
                .collect();

            let paused = racing.pool.pause_admission_worker();
            let start = Barrier::new(requests.len());
            let mut order: Vec<Pending> = std::thread::scope(|scope| {
                let submitters: Vec<_> = requests
                    .iter()
                    .map(|requests| {
                        scope.spawn(|| {
                            start.wait();
                            requests.iter().map(|r| submit(&racing.pool, r)).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                submitters.into_iter().flat_map(|s| s.join().expect("a submitter")).collect()
            });
            racing.change(&change);
            drop(paused);
            order.sort_by_key(|(ticket, ..)| *ticket);

            serial.change(&change);
            for (ticket, request, reply) in order {
                let expected = submit(&serial.pool, &request).2.map(|r| r.recv().expect("V"));
                let got = reply.map(|r| r.recv().expect("V"));
                fanned |= got.as_ref().is_some_and(|r| r.result_type == MempoolAcceptResultType::Valid)
                    && matches!(&request, Request::Accept(tx) | Request::TestAccept(tx)
                        if tx.inputs().len() >= MIN_FANNED_INPUTS);
                prop_assert_eq!(got, expected, "round {} ticket {}", n, ticket);
            }
            // The last request may be a post nobody waited for: a waited one is behind it.
            for rig in [&racing, &serial] {
                rig.pool.prioritise(&TxHash::from([0; 32]), 0);
            }
            let (racing, serial) = (racing.observe(), serial.observe());
            prop_assert_eq!(racing, serial, "round {}", n);
        }
        let (stats, twin) = (racing.pool.accept_stats(), serial.pool.accept_stats());
        prop_assert_eq!(
            (stats.transactions, stats.valid, stats.tested, &stats.refused),
            (twin.transactions, twin.valid, twin.tested, &twin.refused)
        );
        prop_assert_eq!(stats.transactions, stats.valid + stats.tested + stats.refused.values().sum::<u64>());
        prop_assert!(stats.fanned > 0 || !fanned, "{:?}", stats);
        prop_assert_eq!(twin.fanned, 0);
        racing.stop();
        serial.stop();
    }
}
