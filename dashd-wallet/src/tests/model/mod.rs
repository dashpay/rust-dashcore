//! The reference the real ledger is tested against (WL2 design §21.2): Core's rules written out over
//! plain maps, with no storage, threads or caches.
//!
//! - [`wallet`]: the rules about transactions.
//! - [`coins`]: the rules about what they are worth.
//! - [`real`]: the wallet they are compared with.
//! - [`plan`]: random sequences of steps that a chain could really take.
//! - [`run`]: applies one sequence to two wallets, compares them, and cuts a failing one down.
//! - [`kinds`]: which kinds of coins a sequence met.
//! - `cases`: sequences whose result is written out by hand.
//!
//! Core lines are `wallet/wallet.cpp` at v24.0.7 unless they name another file.

mod cases;
mod coins;
mod kinds;
mod plan;
mod real;
mod run;
mod wallet;

use std::collections::BTreeMap;
use std::fmt;

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, TxHash};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    Amount, Balances, BlockKey, MempoolRemovalReason, Script, TxNotice, TxState,
};

/// The wallet that is tested against the model. A changed copy of the model can stand here too, to
/// see that the tests find the change.
type UnderTest = real::Real;

/// The next index of the external, the internal and the CoinJoin pool, and the end of its keys.
type Pools = [(usize, usize); 3];

/// `vecStandardDenominations`.
// Core: coinjoin/common.h:41-47
const DENOMINATIONS: [Amount; 5] = [1_000_010_000, 100_001_000, 10_000_100, 1_000_010, 100_001];
/// `-coinjoinrounds`, few enough that the sequences get beyond it.
const ROUNDS: i32 = 2;
const SALT: [u8; 32] = [7; 32];

/// What the pictures ask `GetBalance`: the least depth, whether to leave out used addresses, and
/// whether an InstantSend lock is as good as the depth.
const BALANCES: [(i32, bool, bool); 3] = [(0, true, false), (1, false, false), (3, false, true)];

/// A wallet over a `FakeChain` of its own. The same steps make the same blocks on every chain.
trait Subject {
    /// A new wallet that avoids reuse, loaded on a chain that has only its genesis block.
    fn new() -> Self
    where
        Self: Sized;

    /// Returns once the wallet has handled every event of the step. False where Core refuses, and
    /// for a lock that is there already.
    fn apply(&mut self, step: &Step) -> bool;

    /// `None` while the wallet is not loaded.
    fn picture(&mut self) -> Option<Picture>;
}

#[derive(Clone)]
enum Step {
    /// `setmocktime`, which the next blocks carry too.
    Time(i64),
    Mine(Vec<TxRef>),
    /// Mines this many empty blocks.
    Grow(u32),
    /// Disconnects `depth` blocks, then connects `blocks`.
    Reorg {
        depth: u32,
        blocks: Vec<Vec<TxRef>>,
    },
    MempoolAdd(TxRef),
    MempoolRemove(TxRef, MempoolRemovalReason),
    InstantLock(TxRef),
    ChainLock,
    /// Makes an output a masternode's collateral, which the wallet finds out later.
    Collateral(OutPoint),
    Lock {
        outpoint: OutPoint,
        persist: bool,
    },
    Unlock {
        outpoint: OutPoint,
        persist: bool,
    },
    /// A new address of this pool.
    HandOut(usize),
    /// `CommitTransaction`; the mempool takes the transaction when `accepted`.
    Send {
        tx: TxRef,
        accepted: bool,
    },
    Abandon(TxRef),
    Unload,
    /// The mempool takes what the wallet submits again when `accepted`.
    Load {
        accepted: bool,
    },
}

impl Step {
    /// The chain's part of the step.
    fn drive(&self, chain: &FakeChain) {
        match self {
            Step::Time(time) => chain.set_time(*time),
            Step::Mine(txs) => {
                chain.mine(txs.clone());
            }
            Step::Grow(blocks) => {
                for _ in 0..*blocks {
                    chain.mine(Vec::new());
                }
            }
            Step::Reorg {
                depth,
                blocks,
            } => chain.reorg(*depth, blocks.clone()),
            Step::MempoolAdd(tx) => chain.add_to_mempool(tx.clone()),
            Step::MempoolRemove(tx, reason) => chain.remove_from_mempool(&tx.txid(), *reason),
            Step::InstantLock(tx) => chain.lock_transaction(tx.clone()),
            Step::ChainLock => chain.lock_tip(),
            Step::Collateral(outpoint) => chain.add_mn_collateral(*outpoint),
            Step::Send {
                accepted,
                ..
            }
            | Step::Load {
                accepted,
            } => chain.refuse_broadcasts((!accepted).then_some("refused")),
            Step::Abandon(_)
            | Step::Lock {
                ..
            }
            | Step::Unlock {
                ..
            }
            | Step::HandOut(_)
            | Step::Unload => {}
        }
    }
}

/// Everything that is compared after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Picture {
    last_block: BlockKey,
    txs: BTreeMap<TxHash, TxPicture>,
    money: Money,
    /// Since the last picture, in order.
    notices: Vec<Notice>,
    /// What it gave to the mempool since the last picture, taken or not, and whether to relay it.
    offered: Vec<(TxHash, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TxPicture {
    state: TxState,
    order_pos: i64,
    time_received: u32,
    time_smart: u32,
    /// The outputs for which `IsSpent` is true.
    spent: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Money {
    /// For [`BALANCES`].
    balances: [Balances; 3],
    /// Every coin, by outpoint: locked, immature, unsafe and used ones too.
    coins: Vec<CoinPicture>,
    /// Those that a payment may take which leaves out used addresses.
    to_spend: Vec<OutPoint>,
    /// `GetAnonymizableBalance` with neither, the second, the first and both of its arguments.
    anonymizable: [Amount; 4],
    by_address: BTreeMap<Script, Amount>,
    locked: Vec<OutPoint>,
    pools: Pools,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CoinPicture {
    outpoint: OutPoint,
    value: Amount,
    depth: i32,
    safe: bool,
    from_me: bool,
    coinbase: bool,
    time: i64,
    reused: bool,
    rounds: i32,
    fully_mixed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Notice {
    /// `transaction_changed`.
    Changed(TxNotice),
    /// `transaction_added`.
    Added {
        txid: TxHash,
        block: Option<BlockKey>,
    },
    /// `chain_lock_received`.
    ChainLock(i32),
    /// Not a notice: the answer to [`Step::HandOut`].
    HandedOut(Script),
    /// `instant_lock_received`.
    Locked(TxHash),
}

impl Notice {
    fn txid(&self) -> Option<TxHash> {
        match self {
            Notice::Changed(notice) => Some(notice.txid),
            Notice::Added {
                txid,
                ..
            }
            | Notice::Locked(txid) => Some(*txid),
            Notice::ChainLock(_) | Notice::HandedOut(_) => None,
        }
    }
}

struct Coin<'a>(&'a OutPoint);

impl fmt::Display for Coin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.8}:{}", self.0.txid().to_string(), self.0.index())
    }
}

/// A transaction by its lock time, which is its number, with the inputs and output scripts.
struct Short<'a>(&'a TxRef);

impl fmt::Display for Short<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Short(tx) = self;
        write!(f, "#{} {:.8} (", tx.lock_time(), tx.txid().to_string())?;
        for input in tx.inputs() {
            write!(f, "{} ", Coin(&input.prevout()))?;
        }
        f.write_str("->")?;
        for output in tx.outputs() {
            let script = output.script_pubkey().as_bytes();
            write!(f, " {:02x?}={}", script.get(3..7).unwrap_or(script), output.value())?;
        }
        f.write_str(")")
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let block = |f: &mut fmt::Formatter<'_>, txs: &[TxRef]| {
            f.write_str(" [")?;
            txs.iter().try_for_each(|tx| write!(f, " {}", Short(tx)))?;
            f.write_str(" ]")
        };
        match self {
            Step::Time(time) => write!(f, "time {time}"),
            Step::Mine(txs) => {
                f.write_str("mine")?;
                block(f, txs)
            }
            Step::Grow(blocks) => write!(f, "mine {blocks} empty blocks"),
            Step::Reorg {
                depth,
                blocks,
            } => {
                write!(f, "reorg {depth}")?;
                blocks.iter().try_for_each(|txs| block(f, txs))
            }
            Step::MempoolAdd(tx) => write!(f, "mempool + {}", Short(tx)),
            Step::MempoolRemove(tx, reason) => write!(f, "mempool - {} {reason:?}", Short(tx)),
            Step::InstantLock(tx) => write!(f, "instant lock {}", Short(tx)),
            Step::ChainLock => f.write_str("chain lock"),
            Step::Collateral(outpoint) => write!(f, "collateral {}", Coin(outpoint)),
            Step::Lock {
                outpoint,
                persist,
            } => write!(f, "lock {} persist={persist}", Coin(outpoint)),
            Step::Unlock {
                outpoint,
                persist,
            } => write!(f, "unlock {} persist={persist}", Coin(outpoint)),
            Step::HandOut(pool) => write!(f, "address of pool {pool}"),
            Step::Send {
                tx,
                accepted,
            } => write!(f, "send {} accepted={accepted}", Short(tx)),
            Step::Abandon(tx) => write!(f, "abandon {}", Short(tx)),
            Step::Unload => f.write_str("unload"),
            Step::Load {
                accepted,
            } => write!(f, "load accepted={accepted}"),
        }
    }
}
