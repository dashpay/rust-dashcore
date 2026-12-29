//! The transactions of [`crate::chain::penalties`], on the mempool cases' chain and coins: one for
//! each result class a peer's `tx` can meet, alone or as an orphan whose parent follows it, and two
//! blocks of the payload table.
//!
//! A case has coins of its own, since both nodes keep a control in their mempool.

use super::super::build::Input;
use super::super::penalties::{Group, Message, Row, Script, Try, row};
use super::low::chain_args;
use super::mempool::{FEE, NEXT, Purse, bytes, chain_blocks, paid_chain, spend};
use super::*;

/// The purse, and the next of its plain coins that no case has taken.
struct Coins<'a> {
    purse: Purse<'a>,
    next: usize,
}

/// A case's transactions in the order they are sent, and its control's.
type Pair = (Vec<TxPlan>, Vec<TxPlan>);

type Make = fn(&mut Coins<'_>) -> Result<Pair, String>;

const TXS: &[(Row, Make)] = &[
    (row("tx", "TX_CONSENSUS", 100, "", "bad-txns-in-belowout"), |c| {
        c.one(|tx| tx.outputs[0].0 = COIN + 1)
    }),
    (row("tx", "TX_INPUTS_NOT_STANDARD", 0, "", "bad-txns-nonstandard-inputs"), |c| {
        c.one(|tx| tx.inputs[0].script_sig.clear())
    }),
    (row("tx", "TX_NOT_STANDARD", 0, "", "was not accepted: version"), |c| {
        c.one(|tx| tx.version = 4)
    }),
    (row("tx", "TX_MISSING_INPUTS", 0, "", "bad-txns-inputs-missingorspent"), |c| {
        c.one(|tx| tx.inputs[0].prevout = (UNKNOWN, 0))
    }),
    (row("tx", "TX_PREMATURE_SPEND", 0, "", "non-final"), |c| {
        c.one(|tx| (tx.lock_time, tx.inputs[0].sequence) = (NEXT, 0))
    }),
    (row("tx", "TX_BAD_SPECIAL", 0, "", "bad-assetlocktx-creditamount"), |c| {
        let broken = uncredited(c.lock()?);
        Ok((vec![broken], vec![c.lock()?]))
    }),
    (row("tx", "TX_CONFLICT", 0, "", "txn-mempool-conflict"), |c| {
        let first = c.plain()?;
        Ok((vec![first.clone(), paying_less(first)], vec![c.plain()?, c.plain()?]))
    }),
    (row("tx", "TX_MEMPOOL_POLICY", 0, "", "min relay fee not met"), |c| {
        c.one(|tx| tx.outputs[0].0 = COIN)
    }),
    (row("orphan", "TX_CONSENSUS", 100, "", "bad-txns-in-belowout"), |c| {
        c.orphan(|tx| tx.outputs[0].0 = COIN)
    }),
    (row("orphan", "TX_INPUTS_NOT_STANDARD", 0, "", "bad-txns-nonstandard-inputs"), |c| {
        c.orphan(|tx| tx.inputs[0].script_sig.clear())
    }),
    (row("orphan", "TX_NOT_STANDARD", 0, "", "non-mandatory-script-verify-flag"), |c| {
        c.orphan(|tx| tx.inputs[0].script_sig.insert(0, OP_1))
    }),
    (row("orphan", "TX_PREMATURE_SPEND", 0, "", "non-BIP68-final"), |c| {
        c.orphan(|tx| tx.inputs[0].sequence = 1)
    }),
    (row("orphan", "TX_BAD_SPECIAL", 0, "", "bad-assetlocktx-creditamount"), |c| {
        let mut family = |edit: fn(TxPlan) -> TxPlan| {
            let parent = c.plain()?;
            let mut lock = c.lock()?;
            lock.inputs = vec![first_output(&parent)];
            lock.outputs[1].0 -= FEE;
            Ok::<_, String>(vec![edit(lock), parent])
        };
        Ok((family(uncredited)?, family(|lock| lock)?))
    }),
    (row("orphan", "TX_CONFLICT", 0, "", "txn-mempool-conflict"), |c| {
        let mut family = |shared: bool| {
            let (parent, other) = (c.plain()?, c.plain()?);
            let mut child = child_of(&parent);
            child.inputs.push(match shared {
                true => other.inputs[0].clone(),
                false => c.plain()?.inputs.remove(0),
            });
            Ok::<_, String>(vec![child, other, parent])
        };
        Ok((family(true)?, family(false)?))
    }),
    (row("orphan", "TX_MEMPOOL_POLICY", 0, "", "min relay fee not met"), |c| {
        c.orphan(|tx| tx.outputs[0].0 = COIN - FEE)
    }),
];

/// The block cases given to a live node by a peer: whole, and as a compact block with its
/// transactions after it.
const PAYLOADS: [(Row, &str); 2] = [
    (
        row("block", "BLOCK_CONSENSUS", 100, "", "bad-protx-version").noted("payload"),
        "reg_version_zero",
    ),
    (row("blocktxn", "BLOCK_CONSENSUS", 0, "", "bad-protx-type").noted("payload"), "reg_type"),
];

impl Coins<'_> {
    /// A standard spend of the next coin.
    fn plain(&mut self) -> Result<TxPlan, String> {
        self.next += 1;
        Ok(spend(self.purse.input(Lock::P2shTrue, self.next - 1)?))
    }

    /// An asset lock of the next coin.
    fn lock(&mut self) -> Result<TxPlan, String> {
        let mut lock = self.purse.lock(1, 1, 1)?;
        lock.inputs = self.plain()?.inputs;
        Ok(lock)
    }

    fn one(&mut self, edit: impl FnOnce(&mut TxPlan)) -> Result<Pair, String> {
        let mut tx = self.plain()?;
        edit(&mut tx);
        Ok((vec![tx], vec![self.plain()?]))
    }

    /// A spend of a transaction sent after it, once `edit`ed.
    fn orphan(&mut self, edit: impl FnOnce(&mut TxPlan)) -> Result<Pair, String> {
        let (parent, other) = (self.plain()?, self.plain()?);
        let mut child = child_of(&parent);
        edit(&mut child);
        Ok((vec![child, parent], vec![child_of(&other), other]))
    }
}

fn first_output(parent: &TxPlan) -> Input {
    Input::new((parent.txid(), 0), Lock::P2shTrue.script_sig())
}

fn child_of(parent: &TxPlan) -> TxPlan {
    TxPlan::simple(vec![first_output(parent)], vec![(COIN - 2 * FEE, payout())])
}

/// `lock` burning one duff more than it credits.
fn uncredited(mut lock: TxPlan) -> TxPlan {
    lock.outputs[0].0 += 1;
    lock
}

fn paying_less(mut tx: TxPlan) -> TxPlan {
    tx.outputs[0].0 -= 1;
    tx
}

/// The rows of [`group`], in its order.
pub fn rows() -> impl Iterator<Item = &'static Row> {
    TXS.iter().map(|(row, _)| row).chain(PAYLOADS.iter().map(|(row, _)| row))
}

/// The low chain up to [`Tip::LowSignal`] and the cases on it.
pub fn group() -> Result<Group, String> {
    let (mut session, paid) = paid_chain()?;
    session.reach(Tip::LowSignal)?;
    let blocks = chain_blocks(&session.world);
    let mut coins = Coins {
        purse: paid.purse(&session.world),
        next: 0,
    };
    let sent = |txs: Vec<TxPlan>| txs.iter().map(|tx| Message::new("tx", bytes(tx))).collect();
    let mut tries = Vec::new();
    for (row, build) in TXS {
        let (messages, control) = build(&mut coins).map_err(|e| format!("{}: {e}", row.name()))?;
        tries.push(Try {
            row,
            script: Script {
                messages: sent(messages),
                control: sent(control),
            },
        });
    }
    let spare = coins.plain()?;
    for ((row, name), txs) in PAYLOADS.iter().zip([vec![], vec![spare]]) {
        let case = cases().find(|c| c.name == *name).ok_or_else(|| format!("no case {name}"))?;
        let (tx, _) = session.alone(case).map_err(|e| format!("{name}: {e}"))?;
        let block = session.block(&[tx], |_| {})?.bytes;
        session.extend(&txs)?;
        let valid = chain_blocks(&session.world).pop().ok_or("no block")?;
        tries.push(Try {
            row,
            script: Script {
                messages: Message::of(row.entry, &block)?,
                control: Message::of(row.entry, &valid)?,
            },
        });
    }
    let mut args = chain_args();
    args.extend(["-acceptnonstdtxn=0", "-debug=mempool", "-debug=mempoolrej"].map(str::to_owned));
    Ok(Group {
        args,
        mocktime: session.world.mocktime,
        blocks,
        tries,
        ..Group::regtest("txs")
    })
}
