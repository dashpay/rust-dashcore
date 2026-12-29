use std::collections::{BTreeMap, BTreeSet};

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, TxHash, TxOut};
use dashd_wallet_api::{Amount, TxState};

use super::real::scripts;
use super::run::Taken;
use super::{CoinPicture, DENOMINATIONS, Picture, ROUNDS, Step};
use crate::tests::KEYPOOL;

pub const KINDS: [&str; 25] = [
    "immature",
    "a coinbase at depth 100",
    "a coinbase at depth 101",
    "a coinbase out of the chain",
    "pending",
    "own unconfirmed",
    "own, with an untrusted parent",
    "an InstantSend lock at depth 0 to 2",
    "back after its spend",
    "back without its lock",
    "locked",
    "locked and used",
    "a collateral that the wallet locked",
    "a collateral locked again when it came back",
    "a lock that only the file had",
    "a lock that only the memory had",
    "a lock of the file, then spent",
    "used",
    "no rounds: an input of another value",
    "one round",
    "fully mixed",
    "mixed enough but for the salt",
    "mixed, unconfirmed",
    "to mix",
    "a pool gone on",
];

/// Which kinds of coins a sequence met.
pub fn kinds(taken: &[Taken]) -> BTreeSet<&'static str> {
    let mut seen = Seen::default();
    taken.iter().for_each(|step| seen.look(step));
    seen.kinds
}

#[derive(Default)]
struct Seen<'a> {
    kinds: BTreeSet<&'static str>,
    txs: BTreeMap<TxHash, &'a TxRef>,
    instant: BTreeSet<TxHash>,
    /// What a step locked, not the wallet itself.
    asked: BTreeSet<OutPoint>,
    /// The locks in the file, in memory or not.
    stored: BTreeSet<OutPoint>,
    /// Coins that a spend took from `stored` while they were not locked in memory.
    erased: BTreeSet<OutPoint>,
    /// Coins that were locked when they were spent.
    spent_locked: BTreeSet<OutPoint>,
    last: Option<&'a Picture>,
}

impl<'a> Seen<'a> {
    fn look(&mut self, taken: &'a Taken) {
        self.listen(&taken.step);
        let Some(picture) = &taken.picture else {
            return;
        };
        self.look_at_locks(&taken.step, picture);
        self.look_at_sums(picture);
        for coin in &picture.money.coins {
            self.look_at(coin, picture);
        }
        self.last = Some(picture);
    }

    fn listen(&mut self, step: &'a Step) {
        let txs: Vec<&TxRef> = match step {
            Step::Mine(txs) => txs.iter().collect(),
            Step::Reorg {
                blocks,
                ..
            } => blocks.iter().flatten().collect(),
            Step::MempoolAdd(tx)
            | Step::Send {
                tx,
                ..
            } => vec![tx],
            _ => Vec::new(),
        };
        self.txs.extend(txs.into_iter().map(|tx| (tx.txid(), tx)));
        match step {
            Step::InstantLock(tx) => {
                self.instant.insert(tx.txid());
            }
            Step::Lock {
                outpoint,
                ..
            } => {
                self.asked.insert(*outpoint);
            }
            _ => {}
        }
    }

    fn meet(&mut self, kind: &'static str, met: bool) {
        assert!(KINDS.contains(&kind), "{kind}");
        if met {
            self.kinds.insert(kind);
        }
    }

    fn look_at_locks(&mut self, step: &Step, picture: &Picture) {
        let locked = &picture.money.locked;
        let before = self.last.map_or(&[][..], |last| &last.money.locked);
        let is_spent = |coin: &OutPoint| {
            let tx = picture.txs.get(&coin.txid());
            tx.is_some_and(|tx| tx.spent.contains(&coin.index()))
        };
        let is_coin =
            |outpoint: &OutPoint| picture.money.coins.iter().any(|coin| coin.outpoint == *outpoint);
        let gone: Vec<OutPoint> = before.iter().filter(|o| !locked.contains(o)).copied().collect();
        let new: Vec<OutPoint> = locked.iter().filter(|o| !before.contains(o)).copied().collect();
        let own = locked.iter().any(|outpoint| !self.asked.contains(outpoint));
        self.meet("a collateral that the wallet locked", own);
        if matches!(step, Step::Load { .. }) {
            let back = new.iter().any(|o| self.stored.contains(o));
            self.meet("a lock that only the file had", back);
            self.meet("a lock that only the memory had", gone.iter().any(is_coin));
            let stays_erased = self.erased.iter().any(|o| !locked.contains(o));
            self.meet("a lock of the file, then spent", stays_erased);
            self.erased.clear();
        } else {
            let was_spent = |coin: &OutPoint| {
                let tx = self.last.and_then(|last| last.txs.get(&coin.txid()));
                tx.is_some_and(|tx| tx.spent.contains(&coin.index()))
            };
            let again = new.iter().any(|o| was_spent(o) && is_coin(o));
            self.meet("a collateral locked again when it came back", again);
            self.spent_locked.extend(gone.into_iter().filter(is_spent));
            let erased = self.stored.iter().filter(|o| is_spent(o) && !before.contains(o));
            self.erased.extend(erased);
        }
        match step {
            Step::Lock {
                persist: false,
                ..
            } => {}
            Step::Lock {
                outpoint,
                persist: true,
            } => {
                self.stored.insert(*outpoint);
            }
            Step::Unlock {
                outpoint,
                persist: true,
            } if before.contains(outpoint) => {
                self.stored.remove(outpoint);
            }
            _ => self.stored.extend(&new),
        }
        self.stored.retain(|outpoint| !is_spent(outpoint));
        self.erased.retain(|outpoint| !locked.contains(outpoint));
        self.spent_locked.retain(|outpoint| !locked.contains(outpoint));
    }

    fn look_at_sums(&mut self, picture: &Picture) {
        let money = &picture.money;
        let [all, ..] = &money.balances;
        self.meet("immature", all.immature > 0);
        self.meet("pending", all.untrusted_pending > 0);
        self.meet("locked", all.trusted_locked > 0);
        self.meet("fully mixed", all.coinjoin > 0);
        self.meet("mixed, unconfirmed", all.denominated_untrusted_pending > 0);
        self.meet("to mix", money.anonymizable[3] > 0);
        let gone_on = money.pools.iter().any(|(next, _)| *next > KEYPOOL as usize);
        self.meet("a pool gone on", gone_on);
        let out = picture.txs.iter().any(|(txid, tx)| {
            let inactive = matches!(tx.state, TxState::Inactive { .. });
            let coinbase = self.txs.get(txid).filter(|tx| inactive && tx.is_coinbase());
            coinbase.is_some_and(|coinbase| {
                let mut outputs = coinbase.outputs().iter().zip(0..);
                outputs.any(|(output, n)| {
                    output.value() > 0 && !tx.spent.contains(&n) && is_ours(output, picture)
                })
            })
        });
        self.meet("a coinbase out of the chain", out);
    }

    fn look_at(&mut self, coin: &CoinPicture, picture: &Picture) {
        let txid = coin.outpoint.txid();
        let locked = picture.money.locked.contains(&coin.outpoint);
        self.meet("a coinbase at depth 100", coin.coinbase && coin.depth == 100);
        self.meet("a coinbase at depth 101", coin.coinbase && coin.depth == 101);
        self.meet("own unconfirmed", coin.depth == 0 && coin.safe && coin.from_me);
        self.meet("used", coin.reused);
        let mature = !coin.coinbase || coin.depth > 100;
        let trusted = coin.safe && mature && coin.depth >= 1 && coin.value > 0;
        self.meet("locked and used", coin.reused && locked && trusted);
        self.meet("one round", coin.rounds == 1);
        self.meet("mixed enough but for the salt", coin.rounds >= ROUNDS && !coin.fully_mixed);
        let shallow = (0..=2).contains(&coin.depth) && self.instant.contains(&txid);
        self.meet("an InstantSend lock at depth 0 to 2", shallow && !coin.coinbase);
        let back = self.txs.iter().any(|(spender, tx)| {
            picture.txs.contains_key(spender)
                && tx.inputs().iter().any(|input| input.prevout() == coin.outpoint)
        });
        self.meet("back after its spend", back);
        self.meet("back without its lock", self.spent_locked.contains(&coin.outpoint) && !locked);

        let Some(tx) = self.txs.get(&txid).filter(|tx| !tx.is_coinbase()) else {
            return;
        };
        let spent = tx.inputs().iter().map(|input| {
            let parent = self.txs.get(&input.prevout().txid())?;
            let known = picture.txs.contains_key(&parent.txid());
            let output = parent.outputs().get(input.prevout().index() as usize)?;
            (known && is_ours(output, picture)).then(|| output.value())
        });
        let spent: Vec<Option<_>> = spent.collect();
        let own = coin.from_me && spent.iter().all(Option::is_some);
        let ours = tx.outputs().iter().filter(|output| is_ours(output, picture));
        let credit: Amount = ours.map(TxOut::value).sum();
        let converts = tx.outputs().iter().all(|output| DENOMINATIONS.contains(&output.value()))
            && spent.iter().flatten().sum::<Amount>() == credit
            && spent.iter().flatten().any(|value| *value != coin.value);
        self.meet("own, with an untrusted parent", own && coin.depth == 0 && !coin.safe);
        self.meet("no rounds: an input of another value", coin.rounds == 0 && converts);
    }
}

fn is_ours(output: &TxOut, picture: &Picture) -> bool {
    let script = output.script_pubkey().as_bytes();
    picture
        .money
        .pools
        .iter()
        .zip(scripts())
        .any(|((_, end), pool)| pool[..*end].iter().any(|ours| ours == script))
}
