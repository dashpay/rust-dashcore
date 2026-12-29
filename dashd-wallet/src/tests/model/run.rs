use std::any::Any;
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;

use dash_consensus::primitives::TxHash;
use dashd_wallet_api::TxState;

use super::kinds::{KINDS, kinds};
use super::plan::{Planner, Rng};
use super::wallet::Model;
use super::{CoinPicture, Notice, Picture, Step, Subject, TxPicture, UnderTest};

/// For the tests that need only the model, which is fast.
const SEEDS: u64 = 150;
/// For those that need the wallet.
const WALLET_SEEDS: u64 = 48;
const LENGTH: usize = 60;
const THREADS: usize = 4;

fn seeds(default: u64) -> u64 {
    let count = env::var("DASHD_WALLET_MODEL_SEEDS").ok();
    count.map_or(default, |count| count.parse().expect("DASHD_WALLET_MODEL_SEEDS is a number"))
}

fn sequence(seed: u64) -> Vec<u64> {
    let mut rng = Rng::new(seed);
    (0..LENGTH).map(|_| rng.next()).collect()
}

/// A step with what the model did.
pub(super) struct Taken {
    pub(super) step: Step,
    done: bool,
    /// `None` while the wallet is not loaded.
    pub(super) picture: Option<Picture>,
}

/// A load submits the wallet's transactions, then asks for the mempool's. Core leaves open whether
/// an event that the first makes is applied before, between or after what the second finds.
// Core: :3730-3738
fn sort_notices_of(step: &Step, picture: &mut Option<Picture>) {
    if let (
        Step::Load {
            accepted: true,
        },
        Some(picture),
    ) = (step, picture)
    {
        picture.notices.sort_by_key(Notice::txid);
    }
}

/// The first difference.
fn compare(expected: &Option<Picture>, got: &Option<Picture>) -> Result<(), String> {
    let (Some(expected), Some(got)) = (expected, got) else {
        let same = expected.is_none() == got.is_none();
        return same.then_some(()).ok_or_else(|| "only one of them is loaded".to_owned());
    };
    let differ = |what: &str, expected: &dyn std::fmt::Debug, got: &dyn std::fmt::Debug| {
        Err(format!("{what}\nexpected {expected:#?}\ngot {got:#?}"))
    };
    if expected.last_block != got.last_block {
        return differ("the last block", &expected.last_block, &got.last_block);
    }
    for txid in expected.txs.keys().chain(got.txs.keys()) {
        let (expected, got) = (expected.txs.get(txid), got.txs.get(txid));
        if expected != got {
            return differ(&format!("transaction {txid}"), &expected, &got);
        }
    }
    let (coins, got_coins) = (&expected.money.coins, &got.money.coins);
    for coin in coins.iter().chain(got_coins) {
        let find = |coins: &[CoinPicture]| {
            coins.iter().find(|other| other.outpoint == coin.outpoint).cloned()
        };
        let (expected, got) = (find(coins), find(got_coins));
        if expected != got {
            return differ("a coin", &expected, &got);
        }
    }
    if expected.money != got.money {
        return differ("the money", &expected.money, &got.money);
    }
    if expected.notices != got.notices {
        return differ("the notices", &expected.notices, &got.notices);
    }
    if expected.offered != got.offered {
        return differ("what the mempool was offered", &expected.offered, &got.offered);
    }
    Ok(())
}

/// Whether the only news are other transactions, and what they spend.
fn keeps_what_it_had(before: &Picture, after: &Picture) -> bool {
    before.txs.iter().all(|(txid, tx)| {
        after.txs.get(txid).is_some_and(|now| {
            let still_spent = tx.spent.iter().all(|n| now.spent.contains(n));
            let spent = now.spent.clone();
            still_spent
                && *now
                    == TxPicture {
                        spent,
                        ..tx.clone()
                    }
        })
    })
}

/// Applies a sequence to the model and to an `S`, which must agree after every step. With
/// `reload`, both are unloaded and loaded again after one number in eight, which must change no
/// transaction.
fn walk<S: Subject>(numbers: &[u64], reload: bool, taken: &mut Vec<Taken>) -> Result<(), String> {
    let mut model = Model::new();
    let mut subject = S::new();
    let mut planner = Planner::default();
    let mut wallet = model.picture().expect("a new wallet is loaded");
    let mut loaded = true;
    for number in numbers {
        for step in planner.plan(*number, model.chain(), loaded, &wallet) {
            let done = model.apply(&step);
            let mut picture = model.picture();
            sort_notices_of(&step, &mut picture);
            loaded = picture.is_some();
            if let Some(picture) = &picture {
                wallet = picture.clone();
            }
            taken.push(Taken {
                step: step.clone(),
                done,
                picture: picture.clone(),
            });
            if subject.apply(&step) != done {
                return Err(format!("the model answers {done}"));
            }
            let mut got = subject.picture();
            sort_notices_of(&step, &mut got);
            compare(&picture, &got)?;
        }
        if reload && number >> 61 == 0 && loaded {
            let may_find = planner.overlooked(model.chain(), &wallet);
            let load = Step::Load {
                accepted: false,
            };
            for step in [Step::Unload, load] {
                model.apply(&step);
                subject.apply(&step);
            }
            let mut picture = model.picture();
            let mut got = subject.picture();
            for picture in [&mut picture, &mut got].into_iter().flatten() {
                picture.notices.clear();
                picture.offered.clear();
            }
            compare(&picture, &got)
                .map_err(|difference| format!("after a reload: {difference}"))?;
            let picture = picture.expect("is loaded");
            let kept = if may_find {
                keeps_what_it_had(&wallet, &picture)
            } else {
                picture.txs == wallet.txs
            };
            if !kept {
                return Err("a reload changes the model's transactions".to_owned());
            }
            wallet = picture;
        }
    }
    Ok(())
}

fn text(panic: &(dyn Any + Send)) -> String {
    let text = panic.downcast_ref::<String>().cloned();
    let text = text.or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()));
    format!("panicked: {}", text.unwrap_or_default())
}

/// [`walk`], with a panic as a difference: the steps until then, and what differs.
fn check<S: Subject>(numbers: &[u64], reload: bool) -> Result<Vec<Taken>, (Vec<Taken>, String)> {
    let mut taken = Vec::new();
    let result = catch_unwind(AssertUnwindSafe(|| walk::<S>(numbers, reload, &mut taken)));
    match result.unwrap_or_else(|panic| Err(text(&*panic))) {
        Ok(()) => Ok(taken),
        Err(difference) => Err((taken, difference)),
    }
}

/// Leaves out parts of a failing sequence, long ones first, for as long as it still fails.
fn cut_down<S: Subject>(mut numbers: Vec<u64>, reload: bool) -> Vec<u64> {
    let mut part = numbers.len();
    while part > 0 {
        let mut start = 0;
        let before = numbers.len();
        while start < numbers.len() {
            let mut shorter = numbers.clone();
            shorter.drain(start..(start + part).min(numbers.len()));
            if check::<S>(&shorter, reload).is_err() {
                numbers = shorter;
            } else {
                start += part;
            }
        }
        if part > 1 || numbers.len() == before {
            part /= 2;
        }
    }
    numbers
}

/// The first seed that fails, with the steps until then and what differs.
fn failing_seed<S: Subject>(seeds: u64, reload: bool) -> Option<(u64, Vec<Taken>, String)> {
    let next = AtomicU64::new(0);
    let work = || {
        loop {
            let seed = next.fetch_add(1, Relaxed);
            if seed >= seeds {
                return None;
            }
            if let Err((taken, difference)) = check::<S>(&sequence(seed), reload) {
                next.store(seeds, Relaxed);
                return Some((seed, taken, difference));
            }
        }
    };
    thread::scope(|scope| {
        let threads = [(); THREADS].map(|()| scope.spawn(work));
        let failed = threads.into_iter().filter_map(|t| t.join().expect("does not panic"));
        failed.min_by_key(|(seed, ..)| *seed)
    })
}

/// The report of the first seed that fails, with its sequence cut down.
fn search<S: Subject>(seeds: u64, reload: bool) -> Result<(), String> {
    let Some((seed, all, difference)) = failing_seed::<S>(seeds, reload) else {
        return Ok(());
    };
    let steps = all.len();
    let shorter = check::<S>(&cut_down::<S>(sequence(seed), reload), reload).err();
    // What depends on the wallet's thread may not fail again.
    let (taken, difference) = shorter.unwrap_or((all, difference));
    let mut report =
        format!("seed {seed} fails after {steps} steps, cut down to {}:\n", taken.len());
    for Taken {
        step,
        ..
    } in &taken
    {
        writeln!(report, "  {step}").expect("writes to a string");
    }
    Err(report + &difference)
}

#[test]
fn the_wallet_follows_the_model() {
    search::<UnderTest>(seeds(WALLET_SEEDS), false).unwrap_or_else(|report| panic!("{report}"));
}

#[test]
fn a_reload_changes_nothing() {
    search::<UnderTest>(seeds(24), true).unwrap_or_else(|report| panic!("{report}"));
}

/// Forgets to undo a conflict.
struct Forgetful {
    model: Model,
    conflicted: Vec<TxHash>,
}

impl Subject for Forgetful {
    fn new() -> Forgetful {
        Forgetful {
            model: Model::new(),
            conflicted: Vec::new(),
        }
    }

    fn apply(&mut self, step: &Step) -> bool {
        self.model.apply(step)
    }

    fn picture(&mut self) -> Option<Picture> {
        let mut picture = self.model.picture()?;
        for (txid, tx) in &mut picture.txs {
            if matches!(tx.state, TxState::Conflicted { .. }) {
                self.conflicted.push(*txid);
            } else if self.conflicted.contains(txid) {
                tx.state = TxState::Inactive {
                    abandoned: true,
                };
            }
        }
        Some(picture)
    }
}

#[test]
fn a_difference_is_found_and_cut_down() {
    let report = search::<Forgetful>(SEEDS, false).expect_err("a wrong wallet");
    let steps = report.lines().skip(1).take_while(|line| line.starts_with("  ")).count();
    assert!(report.starts_with("seed ") && report.contains("  reorg "), "{report}");
    assert!((3..=8).contains(&steps), "{report}");
}

/// How many of the sequences that the wallet is compared on meet each kind of coin.
#[test]
fn the_sequences_meet_every_kind_of_coin() {
    let mut counts = BTreeMap::from(KINDS.map(|kind| (kind, 0)));
    for seed in 0..WALLET_SEEDS {
        let Ok(taken) = check::<Model>(&sequence(seed), false) else {
            panic!("seed {seed}");
        };
        kinds(&taken).into_iter().for_each(|kind| *counts.entry(kind).or_insert(0) += 1);
    }
    println!("{counts:#?}");
    assert!(counts.values().all(|count| *count >= 3), "{counts:#?}");
}

/// How often the sequences of the fixed seeds reach what they are for.
#[test]
fn the_sequences_meet_every_rule() {
    let abandoned = TxState::Inactive {
        abandoned: true,
    };
    let conflicted = |state: &TxState| matches!(state, TxState::Conflicted { .. });
    let (mut reorgs, mut meet_conflict, mut undo_conflict, mut keep_conflict) = (0, 0, 0, 0);
    let (mut unabandoned, mut abandons, mut sends, mut scans) = (0, 0, 0, 0);
    let (mut offers, mut wallet_offers) = (0, 0);
    let mut refused = [0; 5];
    for seed in 0..SEEDS {
        let Ok(taken) = check::<Model>(&sequence(seed), false) else {
            panic!("seed {seed}");
        };
        let mut last: Option<&Picture> = None;
        for step in &taken {
            let (Some(before), Some(after)) = (last, &step.picture) else {
                last = last.or(step.picture.as_ref());
                continue;
            };
            let states = before.txs.iter().map(|(txid, tx)| (&tx.state, &after.txs[txid].state));
            let states: Vec<(&TxState, &TxState)> = states.collect();
            unabandoned += states.iter().filter(|(a, b)| **a == abandoned && *a != *b).count();
            match &step.step {
                Step::Reorg {
                    ..
                } => {
                    let was = |(a, _): &&(&TxState, &TxState)| conflicted(a);
                    let undone = states.iter().filter(was).any(|(_, b)| !conflicted(b));
                    let kept = states.iter().filter(was).any(|(_, b)| conflicted(b));
                    let made = states.iter().any(|(a, b)| !conflicted(a) && conflicted(b));
                    reorgs += 1;
                    meet_conflict += usize::from(undone || kept || made);
                    undo_conflict += usize::from(undone);
                    keep_conflict += usize::from(kept);
                }
                Step::Send {
                    ..
                } => sends += 1,
                Step::Abandon(_) if step.done => abandons += 1,
                Step::Abandon(tx) => {
                    let reason = match before.txs.get(&tx.txid()).map(|tx| tx.state) {
                        None => 0,
                        Some(TxState::Confirmed {
                            ..
                        }) => 1,
                        Some(TxState::Conflicted {
                            ..
                        }) => 2,
                        Some(TxState::InMempool) => 3,
                        Some(TxState::Inactive {
                            ..
                        }) => 4,
                    };
                    refused[reason] += 1;
                }
                Step::Load {
                    accepted,
                } => {
                    scans += usize::from(before.last_block != after.last_block);
                    let offer = usize::from(*accepted && after.offered.len() > 1);
                    offers += offer;
                    wallet_offers += if seed < WALLET_SEEDS {
                        offer
                    } else {
                        0
                    };
                }
                _ => {}
            }
            last = Some(after);
        }
    }
    let counts = format!(
        "{reorgs} reorgs, {meet_conflict} meet a conflict, {undo_conflict} undo one, \
         {keep_conflict} keep one; {unabandoned} unabandoned; {sends} sends; {abandons} abandons, \
         refused {refused:?}; {scans} loads with a scan; {offers} loads that give the mempool \
         several, {wallet_offers} of them with the wallet's seeds"
    );
    println!("{counts}");
    assert!(meet_conflict * 3 > reorgs, "{counts}");
    let mut all = refused.to_vec();
    all.extend([undo_conflict, keep_conflict, unabandoned, sends, abandons, scans, offers]);
    assert!(all.iter().all(|count| *count >= 10) && wallet_offers >= 3, "{counts}");
}
