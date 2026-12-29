use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_consensus::{Tx, TxRef};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{Amount, MempoolRemovalReason, TxState, WalletChain};

use super::real::scripts;
use super::{DENOMINATIONS, Picture, Pools, Step};
use crate::tests::KEYPOOL;

const MAX_REORG: u64 = 8;
/// How many of the newest transactions are used again, so that they meet each other often.
const RECENT: usize = 10;
/// A coinbase output can be spent in the block this much higher.
const COINBASE_MATURITY: i32 = 100;

/// SplitMix64.
pub(super) struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> Option<T> {
        (!from.is_empty()).then(|| from[self.below(from.len() as u64) as usize].clone())
    }
}

/// The transactions of a chain, and what they spend.
#[derive(Default)]
struct Coins {
    txs: BTreeSet<TxHash>,
    spent: BTreeSet<OutPoint>,
    /// The height of each coinbase.
    minted: BTreeMap<TxHash, i32>,
    /// Of the block that comes next.
    height: i32,
}

impl Coins {
    fn add(&mut self, tx: &TxRef) {
        self.txs.insert(tx.txid());
        self.spent.extend(tx.inputs().iter().map(TxIn::prevout));
        if tx.is_coinbase() {
            self.minted.insert(tx.txid(), self.height);
        }
    }

    fn is_mature(&self, txid: &TxHash) -> bool {
        self.minted.get(txid).is_none_or(|height| self.height - height >= COINBASE_MATURITY)
    }
}

/// Turns numbers into steps that a chain could take from where it is. A number means something in
/// every situation, so any part of a sequence is a sequence too.
#[derive(Default)]
pub(super) struct Planner {
    /// Every transaction made so far, parents first.
    txs: Vec<TxRef>,
    /// The wallet's.
    pools: Pools,
}

impl Planner {
    /// `wallet` is the wallet's last picture.
    pub fn plan(
        &mut self,
        number: u64,
        chain: &FakeChain,
        loaded: bool,
        wallet: &Picture,
    ) -> Vec<Step> {
        let rng = &mut Rng::new(number);
        self.pools = wallet.money.pools;
        match rng.below(40) {
            0..5 => self.mempool_add(rng, chain),
            5..10 => vec![Step::Mine(self.block(rng, &mut Self::confirmed(chain, 0)))],
            10..15 => self.reorg(rng, chain),
            15..18 => self.mempool_remove(rng, chain),
            18..21 => {
                let genesis = chain.block_hash(0).and_then(|hash| chain.find_block(&hash));
                let earliest = genesis.expect("a genesis block").time;
                let time = chain.now() + rng.below(1300) as i64 - 400;
                vec![Step::Time(time.max(earliest))]
            }
            21 if rng.one_in(6) => vec![Step::ChainLock],
            21 => self.recent(rng).map(Step::InstantLock).into_iter().collect(),
            22 => vec![Step::Grow(Self::until_mature(rng, chain))],
            23..26 => self.mix(rng, chain, wallet),
            _ if !loaded => vec![Step::Load {
                accepted: self.can_resubmit(chain, wallet) && !rng.one_in(4),
            }],
            26..30 => self.send(rng, chain, wallet),
            30..33 => self.abandon(rng, wallet),
            33..37 => self.locks(rng, chain, wallet),
            37..39 => vec![Step::HandOut(rng.below(3) as usize)],
            _ => vec![Step::Unload],
        }
    }

    /// Whether the mempool has a transaction that only the next load finds. A load can
    /// meet a spend of the wallet's coins before the coins themselves (Core gives it the mempool in
    /// no order, the fake chain by arrival). And keys that a transaction made the wallet derive can
    /// be those of one it had seen before.
    // Core: node/interfaces.cpp:1696
    pub fn overlooked(&self, chain: &FakeChain, wallet: &Picture) -> bool {
        let mempool = self.mempool(chain);
        let pools = &Self::moved(wallet.money.pools, &mempool);
        let spends_ours = |input: &TxIn| {
            let parent = input.prevout().txid();
            wallet.txs.contains_key(&parent)
                && self.find(&parent).is_some_and(|tx| {
                    let output = &tx.outputs()[input.prevout().index() as usize];
                    output.value() > 0 && Self::is_ours(output, pools)
                })
        };
        mempool.iter().any(|tx| {
            !wallet.txs.contains_key(&tx.txid())
                && (tx.inputs().iter().any(spends_ours)
                    || tx.outputs().iter().any(|output| Self::is_ours(output, pools)))
        })
    }

    /// The pools after a load has met the mempool: a payment to a key that it adds, by a transaction
    /// that the wallet knew or not, moves the pool, which adds more keys.
    fn moved(mut pools: Pools, mempool: &[TxRef]) -> Pools {
        loop {
            let before = pools;
            for output in mempool.iter().flat_map(|tx| tx.outputs()) {
                for ((next, end), pool) in pools.iter_mut().zip(scripts()) {
                    *end = (*next + KEYPOOL as usize).max(*end);
                    let script = output.script_pubkey().as_bytes();
                    if let Some(used) = pool[..*end].iter().position(|ours| ours == script) {
                        *next = (used + 1).max(*next);
                    }
                }
            }
            if pools == before {
                return pools;
            }
        }
    }

    /// Whether the wallet has the output's key, or a load gives it one.
    fn is_ours(output: &TxOut, pools: &Pools) -> bool {
        pools.iter().zip(scripts()).any(|((next, end), pool)| {
            let end = (next + KEYPOOL as usize).max(*end);
            pool[..end].iter().any(|ours| ours == output.script_pubkey().as_bytes())
        })
    }

    fn find(&self, txid: &TxHash) -> Option<&TxRef> {
        self.txs.iter().find(|tx| tx.txid() == *txid)
    }

    fn recent(&self, rng: &mut Rng) -> Option<TxRef> {
        rng.pick(&self.txs[self.txs.len().saturating_sub(RECENT)..])
    }

    fn mempool(&self, chain: &FakeChain) -> Vec<TxRef> {
        self.txs.iter().filter(|tx| chain.is_in_mempool(&tx.txid())).cloned().collect()
    }

    /// The active chain without its last `depth` blocks.
    fn confirmed(chain: &FakeChain, depth: i32) -> Coins {
        let mut coins = Coins::default();
        for height in 0..=chain.tip().expect("a genesis block").height - depth {
            let hash = chain.block_hash(height).expect("on the active chain");
            let block = chain.read_block(&hash).expect("reads").expect("has data");
            block.txs().iter().for_each(|tx| coins.add(tx));
            coins.height += 1;
        }
        coins
    }

    fn with_mempool(&self, chain: &FakeChain) -> Coins {
        let mut coins = Self::confirmed(chain, 0);
        self.mempool(chain).iter().for_each(|tx| coins.add(tx));
        coins
    }

    /// Whether `tx` can follow `coins`. A parent that no plan made is always there.
    fn fits(&self, tx: &TxRef, coins: &Coins) -> bool {
        !coins.txs.contains(&tx.txid())
            && tx.inputs().iter().map(TxIn::prevout).all(|input| {
                !coins.spent.contains(&input)
                    && coins.is_mature(&input.txid())
                    && (self.find(&input.txid()).is_none() || coins.txs.contains(&input.txid()))
            })
    }

    fn add(&mut self, inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> TxRef {
        let number = u32::try_from(self.txs.len()).expect("a short sequence");
        let raw = Transaction::new(2, TxType::Spend, inputs, outputs, number, vec![]);
        let tx = Arc::new(Tx::new(raw));
        self.txs.push(tx.clone());
        tx
    }

    fn outputs(&self, rng: &mut Rng) -> Vec<TxOut> {
        (0..=rng.below(3))
            .map(|_| {
                let script = match rng.below(8) {
                    0..3 => vec![0x6a],
                    _ => self.script(rng),
                };
                let value = match rng.below(16) {
                    0 => 0,
                    // CoinJoin collaterals among them.
                    n @ 1..9 => n as Amount * 5000,
                    n @ 9..12 => n as Amount * 100_000,
                    _ => rng.pick(&DENOMINATIONS[2..]).expect("a denomination"),
                };
                TxOut::from_duffs(value, script.into())
            })
            .collect()
    }

    /// An address of the wallet's, now and then a new one or one it has no key of yet.
    fn script(&self, rng: &mut Rng) -> Vec<u8> {
        let pool = rng.below(3) as usize;
        let (next, end) = self.pools[pool];
        let index = match rng.below(12) {
            0 => end + rng.below(3) as usize,
            1..4 => next + rng.below(3) as usize,
            _ => rng.below(next.clamp(1, 4) as u64) as usize,
        };
        scripts()[pool][index].clone()
    }

    /// Turns a few of the wallet's coins of one denomination into as many new ones, as one side of a
    /// mixing transaction, or makes the first ones. Now and then it turns one coin into ten of the
    /// next smaller denomination.
    fn mix(&mut self, rng: &mut Rng, chain: &FakeChain, wallet: &Picture) -> Vec<Step> {
        let coins = self.with_mempool(chain);
        let mut mixed = wallet.money.coins.iter().filter(|coin| {
            DENOMINATIONS.contains(&coin.value)
                && coins.txs.contains(&coin.outpoint.txid())
                && coins.is_mature(&coin.outpoint.txid())
        });
        let most = mixed.clone().map(|coin| coin.rounds).max();
        let first = match rng.one_in(3) {
            true => mixed.next(),
            false => mixed.find(|coin| Some(coin.rounds) == most),
        };
        let (value, inputs) = match first {
            Some(first) => {
                let alike = wallet.money.coins.iter().filter(|coin| {
                    coin.value == first.value && coins.txs.contains(&coin.outpoint.txid())
                });
                let mut inputs = BTreeSet::from([first.outpoint]);
                inputs.extend(alike.take(rng.below(3) as usize).map(|coin| coin.outpoint));
                (first.value, inputs)
            }
            None => {
                let value = rng.pick(&DENOMINATIONS[2..]).expect("a denomination");
                (value, BTreeSet::from([Self::elsewhere(rng)]))
            }
        };
        let next = self.pools[2].0;
        let smaller = value / 10;
        let (value, count, inputs) = match first {
            Some(first) if DENOMINATIONS.contains(&smaller) && rng.one_in(4) => {
                (smaller, 10, BTreeSet::from([first.outpoint]))
            }
            // One more than it spends is a gift, which starts over.
            _ => (value, inputs.len() + usize::from(rng.one_in(6)), inputs),
        };
        let outputs = scripts()[2][next..][..count].iter();
        let outputs =
            outputs.map(|script| TxOut::from_duffs(value, script.clone().into())).collect();
        let inputs = inputs.into_iter();
        let inputs = inputs.map(|input| TxIn::new(input, vec![].into(), u32::MAX)).collect();
        let tx = self.add(inputs, outputs);
        match self.fits(&tx, &coins) {
            true => vec![Step::MempoolAdd(tx)],
            false => Vec::new(),
        }
    }

    /// Few enough blocks that one of the newest coinbases is about to become a coin.
    fn until_mature(rng: &mut Rng, chain: &FakeChain) -> u32 {
        let coins = Self::confirmed(chain, 0);
        let growing: Vec<i32> = coins
            .minted
            .values()
            .map(|height| height + COINBASE_MATURITY + rng.below(4) as i32 - coins.height)
            .filter(|blocks| *blocks > 0)
            .collect();
        rng.pick(&growing).unwrap_or(1) as u32
    }

    /// Some locks and unlocks, or one of the cases that seldom come up by themselves: a coin that is
    /// locked, spent and free again, or a lock that stays in the file only.
    fn locks(&mut self, rng: &mut Rng, chain: &FakeChain, wallet: &Picture) -> Vec<Step> {
        let coin = rng.pick(&wallet.money.coins).map(|coin| coin.outpoint);
        let (case, Some(outpoint)) = (rng.below(8), coin) else {
            return Vec::new();
        };
        let lock = Step::Lock {
            outpoint,
            persist: true,
        };
        match case {
            0 | 1 => {
                let lock = [lock, Step::Collateral(outpoint)][case as usize].clone();
                let tx = self.payment(rng, BTreeSet::from([outpoint]));
                let sent = Step::Send {
                    tx: tx.clone(),
                    accepted: false,
                };
                // Core refuses to abandon what InstantSend has locked.
                let instant = rng.one_in(4).then(|| Step::InstantLock(tx.clone()));
                [lock, sent].into_iter().chain(instant).chain([Step::Abandon(tx)]).collect()
            }
            2 => {
                let unlock = Step::Unlock {
                    outpoint,
                    persist: false,
                };
                let sent = rng.one_in(2).then(|| {
                    let tx = self.payment(rng, BTreeSet::from([outpoint]));
                    let accepted = self.fits(&tx, &self.with_mempool(chain));
                    Step::Send {
                        tx,
                        accepted,
                    }
                });
                let load = Step::Load {
                    accepted: false,
                };
                [lock, unlock].into_iter().chain(sent).chain([Step::Unload, load]).collect()
            }
            _ => (0..=rng.below(3)).filter_map(|_| Self::lock(rng, wallet)).collect(),
        }
    }

    /// Locks or unlocks one of the wallet's coins, or makes it a masternode's collateral.
    fn lock(rng: &mut Rng, wallet: &Picture) -> Option<Step> {
        let coins: Vec<OutPoint> = wallet.money.coins.iter().map(|coin| coin.outpoint).collect();
        let persist = !rng.one_in(3);
        match rng.below(8) {
            0..4 => rng.pick(&coins).map(|outpoint| Step::Lock {
                outpoint,
                persist,
            }),
            4..7 => rng.pick(&wallet.money.locked).map(|outpoint| Step::Unlock {
                outpoint,
                persist,
            }),
            _ => rng.pick(&coins).map(Step::Collateral),
        }
    }

    fn payment(&mut self, rng: &mut Rng, inputs: BTreeSet<OutPoint>) -> TxRef {
        let inputs =
            inputs.into_iter().map(|input| TxIn::new(input, vec![].into(), u32::MAX)).collect();
        let outputs = self.outputs(rng);
        self.add(inputs, outputs)
    }

    fn coinbase(&mut self, rng: &mut Rng) -> TxRef {
        let null = OutPoint::new(TxHash::from([0; 32]), u32::MAX);
        let outputs = self.outputs(rng);
        self.add(vec![TxIn::new(null, vec![].into(), u32::MAX)], outputs)
    }

    /// Spends outputs of the newest transactions, inputs that one of them has already, or coins
    /// from elsewhere.
    fn stranger(&mut self, rng: &mut Rng) -> TxRef {
        let mut inputs = BTreeSet::new();
        for _ in 0..=rng.below(3) / 2 {
            let known = self.recent(rng).and_then(|tx| match rng.below(8) {
                0..3 => {
                    let output = rng.below(tx.outputs().len() as u64);
                    Some(OutPoint::new(tx.txid(), output as u32))
                }
                3..6 if !tx.is_coinbase() => rng.pick(tx.inputs()).map(|input| input.prevout()),
                _ => None,
            });
            inputs.insert(known.unwrap_or_else(|| Self::elsewhere(rng)));
        }
        self.payment(rng, inputs)
    }

    fn elsewhere(rng: &mut Rng) -> OutPoint {
        let mut txid = [0; 32];
        txid.chunks_mut(8).for_each(|part| part.copy_from_slice(&rng.next().to_le_bytes()));
        OutPoint::new(TxHash::from(txid), 0)
    }

    /// The same transaction with another input script.
    fn clone_of(&mut self, tx: &TxRef) -> TxRef {
        let script = vec![self.txs.len() as u8];
        let inputs = tx.inputs().iter();
        let inputs = inputs
            .map(|input| TxIn::new(input.prevout(), script.clone().into(), input.sequence()))
            .collect();
        let (outputs, number) = (tx.outputs().to_vec(), tx.lock_time());
        let raw = Transaction::new(2, TxType::Spend, inputs, outputs, number, vec![]);
        let tx = Arc::new(Tx::new(raw));
        self.txs.push(tx.clone());
        tx
    }

    /// A transaction for the mempool or a block: an old one, a clone or a new one.
    fn any(&mut self, rng: &mut Rng) -> TxRef {
        match (self.recent(rng), rng.below(8)) {
            (Some(tx), 0) if !tx.is_coinbase() => self.clone_of(&tx),
            (Some(tx), 1..5) => tx,
            _ => self.stranger(rng),
        }
    }

    fn mempool_add(&mut self, rng: &mut Rng, chain: &FakeChain) -> Vec<Step> {
        let coins = self.with_mempool(chain);
        let mut tries = (0..4).map(|_| self.any(rng)).collect::<Vec<_>>().into_iter();
        let tx = tries.find(|tx| !tx.is_coinbase() && self.fits(tx, &coins));
        tx.map(Step::MempoolAdd).into_iter().collect()
    }

    /// A block on top of `coins`, which it is added to.
    fn block(&mut self, rng: &mut Rng, coins: &mut Coins) -> Vec<TxRef> {
        let mut block = Vec::new();
        if rng.one_in(3) {
            block.push(self.coinbase(rng));
        }
        for _ in 0..rng.below(5) {
            let tx = self.any(rng);
            if !tx.is_coinbase() && self.fits(&tx, coins) {
                coins.add(&tx);
                block.push(tx);
            }
        }
        if let Some(tx) = block.first().filter(|tx| tx.is_coinbase()) {
            coins.add(tx);
        }
        coins.height += 1;
        block
    }

    fn reorg(&mut self, rng: &mut Rng, chain: &FakeChain) -> Vec<Step> {
        let height = chain.tip().expect("a genesis block").height;
        let depth = 1 + rng.below(MAX_REORG).min(rng.below(MAX_REORG)) as i32;
        // Not below a ChainLock.
        let is_locked = |height: &i32| {
            chain.block_hash(*height).is_some_and(|hash| chain.has_chain_lock(*height, &hash))
        };
        let locked = (height - depth..=height).rev().find(is_locked).unwrap_or(0);
        let depth = depth.min(height - locked);
        if depth <= 0 {
            return Vec::new();
        }
        let mut coins = Self::confirmed(chain, depth);
        let blocks = (0..rng.below(depth as u64 + 2)).map(|_| self.block(rng, &mut coins));
        vec![Step::Reorg {
            depth: depth as u32,
            blocks: blocks.collect(),
        }]
    }

    /// The mempool's descendants of `roots`, children first.
    fn descendants(&self, chain: &FakeChain, roots: &BTreeSet<TxHash>) -> Vec<TxRef> {
        let mut family = roots.clone();
        let mut out = Vec::new();
        for tx in self.mempool(chain) {
            if !roots.contains(&tx.txid())
                && tx.inputs().iter().any(|input| family.contains(&input.prevout().txid()))
            {
                family.insert(tx.txid());
                out.push(tx);
            }
        }
        out.reverse();
        out
    }

    /// Every reason but `Block`, for which Core sends no event of its own.
    fn mempool_remove(&self, rng: &mut Rng, chain: &FakeChain) -> Vec<Step> {
        let Some(tx) = rng.pick(&self.mempool(chain)) else {
            return Vec::new();
        };
        let reasons = [
            MempoolRemovalReason::Expiry,
            MempoolRemovalReason::SizeLimit,
            MempoolRemovalReason::Reorg,
            MempoolRemovalReason::Conflict,
            MempoolRemovalReason::Manual,
        ];
        let reason = rng.pick(&reasons).expect("a reason");
        let mut gone = self.descendants(chain, &BTreeSet::from([tx.txid()]));
        gone.push(tx);
        gone.into_iter().map(|tx| Step::MempoolRemove(tx, reason)).collect()
    }

    /// Spends one or two of the wallet's coins, now and then an output that is no coin.
    fn send(&mut self, rng: &mut Rng, chain: &FakeChain, wallet: &Picture) -> Vec<Step> {
        let mut owned = wallet.money.to_spend.clone();
        if rng.one_in(3) {
            for txid in wallet.txs.keys() {
                let tx = self.find(txid).expect("a transaction of the plan");
                let outputs = tx.outputs().iter().zip(0..);
                let ours = outputs.filter(|(output, _)| Self::is_ours(output, &self.pools));
                owned.extend(ours.map(|(_, n)| OutPoint::new(*txid, n)));
            }
        }
        let inputs: BTreeSet<OutPoint> =
            (0..=rng.below(2)).filter_map(|_| rng.pick(&owned)).collect();
        if inputs.is_empty() {
            return Vec::new();
        }
        let tx = self.payment(rng, inputs);
        let accepted = self.fits(&tx, &self.with_mempool(chain)) && !rng.one_in(3);
        vec![Step::Send {
            tx,
            accepted,
        }]
    }

    fn abandon(&self, rng: &mut Rng, wallet: &Picture) -> Vec<Step> {
        let inactive =
            wallet.txs.iter().filter(|(_, entry)| matches!(entry.state, TxState::Inactive { .. }));
        let txids: Vec<TxHash> = match rng.below(8) {
            0 => self.txs.iter().map(|tx| tx.txid()).collect(),
            1..5 => inactive.map(|(txid, _)| *txid).collect(),
            _ => wallet.txs.keys().copied().collect(),
        };
        let tx = rng.pick(&txids).and_then(|txid| self.find(&txid).cloned());
        tx.map(Step::Abandon).into_iter().collect()
    }

    /// Whether the mempool would take everything a load submits, which leaves out what has an
    /// InstantSend lock: `FakeChain` takes all or nothing.
    fn can_resubmit(&self, chain: &FakeChain, wallet: &Picture) -> bool {
        let active = |hash| chain.find_block(&hash).is_some_and(|block| block.in_active_chain);
        let mut coins = self.with_mempool(chain);
        let by_order: BTreeMap<i64, (&TxHash, &TxState)> =
            wallet.txs.iter().map(|(txid, tx)| (tx.order_pos, (txid, &tx.state))).collect();
        by_order.into_values().all(|(txid, state)| {
            let tx = self.find(txid).expect("a transaction of the plan");
            let stays = match state {
                TxState::Conflicted {
                    block,
                    ..
                } => active(*block),
                TxState::Inactive {
                    abandoned,
                } => *abandoned,
                _ => false,
            };
            let locked = chain.is_instant_send_locked(txid);
            if stays || locked || tx.is_coinbase() || coins.txs.contains(txid) {
                return true;
            }
            let fits = self.fits(tx, &coins);
            coins.add(tx);
            fits
        })
    }
}
