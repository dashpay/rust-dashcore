use std::collections::BTreeMap;
use std::mem;
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, LazyLock, Mutex};

use dash_consensus::primitives::{OutPoint, TxHash};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    BlockKey, CoinFilter, CreateOptions, LoaderListener, Pool, Script, Subscription, TxNotice,
    Wallet, WalletError, WalletListener, WalletLoader as _, WalletOps, with_ops,
};
use tempfile::TempDir;

use super::super::{ahead, config, create_keyed, service};
use super::{
    BALANCES, CoinPicture, Money, Notice, Picture, Pools, ROUNDS, SALT, Step, Subject, TxPicture,
};
use crate::{ServiceConfig, WalletService, lock};

const NAME: &str = "w";

const POOLS: [Pool; 3] = [Pool::External, Pool::Internal, Pool::CoinJoin];

/// More addresses of each pool than a sequence uses.
pub(super) fn scripts() -> &'static [Vec<Script>] {
    static SCRIPTS: LazyLock<Vec<Vec<Script>>> = LazyLock::new(|| {
        let (_dir, service) = service();
        let wallet = create_keyed(&service, NAME);
        POOLS.into_iter().map(|pool| ahead(&*wallet, pool, 200)).collect()
    });
    &SCRIPTS
}

/// The wallet as a service loads it, with a file and the wallets' thread.
pub(super) struct Real {
    chain: Arc<FakeChain>,
    service: Arc<WalletService>,
    wallet: Option<Arc<dyn Wallet>>,
    heard: Arc<Heard>,
    _follower: Subscription,
    _dir: TempDir,
}

#[derive(Default)]
struct Heard(Mutex<Vec<Notice>>);

impl WalletListener for Heard {
    fn transaction_changed(&self, _: &str, notice: &TxNotice) {
        lock(&self.0).push(Notice::Changed(notice.clone()));
    }

    fn transaction_added(&self, _: &str, txid: &TxHash, block: Option<&BlockKey>) {
        lock(&self.0).push(Notice::Added {
            txid: *txid,
            block: block.copied(),
        });
    }

    fn chain_lock_received(&self, _: &str, height: i32) {
        lock(&self.0).push(Notice::ChainLock(height));
    }

    fn instant_lock_received(&self, _: &str, txid: &TxHash) {
        lock(&self.0).push(Notice::Locked(*txid));
    }
}

/// Listens to each wallet from its load on.
struct Follower(Arc<Heard>, Mutex<Option<Subscription>>);

impl LoaderListener for Follower {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        *lock(&self.1) = Some(wallet.subscribe(self.0.clone()));
    }
}

impl Real {
    fn wallet(&self) -> &dyn Wallet {
        &**self.wallet.as_ref().expect("is loaded")
    }
}

fn money(ops: &mut dyn WalletOps) -> Money {
    let every_coin = CoinFilter {
        min_depth: 0,
        only_safe: false,
        min_amount: 0,
        include_immature_coinbase: true,
        include_locked: true,
        avoid_reuse: false,
        ..CoinFilter::default()
    };
    let coins = ops.available_coins(&every_coin).into_iter().map(|coin| CoinPicture {
        outpoint: coin.outpoint,
        value: coin.value,
        depth: coin.depth,
        safe: coin.safe,
        from_me: coin.from_me,
        coinbase: coin.coinbase,
        time: coin.time,
        reused: coin.reused,
        rounds: coin.coinjoin_rounds,
        fully_mixed: ops.is_fully_mixed(&coin.outpoint),
    });
    let mut coins: Vec<CoinPicture> = coins.collect();
    coins.sort_unstable_by_key(|coin| coin.outpoint);
    let unused = CoinFilter {
        avoid_reuse: true,
        ..CoinFilter::default()
    };
    let to_spend = ops.available_coins(&unused).into_iter();
    let mut to_spend: Vec<OutPoint> = to_spend.map(|coin| coin.outpoint).collect();
    to_spend.sort_unstable();
    let mut pools = Pools::default();
    let read = ops.descriptors(false, &mut |info, _| {
        let pool = match info {
            info if info.coinjoin => 2,
            info => usize::from(info.internal == Some(true)),
        };
        let (next, (_, end)) = (info.next_index, info.range.expect("a range"));
        pools[pool] = (next.expect("a range") as usize, end as usize);
    });
    read.expect("reads");
    Money {
        balances: BALANCES.map(|(min_depth, avoid_reuse, add_locked)| {
            ops.balances(min_depth, avoid_reuse, add_locked)
        }),
        coins,
        to_spend,
        anonymizable: [(false, false), (false, true), (true, false), (true, true)]
            .map(|(denominated, unconfirmed)| ops.anonymizable_balance(denominated, unconfirmed)),
        by_address: ops.address_balances().into_iter().collect(),
        locked: ops.locked_coins(),
        pools,
    }
}

impl Subject for Real {
    fn new() -> Real {
        let chain = FakeChain::new();
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let config = ServiceConfig {
            unsafe_sync: true,
            coinjoin_rounds: Arc::new(AtomicI32::new(ROUNDS)),
            ..config(dir.path())
        };
        let service = WalletService::new(config, chain.clone());
        let heard = Arc::new(Heard::default());
        let follower = service.subscribe(Arc::new(Follower(heard.clone(), Mutex::default())));
        let options = CreateOptions {
            avoid_reuse: true,
            ..CreateOptions::default()
        };
        let wallet = service.create(NAME, options).expect("creates").wallet;
        with_ops(&*wallet, |ops| ops.set_coinjoin_salt(SALT)).expect("stores");
        Real {
            chain,
            service,
            wallet: Some(wallet),
            heard,
            _follower: follower,
            _dir: dir,
        }
    }

    fn apply(&mut self, step: &Step) -> bool {
        step.drive(&self.chain);
        let mut done = true;
        match step {
            Step::Send {
                tx,
                ..
            } => {
                let sent = with_ops(self.wallet(), |ops| {
                    ops.commit_transaction(tx.clone(), BTreeMap::new(), Vec::new())
                });
                assert_eq!(sent, Ok(tx.txid()));
            }
            Step::Abandon(tx) => {
                done = match with_ops(self.wallet(), |ops| ops.abandon(&tx.txid())) {
                    Err(WalletError::InvalidAddressOrKey(_)) => false,
                    abandoned => abandoned.map(|()| true).expect("answers"),
                };
            }
            Step::Lock {
                outpoint,
                persist,
            } => {
                let locked = with_ops(self.wallet(), |ops| ops.lock_coin(outpoint, *persist));
                done = locked.expect("stores");
            }
            Step::Unlock {
                outpoint,
                persist,
            } => {
                let unlocked = with_ops(self.wallet(), |ops| ops.unlock_coin(outpoint, *persist));
                done = unlocked.expect("stores");
            }
            Step::HandOut(pool) => {
                let given = with_ops(self.wallet(), |ops| {
                    let reserved = ops.reserve_destination(POOLS[*pool])?;
                    let script = reserved.script.clone();
                    ops.keep_destination(reserved).map(|()| script)
                });
                lock(&self.heard.0).push(Notice::HandedOut(given.expect("has keys")));
            }
            Step::Unload => {
                let wallet = self.wallet.take().expect("is loaded");
                self.service.unload(wallet, None).expect("unloads");
            }
            Step::Load {
                ..
            } => self.wallet = Some(self.service.load(NAME, None).expect("loads").wallet),
            _ => {}
        }
        if let Some(wallet) = &self.wallet {
            wallet.sync_with_chain().expect("syncs");
        }
        done
    }

    fn picture(&mut self) -> Option<Picture> {
        let wallet = self.wallet.as_ref()?;
        let picture = with_ops(&**wallet, |ops| {
            let mut txs = BTreeMap::new();
            ops.txs_ordered(&mut |tx| {
                let txid = tx.tx.txid();
                let outputs = 0..tx.tx.outputs().len() as u32;
                let picture = TxPicture {
                    state: tx.state,
                    order_pos: tx.order_pos,
                    time_received: tx.time_received,
                    time_smart: tx.time_smart,
                    spent: outputs.filter(|n| ops.is_spent(&OutPoint::new(txid, *n))).collect(),
                };
                txs.insert(txid, picture);
                true
            });
            Ok(Picture {
                last_block: ops.last_block().expect("a last block"),
                txs,
                money: money(ops),
                notices: mem::take(&mut *lock(&self.heard.0)),
                offered: self.chain.take_offered(),
            })
        });
        Some(picture.expect("reads"))
    }
}
