//! The chain's events: what a wallet does with each, and loads, unloads and shutdowns among them.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    BlockKey, ChainError, LoaderListener, Subscription, Wallet, WalletChain as _, WalletError,
    WalletListener, WalletLoader as _, with_ops,
};
use tempfile::TempDir;

use super::{blank, config, create, load, set_label};
use crate::{WalletService, lock};

struct Rig {
    chain: Arc<FakeChain>,
    service: Arc<WalletService>,
    _dir: TempDir,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    Rig {
        service: WalletService::new(config(dir.path()), chain.clone()),
        chain,
        _dir: dir,
    }
}

fn last_block(wallet: &dyn Wallet) -> Option<BlockKey> {
    with_ops(wallet, |ops| Ok(ops.last_block())).expect("reads")
}

/// A node without a loaded wallet has no thread and no registration for the wallets.
#[test]
fn nothing_runs_without_a_wallet() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    assert!(!service.follows_chain());
    service.load("none", None).map(|_| ()).expect_err("there is none");
    assert!(!service.follows_chain());
    for _ in 0..2 {
        let wallets = ["a", "b"].map(|name| match service.create(name, blank()) {
            Ok(created) => created.wallet,
            Err(_) => load(&service, name),
        });
        assert!(service.follows_chain());
        let tip = chain.mine(Vec::new());
        for wallet in wallets {
            assert!(service.follows_chain());
            wallet.sync_with_chain().expect("syncs");
            assert_eq!(last_block(&*wallet), Some(tip));
            service.unload(wallet, None).expect("unloads");
        }
        assert!(!service.follows_chain());
    }
    load(&service, "a");
    service.shutdown().expect("shuts down");
    assert!(!service.follows_chain());
}

/// Core: wallet/wallet.cpp:1572-1645. The last block goes back only when the chain does.
#[test]
fn the_last_block_follows_the_chain() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    let wallet = create(&service, "w");
    let first = chain.mine(Vec::new());
    chain.mine(Vec::new());
    chain.reorg(1, vec![Vec::new(), Vec::new()]);
    service.drain().expect("drains");
    let tip = last_block(&*wallet).expect("a last block");
    assert_eq!((tip.height, chain.tip()), (3, Some(tip)));

    let only = service.notifications_for("w").expect("is loaded");
    assert!(service.notifications_for("other").is_none());
    let step = |tell: &dyn Fn(), expected: BlockKey| {
        tell();
        wallet.sync_with_chain().expect("syncs");
        assert_eq!(last_block(&*wallet), Some(expected));
    };
    step(&|| only.advanced(&first), tip);
    step(&|| only.rewound(&first), first);
    step(&|| only.rewound(&tip), first);
    step(&|| only.advanced(&tip), tip);

    let locator = |wallet: &dyn Wallet| with_ops(wallet, |ops| Ok(ops.best_block_locator()));
    // The chain may flush blocks before the wallet hears of them.
    only.rewound(&first);
    only.chain_state_flushed(&chain.tip_locator());
    wallet.sync_with_chain().expect("syncs");
    assert_eq!(locator(&*wallet), Ok(chain.active_chain_locator(&first.hash)));
    only.advanced(&tip);
    let tip = chain.mine(Vec::new());
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    assert_eq!(locator(&*wallet).expect("reads"), chain.tip_locator(), "an unload writes it");
    assert_eq!(last_block(&*wallet), Some(tip));
}

/// Lets the chain go on as soon as it hears of a wallet, and listens to it.
struct Early {
    chain: Arc<FakeChain>,
    heard: Arc<Heard>,
    subscription: Mutex<Option<Subscription>>,
}

#[derive(Default)]
struct Heard(Mutex<Vec<String>>);

impl LoaderListener for Early {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        *lock(&self.subscription) = Some(wallet.subscribe(self.heard.clone()));
        set_label(&**wallet, b"a", "").expect("writes");
        self.chain.mine(Vec::new());
        self.chain.lock_tip();
        lock(&self.heard.0).push("loaded".into());
    }
}

impl WalletListener for Heard {
    fn address_book_changed(&self, _: &str, _: &[u8], _: dashd_wallet_api::ChangeType) {
        lock(&self.0).push("label".into());
    }

    fn chain_lock_received(&self, wallet: &str, height: i32) {
        lock(&self.0).push(format!("{wallet} {height}"));
    }
}

/// What comes during a load is applied, and its notices given, before the load returns, and only
/// after the loader's listeners have heard of the wallet.
#[test]
fn a_load_takes_in_what_came_meanwhile() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    let heard = Arc::new(Heard::default());
    let _subscription = service.subscribe(Arc::new(Early {
        chain: chain.clone(),
        heard: heard.clone(),
        subscription: Mutex::default(),
    }));
    let wallet = create(&service, "w");
    assert_eq!(*lock(&heard.0), ["loaded", "label", "w 1"]);
    assert_eq!(last_block(&*wallet), chain.tip());
    chain.lock_tip();
    service.drain().expect("drains");
    assert_eq!(lock(&heard.0).last().map(String::as_str), Some("w 1"));
    assert_eq!(lock(&heard.0).len(), 4);
}

/// On the wallets' thread: makes the calls that would wait for that thread, then waits for the
/// test.
struct Stuck {
    service: Weak<WalletService>,
    wallet: Mutex<Option<Arc<dyn Wallet>>>,
    said: Mutex<Sender<Vec<Option<WalletError>>>>,
    go_on: Mutex<Receiver<()>>,
}

impl WalletListener for Stuck {
    fn chain_lock_received(&self, _: &str, _: i32) {
        let service = self.service.upgrade().expect("the service lives");
        let wallet = lock(&self.wallet).take().expect("called once");
        let said = vec![
            wallet.sync_with_chain().err(),
            service.drain().err(),
            service.shutdown().err(),
            service.unload(wallet, None).err(),
        ];
        lock(&self.said).send(said).expect("the test waits");
        lock(&self.go_on).recv().expect("the test lets go");
    }
}

/// An unload and a shutdown wait for the event that is being applied and for those behind it, and
/// what waits for the backlog goes on. A listener that asks for either gets an error.
#[test]
fn unload_and_shutdown_take_in_what_is_queued() {
    for unload in [true, false] {
        let Rig {
            chain,
            service,
            _dir,
        } = rig();
        let wallet = create(&service, "w");
        let (said, says) = channel();
        let (go_on, goes_on) = channel();
        let _subscription = wallet.subscribe(Arc::new(Stuck {
            service: Arc::downgrade(&service),
            wallet: Mutex::new(Some(wallet.clone())),
            said: Mutex::new(said),
            go_on: Mutex::new(goes_on),
        }));
        chain.lock_tip();
        assert_eq!(says.recv().expect("it says"), vec![Some(ChainError::NoWait.into()); 4]);

        for _ in 0..3 {
            chain.mine(Vec::new());
        }
        assert_eq!(service.backlog(), 3);
        let released = Arc::new(AtomicBool::new(false));
        let release = released.clone();
        let held = Box::new(move || release.store(true, Ordering::SeqCst));
        service.on_backlog_below(0, held);
        thread::scope(|scope| {
            let done = scope.spawn(|| match unload {
                true => service.unload(wallet, None).map(drop),
                false => service.shutdown(),
            });
            thread::sleep(Duration::from_millis(100));
            assert!(!done.is_finished() && !released.load(Ordering::SeqCst));
            go_on.send(()).expect("it waits");
            done.join().expect("no panic").expect("ends");
        });
        assert!(released.load(Ordering::SeqCst));
        assert_eq!(service.backlog(), 0);
        let service = super::service_with(_dir.path(), chain.clone());
        assert_eq!(last_block(&*load(&service, "w")), chain.tip());
    }
}

/// A wallet that stopped after a panic gets no more events. Waiting for it gives its error.
#[test]
fn a_poisoned_wallet_keeps_nobody_waiting() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    let (wallet, other) = (create(&service, "w"), create(&service, "other"));
    let bug = AssertUnwindSafe(|| with_ops(&*wallet, |_| -> Result<(), WalletError> { panic!() }));
    catch_unwind(bug).expect_err("panics");
    let tip = chain.mine(Vec::new());
    service.drain().expect("drains");
    let error = wallet.sync_with_chain().expect_err("its own error");
    assert!(error.to_string().contains("stopped after an internal error"), "{error}");
    assert_eq!(last_block(&*other), Some(tip));
    service.unload(wallet, None).expect("unloads");
    assert_eq!(service.backlog(), 0);
    // The load reads the block that it did not take in.
    assert_eq!(last_block(&*load(&service, "w")), Some(tip));
}

/// On a chain lock it panics, on the thread that tells it.
struct Bug;

impl WalletListener for Bug {
    fn chain_lock_received(&self, _: &str, _: i32) {
        panic!("a bug");
    }
}

/// A wallet whose listener panicked on the wallets' thread gets no more events, and says so.
#[test]
fn a_listener_that_panics_stops_its_wallet() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    let wallet = create(&service, "w");
    let _subscription = wallet.subscribe(Arc::new(Bug));
    chain.lock_tip();
    service.drain().expect("drains");
    let error = wallet.sync_with_chain().expect_err("its own error");
    assert!(error.to_string().contains("stopped after an internal error"), "{error}");
}

/// Breaks each wallet it hears of, and has an event wait for it.
struct Breaks {
    chain: Arc<FakeChain>,
    heard: Arc<Heard>,
}

impl LoaderListener for Breaks {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        let bug = || with_ops(&**wallet, |_| -> Result<(), WalletError> { panic!() });
        catch_unwind(AssertUnwindSafe(bug)).expect_err("panics");
        self.chain.mine(Vec::new());
    }

    fn unloading(&self, wallet: &str) {
        lock(&self.heard.0).push(wallet.into());
    }
}

/// A load that fails after the listeners heard of the wallet tells them that it is gone.
#[test]
fn a_load_that_fails_late_takes_the_wallet_back() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    let heard = Arc::new(Heard::default());
    let subscription = service.subscribe(Arc::new(Breaks {
        chain,
        heard: heard.clone(),
    }));
    let error = service.create("w", blank()).map(|_| ()).expect_err("fails");
    assert!(error.to_string().contains("stopped after an internal error"), "{error}");
    assert_eq!(*lock(&heard.0), ["w"]);
    assert!(service.wallets().is_empty() && !service.follows_chain());
    drop(subscription);
    load(&service, "w");
}

/// Loads and unloads while the chain goes on: each loaded wallet follows it.
#[test]
fn loads_and_unloads_while_blocks_come() {
    let Rig {
        chain,
        service,
        _dir,
    } = rig();
    let names = ["a", "b", "c"];
    for name in names {
        service.unload(create(&service, name), None).expect("unloads");
    }
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::SeqCst) {
                chain.mine(Vec::new());
                chain.reorg(1, vec![Vec::new()]);
                thread::sleep(Duration::from_micros(200));
            }
        });
        let loads = names.map(|name| {
            let (service, chain) = (&service, &chain);
            scope.spawn(move || {
                for _ in 0..30 {
                    let wallet = load(service, name);
                    let mined = chain.mine(Vec::new());
                    wallet.sync_with_chain().expect("syncs");
                    let last = last_block(&*wallet).expect("a last block");
                    // Another reorg may be half applied.
                    assert!(last.height >= mined.height - 1, "{last:?} is behind {mined:?}");
                    service.unload(wallet, None).expect("unloads");
                }
            })
        });
        let results = loads.map(|load| load.join());
        stop.store(true, Ordering::SeqCst);
        assert!(results.iter().all(Result::is_ok));
    });
    assert!(!service.follows_chain());
}
