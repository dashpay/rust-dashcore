//! The lock scope, the handles and the listeners.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Barrier, Mutex, Weak};
use std::thread;
use std::time::Duration;

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressBookEntry, ChainError, ChangeType, LoaderListener, RescanRequest, SecretBytes, Wallet,
    WalletError, WalletListener, WalletLoader as _, WalletOps, flags, with_ops,
};

use super::{
    KEYPOOL, REQUEST, TABLE, blank, code_and_text, config, create, hd, kdf, label, load, params,
    rules, service, service_at, set_label, state,
};
use crate::WalletService;
use crate::db::tables::ALL;
use crate::db::{Db, OsFs, Storage};
use crate::keys::Keystore;
use crate::lock;
use crate::spk::SpkParams;
use crate::state::WalletState;
use crate::stored::{FEATURE_LATEST, Stored};
use crate::wallet::LoadedWallet;

/// Records what a wallet tells it.
#[derive(Default)]
struct Book(Mutex<Vec<(Vec<u8>, ChangeType)>>);

impl WalletListener for Book {
    fn address_book_changed(&self, _wallet: &str, script: &[u8], change: ChangeType) {
        lock(&self.0).push((script.to_vec(), change));
    }
}

/// A new wallet without a seed.
fn empty(storage: &Storage, path: &Path) -> Db {
    let made = storage.create(path, |tx| {
        Stored::create(tx, flags::BLANK_WALLET, FEATURE_LATEST, &[])?;
        Keystore::empty(false, &params()).write(tx)
    });
    made.expect("creates")
}

fn handle(db: Db, chain: &Arc<FakeChain>) -> Arc<LoadedWallet> {
    let params = params();
    let spk = SpkParams::new(&params, KEYPOOL, &hd());
    let state = WalletState::load(db, "w", chain.clone(), spk, rules()).expect("reads");
    let storage = Storage::new(&params, Arc::new(OsFs), ALL, false);
    LoadedWallet::new("w", state, chain.clone(), (Arc::new(storage), kdf()), channel().0)
}

fn entry(script: &[u8], label: &str) -> AddressBookEntry {
    AddressBookEntry {
        script: script.to_vec(),
        label: Some(label.to_owned()),
        purpose: None,
    }
}

#[test]
fn with_savepoint_rollback() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let path = dir.path().join("w");
    let chain = FakeChain::new();
    let wallet = handle(empty(&storage, &path), &chain);
    let book = Arc::new(Book::default());
    let _subscription = wallet.subscribe(book.clone());
    set_label(&*wallet, b"kept", "0").expect("writes");
    with_ops(&*wallet, |ops| ops.set_dest_data(b"kept", "rr0", Some(REQUEST))).expect("writes");
    let before = state(&*wallet);

    // One write fails halfway, and the closure goes on.
    wallet
        .scope(|ops| {
            ops.state.write(|state| state.put_address(entry(b"first", "1")))?;
            let failed: Result<(), _> = ops.state.write(|state| {
                state.put_address(entry(b"first", "2"))?;
                state.put_address(entry(b"new", "2"))?;
                state.delete_address(b"kept")?;
                state.set_flags(0)?;
                state.sql(|conn| conn.execute("DELETE FROM meta", ()))?;
                state.notify(|wallet, l| l.address_book_changed(wallet, b"never", ChangeType::New));
                Err(WalletError::Misc("halfway".into()))
            });
            assert_eq!(failed, Err(WalletError::Misc("halfway".into())));
            ops.state.write(|state| state.put_address(entry(b"last", "3")))
        })
        .expect("commits");
    let mut after = before.clone();
    for (script, label) in [(&b"first"[..], "1"), (b"last", "3")] {
        after.insert(format!("address {script:?}"), format!("{:?}", entry(script, label)));
    }
    assert_eq!(state(&*wallet), after);

    // The closure fails: nothing of it stays, and nobody hears of it.
    lock(&book.0).clear();
    let failed = with_ops(&*wallet, |ops| {
        ops.set_address_book(b"first", "gone", None)?;
        ops.del_address_book(b"last")?;
        ops.set_dest_data(b"kept", "rr0", None)?;
        ops.set_dest_data(b"kept", "used", Some(b"p"))?;
        ops.ext_put(TABLE, b"k", b"v")?;
        ops.set_flag(flags::AVOID_REUSE, true)?;
        assert_eq!(ops.address_book_entry(b"last"), None, "it sees its own writes");
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert_eq!(failed, Err(WalletError::Misc("no".into())));
    assert_eq!(state(&*wallet), after);
    let used = with_ops(&*wallet, |ops| Ok(ops.dest_data(b"kept", "used"))).expect("reads");
    assert_eq!(used, None);
    assert!(lock(&book.0).is_empty());
    set_label(&*wallet, b"first", "4").expect("writes");
    assert_eq!(*lock(&book.0), [(b"first".to_vec(), ChangeType::Updated)]);

    after.insert(format!("address {:?}", b"first"), format!("{:?}", entry(b"first", "4")));
    drop(wallet);
    assert_eq!(state(&*handle(storage.open(&path, true).expect("opens"), &chain)), after);
}

type Change = fn(&mut WalletState) -> Result<(), WalletError>;

/// SQLite would commit it at once.
#[test]
fn a_change_outside_a_write_poisons() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let path = dir.path().join("w");
    let chain = FakeChain::new();
    let changes: [Change; 5] = [
        |state| state.put_address(entry(b"a", "1")),
        |state| state.delete_address(b"a"),
        |state| state.put_dest_data(b"a", "rr0", Some(REQUEST)),
        |state| state.set_flags(0),
        |state| state.put_locator(&[Default::default()]),
    ];
    let mut db = empty(&storage, &path);
    for change in changes {
        let wallet = handle(db, &chain);
        let before = state(&*wallet);
        let panicked = catch_unwind(AssertUnwindSafe(|| wallet.scope(|ops| change(ops.state))));
        assert!(panicked.is_err());
        let text = "Wallet w stopped after an internal error. Unload it and load it again.";
        let read = with_ops(&*wallet, |ops| Ok(ops.flags()));
        assert_eq!(code_and_text(read.expect_err("refuses")), (-1, text.to_owned()));
        drop(wallet);
        let wallet = handle(storage.open(&path, true).expect("opens"), &chain);
        assert_eq!(state(&*wallet), before);
        drop(wallet);
        db = storage.open(&path, true).expect("opens");
    }
}

/// A step may pass over the error, and SQLite has ended the transaction.
#[test]
fn a_change_after_an_error_is_refused() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let path = dir.path().join("w");
    let chain = FakeChain::new();
    let wallet = handle(empty(&storage, &path), &chain);
    let before = state(&*wallet);
    let written = wallet.scope(|ops| {
        ops.state.write(|state| {
            let _ = state.change(|conn| conn.execute_batch("ROLLBACK; no statement"));
            let late = state.put_address(entry(b"a", "1"));
            assert!(matches!(late, Err(WalletError::Database(_))), "{late:?}");
            Ok(())
        })
    });
    assert!(matches!(written, Err(WalletError::Database(_))));
    drop(wallet);
    assert_eq!(state(&*handle(storage.open(&path, true).expect("opens"), &chain)), before);
}

#[test]
fn an_address_keeps_bytes_that_are_not_text() {
    let (_dir, service) = service();
    let wallet = create(&service, "w");
    let read = |wallet: &dyn Wallet| {
        let read =
            |ops: &mut dyn WalletOps| Ok(["rr0", "used"].map(|key| ops.dest_data(b"a", key)));
        with_ops(wallet, read).expect("reads")
    };
    with_ops(&*wallet, |ops| {
        ops.set_dest_data(b"a", "rr0", Some(REQUEST))?;
        ops.set_dest_data(b"a", "used", Some(b"p"))
    })
    .expect("writes");
    let written = [Some(REQUEST.to_vec()), Some(b"p".to_vec())];
    assert_eq!(read(&*wallet), written);
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    assert_eq!(read(&*wallet), written);

    with_ops(&*wallet, |ops| ops.set_dest_data(b"a", "used", None)).expect("writes");
    assert_eq!(read(&*wallet), [Some(REQUEST.to_vec()), None]);
    with_ops(&*wallet, |ops| ops.del_address_book(b"a")).expect("writes");
    service.unload(wallet, None).expect("unloads");
    assert_eq!(read(&*load(&service, "w")), [None, None], "it goes with its address");
}

#[test]
fn panic_poisons() {
    let (_dir, service) = service();
    let (wallet, other) = (create(&service, "w"), create(&service, "other"));
    set_label(&*wallet, b"a", "before").expect("writes");
    let before = state(&*wallet);
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        with_ops(&*wallet, |ops| -> Result<(), WalletError> {
            ops.set_address_book(b"a", "halfway", None)?;
            panic!("a bug in the caller")
        })
    }));
    assert!(panicked.is_err());
    let text = "Wallet w stopped after an internal error. Unload it and load it again.".to_owned();
    let read = with_ops(&*wallet, |ops| Ok(ops.flags()));
    assert_eq!(code_and_text(read.expect_err("refuses")), (-1, text.clone()));
    let written = set_label(&*wallet, b"a", "after");
    assert_eq!(code_and_text(written.expect_err("refuses")), (-1, text));

    set_label(&*other, b"a", "works").expect("another wallet writes, on the same thread too");
    service.unload(wallet, None).expect("unloads");
    assert_eq!(state(&*load(&service, "w")), before);
}

/// Gives its handles up when a wallet unloads.
#[derive(Default)]
struct Holder(Mutex<Vec<Arc<dyn Wallet>>>);

impl LoaderListener for Holder {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        lock(&self.0).push(wallet.clone());
    }

    fn unloading(&self, name: &str) {
        lock(&self.0).retain(|wallet| wallet.name() != name);
    }
}

#[test]
fn two_unloads() {
    let (dir, service) = service();
    let holder = Arc::new(Holder::default());
    let _subscription = service.subscribe(holder.clone());
    create(&service, "w");
    for _ in 0..20 {
        let start = Barrier::new(2);
        let unload = || {
            let wallet = service.get("w").expect("is loaded");
            start.wait();
            service.unload(wallet, None)
        };
        let results = thread::scope(|scope| {
            [scope.spawn(unload), scope.spawn(unload)].map(|one| one.join().expect("no panic"))
        });
        let gone = WalletError::Misc("Requested wallet already unloaded".into());
        assert!(results.contains(&Ok(Vec::new())), "{results:?}");
        assert!(results.contains(&Err(gone)), "{results:?}");
        assert!(service.wallets().is_empty());
        // The file is closed.
        let other = service_at(dir.path());
        other.unload(load(&other, "w"), None).expect("unloads");
        load(&service, "w");
    }
}

#[test]
fn unload_waits_for_every_handle() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let kept = wallet.clone();
    let (sender, receiver) = channel();
    let unloading = service.clone();
    let thread = thread::spawn(move || {
        let done = unloading.unload(wallet, None);
        sender.send(()).expect("the test waits");
        done
    });
    while service.get("w").is_some() {
        thread::yield_now();
    }
    set_label(&*kept, b"a", "last").expect("a handle works until it is dropped");
    assert!(receiver.try_recv().is_err());
    drop(kept);
    thread.join().expect("no panic").expect("unloads");
    assert_eq!(label(&*load(&service_at(dir.path()), "w"), b"a").as_deref(), Some("last"));
}

#[test]
fn shutdown_closes_the_files() {
    let (dir, service) = service();
    let holder = Arc::new(Holder::default());
    let _subscription = service.subscribe(holder.clone());
    let wallet = create(&service, "w");
    create(&service, "other");
    set_label(&*wallet, b"a", "kept").expect("writes");
    let scan = wallet.reserve_rescan(false).expect("no other scan");
    let stopping = service.clone();
    let shutdown = thread::spawn(move || stopping.shutdown());
    // It waits for the scan, which it tells to stop.
    while with_ops(&*wallet, |_| Ok(())).is_ok() {
        thread::yield_now();
    }
    drop(scan);
    shutdown.join().expect("no panic").expect("shuts down");
    assert!(lock(&holder.0).is_empty());

    let stopped = WalletError::Chain(ChainError::Stopped);
    assert_eq!(with_ops(&*wallet, |ops| Ok(ops.flags())), Err(stopped.clone()));
    assert_eq!(service.load("w", None).map(|_| ()), Err(stopped.clone()));
    assert_eq!(service.create("new", blank()).map(|_| ()), Err(stopped));
    assert!(wallet.reserve_rescan(false).is_none());
    service.shutdown().expect("a second one has nothing to do");
    // `wallet` is still a handle.
    assert_eq!(label(&*load(&service_at(dir.path()), "w"), b"a").as_deref(), Some("kept"));
}

/// Its unload takes a while.
#[derive(Default)]
struct SlowUnload(AtomicBool);

impl LoaderListener for SlowUnload {
    fn unloading(&self, _name: &str) {
        thread::sleep(Duration::from_millis(200));
        self.0.store(true, Ordering::Release);
    }
}

#[test]
fn shutdown_closes_a_wallet_that_is_being_unloaded() {
    let (dir, service) = service();
    let slow = Arc::new(SlowUnload::default());
    let _subscription = service.subscribe(slow.clone());
    let wallet = create(&service, "w");
    let kept = wallet.clone();
    set_label(&*kept, b"a", "kept").expect("writes");
    let unloading = service.clone();
    let unload = thread::spawn(move || unloading.unload(wallet, None));
    while service.get("w").is_some() {
        thread::yield_now();
    }
    // The unload waits for `kept`, which stays.
    service.shutdown().expect("shuts down");
    assert!(slow.0.load(Ordering::Acquire), "the unload has ended");
    let read = with_ops(&*kept, |ops| Ok(ops.flags()));
    assert_eq!(read, Err(WalletError::Chain(ChainError::Stopped)));
    assert_eq!(label(&*load(&service_at(dir.path()), "w"), b"a").as_deref(), Some("kept"));
    unload.join().expect("no panic").expect("unloads");
}

type Call<'a> = (&'static str, Box<dyn FnOnce() -> Option<WalletError> + 'a>);

/// Every call that may wait. `other` is a wallet to unload.
fn waiting_calls<'a>(
    service: &'a WalletService,
    wallet: &'a dyn Wallet,
    other: Arc<dyn Wallet>,
) -> Vec<Call<'a>> {
    let scan = move || wallet.reserve_rescan(false).expect("no other scan");
    let request = RescanRequest {
        start_height: 0,
        stop_height: None,
        update: false,
    };
    let secret = || SecretBytes::new(b"x".to_vec());
    let path = Path::new("backup");
    vec![
        ("sync_with_chain", Box::new(|| wallet.sync_with_chain().err())),
        ("rescan", Box::new(move || wallet.rescan(&*scan(), request).err())),
        ("rescan_from_time", Box::new(move || wallet.rescan_from_time(&*scan(), 0, false).err())),
        ("encrypt", Box::new(move || wallet.encrypt(&secret()).err())),
        ("backup", Box::new(move || wallet.backup(path).err())),
        ("drain", Box::new(|| service.drain().err())),
        ("load", Box::new(|| service.load("third", None).err())),
        ("create", Box::new(|| service.create("fourth", blank()).err())),
        ("unload", Box::new(move || service.unload(other, None).err())),
        ("restore", Box::new(move || service.restore(path, "fifth", None).err())),
        ("load_startup_wallets", Box::new(|| service.load_startup_wallets().err())),
        ("shutdown", Box::new(|| service.shutdown().err())),
    ]
}

/// Makes those calls once, and sends what they said.
struct Waits {
    service: Weak<WalletService>,
    other: Mutex<Option<Arc<dyn Wallet>>>,
    said: Mutex<Sender<(&'static str, Option<WalletError>)>>,
}

impl Waits {
    fn call_all(&self, wallet: &dyn Wallet) {
        let service = self.service.upgrade().expect("the service lives");
        let Some(other) = lock(&self.other).take() else {
            return;
        };
        for (name, call) in waiting_calls(&service, wallet, other) {
            lock(&self.said).send((name, call())).expect("the test waits");
        }
    }
}

impl LoaderListener for Waits {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        set_label(&**wallet, b"a", "from loaded").expect("`with` is allowed");
        self.call_all(&**wallet);
    }
}

impl WalletListener for Waits {
    fn address_book_changed(&self, name: &str, _script: &[u8], _change: ChangeType) {
        let service = self.service.upgrade().expect("the service lives");
        self.call_all(&*service.get(name).expect("is loaded"));
    }
}

#[test]
fn listener_that_waits_gets_an_error() {
    let (_dir, service) = service();
    let other = create(&service, "other");
    let (sender, receiver) = channel();
    let waits = Arc::new(Waits {
        service: Arc::downgrade(&service),
        other: Mutex::new(Some(other.clone())),
        said: Mutex::new(sender),
    });
    let check = |place: &str| {
        let said: Vec<_> = receiver.try_iter().collect();
        assert_eq!(said.len(), 12, "{place}");
        for (call, error) in said {
            assert_eq!(error, Some(ChainError::NoWait.into()), "{call} from {place}");
        }
    };

    let subscription = service.subscribe(waits.clone());
    let wallet = create(&service, "w");
    check("loaded");
    assert_eq!(label(&*wallet, b"a").as_deref(), Some("from loaded"));
    drop(subscription);

    *lock(&waits.other) = Some(other);
    let _subscription = wallet.subscribe(waits.clone());
    set_label(&*wallet, b"b", "").expect("writes");
    check("a wallet's notice");

    let names: Vec<_> = service.wallets().iter().map(|w| w.name().to_owned()).collect();
    assert_eq!(names, ["other", "w"]);
    assert_eq!(service.list_wallet_dir().expect("lists"), ["other", "w"]);
}

/// It would wait for the lock its own thread has. A debug build panics, as the fake does.
#[test]
fn a_call_that_waits_inside_with_fails_at_once() {
    let (_dir, service) = service();
    let (wallet, other) = (create(&service, "w"), create(&service, "other"));
    with_ops(&*wallet, |_| {
        for (name, call) in waiting_calls(&service, &*wallet, other.clone()) {
            match catch_unwind(AssertUnwindSafe(call)) {
                Ok(_) if cfg!(debug_assertions) => panic!("{name} returned"),
                Ok(error) => assert_eq!(error, Some(ChainError::NoWait.into()), "{name}"),
                Err(panic) => {
                    let text = panic.downcast_ref::<&str>();
                    assert_eq!(text, Some(&"a call that waits, inside `with`"), "{name}");
                }
            }
        }
        let nested = set_label(&*other, b"a", "");
        assert_eq!(nested, Err(ChainError::NoWait.into()), "one wallet's lock at a time");
        Ok(())
    })
    .expect("the wallet still works");
    assert_eq!(service.wallets().len(), 2);
}

#[test]
fn the_chain_of_a_new_wallet_is_its_own() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let tip = chain.mine(Vec::new());
    let service = WalletService::new(config(dir.path()), chain.clone());
    let wallet = create(&service, "w");
    let last_block =
        |wallet: &dyn Wallet| with_ops(wallet, |ops| Ok(ops.last_block())).expect("ok");
    assert_eq!(last_block(&*wallet), Some(tip));
    service.unload(wallet, None).expect("unloads");
    let tip = chain.mine(Vec::new());
    assert_eq!(last_block(&*load(&service, "w")), Some(tip));
}

/// Stops at its first notice until the test lets it go on.
struct Slow {
    scripts: Mutex<Vec<Vec<u8>>>,
    first: Barrier,
    go_on: Barrier,
}

impl WalletListener for Slow {
    fn address_book_changed(&self, _wallet: &str, script: &[u8], _change: ChangeType) {
        let count = {
            let mut scripts = lock(&self.scripts);
            scripts.push(script.to_vec());
            scripts.len()
        };
        if count == 1 {
            self.first.wait();
            self.go_on.wait();
        }
    }
}

/// The notices of a write come after those of the write before, also when that was made by
/// another thread that has not given its own yet.
#[test]
fn notices_keep_the_order_of_the_writes() {
    let (_dir, service) = service();
    let wallet = create(&service, "w");
    let slow = Arc::new(Slow {
        scripts: Mutex::default(),
        first: Barrier::new(2),
        go_on: Barrier::new(2),
    });
    let _subscription = wallet.subscribe(slow.clone());
    thread::scope(|scope| {
        scope.spawn(|| set_label(&*wallet, b"1", "").expect("writes"));
        slow.first.wait();
        set_label(&*wallet, b"2", "").expect("writes");
        assert_eq!(*lock(&slow.scripts), [b"1"]);
        slow.go_on.wait();
    });
    set_label(&*wallet, b"3", "").expect("writes");
    assert_eq!(*lock(&slow.scripts), [b"1", b"2", b"3"]);
}
