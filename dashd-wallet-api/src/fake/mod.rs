//! A chain and wallets in memory, for the unit tests of the lanes that use this crate.
//!
//! [`FakeChain`] is a chain a test drives. [`FakeLoader`] keeps its wallets in a map, and
//! [`FakeLoader::fake`] gives the [`FakeWallet`] behind a name, whose [`FakeData`] the test sets.
//! A fake wallet derives nothing from blocks: a transaction's state, a coin and a balance are what
//! the test says. It behaves like a wallet in its names, lock states, `with`, address pools,
//! labels, locked coins, tables, notices and broadcasts, and in the imports of `importmulti`.
//! Two things differ there: a P2SH script is spendable only when the test says so, and a watched
//! P2PK script does not make its public key known.
//!
//! What it does not model fails with `not modelled by the fake: <name>`: `import_key`,
//! `add_redeem_script`, `import_descriptor`, `set_hd_seed`,
//! `upgrade_to_hd` of a descriptor wallet, `upgrade`, `backup`, the loader's `restore` and
//! `import`, a wallet with an external signer, and a new transaction that the test did not queue.
//! The model of a whole wallet, which the real one is tested against, comes with slice 4.

mod chain;
mod loader;
mod ops;
mod wallet;

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::LocalKey;

pub use chain::FakeChain;
pub use loader::FakeLoader;
pub use wallet::{FakeCoin, FakeData, FakeScript, FakeTx, FakeWallet};

use crate::chain::ChainError;
use crate::events::Subscription;

fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// How many listeners this thread is telling something.
    static DELIVERING: Cell<u32> = const { Cell::new(0) };
    /// How many `with` closures this thread is in.
    static WITHIN: Cell<u32> = const { Cell::new(0) };
}

/// Counts in one of the marks above while it lives.
struct Mark(&'static LocalKey<Cell<u32>>);

impl Mark {
    fn new(mark: &'static LocalKey<Cell<u32>>) -> Mark {
        mark.set(mark.get() + 1);
        Mark(mark)
    }
}

impl Drop for Mark {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// Fails on a thread that is telling a listener something: it must not wait.
///
/// # Panics
///
/// Inside [`with`](crate::Wallet::with), where a real wallet would never return.
fn may_wait() -> Result<(), ChainError> {
    assert_eq!(WITHIN.get(), 0, "a call that waits, inside `with`");
    match DELIVERING.get() {
        0 => Ok(()),
        _ => Err(ChainError::NoWait),
    }
}

type Entries<T> = Arc<Mutex<Vec<(u64, Arc<T>)>>>;

/// Subscribers in subscription order.
struct Listeners<T: ?Sized>(Entries<T>);

impl<T: ?Sized + Send + Sync + 'static> Listeners<T> {
    fn new() -> Self {
        Listeners(Arc::default())
    }

    fn add(&self, listener: Arc<T>) -> Subscription {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        lock(&self.0).push((id, listener));
        let entries = self.0.clone();
        Subscription::new(move || {
            let mut entries = lock(&entries);
            let gone =
                entries.iter().position(|(other, _)| *other == id).map(|i| entries.remove(i));
            drop(entries);
            drop(gone);
        })
    }

    /// Calls `f` for each subscriber, with no lock taken, on a thread that is marked as
    /// delivering meanwhile.
    fn each(&self, mut f: impl FnMut(&T)) {
        let _delivering = Mark::new(&DELIVERING);
        let listeners: Vec<_> = lock(&self.0).iter().map(|(_, one)| one.clone()).collect();
        for listener in listeners {
            f(&listener);
        }
    }
}
