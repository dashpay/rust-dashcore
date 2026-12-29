//! Listeners, and the threads that must not wait.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dashd_wallet_api::{ChainError, Subscription};

use crate::lock;

thread_local! {
    static DELIVERIES: Cell<u32> = const { Cell::new(0) };
    static IN_WITH: Cell<bool> = const { Cell::new(false) };
}

/// This thread is telling a listener something.
struct Delivering;

impl Delivering {
    fn new() -> Delivering {
        DELIVERIES.set(DELIVERIES.get() + 1);
        Delivering
    }
}

impl Drop for Delivering {
    fn drop(&mut self) {
        DELIVERIES.set(DELIVERIES.get() - 1);
    }
}

/// This thread has a wallet's lock. It takes no second one.
pub(crate) struct InWith(());

impl InWith {
    pub fn enter() -> Result<InWith, ChainError> {
        if IN_WITH.replace(true) {
            return Err(ChainError::NoWait);
        }
        Ok(InWith(()))
    }
}

impl Drop for InWith {
    fn drop(&mut self) {
        IN_WITH.set(false);
    }
}

/// Fails on a thread that has a wallet's lock: another lock that it would wait for may be held by one
/// that waits for the wallet's.
pub(crate) fn not_in_with() -> Result<(), ChainError> {
    match IN_WITH.get() {
        true => Err(ChainError::NoWait),
        false => Ok(()),
    }
}

/// Fails on a thread that is telling a listener something or has a wallet's lock: what it would
/// wait for may wait for it. The second is a bug in the caller, and a debug build panics.
pub(crate) fn may_wait() -> Result<(), ChainError> {
    debug_assert!(!IN_WITH.get(), "a call that waits, inside `with`");
    if DELIVERIES.get() > 0 || IN_WITH.get() {
        return Err(ChainError::NoWait);
    }
    Ok(())
}

type Entries<T> = Arc<Mutex<Vec<(u64, Arc<T>)>>>;

/// Subscribers in subscription order.
pub(crate) struct Listeners<T: ?Sized>(Entries<T>);

impl<T: ?Sized + Send + Sync + 'static> Listeners<T> {
    pub fn new() -> Self {
        Listeners(Arc::default())
    }

    pub fn add(&self, listener: Arc<T>) -> Subscription {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        lock(&self.0).push((id, listener));
        let entries = self.0.clone();
        Subscription::new(move || {
            let gone = {
                let mut entries = lock(&entries);
                let at = entries.iter().position(|(other, _)| *other == id);
                at.map(|at| entries.remove(at))
            };
            // A listener's own drop may subscribe or unsubscribe.
            drop(gone);
        })
    }

    /// Calls `f` for each subscriber with no lock taken.
    pub fn each(&self, mut f: impl FnMut(&T)) {
        let _delivering = Delivering::new();
        let listeners: Vec<_> = lock(&self.0).iter().map(|(_, one)| one.clone()).collect();
        for listener in listeners {
            f(&listener);
        }
    }
}
