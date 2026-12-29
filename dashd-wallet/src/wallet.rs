//! [`LoadedWallet`]: one open wallet.

use std::any::Any;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use dash_consensus::primitives::OutPoint;
use dashd_wallet_api::{
    AutoBackup, ChainError, CoinJoinOps as _, CoinOps as _, InfoOps as _, KeyOps as _, LockState,
    MonitorSet, RescanRequest, RescanReservation, RescanResult, ScanProgress, SecretBytes,
    Subscription, Wallet, WalletChain, WalletError, WalletKind, WalletListener, WalletOps, flags,
};

use crate::auto_backup::{Outcome, Source};
use crate::db::Storage;
use crate::inbox::{Apply, Event, InboxId, Inboxes};
use crate::keys::Kdf;
use crate::notify::{InWith, Listeners, may_wait, not_in_with};
use crate::ops::Ops;
use crate::scan::{Reservation, ScanSlot};
use crate::state::{Notice, Transaction, WalletState};
use crate::stored::kind_of;
use crate::{Result, lock};

fn is_blank(ops: &Ops<'_>) -> bool {
    ops.flags() & flags::BLANK_WALLET != 0
}

pub(crate) struct LoadedWallet {
    me: Weak<LoadedWallet>,
    name: String,
    kind: WalletKind,
    pub chain: Arc<dyn WalletChain>,
    /// Core's `cs_wallet`.
    slot: Mutex<Slot>,
    /// How the wallet's file is replaced.
    pub storage: Arc<Storage>,
    pub kdf: Arc<Kdf>,
    /// Core's `m_unlock_mutex`, which comes before the state's lock.
    pub unlocking: Mutex<()>,
    /// Core's `m_relock_mutex`, which comes after `unlocking` and before the state's lock.
    pub relocking: Mutex<()>,
    pub scan: ScanSlot,
    closing: AtomicBool,
    inbox: OnceLock<(Arc<Inboxes>, InboxId)>,
    listeners: Listeners<dyn WalletListener>,
    outbox: Mutex<Outbox>,
}

/// The notices of the writes, in the order of the writes. One thread at a time delivers them, with
/// no lock taken, also those that others add meanwhile.
#[derive(Default)]
struct Outbox {
    notices: VecDeque<Notice>,
    /// Somebody delivers what comes. For a wallet that loads, that is the end of the load, when
    /// the loader's listeners know it.
    taken: bool,
}

struct Slot {
    /// `None` once the service has shut down. The sender is dropped after the file is closed,
    /// which tells `unload`.
    open: Option<(WalletState, Sender<()>)>,
    /// A panic may have left `state` halfway through a change.
    poisoned: bool,
}

/// When the writes of one lock scope are committed.
#[derive(Clone, Copy, PartialEq)]
enum Commit {
    AtOnce,
    /// With those of later scopes that ask for it too.
    Grouped,
}

impl LoadedWallet {
    pub fn new(
        name: &str,
        state: WalletState,
        chain: Arc<dyn WalletChain>,
        (storage, kdf): (Arc<Storage>, Arc<Kdf>),
        open: Sender<()>,
    ) -> Arc<LoadedWallet> {
        Arc::new_cyclic(|me| LoadedWallet {
            me: me.clone(),
            name: name.to_owned(),
            kind: kind_of(state.flags()),
            chain,
            slot: Mutex::new(Slot {
                open: Some((state, open)),
                poisoned: false,
            }),
            storage,
            kdf,
            unlocking: Mutex::default(),
            relocking: Mutex::default(),
            scan: ScanSlot::default(),
            closing: AtomicBool::new(false),
            inbox: OnceLock::new(),
            listeners: Listeners::new(),
            outbox: Mutex::default(),
        })
    }

    /// [`Wallet::with`] for a closure that returns a value.
    pub fn scope<T>(&self, f: impl FnOnce(&mut Ops<'_>) -> Result<T>) -> Result<T> {
        self.check_open()?;
        self.locked(f)
    }

    /// [`scope`](Self::scope), also for a wallet that was [`stop`](Self::stop)ped.
    pub fn locked<T>(&self, f: impl FnOnce(&mut Ops<'_>) -> Result<T>) -> Result<T> {
        self.enter(Commit::AtOnce, f)
    }

    /// [`locked`](Self::locked) for a step of a scan: its writes, and the notices of them, may
    /// wait for later steps, until [`end_group`](Self::end_group) at the latest.
    pub fn grouped<T>(&self, f: impl FnOnce(&mut Ops<'_>) -> Result<T>) -> Result<T> {
        self.enter(Commit::Grouped, f)
    }

    /// Commits the steps of a scan that wait for it. A failure is the wallet's, which tells it to
    /// whoever writes next.
    pub fn end_group(&self) {
        let _ = self.locked(|_| Ok(()));
    }

    fn enter<T>(&self, commit: Commit, f: impl FnOnce(&mut Ops<'_>) -> Result<T>) -> Result<T> {
        let done = self.hold(commit, |state| self.transact(state, commit, f));
        self.deliver();
        done
    }

    /// [`scope`](Self::scope) that leaves the notices for [`deliver`](Self::deliver), which the
    /// caller calls once it has released its own locks.
    pub fn silently<T>(&self, f: impl FnOnce(&mut Ops<'_>) -> Result<T>) -> Result<T> {
        self.check_open()?;
        self.hold(Commit::AtOnce, |state| self.transact(state, Commit::AtOnce, f))
    }

    /// Runs `f` under the wallet's lock with no transaction under way, which `f` makes itself where
    /// it needs one. What it gives a notice of stays also when it fails. The caller calls
    /// [`deliver`](Self::deliver).
    pub fn alone<T>(&self, f: impl FnOnce(&mut WalletState) -> Result<T>) -> Result<T> {
        self.check_open()?;
        self.hold(Commit::AtOnce, |state| state.aside(f))
    }

    /// Takes `relocking` once no scan needs the passphrase. None begins while it is taken.
    pub fn relocking_after_scan(&self) -> MutexGuard<'_, ()> {
        loop {
            self.scan.wait_until_passphrase_is_free();
            let relocking = lock(&self.relocking);
            if !self.scan.needs_passphrase() {
                return relocking;
            }
        }
    }

    /// Runs `f`, which writes nothing to the wallet's file, also when that has failed or a panic has
    /// stopped the wallet. The caller calls [`deliver`](Self::deliver).
    pub fn at_any_rate<T>(&self, f: impl FnOnce(&mut WalletState) -> Result<T>) -> Result<T> {
        let _in_with = InWith::enter()?;
        let mut slot = lock(&self.slot);
        let Some((state, _)) = &mut slot.open else {
            return Err(ChainError::Stopped.into());
        };
        let (done, notices) = state.aside(f);
        self.keep_notices(notices);
        done
    }

    fn hold<T>(
        &self,
        commit: Commit,
        f: impl FnOnce(&mut WalletState) -> (Result<T>, Vec<Notice>),
    ) -> Result<T> {
        let _in_with = InWith::enter()?;
        let mut slot = lock(&self.slot);
        let Slot {
            open: Some((state, _)),
            poisoned,
        } = &mut *slot
        else {
            return Err(ChainError::Stopped.into());
        };
        if *poisoned {
            return Err(WalletError::Misc(format!(
                "Wallet {} stopped after an internal error. Unload it and load it again.",
                self.name
            )));
        }
        // It stays true when `f` panics.
        *poisoned = true;
        if commit == Commit::AtOnce {
            let notices = state.end_group();
            self.keep_notices(notices);
        }
        let (done, notices) = f(state);
        *poisoned = false;
        self.keep_notices(notices);
        done
    }

    /// Keeps the notices of what was committed for [`deliver`](Self::deliver).
    pub fn keep_notices(&self, notices: Vec<Notice>) {
        lock(&self.outbox).notices.extend(notices);
    }

    /// Gives the notices, unless somebody does already.
    pub fn deliver(&self) {
        if !std::mem::replace(&mut lock(&self.outbox).taken, true) {
            self.release_notices();
        }
    }

    pub fn weak(&self) -> Weak<LoadedWallet> {
        self.me.clone()
    }

    /// Waits until the wallet has applied the events it has now; false when it gets none.
    pub fn sync_inbox(&self) -> bool {
        self.inbox.get().is_none_or(|(inboxes, id)| inboxes.sync(*id))
    }

    /// `ShowProgress` of a scan.
    pub fn tell_progress(&self, progress: f64) {
        self.listeners.each(|listener| listener.rescan_progress(&self.name, progress));
    }

    /// Gives the notices, and has the next writer give its own.
    pub fn release_notices(&self) {
        /// Also when a listener panics.
        struct Release<'a>(&'a Mutex<Outbox>);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                lock(self.0).taken = false;
            }
        }
        let release = Release(&self.outbox);
        loop {
            let mut outbox = lock(&self.outbox);
            let Some(notice) = outbox.notices.pop_front() else {
                // In one step: a notice that comes now has its writer deliver it.
                outbox.taken = false;
                std::mem::forget(release);
                return;
            };
            drop(outbox);
            self.listeners.each(|listener| notice(&self.name, listener));
        }
    }

    /// The wallet gets events from here on. Its notices are kept back until
    /// [`release_notices`](Self::release_notices).
    pub fn set_inbox(&self, inboxes: Arc<Inboxes>, id: InboxId) {
        let set = self.inbox.set((inboxes, id));
        debug_assert!(set.is_ok(), "a wallet is attached once");
        lock(&self.outbox).taken = true;
    }

    fn transact<T>(
        &self,
        state: &mut WalletState,
        commit: Commit,
        f: impl FnOnce(&mut Ops<'_>) -> Result<T>,
    ) -> (Result<T>, Vec<Notice>) {
        state.reserved_from = None;
        let mut transaction = Transaction::new(state);
        let out = f(&mut Ops {
            wallet: self,
            state: transaction.state(),
        });
        let done = out.and_then(|out| {
            let notices = match commit {
                Commit::AtOnce => transaction.commit(),
                Commit::Grouped => transaction.join_group(),
            };
            Ok((out, notices?))
        });
        match done {
            Ok((out, notices)) => (Ok(out), notices),
            Err(e) => (Err(e), state.top_up_after_failure().unwrap_or_default()),
        }
    }

    /// `AutoBackupWallet` of the open wallet. The log has its warnings.
    // Core: wallet/wallet.cpp:3759
    pub fn back_up(&self) -> Result<Outcome> {
        self.scope(|ops| {
            ops.state.check()?;
            match ops.auto_backup_state() {
                AutoBackup::KeysLeft(_) if !is_blank(ops) => ops.write_best_block(),
                _ => Ok(()),
            }
        })?;
        self.copy_to_backups()
    }

    /// The copy of [`back_up`](Self::back_up). An encryption may have lost the wallet's file since
    /// the best block was written.
    pub(crate) fn copy_to_backups(&self) -> Result<Outcome> {
        self.scope(|ops| {
            ops.state.check()?;
            let source = Source {
                name: &self.name,
                descriptors: self.kind == WalletKind::Descriptor,
                blank: is_blank(ops),
                locked: ops.lock_state() == LockState::Locked,
            };
            let (state, tag, mut done) = (&*ops.state, ops.state.tag(), false);
            let outcome = state.backups().create(
                &source,
                self.chain.now(),
                |dest| {
                    state.auto_backup(dest).map_err(|e| e.to_string())?;
                    done = true;
                    Ok(())
                },
                |line| tracing::info!("{tag} {}", line.trim_end()),
            );
            if done {
                ops.state.set_keys_left(ops.state.external_pool());
            }
            Ok(outcome)
        })
    }

    /// [`back_up`](Self::back_up) of a wallet that was just made, whose keys are locked after it.
    // Core: wallet/wallet.cpp:485-492
    pub fn back_up_new(&self) -> Result<Outcome> {
        let outcome = self.back_up();
        self.scope(|ops| {
            ops.state.keys_mut().lock();
            Ok(())
        })?;
        outcome
    }

    fn check_open(&self) -> Result<()> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(ChainError::Stopped.into());
        }
        Ok(())
    }

    /// Refuses every later `with` and reservation, and tells a scan to stop.
    pub fn stop(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    pub fn is_stopping(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// Waits for a scan that [`stop`](Self::stop) told to stop.
    pub fn wait_for_scan(&self) {
        self.scan.wait_until_free();
    }

    /// Closes the file of a wallet that was stopped, after what still uses it.
    pub fn close(&self) {
        let open = lock(&self.slot).open.take();
        drop(open);
    }

    fn check_reservation(&self, reservation: &dyn RescanReservation) -> Result<()> {
        let any: &dyn Any = reservation;
        match any.downcast_ref::<Reservation>() {
            Some(Reservation(wallet)) if wallet.ptr_eq(&self.me) => Ok(()),
            _ => Err(WalletError::Misc("the reservation is not this wallet's".into())),
        }
    }
}

impl Apply for LoadedWallet {
    fn apply(&self, event: Event) -> Result<()> {
        self.locked(|ops| ops.apply(event)).inspect_err(|e| {
            if *e != ChainError::Stopped.into() {
                tracing::error!("Wallet {} no longer follows the chain: {e}", self.name);
            }
        })
    }

    fn poison(&self) {
        lock(&self.slot).poisoned = true;
    }
}

impl Wallet for LoadedWallet {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> WalletKind {
        self.kind
    }

    fn sync_with_chain(&self) -> Result<()> {
        may_wait()?;
        self.check_open()?;
        self.chain.sync_notifications()?;
        if self.sync_inbox() {
            return Ok(());
        }
        // Why it gets no more events.
        self.scope(|ops| ops.state.check())?;
        Err(WalletError::NotFound("Requested wallet does not exist or is not loaded".into()))
    }

    fn with(&self, f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<()>) -> Result<()> {
        self.scope(|ops| f(ops))
    }

    fn with_no_unlocked_scan(
        &self,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<()>,
    ) -> Result<()> {
        may_wait()?;
        let relocking = self.relocking_after_scan();
        let done = self.silently(|ops| f(ops));
        drop(relocking);
        self.deliver();
        done
    }

    fn encrypt(&self, passphrase: &SecretBytes) -> Result<()> {
        self.encrypt_keys(passphrase)
    }

    fn unlock(&self, passphrase: &SecretBytes, timeout_secs: i64, mixing_only: bool) -> Result<()> {
        self.unlock_keys(passphrase, timeout_secs, mixing_only)
    }

    fn lock(&self) -> Result<()> {
        self.lock_keys()
    }

    fn change_passphrase(&self, old: &SecretBytes, new: &SecretBytes) -> Result<()> {
        self.change_keys_passphrase(old, new)
    }

    fn reserve_rescan(&self, with_passphrase: bool) -> Option<Box<dyn RescanReservation>> {
        // Not between the check for a scan and the lock that follows it.
        let _relocking = match with_passphrase {
            true => Some(not_in_with().map(|()| lock(&self.relocking)).ok()?),
            false => None,
        };
        if self.is_stopping() || !self.scan.reserve(with_passphrase) {
            return None;
        }
        Some(Box::new(Reservation(self.me.clone())))
    }

    fn rescan(
        &self,
        reservation: &dyn RescanReservation,
        request: RescanRequest,
    ) -> Result<RescanResult> {
        may_wait()?;
        self.check_reservation(reservation)?;
        self.rescan_blocks(request)
    }

    fn rescan_from_time(
        &self,
        reservation: &dyn RescanReservation,
        time: i64,
        update: bool,
    ) -> Result<i64> {
        may_wait()?;
        self.check_reservation(reservation)?;
        self.rescan_since(time, update)
    }

    fn abort_rescan(&self) -> bool {
        !self.chain.scans_for_wallets() && self.scan.abort()
    }

    fn scanning(&self) -> Option<ScanProgress> {
        self.scan.progress().or_else(|| self.light_scan())
    }

    // Core: wallet/wallet.cpp:3749
    fn backup(&self, dest: &Path) -> Result<()> {
        may_wait()?;
        self.scope(|ops| ops.write_best_block())?;
        self.scope(|ops| ops.state.backup(dest))
    }

    fn auto_backup(&self) -> Result<()> {
        may_wait()?;
        self.back_up()?.error.map_or(Ok(()), |error| Err(WalletError::Wallet(error)))
    }

    fn subscribe(&self, listener: Arc<dyn WalletListener>) -> Subscription {
        self.listeners.add(listener)
    }

    fn monitor_set(&self) -> MonitorSet {
        let monitor_set = self.scope(|ops| {
            let mut set = ops.state.monitor_set();
            ops.unspent_outpoints(&mut |tx, n| set.outpoints.push(OutPoint::new(tx.txid(), n)));
            Ok(set)
        });
        // Err: the wallet is closed, and watches nothing.
        monitor_set.unwrap_or_default()
    }
}
