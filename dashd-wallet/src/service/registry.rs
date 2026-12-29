use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};

use dashd_wallet_api::{BlockKey, ChainError, Wallet, WalletError};

use super::events::Attached;
use crate::inbox::InboxId;
use crate::wallet::LoadedWallet;
use crate::{Result, lock};

/// The loaded wallets, and the names being loaded or created. Nothing else is locked, read or
/// written while its lock is taken.
// Core: wallet/context.h:47, wallet/wallet.cpp:230 g_loading_wallet_set
#[derive(Default)]
pub(super) struct Registry {
    wallets: Mutex<Wallets>,
    /// Signalled when a name is free again, when a wallet leaves and when it has left.
    changed: Condvar,
}

#[derive(Default)]
struct Wallets {
    /// In load order.
    loaded: Vec<Entry>,
    /// Those being unloaded, until their file is closed. The last handle closes it, so none is
    /// kept here.
    // Core: wallet/wallet.cpp:231 g_unloading_wallet_set
    leaving: Vec<Weak<LoadedWallet>>,
    /// With the wallet, once its file is read.
    loading: BTreeMap<String, Weak<LoadedWallet>>,
    /// The names of a migration's wallets, until it ends, whatever is loaded of them.
    migrating: BTreeSet<String>,
    closing: bool,
}

impl Wallets {
    fn open(&self) -> Vec<Arc<LoadedWallet>> {
        let loaded = self.loaded.iter().map(|entry| entry.wallet.clone());
        let others = self.leaving.iter().chain(self.loading.values());
        loaded.chain(others.filter_map(Weak::upgrade)).collect()
    }

    fn is_loaded(&self, name: &str) -> bool {
        self.loaded.iter().any(|entry| entry.wallet.name() == name)
    }

    fn is_reserved(&self, name: &str) -> bool {
        self.loading.contains_key(name) || self.migrating.contains(name)
    }
}

pub(super) struct Entry {
    pub wallet: Arc<LoadedWallet>,
    pub attached: Attached,
    /// The events of the blocks up to this one were told before the wallet's were kept.
    pub known: Option<BlockKey>,
    /// Disconnected once the file is closed.
    pub closed: Receiver<()>,
}

impl Entry {
    /// Closes the file of a wallet that did not load, also under a listener that keeps its handle.
    pub fn fail(self) {
        self.wallet.close();
        self.close();
    }

    /// Waits until every other handle is gone and the file is closed.
    pub fn close(self) {
        let Entry {
            wallet,
            attached,
            closed,
            ..
        } = self;
        drop(attached);
        drop(wallet);
        // Nothing is ever sent: it returns when the wallet drops its end.
        let _ = closed.recv();
    }
}

/// A name in the loading set, for as long as this lives.
pub(super) struct Loading<'a> {
    registry: &'a Registry,
    name: String,
}

impl Loading<'_> {
    /// Lets a shutdown stop the wallet's scan.
    pub fn started(&self, wallet: &Arc<LoadedWallet>) {
        let mut wallets = lock(&self.registry.wallets);
        if wallets.closing {
            wallet.stop();
        }
        wallets.loading.insert(self.name.clone(), Arc::downgrade(wallet));
    }
}

impl Drop for Loading<'_> {
    fn drop(&mut self) {
        lock(&self.registry.wallets).loading.remove(&self.name);
        self.registry.changed.notify_all();
    }
}

/// The names of a migration's wallets, for as long as this lives.
pub(super) struct Migrating<'a> {
    registry: &'a Registry,
    names: Vec<String>,
}

impl<'a> Migrating<'a> {
    /// Reserves `name` too.
    pub fn take(&mut self, name: &str) -> Result<()> {
        let mut wallets = lock(&self.registry.wallets);
        if wallets.is_loaded(name) {
            return Err(already_loaded(name));
        }
        if wallets.is_reserved(name) {
            return Err(WalletError::Wallet("Wallet already loading.".into()));
        }
        wallets.migrating.insert(name.to_owned());
        self.names.push(name.to_owned());
        Ok(())
    }

    /// Err once the service shuts down.
    pub fn check(&self) -> Result<()> {
        match lock(&self.registry.wallets).closing {
            true => Err(ChainError::Stopped.into()),
            false => Ok(()),
        }
    }

    /// [`start_loading`](Registry::start_loading) for one of the names.
    pub fn start_loading(&self, name: &str) -> Result<Loading<'a>> {
        let wallets = lock(&self.registry.wallets);
        if wallets.closing {
            return Err(ChainError::Stopped.into());
        }
        Ok(self.registry.reserve(wallets, name))
    }
}

impl Drop for Migrating<'_> {
    fn drop(&mut self) {
        let mut wallets = lock(&self.registry.wallets);
        for name in &self.names {
            wallets.migrating.remove(name);
        }
        drop(wallets);
        self.registry.changed.notify_all();
    }
}

/// A wallet in the leaving list, for as long as this lives.
pub(super) struct Leaving<'a> {
    registry: &'a Registry,
    wallet: Weak<LoadedWallet>,
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        lock(&self.registry.wallets).leaving.retain(|wallet| !wallet.ptr_eq(&self.wallet));
        self.registry.changed.notify_all();
    }
}

fn already_loaded(name: &str) -> WalletError {
    WalletError::AlreadyLoaded(format!("Wallet \"{name}\" is already loaded."))
}

impl Registry {
    /// Reserves `name`; `new` for a wallet to be created.
    // Core: wallet/rpc/wallet.cpp:526, wallet/wallet.cpp:365
    pub fn start_loading(&self, name: &str, new: bool) -> Result<Loading<'_>> {
        let wallets = lock(&self.wallets);
        if wallets.closing {
            return Err(ChainError::Stopped.into());
        }
        if !new && wallets.is_loaded(name) {
            return Err(already_loaded(name));
        }
        if wallets.is_reserved(name) {
            return Err(WalletError::Wallet("Wallet already loading.".into()));
        }
        Ok(self.reserve(wallets, name))
    }

    /// Reserves `name` for a wallet to be imported.
    pub fn start_importing(&self, name: &str) -> Result<Loading<'_>> {
        let wallets = lock(&self.wallets);
        if wallets.closing {
            return Err(ChainError::Stopped.into());
        }
        if wallets.is_loaded(name) || wallets.is_reserved(name) {
            return Err(WalletError::AlreadyExists(format!("Wallet \"{name}\" already exists.")));
        }
        Ok(self.reserve(wallets, name))
    }

    /// Reserves `name` for a wallet to be migrated, and moves the wallet to the leaving list if it
    /// is loaded.
    pub fn start_migrating(
        &self,
        name: &str,
    ) -> Result<(Migrating<'_>, Option<(Entry, Leaving<'_>)>)> {
        let mut wallets = lock(&self.wallets);
        if wallets.closing {
            return Err(ChainError::Stopped.into());
        }
        if wallets.is_reserved(name) {
            return Err(WalletError::Wallet("Wallet already loading.".into()));
        }
        wallets.migrating.insert(name.to_owned());
        let names = Migrating {
            registry: self,
            names: vec![name.to_owned()],
        };
        let at = wallets.loaded.iter().position(|entry| entry.wallet.name() == name);
        Ok((names, at.map(|at| self.leave(&mut wallets, at))))
    }

    fn reserve(&self, mut wallets: MutexGuard<'_, Wallets>, name: &str) -> Loading<'_> {
        wallets.loading.insert(name.to_owned(), Weak::new());
        Loading {
            registry: self,
            name: name.to_owned(),
        }
    }

    pub fn add(&self, entry: Entry) {
        lock(&self.wallets).loaded.push(entry);
    }

    /// Moves the wallet behind `handle` to the leaving list, unless another caller has done so.
    pub fn remove(&self, handle: &Arc<dyn Wallet>) -> Option<(Entry, Leaving<'_>)> {
        let handle = Arc::as_ptr(handle).cast::<()>();
        let mut wallets = lock(&self.wallets);
        let at = wallets
            .loaded
            .iter()
            .position(|entry| Arc::as_ptr(&entry.wallet).cast::<()>() == handle)?;
        Some(self.leave(&mut wallets, at))
    }

    fn leave(&self, wallets: &mut Wallets, at: usize) -> (Entry, Leaving<'_>) {
        let entry = wallets.loaded.remove(at);
        let wallet = Arc::downgrade(&entry.wallet);
        wallets.leaving.push(wallet.clone());
        self.changed.notify_all();
        let leaving = Leaving {
            registry: self,
            wallet,
        };
        (entry, leaving)
    }

    pub fn list(&self) -> Vec<Arc<LoadedWallet>> {
        lock(&self.wallets).loaded.iter().map(|entry| entry.wallet.clone()).collect()
    }

    pub fn inbox(&self, name: &str) -> Option<InboxId> {
        let wallets = lock(&self.wallets);
        let entry = wallets.loaded.iter().find(|entry| entry.wallet.name() == name)?;
        Some(entry.attached.id())
    }

    /// Refuses new loads and new work and waits for the loads and migrations under way. Takes out
    /// the loaded wallets, and gives each one that is leaving; `None` when there is neither.
    ///
    /// A migration can wait for a wallet that is leaving, and that one for this caller. So such
    /// wallets come first and alone, and the caller comes again.
    pub fn close(&self) -> Option<(Vec<Entry>, Vec<Weak<LoadedWallet>>)> {
        let open = {
            let mut wallets = lock(&self.wallets);
            wallets.closing = true;
            wallets.open()
        };
        stop(&open);
        drop(open);
        let mut wallets = self.wait_while(|wallets| {
            let waits = !wallets.migrating.is_empty() && wallets.leaving.is_empty();
            waits || !wallets.loading.is_empty()
        });
        // Also those whose load has just ended.
        let open = wallets.open();
        let loaded = match wallets.migrating.is_empty() {
            true => std::mem::take(&mut wallets.loaded),
            false => Vec::new(),
        };
        let leaving = wallets.leaving.clone();
        drop(wallets);
        stop(&open);
        (!loaded.is_empty() || !leaving.is_empty()).then_some((loaded, leaving))
    }

    /// Whether every open wallet was told to stop.
    #[cfg(test)]
    pub fn is_stopping(&self) -> bool {
        lock(&self.wallets).open().iter().all(|wallet| wallet.is_stopping())
    }

    /// Waits until every unload under way of a wallet that `is_meant` has ended.
    pub fn wait_for_leaving(&self, is_meant: impl Fn(&Weak<LoadedWallet>) -> bool) {
        drop(self.wait_while(|wallets| wallets.leaving.iter().any(&is_meant)));
    }

    fn wait_while(&self, mut on: impl FnMut(&Wallets) -> bool) -> MutexGuard<'_, Wallets> {
        self.changed
            .wait_while(lock(&self.wallets), |wallets| on(wallets))
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn stop(wallets: &[Arc<LoadedWallet>]) {
    for wallet in wallets {
        wallet.stop();
    }
}
