//! The wallets' checkpoints against the chain restored at open: a wallet whose checkpoint left
//! the active chain rewinds to the first block of its locator still on it.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use dash_chain::AncestryError;
use dash_primitives::BlockHash;
use dashcore::prelude::CoreBlockHeight;
use key_wallet_manager::{RewindKind, WalletId, WalletInterface};
use tokio::sync::RwLock;

use super::{ChainGen, Departure, PinnedChain};
use crate::client::SpvFailStop;
use crate::error::{SpvError, SyncError};

/// One client's open check of its wallets' locators. It logs a wallet without a locator once
/// per instance, so the client keeps one instance for its life: an instance built per call
/// logs on every open, and the filters manager reads [`Self::placed`] from the same instance.
#[derive(Default)]
pub(crate) struct WalletOpenCheck {
    /// A wallet without a locator has been logged, once per client.
    unlocated_logged: AtomicBool,
    /// The generation of the pin the client's last open check placed the wallets on: set as the
    /// check begins, before any wallet is read, at every open, and by the filters manager mid-run.
    pub(crate) placed: parking_lot::Mutex<Option<ChainGen>>,
    /// The wallets the last placement read, each with its removal count, with [`Self::placed`].
    pub(crate) wallets: parking_lot::Mutex<Option<std::collections::BTreeSet<(WalletId, u64)>>>,
    /// Called by the open check's own placement once it holds the wallet write lock and repinned.
    #[cfg(test)]
    pub(crate) repinned: parking_lot::Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>,
}

impl WalletOpenCheck {
    /// Places every wallet's locator on `pin`'s active chain, then rewinds each wallet whose
    /// locator's first entry is off it, with one [`RewindKind::Open`] call, to the first entry
    /// on it, or to the chain's anchor when none is, or to its [`Self::records_fork`] when that is
    /// lower. A wallet owed neither is left alone; one without a locator is placed by its records.
    ///
    /// It reads `pin`'s generation as last published once the wallet write lock is taken.
    /// A failed chain read trips `fail` and returns the error before any wallet is rewound; a
    /// failed rewind trips it too.
    pub(crate) async fn rewind_wallets_to_chain<W: WalletInterface>(
        &self,
        pin: &PinnedChain,
        wallet: &RwLock<W>,
        fail: &SpvFailStop,
    ) -> Result<(), SpvError> {
        let none = BTreeSet::new();
        if self.rewind_wallets_placed(pin, wallet, fail, &none, true, |_, _| true).await? {
            return Ok(());
        }
        Err(stop(fail, format!("the wallet open check: {}", AncestryError::Retired)))
    }

    /// [`Self::rewind_wallets_to_chain`] for the wallets `place` takes only, but a pin found
    /// retired returns `false` before any rewind, with nothing tripped.
    /// A record in `skip` is not judged, and a locator top in it is on the chain.
    /// With `latest`, it reads the generation's latest publication once the lock is taken.
    pub(crate) async fn rewind_wallets_placed<W: WalletInterface>(
        &self,
        pin: &PinnedChain,
        wallet: &RwLock<W>,
        fail: &SpvFailStop,
        skip: &BTreeSet<(u32, dashcore::BlockHash)>,
        latest: bool,
        mut place: impl FnMut(&W, &key_wallet_manager::WalletId) -> bool,
    ) -> Result<bool, SpvError> {
        *self.placed.lock() = Some(pin.gen);
        let mut wallet = wallet.write().await;
        let latest = latest.then(|| pin.repin());
        let pin = latest.as_ref().unwrap_or(pin);
        #[cfg(test)]
        if latest.is_some() {
            let hook = self.repinned.lock().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let mut rewinds = Vec::new();
        let ids = wallet.wallets_behind(CoreBlockHeight::MAX);
        *self.wallets.lock() =
            Some(ids.iter().map(|id| (*id, wallet.wallet_removals(id))).collect());
        for wallet_id in ids.into_iter().filter(|id| place(&wallet, id)) {
            let locator: Vec<BlockHash> = wallet
                .wallet_synced_locator(&wallet_id)
                .unwrap_or_default()
                .iter()
                .map(|hash| BlockHash::from(hash.to_byte_array()))
                .collect();
            if locator.is_empty() && !self.unlocated_logged.swap(true, Ordering::Relaxed) {
                tracing::warn!("a wallet has no checkpoint locator: only its records are checked");
            }
            let left = Self::records_fork(pin, &*wallet, &wallet_id, skip).map(|e| e.map(|e| e.2));
            let top = wallet.wallet_synced_locator(&wallet_id).and_then(|l| l.first().copied());
            let kept =
                top.is_some_and(|h| skip.contains(&(wallet.wallet_synced_height(&wallet_id), h)));
            let height = rewind_height(pin, &locator).map(|h| h.filter(|_| !kept));
            match height.and_then(|h| Ok(h.into_iter().chain(left?).min())) {
                Ok(Some(height)) => rewinds.push((wallet_id, height)),
                Ok(None) => {}
                Err(AncestryError::Retired) => return Ok(false),
                Err(e) => return Err(stop(fail, format!("the wallet open check: {e}"))),
            }
        }
        for (wallet_id, height) in rewinds {
            if let Err(e) = wallet.rewind_wallet_above(&wallet_id, height, RewindKind::Open) {
                return Err(stop(fail, format!("the open rewind of a wallet to {height}: {e}")));
            }
        }
        Ok(true)
    }

    /// The lowest of `id`'s block records that `pin` left, with its fork: one at or below its tip
    /// that the store has off its chain. A record above the tip, in `skip`, or of a block the
    /// store doesn't have, owes nothing.
    pub(crate) fn records_fork<W: WalletInterface>(
        pin: &PinnedChain,
        wallet: &W,
        id: &key_wallet_manager::WalletId,
        skip: &BTreeSet<(u32, dashcore::BlockHash)>,
    ) -> Result<Option<(u32, dashcore::BlockHash, u32)>, AncestryError> {
        let tip = pin.tip().height;
        let records = wallet.wallet_block_records(id).into_iter();
        for (height, hash) in records.filter(|e| e.0 <= tip && !skip.contains(e)) {
            if let Departure::Forks(at) = pin.fork_below(&hash.to_byte_array().into())? {
                return Ok(Some((height, hash, at)));
            }
        }
        Ok(None)
    }
}

/// The height a wallet with `locator` rewinds to: its first entry on the pinned active chain's,
/// or `None` when that is the locator's first, or the locator is empty.
fn rewind_height(pin: &PinnedChain, locator: &[BlockHash]) -> Result<Option<u32>, AncestryError> {
    if locator.is_empty() {
        return Ok(None);
    }
    let fork = pin.find_fork(locator)?;
    if pin.lookup(&locator[0])? == Some(fork) {
        return Ok(None);
    }
    Ok(Some(pin.entry(fork)?.height))
}

fn stop(fail: &SpvFailStop, why: String) -> SpvError {
    fail.trip(why.clone());
    SyncError::InvalidState(why).into()
}
