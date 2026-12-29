//! Coins of a finished mixing session, kept locked until the wallet sees the transaction that
//! spends them (Core's `m_pending_obs`, `src/coinjoin/client.cpp`). A `dsc` usually arrives before
//! the mixing transaction does; without the lock another session could pick the same coins.
//!
//! The record of these coins and their locks are saved in the wallet, so both survive a restart.
//! The check runs every minute whether or not the wallet mixes
//! (`CJWalletManagerImpl::Schedule`).

use std::collections::BTreeMap;

use dash_primitives::OutPoint;

use crate::pool::PENDING_OBSERVATION_TIMEOUT;

/// The coins and when each session finished, seconds (`m_pending_obs`).
pub type PendingRecord = BTreeMap<OutPoint, i64>;

/// What reading the saved record gave.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SavedRecord {
    /// There is none: nothing was pending. The next write would replace a record that only could
    /// not be looked for, so a storage error is [`SavedRecord::Unreadable`].
    Missing,
    /// The record.
    Found(PendingRecord),
    /// It exists but cannot be read.
    Unreadable,
}

/// The wallet as the pending coins need it.
pub trait PendingWallet {
    /// `IsLockedCoin`. After a restart the saved locks are back before the first check, which
    /// takes a pending coin without one for unlocked by the user.
    fn is_locked_coin(&self, outpoint: &OutPoint) -> bool;

    /// `LockCoin` in memory only.
    fn lock_coin(&mut self, outpoint: &OutPoint);

    /// `UnlockCoin` with a batch: in memory, and drop the saved lock.
    fn unlock_saved_coin(&mut self, outpoint: &OutPoint);

    /// `IsSpent`: a transaction the wallet knows spends the coin.
    fn is_spent(&self, outpoint: &OutPoint) -> bool;

    /// `HasCoinJoinPendingObs` and `ReadCoinJoinPendingObs`.
    fn read_pending(&self) -> SavedRecord;

    /// `PersistPendingObservations`: in one database transaction, write `record` and the locks of
    /// its coins that are still locked. Whether it was committed.
    fn write_pending(&mut self, record: &PendingRecord) -> bool;

    /// Whether the coin is unspent both in the chain and in the mempool (`findCoins`, then
    /// `CTxMemPool::isSpent`).
    fn is_unspent_on_network(&self, outpoint: &OutPoint) -> bool;
}

/// Something Core logs unconditionally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingNotice {
    /// The saved record cannot be read; reported once, retried on every pass.
    Unreadable,
    /// The record of this many coins could not be written; retried on every check.
    WriteFailed(usize),
    /// The coin's mixing transaction never appeared: the coin was unlocked.
    NeverSeen(OutPoint),
}

/// Core's `m_pending_obs` and its three flags.
#[derive(Clone, Debug, Default)]
pub struct PendingObservations {
    record: PendingRecord,
    loaded: bool,
    load_failed: bool,
    dirty: bool,
}

impl PendingObservations {
    /// `IsPendingObservation`.
    pub fn contains(&self, outpoint: &OutPoint) -> bool {
        self.record.contains_key(outpoint)
    }

    /// `GetPendingObservationCount`.
    pub fn len(&self) -> usize {
        self.record.len()
    }

    /// Whether nothing is pending.
    pub fn is_empty(&self) -> bool {
        self.record.is_empty()
    }

    /// Whether [`check`](Self::check) has nothing to do, and so needs no wallet.
    pub fn is_settled(&self) -> bool {
        self.loaded && self.record.is_empty() && !self.dirty
    }

    /// The wallet undid a write: read the saved record again and save these coins with it at the
    /// next check.
    pub(crate) fn unsaved(&mut self) {
        self.loaded = false;
        self.dirty = true;
    }

    // Core: coinjoin/client.cpp:708 CCoinJoinClientManager::AddPendingObservation
    /// Keep the coins of a session that finished at `now` locked.
    pub fn add<W: PendingWallet + ?Sized>(
        &mut self,
        wallet: &mut W,
        outpoints: &[OutPoint],
        now: i64,
    ) -> Vec<PendingNotice> {
        let mut notices = Vec::new();
        if outpoints.is_empty() {
            return notices;
        }
        self.load(wallet, &mut notices);
        for outpoint in outpoints {
            self.record.entry(*outpoint).or_insert(now);
            wallet.lock_coin(outpoint);
        }
        // Never write over a record that could not be read: its coins would stay locked for good.
        self.dirty = !self.loaded || !wallet.write_pending(&self.record);
        if self.dirty {
            notices.push(PendingNotice::WriteFailed(outpoints.len()));
        }
        notices
    }

    // Core: coinjoin/client.cpp:743 CCoinJoinClientManager::LoadPendingObservations
    fn load<W: PendingWallet + ?Sized>(&mut self, wallet: &W, notices: &mut Vec<PendingNotice>) {
        if self.loaded {
            return;
        }
        match wallet.read_pending() {
            SavedRecord::Missing => self.loaded = true,
            SavedRecord::Found(saved) => {
                // Coins added while the record was unreadable keep their own time.
                for (outpoint, time) in saved {
                    self.record.entry(outpoint).or_insert(time);
                }
                self.loaded = true;
            }
            SavedRecord::Unreadable => {
                if !self.load_failed {
                    self.load_failed = true;
                    notices.push(PendingNotice::Unreadable);
                }
            }
        }
    }

    // Core: coinjoin/client.cpp:785 CCoinJoinClientManager::CheckPendingObservations
    /// Drop the coins somebody unlocked, and unlock the ones the wallet saw spent and, on a
    /// `synced` chain, the ones still unspent an hour after their session.
    pub fn check<W: PendingWallet + ?Sized>(
        &mut self,
        wallet: &mut W,
        synced: bool,
        now: i64,
    ) -> Vec<PendingNotice> {
        let mut notices = Vec::new();
        if self.is_settled() {
            return notices;
        }
        let mut changed = self.dirty;
        self.load(wallet, &mut notices);

        self.record.retain(|outpoint, since| {
            if !wallet.is_locked_coin(outpoint) {
                changed = true;
                return false;
            }
            if wallet.is_spent(outpoint) {
                wallet.unlock_saved_coin(outpoint);
                changed = true;
                return false;
            }
            // A chain still catching up may have the spending transaction in a later block.
            if synced && now.saturating_sub(*since) >= PENDING_OBSERVATION_TIMEOUT {
                if wallet.is_unspent_on_network(outpoint) {
                    notices.push(PendingNotice::NeverSeen(*outpoint));
                    wallet.unlock_saved_coin(outpoint);
                    changed = true;
                    return false;
                }
                // Spent, but not by a transaction the wallet knows yet: ask again in an hour.
                // This time is not saved on its own.
                *since = now;
            }
            true
        });

        if changed && self.loaded {
            let written = wallet.write_pending(&self.record);
            if !written && !self.dirty {
                notices.push(PendingNotice::WriteFailed(self.record.len()));
            }
            self.dirty = !written;
        }
        notices
    }
}
