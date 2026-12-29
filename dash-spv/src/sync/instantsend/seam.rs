//! InstantSend locks through the verifier seam (SB15 §2.8): `VerifyIsLock { is, peer }`, and the
//! bounded pending set retried on each lock's own generation.

use crate::network::PeerRef;
use std::time::{Instant as SysInstant, SystemTime};

use tokio::time::Instant;

use dashcore::consensus::serialize;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hashes::sha256d;

use super::manager::{
    InstantLockEntry, PeerWindow, PendingInstantLock, ALTERNATE_LOCKS, PEER_CHECKS,
};
use super::InstantSendManager;
use crate::bridge::messages::isdlock_to_base;
use crate::client::chain::{
    no_quorum, verdict, LockInput, LockSeam, LockWake, Retry, Verdict, Wake,
};
use crate::error::{SyncError, SyncResult};
use crate::sync::SyncEvent;

/// The hash of all of `lock`, its signature too.
fn whole_hash(lock: &InstantLock) -> sha256d::Hash {
    sha256d::Hash::hash(&serialize(lock))
}

impl InstantSendManager {
    /// An `isdlock` from `peer` through the seam. An invalid lock is not penalised; past
    /// [`PEER_CHECKS`] counted checks in a window, a peer's locks are dropped unchecked.
    pub(super) async fn instantlock_by_seam(
        &mut self,
        instantlock: &InstantLock,
        sender: Option<&PeerRef>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match &self.seam {
            LockSeam::Dropping(probe) | LockSeam::Waiting(probe, _) => {
                probe.lock_dropped();
                return Ok(vec![]);
            }
            LockSeam::NoEngine(_) | LockSeam::Owner(_) => {}
        }
        let Some(peer) = sender.cloned() else {
            return Ok(vec![]);
        };
        let owner = matches!(self.seam, LockSeam::Owner(_));
        let now = Instant::now();
        if owner && self.checks_spent(&peer, now) {
            return Ok(vec![]);
        }
        let shadow = match self.instantlocks.get(&instantlock.txid).map(|e| e.validated) {
            None => false,
            Some(false) if owner && self.shadows(instantlock) => true,
            Some(_) => return Ok(vec![]),
        };
        let (r, gen) = match &self.seam {
            LockSeam::Dropping(_) | LockSeam::Waiting(..) => return Ok(vec![]),
            LockSeam::NoEngine(probe) => {
                probe.no_engine();
                no_quorum()
            }
            LockSeam::Owner(o) => match isdlock_to_base(instantlock) {
                Ok(is) => o.islock(is, peer.clone()).await?,
                Err(e) => {
                    tracing::warn!("an InstantLock from {peer:?} does not bridge: {e}");
                    return Ok(vec![]);
                }
            },
        };
        let verdict = verdict(&r)?;
        if owner {
            self.count_check(peer.clone(), shadow, verdict, now);
        }
        if shadow {
            return Ok(self.on_shadow(instantlock, peer, verdict, gen));
        }
        Ok(vec![self.on_islock(instantlock, peer, verdict, gen)])
    }

    /// Whether `peer` spent its [`PEER_CHECKS`] in a window still open at the owner's tip.
    fn checks_spent(&self, peer: &PeerRef, now: Instant) -> bool {
        let LockSeam::Owner(o) = &self.seam else {
            return false;
        };
        let tip_seq = o.tip_seq();
        self.peer_checks
            .get(&peer.addr())
            .is_some_and(|w| w.n >= PEER_CHECKS && w.open(now, tip_seq))
    }

    /// Counts a check of `peer`'s delivery when it did not verify and is terminal or a shadow. A
    /// window ends at [`PENDING_TTL`](super::manager::PENDING_TTL) or once the owner's published
    /// `tip_seq` moves past the one it started at.
    pub(crate) fn count_check(
        &mut self,
        peer: PeerRef,
        shadow: bool,
        verdict: Verdict,
        now: Instant,
    ) {
        let LockSeam::Owner(o) = &self.seam else {
            return;
        };
        let tip_seq = o.tip_seq();
        let counted = match verdict {
            Verdict::Invalid | Verdict::Terminal => true,
            Verdict::Retry | Verdict::Held => shadow,
            Verdict::Verified => false,
        };
        if counted {
            self.peer_checks.retain(|_, w| w.open(now, tip_seq));
            let fresh = PeerWindow {
                start: now,
                tip_seq,
                n: 0,
            };
            self.peer_checks.entry(peer.addr()).or_insert(fresh).n += 1;
        }
    }

    /// Whether `lock` is checked against its txid's unvalidated retry entries: it differs from
    /// each entry's lock and was not checked against them before.
    fn shadows(&self, lock: &InstantLock) -> bool {
        let mut entries = self.retry_entries(lock.txid).peekable();
        if entries.peek().is_none() {
            return false;
        }
        let hash = whole_hash(lock);
        entries.all(|p| p.instant_lock != *lock && !p.shadows.contains(&hash))
    }

    /// A check of a lock that differs from its txid's retry entries: `Ok` validates the txid and
    /// drops its entries; `Retry` keeps it as an alternate lock, one per delivering peer and up to
    /// [`ALTERNATE_LOCKS`] per txid, retried with the entry. A `Retry` lock not kept is not
    /// remembered, so another peer's delivery of it is checked; any other outcome drops this
    /// delivery and remembers the lock as checked.
    fn on_shadow(
        &mut self,
        instantlock: &InstantLock,
        peer: PeerRef,
        verdict: Verdict,
        gen: u64,
    ) -> Vec<SyncEvent> {
        let txid = instantlock.txid;
        match verdict {
            Verdict::Verified => return vec![self.on_islock(instantlock, peer, verdict, gen)],
            Verdict::Retry => {
                let waiting = self.retry_entries(txid).count();
                let own = self.retry_entries(txid).any(|p| p.retry.peer == peer);
                if waiting <= ALTERNATE_LOCKS && !own {
                    self.on_islock(instantlock, peer, verdict, gen);
                }
                return vec![];
            }
            Verdict::Held => {}
            Verdict::Invalid | Verdict::Terminal => self.progress.add_invalid(1),
        }
        let first = self.pending_instantlocks.iter_mut().find(|p| p.instant_lock.txid == txid);
        if let Some(entry) = first {
            entry.shadows.push(whole_hash(instantlock));
        }
        vec![]
    }

    /// A lock check's verdict (§2.8): `Ok` validates the lock and drops its txid's retry
    /// entries; `QuorumUnavailable`, `BlsUnsupported` and `UnknownCycle` keep it in the retry set,
    /// one entry per exact lock, with `g_lock` from this reply; any other outcome is terminal,
    /// with no penalty. Only a validated lock or a txid with a retry entry is cached as seen, so a
    /// later delivery of a terminal lock's txid is checked again.
    pub(crate) fn on_islock(
        &mut self,
        instantlock: &InstantLock,
        peer: PeerRef,
        verdict: Verdict,
        gen: u64,
    ) -> SyncEvent {
        let txid = instantlock.txid;
        let had_pending = !self.pending_instantlocks.is_empty();
        let at = self.pending_instantlocks.iter().position(|p| p.instant_lock == *instantlock);
        let retry = Retry {
            peer,
            g_lock: gen,
        };
        match (verdict, at) {
            (Verdict::Retry, Some(i)) => self.pending_instantlocks[i].retry = retry,
            (Verdict::Retry, None) => self.queue_pending(PendingInstantLock::new(
                instantlock.clone(),
                SysInstant::now(),
                retry,
            )),
            (Verdict::Verified, _) => {
                self.pending_instantlocks.retain(|p| p.instant_lock.txid != txid)
            }
            (_, Some(i)) => {
                self.pending_instantlocks.remove(i);
            }
            (_, None) => {}
        }
        self.progress.update_pending(self.pending_instantlocks.len());
        let validated = verdict == Verdict::Verified;
        match verdict {
            Verdict::Verified | Verdict::Retry => {
                if validated {
                    self.progress.add_valid(1);
                }
                self.store_instantlock(
                    txid,
                    InstantLockEntry {
                        received_at: SystemTime::now(),
                        validated,
                    },
                );
            }
            Verdict::Invalid | Verdict::Held | Verdict::Terminal => {
                self.progress.add_invalid(1);
                self.drop_unvalidated(txid);
            }
        }
        if had_pending {
            self.transition_synced_if_idle();
        }
        SyncEvent::InstantLockReceived {
            instant_lock: instantlock.clone(),
            validated,
        }
    }

    /// Waits until the owner's `gen` passes the least `g_lock` in the pending set, then
    /// [`Self::retry_due`].
    pub(crate) async fn retry_locks(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let Some(least) = self.owner_retry_from() else {
            return Ok(vec![]);
        };
        let LockSeam::Owner(o) = &mut self.seam else {
            return Ok(vec![]);
        };
        let gen = o.wake(least).await?;
        self.retry_due(gen).await
    }

    /// Sends each lock whose `g_lock` is below `gen` again, one command each, and takes each
    /// one's outcome. The events of the locks that verified.
    pub(crate) async fn retry_due(&mut self, gen: u64) -> SyncResult<Vec<SyncEvent>> {
        let due: Vec<(InstantLock, Retry)> = self
            .pending_instantlocks
            .iter()
            .filter(|p| p.retry.due(gen))
            .map(|p| (p.instant_lock.clone(), p.retry.clone()))
            .collect();
        let mut events = Vec::new();
        for (lock, retry) in due {
            if !self.retry_entries(lock.txid).any(|p| p.instant_lock == lock) {
                continue;
            }
            let is = isdlock_to_base(&lock)
                .map_err(|e| SyncError::InvalidState(format!("a held InstantLock: {e}")))?;
            let LockSeam::Owner(o) = &self.seam else {
                break;
            };
            let (r, g) = o.islock(is, retry.peer.clone()).await?;
            let event = self.on_islock(&lock, retry.peer, verdict(&r)?, g);
            if matches!(
                event,
                SyncEvent::InstantLockReceived {
                    validated: true,
                    ..
                }
            ) {
                events.push(event);
            }
        }
        Ok(events)
    }

    pub(super) fn owner_lock_input(&mut self) -> Option<LockInput> {
        match &self.seam {
            LockSeam::Owner(o) => Some(o.lock_input(None)),
            _ => None,
        }
    }

    pub(super) fn owner_retry_from(&self) -> Option<u64> {
        if !matches!(self.seam, LockSeam::Owner(_)) {
            return None;
        }
        self.pending_instantlocks.iter().map(|p| p.retry.g_lock).min()
    }

    /// The lock arm's wake-up: the retries due at a `gen`.
    pub(super) async fn lock_wake(&mut self, wake: LockWake) -> SyncResult<Vec<SyncEvent>> {
        match wake.0 {
            Wake::Gen(gen) => self.retry_due(gen).await,
            Wake::Ready(_) => Ok(vec![]),
        }
    }
}
