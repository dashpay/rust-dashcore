//! ChainLocks through the verifier seam (SB15 §2.8): `VerifyChainLock { cl, peer }`, its outcome
//! table with the held mark's rows, and the retry set on each lock's own generation.

use crate::network::PeerRef;
use std::collections::VecDeque;
use std::sync::Arc;

use dash_chain::{ChainLockRef, ClOutcome};
use dash_mnlist::{LockOutcome, VerifiedChainLock};
use dash_p2p_core::ClSig;
use dashcore::ephemerealdata::chain_lock::ChainLock;

use super::ChainLockManager;
use crate::bridge::headers::block_hash_from_base;
use crate::bridge::messages::{clsig_from_base, clsig_to_base};
use crate::client::chain::{
    no_quorum, report_mn_misbehaviour, verdict, ChainNotice, ClReply, HeaderHandle, LockInput,
    LockSeam, LockWake, MnMisbehaviour, OwnerSeam, PendingRx, PendingVerified, Retry, SubItem,
    Verdict, Wake,
};
use crate::error::{SyncError, SyncResult};
use crate::network::NetworkManager;
use crate::storage::MetadataStorage;
use crate::sync::SyncEvent;

/// How many exact locks the seen and acted sets each hold, the oldest leaving first.
const REMEMBERED_CHAINLOCKS: usize = 32;

/// The CL manager's owner path.
pub(crate) struct ClOwner {
    pub(crate) seam: OwnerSeam,
    /// Step 7.
    headers: HeaderHandle,
    /// The choke point's network.
    network: Arc<dyn NetworkManager>,
    /// An unverified lock above the best verified one, until a lock at or above it verifies: the
    /// newest a `Retry` admitted, or the lowest above the mark a `Pending` admitted.
    pub(crate) retry: Option<(ChainLock, Retry)>,
    /// Whether the retry entry's latest check read it `Pending`.
    retry_pending: bool,
    /// The height of the best lock verified.
    best: Option<i32>,
    /// The exact locks whose terminal or `Ok` outcome a check acted on, the oldest first.
    acted: VecDeque<ChainLock>,
    /// The exact locks peers delivered, the oldest first.
    seen: VecDeque<ChainLock>,
    /// A verified lock step 7 answered `Pending`, until the published `cl_floor` reaches it.
    late: Option<ChainLock>,
    /// The engine's pending mark, with its peer: the last lock whose peer's or retry's check the
    /// owner answered as the engine's new mark, until a check verifies or ends it. The engine keeps
    /// only that lock (D18), so it is kept out of the retry set. It starts empty on each bind: a
    /// mark the engine restored is not readable above the tip, and has no peer to retry with.
    mark: Option<(ChainLock, PeerRef)>,
    /// The owner's `PendingVerified` receiver, until the manager's task takes it.
    pub(super) pending: Option<PendingRx>,
}

/// The path a lock check came by.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Peer,
    Restore,
    /// The held mark's check on a tip change.
    Ready,
    Retry,
}

impl ClOwner {
    pub(crate) fn new(
        seam: OwnerSeam,
        headers: HeaderHandle,
        network: Arc<dyn NetworkManager>,
    ) -> Self {
        Self {
            seam,
            headers,
            network,
            retry: None,
            retry_pending: false,
            best: None,
            acted: VecDeque::new(),
            seen: VecDeque::new(),
            late: None,
            mark: None,
            pending: None,
        }
    }

    /// A peer's or a retry's check read `lock`, from `peer`, `Pending` at `gen`, and the owner's
    /// answer says whether the engine took it as its mark. A lock the engine took leaves the retry
    /// set and is the mark here, and the mark it displaces is admitted; any other lock refreshes its
    /// retry entry's `g_lock`, or, but for the mark, is admitted.
    fn pending(&mut self, lock: &ChainLock, peer: PeerRef, gen: u64, marked: bool) {
        if marked {
            self.retry.take_if(|(entry, _)| entry == lock);
            let displaced = self.mark.replace((lock.clone(), peer));
            if let Some((displaced, from)) = displaced.filter(|(mark, _)| mark != lock) {
                self.admit(&displaced, from, gen, true);
            }
        } else if self.refresh(lock, gen) {
            self.retry_pending = true;
        } else if self.mark.as_ref().is_none_or(|(m, _)| m != lock) {
            self.admit(lock, peer, gen, true);
        }
    }

    /// Sets the retry entry's `g_lock` to `gen` if the entry is `lock`, and returns whether it is.
    fn refresh(&mut self, lock: &ChainLock, gen: u64) -> bool {
        let entry = self.retry.as_mut().filter(|(entry, _)| entry == lock);
        entry.map(|(_, retry)| retry.g_lock = gen).is_some()
    }

    /// Admits `lock` on its check's `gen`, `pending` when the check read it `Pending`, above the
    /// best verified lock. It is the entry when there is none or it is the entry already; over an
    /// entry admitted from `Pending`, when it is lower, or a `Retry` admission but for the mark;
    /// over an entry admitted from a `Retry`, when it is a newer `Retry` admission, or a `Pending`
    /// admission and that entry is the mark, which the owner checks again on each tip change. So a
    /// lock far above the tip, whose `Pending` costs no signature, never keeps a lower lock out
    /// (D18).
    fn admit(&mut self, lock: &ChainLock, peer: PeerRef, g_lock: u64, pending: bool) {
        let height = lock.block_height;
        let takes = self.retry.as_ref().is_none_or(|(entry, _)| {
            entry == lock
                || match (self.retry_pending, pending) {
                    (true, true) => height < entry.block_height,
                    (true, false) => self.mark.as_ref().is_none_or(|(mark, _)| mark != lock),
                    (false, true) => self.mark.as_ref().is_some_and(|(mark, _)| mark == entry),
                    (false, false) => entry.block_height < height,
                }
        });
        if takes && self.best.is_none_or(|best| i64::from(best) < i64::from(height)) {
            self.retry = Some((
                lock.clone(),
                Retry {
                    peer,
                    g_lock,
                },
            ));
            self.retry_pending = pending;
        }
    }

    /// Whether `height` is at or below the best lock verified here.
    fn at_or_below_best(&self, height: u32) -> bool {
        self.best.is_some_and(|best| i64::from(height) <= i64::from(best))
    }

    /// Whether a peer delivery of `lock` is checked: it was neither delivered nor acted on
    /// before, and is above the best. It is remembered as delivered either way.
    fn checks_delivery(&mut self, lock: &ChainLock) -> bool {
        let first = remember(&mut self.seen, lock);
        first && !self.acted.contains(lock) && !self.at_or_below_best(lock.block_height)
    }

    /// Step 7 for `v`, attributed to `peer`.
    async fn step7(&self, v: &VerifiedChainLock, peer: Option<PeerRef>) -> SyncResult<ClReply> {
        let height = u32::try_from(v.height)
            .map_err(|_| SyncError::InvalidState(format!("a ChainLock at {}", v.height)))?;
        self.seam.probe.step7(height, peer);
        self.headers
            .apply_chainlock(ChainLockRef {
                height,
                hash: v.block_hash,
            })
            .await
            .map_err(|e| SyncError::InvalidState(format!("step 7: {e}")))
    }
}

impl<M: MetadataStorage> ChainLockManager<M> {
    /// A `clsig` from `peer` through the seam. On the owner's path an exact lock any peer
    /// delivered before is not checked again, nor is a lock at or below the best one.
    pub(super) async fn chainlock_by_seam(
        &mut self,
        chainlock: &ChainLock,
        sender: Option<&PeerRef>,
    ) -> SyncResult<Vec<SyncEvent>> {
        match &self.seam {
            LockSeam::Dropping(probe) | LockSeam::Waiting(probe, _) => {
                probe.lock_dropped();
                return Ok(vec![]);
            }
            LockSeam::NoEngine(probe) => probe.no_engine(),
            LockSeam::Owner(_) => {}
        }
        let Some(peer) = sender.cloned() else {
            return Ok(vec![]);
        };
        if !self.chainlocks_enabled() {
            return Ok(vec![]);
        }
        if let LockSeam::Owner(o) = &mut self.seam {
            if !o.checks_delivery(chainlock) {
                return Ok(vec![]);
            }
        }
        let (r, gen, marked) = match &self.seam {
            LockSeam::Owner(o) => match clsig_to_base(chainlock) {
                Ok(cl) => o.seam.chainlock(cl, Some(peer.clone())).await?,
                Err(e) => {
                    tracing::warn!("a ChainLock from {peer:?} does not bridge: {e}");
                    return Ok(vec![]);
                }
            },
            _ => {
                let (r, gen) = no_quorum();
                (r, gen, false)
            }
        };
        Ok(vec![self.on_chainlock(chainlock, Some(peer), r, gen, marked).await?])
    }

    pub(crate) async fn restore_chainlock(&mut self, lock: &ChainLock) -> SyncResult<()> {
        let LockSeam::Owner(owner) = &self.seam else {
            return Err(SyncError::InvalidState("restoring a ChainLock without its owner".into()));
        };
        let cl = match clsig_to_base(lock) {
            Ok(cl) => cl,
            Err(e) => {
                tracing::warn!("stored ChainLock at {} does not bridge: {e}", lock.block_height);
                return Ok(());
            }
        };
        #[cfg(test)]
        owner.seam.probe.restore.pass().await;
        let (r, gen, marked) = owner.seam.chainlock(cl, None).await?;
        self.check(lock, None, r, gen, marked, Via::Restore).await?;
        Ok(())
    }

    /// A ready lock checked by the owner on the tip change's pin.
    pub(crate) async fn pending_verified(
        &mut self,
        checked: PendingVerified,
    ) -> SyncResult<SyncEvent> {
        let cl = clsig_from_base(&checked.cl)
            .map_err(|e| SyncError::InvalidState(format!("a held ChainLock: {e}")))?;
        self.check(&cl, checked.peer, checked.outcome, checked.gen, false, Via::Ready).await
    }

    /// A peer's lock check's outcome (§2.8): `Ok` runs step 7 attributed to `peer`, then
    /// `ClearPendingChainLock`, and the lock reads validated only when step 7 moved the floor; an
    /// invalid signature is reported to the choke point when there is a peer; `QuorumUnavailable`
    /// and `BlsUnsupported` with a peer go to the retry set; `Pending` follows `marked`, the
    /// owner's answer to whether the engine took the lock as its pending mark: a lock it took is
    /// the new mark and the mark it displaces goes to the retry set, and any other lock but the
    /// mark refreshes its retry entry's `g_lock` or goes there; any other outcome is terminal.
    pub(crate) async fn on_chainlock(
        &mut self,
        chainlock: &ChainLock,
        peer: Option<PeerRef>,
        r: Result<VerifiedChainLock, LockOutcome>,
        gen: u64,
        marked: bool,
    ) -> SyncResult<SyncEvent> {
        self.check(chainlock, peer, r, gen, marked, Via::Peer).await
    }

    /// `on_chainlock`'s rows, but a ready check's or a retry's terminal or `Ok` outcome for a
    /// lock a check acted on is acted on once: no second report or count, and `Ok` only clears.
    /// The held mark follows owner patch Q1, so its `BlsUnsupported` is not admitted to the retry
    /// set.
    async fn check(
        &mut self,
        chainlock: &ChainLock,
        peer: Option<PeerRef>,
        r: Result<VerifiedChainLock, LockOutcome>,
        gen: u64,
        marked: bool,
        via: Via,
    ) -> SyncResult<SyncEvent> {
        let verdict = verdict(&r)?;
        let height = chainlock.block_height;
        if via == Via::Restore && verdict != Verdict::Verified {
            if verdict == Verdict::Invalid {
                tracing::warn!(height, "stored ChainLock has an invalid signature");
            } else {
                let outcome = r.as_ref().err();
                tracing::debug!(height, ?outcome, "stored ChainLock did not verify at open");
            }
            return Ok(SyncEvent::ChainLockReceived {
                chain_lock: chainlock.clone(),
                validated: false,
            });
        }
        let mut floor = false;
        let mut repeat = false;
        let mut verified = false;
        let is_best = self.stored_chainlock() == Some(chainlock);
        if let LockSeam::Owner(o) = &mut self.seam {
            let leaves = |entry: &ChainLock| match verdict {
                Verdict::Verified => entry.block_height <= height,
                Verdict::Invalid | Verdict::Terminal => entry == chainlock,
                Verdict::Retry | Verdict::Held => false,
            };
            if o.retry.as_ref().is_some_and(|(entry, _)| leaves(entry)) {
                o.retry = None;
            }
            let acts = matches!(verdict, Verdict::Verified | Verdict::Invalid | Verdict::Terminal);
            if acts {
                o.mark.take_if(|(mark, _)| mark == chainlock);
            }
            repeat = acts && via != Via::Peer && o.acted.contains(chainlock);
            let held_bls = via == Via::Ready && matches!(r, Err(LockOutcome::BlsUnsupported));
            match (verdict, &r, peer) {
                (Verdict::Verified, Ok(v), peer) => {
                    verified = is_best;
                    o.best = o.best.max(Some(v.height));
                    if !repeat {
                        let reply = o.step7(v, peer).await?;
                        #[cfg(any(test, feature = "test-utils"))]
                        {
                            use crate::client::chain::crash_at::{reach, CrashPoint};
                            o.seam.probe.step7_reply.pass().await;
                            o.seam.probe.step7_outcomes.lock().push(reply.outcome.clone());
                            reach(CrashPoint::PendingClAfterStep7);
                        }
                        floor = matches!(reply.outcome, ClOutcome::Floor { .. });
                        if reply.outcome == ClOutcome::Pending {
                            o.late = Some(chainlock.clone());
                        }
                    }
                    let cl = clsig_to_base(chainlock)
                        .map_err(|e| SyncError::InvalidState(e.to_string()))?;
                    let (_cleared, _) = o.seam.clear_chainlock(cl).await?;
                    #[cfg(any(test, feature = "test-utils"))]
                    o.seam.probe.cleared.lock().push(_cleared);
                }
                (Verdict::Invalid, _, Some(peer)) if !repeat => {
                    let reported = report_mn_misbehaviour(
                        &*o.network,
                        &peer,
                        MnMisbehaviour::ChainLockSignature,
                    )
                    .await;
                    o.seam.probe.reported(peer, reported);
                }
                (Verdict::Retry, _, Some(peer)) if !held_bls => {
                    o.admit(chainlock, peer, gen, false)
                }
                (Verdict::Held, _, Some(peer)) if via != Via::Ready => {
                    o.pending(chainlock, peer, gen, marked)
                }
                (Verdict::Held, _, _) => {
                    o.refresh(chainlock, gen);
                }
                _ => {}
            }
            if acts {
                remember(&mut o.acted, chainlock);
            }
        }
        self.best_verified |= verified;
        self.publish_verified();
        match verdict {
            Verdict::Verified if floor => self.applied(chainlock).await,
            Verdict::Invalid | Verdict::Terminal if !repeat => self.progress.add_invalid(1),
            _ => {}
        }
        Ok(SyncEvent::ChainLockReceived {
            chain_lock: chainlock.clone(),
            validated: floor,
        })
    }

    /// Waits until the owner's `gen` passes the retry entry's `g_lock`, then [`Self::retry_due`].
    pub(crate) async fn retry_locks(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let LockSeam::Owner(o) = &mut self.seam else {
            return Ok(vec![]);
        };
        let Some((_, retry)) = &o.retry else {
            return Ok(vec![]);
        };
        let gen = o.seam.wake(retry.g_lock).await?;
        self.retry_due(gen).await
    }

    /// Sends the retry entry again, once, when it is due at `gen`, and takes its outcome. The
    /// event of a lock for which step 7 moved the floor.
    pub(crate) async fn retry_due(&mut self, gen: u64) -> SyncResult<Vec<SyncEvent>> {
        let LockSeam::Owner(o) = &mut self.seam else {
            return Ok(vec![]);
        };
        let Some((lock, retry)) = o.retry.clone().filter(|(_, r)| r.due(gen)) else {
            return Ok(vec![]);
        };
        let cl: ClSig = clsig_to_base(&lock)
            .map_err(|e| SyncError::InvalidState(format!("a held ChainLock: {e}")))?;
        let (r, g, marked) = o.seam.chainlock(cl, Some(retry.peer.clone())).await?;
        let event = self.check(&lock, Some(retry.peer), r, g, marked, Via::Retry).await?;
        Ok(validated(event))
    }

    /// A chain notice: when its published `cl_floor` reaches the lock step 7 answered `Pending`,
    /// that lock reads validated, once. A floor past it, or at it on another block, drops it.
    pub(super) async fn floor_notice(&mut self, item: SubItem) -> Vec<SyncEvent> {
        let (LockSeam::Owner(o), SubItem::Notice(notice)) = (&mut self.seam, item) else {
            return vec![];
        };
        let (ChainNotice::Advanced {
            pin,
            ..
        }
        | ChainNotice::Reorg {
            pin,
            ..
        }
        | ChainNotice::Resync {
            pin,
            ..
        }) = notice;
        let Some(floor) = pin.snap.cl_floor else {
            return vec![];
        };
        let Some(late) = o.late.take_if(|l| l.block_height <= floor.height) else {
            return vec![];
        };
        if floor.height != late.block_height || block_hash_from_base(&floor.hash) != late.block_hash
        {
            return vec![];
        }
        self.applied(&late).await;
        vec![SyncEvent::ChainLockReceived {
            chain_lock: late,
            validated: true,
        }]
    }

    pub(super) fn owner_lock_input(&mut self) -> Option<LockInput> {
        let LockSeam::Owner(o) = &mut self.seam else {
            return None;
        };
        Some(o.seam.lock_input(o.pending.take()))
    }

    pub(super) fn owner_retry_from(&self) -> Option<u64> {
        match &self.seam {
            LockSeam::Owner(o) => o.retry.as_ref().map(|(_, r)| r.g_lock),
            _ => None,
        }
    }

    /// The lock arm's wake-up: a held mark's check, or the retry due at a `gen`. Only a lock for
    /// which step 7 moved the floor gives an event.
    pub(super) async fn lock_wake(&mut self, wake: LockWake) -> SyncResult<Vec<SyncEvent>> {
        match wake.0 {
            Wake::Ready(checked) => Ok(validated(self.pending_verified(*checked).await?)),
            Wake::Gen(gen) => self.retry_due(gen).await,
        }
    }
}

/// Adds `lock` to `set` unless it is there, the oldest leaving at [`REMEMBERED_CHAINLOCKS`];
/// whether it was added.
fn remember(set: &mut VecDeque<ChainLock>, lock: &ChainLock) -> bool {
    if set.contains(lock) {
        return false;
    }
    if set.len() == REMEMBERED_CHAINLOCKS {
        set.pop_front();
    }
    set.push_back(lock.clone());
    true
}

/// `event` when it reads validated.
fn validated(event: SyncEvent) -> Vec<SyncEvent> {
    let floor = matches!(
        event,
        SyncEvent::ChainLockReceived {
            validated: true,
            ..
        }
    );
    floor.then_some(event).into_iter().collect()
}
