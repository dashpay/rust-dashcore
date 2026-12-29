//! The governance lock and the published trigger view. Admission, the tip work and the clean
//! run as V commands; votes take the governance lock only.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use arc_swap::ArcSwap;
use dash_dml::MnList;
use dash_governance::manager::{
    Effects, Manager, ObjectOutcome, StoreState, Submitted, TriggerView, VoteOutcome,
};
use dash_governance::strings::hash_hex;
use dash_governance::tally::ObjectState;
use dash_governance::{GovParams, object};
use dash_primitives::{GovObject, GovVote};
use dashd_indexes::TxIndexReader;

use crate::collateral::AtUseCollateral;
use crate::exec::{EffectsSink, GovChain, GovEnv, GovExec, GovNotify, GovReply, reply};
use crate::schedule::TimerHeight;

/// `admit`'s answer.
#[derive(Debug)]
pub struct Admitted {
    /// `ProcessObject`'s.
    pub outcome: ObjectOutcome,
    /// To apply after the lock is released.
    pub effects: Effects,
    /// The index failed on the collateral: the object is refused as on a miss, but the fault is
    /// ours, not the peer's.
    pub index_fault: bool,
    /// The object's type.
    pub object_type: i32,
    /// `IsCollateralAlias` of the object's masternode outpoint at the tip list.
    pub collateral_alias: bool,
}

/// `tip`'s answer. Its effects go to the [`EffectsSink`].
#[derive(Debug)]
pub struct TipDone {
    /// The index failed on a postponed object's collateral, which the pass dropped as on a miss.
    pub index_fault: bool,
}

/// Where an answer's effects go once the lock is released.
enum Deliver {
    /// Back to the waiting caller, in the answer.
    Reply,
    /// To the [`EffectsSink`], for a caller that posts and does not wait.
    Sink,
}

pub struct GovernanceHandle<E> {
    state: Mutex<Manager>,
    published: ArcSwap<TriggerView>,
    exec: E,
    env: Arc<dyn GovEnv>,
    sink: Arc<dyn EffectsSink>,
    index: Arc<dyn TxIndexReader>,
    notify: Arc<dyn GovNotify>,
    params: GovParams,
    /// Core's `nTimeLastDiff`; not part of the store or the manager's state.
    last_diff_time: AtomicI64,
    /// A masternode's startup kick at this height, until its tip work runs ([`Self::first_tip`]).
    first_kick: Mutex<Option<i32>>,
    timer_height: TimerHeight,
}

impl<E: GovExec + 'static> GovernanceHandle<E> {
    /// Takes a fully loaded `manager` (`load_cache` at the active chain's height, `set_loaded`):
    /// the view is republished only when the generation moves, which loading does not. `notify`
    /// hears the manager's notifications under the lock.
    pub fn new(
        manager: Manager,
        exec: E,
        env: Arc<dyn GovEnv>,
        sink: Arc<dyn EffectsSink>,
        index: Arc<dyn TxIndexReader>,
        notify: Arc<dyn GovNotify>,
        params: GovParams,
    ) -> Arc<Self> {
        Arc::new(Self {
            published: ArcSwap::from_pointee(manager.trigger_view()),
            timer_height: TimerHeight::new(manager.cached_height()),
            state: Mutex::new(manager),
            exec,
            env,
            sink,
            index,
            notify,
            params,
            last_diff_time: AtomicI64::new(0),
            first_kick: Mutex::default(),
        })
    }

    /// `LoadCache(true)` after the store was read: `state` imported, the cached height set to the
    /// active chain's `tip_height`, `CheckAndRemove` over `list`, `InitOnLoad`, then the set marked
    /// loaded and the view republished. The clean's effects go to the [`EffectsSink`].
    // Core: governance/governance.cpp v24.0.2:99-112 (dashpay/dash#8097)
    pub fn load_cache(&self, state: StoreState, tip_height: i32, list: &MnList) {
        let mut m = self.lock();
        let (clock, synced) = (self.env.clock(), self.env.blockchain_synced());
        let start = Instant::now();
        tracing::info!("Preparing masternode indexes and governance triggers...");
        let mut effects = m.load_cache(state, tip_height, list, &clock, synced, &self.params);
        self.timer_height.moved(m.cached_height());
        m.set_loaded(true);
        self.settle(&mut m, &mut effects);
        tracing::info!(
            "Masternode indexes and governance triggers prepared  {}ms",
            start.elapsed().as_millis()
        );
        tracing::info!("     Governance Objects: {}", counts(&m));
        self.published.store(Arc::new(m.trigger_view()));
        drop(m);
        self.sink.submit(effects);
    }

    /// `LoadCache`'s last step without a read: `m_superblocks.SetLoaded(loaded)`, then the view
    /// republished. `loaded` is whether the empty store was written.
    // Core: governance/governance.cpp v24.0.2:104, :110
    pub fn set_loaded(&self, loaded: bool) {
        let mut m = self.lock();
        m.set_loaded(loaded);
        self.published.store(Arc::new(m.trigger_view()));
    }

    /// The state `~CGovernanceManager` stores, while it is loaded.
    // Core: governance/governance.cpp v24.0.2:91-97
    pub fn stored_state(&self) -> Option<StoreState> {
        let m = self.lock();
        m.superblocks().is_loaded().then(|| m.export_state())
    }

    /// The trigger view published by the last trigger-affecting mutation.
    pub fn published(&self) -> Arc<TriggerView> {
        self.published.load_full()
    }

    /// Runs `f` on the manager under the governance lock, then releases it. Governance commands
    /// take this lock on V's thread, so `f` must not call back into the handle, panic, block on V,
    /// or wait on any thread or lock that may be waiting for the governance lock. Callers must read
    /// the tip list and finish the txindex wait before calling it, as `gobject list` does.
    // Core: rpc/governance.cpp v24.0.2:628-633, :710
    pub fn read<R>(&self, f: impl FnOnce(&Manager) -> R) -> R {
        f(&self.lock())
    }

    /// The time the last `gobject list` diff was taken, 0 until the first.
    // Core: governance/governance.h v24.0.2:295
    pub fn last_diff_time(&self) -> i64 {
        self.last_diff_time.load(Ordering::Relaxed)
    }

    /// Sets the last-diff time to the env's `GetTime()`, as `ListObjects` does.
    // Core: governance/governance.h v24.0.2:301; rpc/governance.cpp v24.0.2:634
    pub fn update_last_diff_time(&self) {
        self.last_diff_time.store(self.env.clock().now, Ordering::Relaxed);
    }

    /// `ProcessObject` as one command. Its effects travel in the answer; when the reply is
    /// dropped unread they go to the [`EffectsSink`] instead.
    // Core: governance/net_governance.cpp:193; governance/governance.cpp:227-275
    pub fn admit(self: &Arc<Self>, obj: GovObject) -> GovReply<Admitted> {
        self.admit_or(obj, |_| {})
    }

    /// [`Self::admit`], with `undelivered` given the outcome when the reply is dropped unread,
    /// after the effects went to the sink.
    pub fn admit_or(
        self: &Arc<Self>,
        obj: GovObject,
        undelivered: impl FnOnce(&ObjectOutcome) + Send + 'static,
    ) -> GovReply<Admitted> {
        let sink = Arc::clone(&self.sink);
        let lost = move |a: Admitted| {
            sink.submit(a.effects);
            undelivered(&a.outcome);
        };
        self.command(Deliver::Reply, lost, move |this, m, chain| {
            let list = chain.dmn_list();
            let (clock, synced) = (this.env.clock(), this.env.synced());
            let seen = m.have_object_for_hash(&object::hash(&obj));
            let lookup = AtUseCollateral::for_object(&obj, m, &this.params, &*this.index, chain);
            let outcome = m.process_object_at(&obj, &list, &clock, synced, &this.params, &lookup);
            // Core: governance/governance.cpp:325-330 v24.0.7; governance/object.cpp:734-737
            if outcome.postponed && !seen {
                tracing::info!(
                    "MNGOVERNANCEOBJECT -- Not enough fee confirmations for: {}, strError = Invalid proposal collateral",
                    hash_hex(&outcome.hash)
                );
            }
            let index_fault = lookup.index_fault();
            let object_type = object::object_type(&obj);
            let collateral_alias = list.is_collateral_alias(&obj.masternode_outpoint());
            (
                move |effects| Admitted {
                    outcome,
                    effects,
                    index_fault,
                    object_type,
                    collateral_alias,
                },
                Effects::default(),
            )
        })
    }

    /// The queued `UpdatedBlockTip` work at `height` as one command.
    // Core: governance/governance.cpp:1119-1143
    pub fn tip(self: &Arc<Self>, height: i32) -> GovReply<TipDone> {
        self.command(Deliver::Sink, drop, move |this, m, chain| {
            answered(this.tip_work(height, m, chain))
        })
    }

    fn tip_work(&self, height: i32, m: &mut Manager, chain: &dyn GovChain) -> (TipDone, Effects) {
        // Ahead of the log line, which a test may answer with `mockscheduler`. No job reads the
        // new height before this work is done: each takes the governance lock first.
        self.timer_height.moved(height);
        let list = chain.dmn_list();
        let (clock, synced) = (self.env.clock(), self.env.synced());
        let lookup = AtUseCollateral::for_postponed(m, synced, &*self.index, chain);
        tracing::debug!(target: "gobject", "CGovernanceManager::UpdatedBlockTip -- nCachedBlockHeight: {height}");
        let effects = m.updated_block_tip(height, &list, &clock, synced, &self.params, &lookup);
        let done = TipDone {
            index_fault: lookup.index_fault(),
        };
        (done, effects)
    }

    /// The cached height the scheduled jobs see.
    pub(crate) fn timer_height(&self) -> &TimerHeight {
        &self.timer_height
    }

    /// The scheduled `CheckAndRemove` as one command; `height` is the cached height its timer saw
    /// (`TimerHeight`). A block's tip work can run between the timer and this command, so a
    /// trigger must be expired at both heights to go. One that is not waits for the next clean.
    // Core: governance/net_governance.cpp v24.0.7:64-65; governance/governance.cpp
    // v24.0.7:519-632, :1241; validationinterface.cpp v24.0.7:193-205; init.cpp v24.0.7:1571
    pub fn clean(self: &Arc<Self>, height: i32) -> GovReply<()> {
        self.command(Deliver::Sink, drop, move |this, m, chain| {
            let list = chain.dmn_list();
            let (clock, synced) = (this.env.clock(), this.env.blockchain_synced());
            let effects = m.check_and_remove_at(height, &list, &clock, synced, &this.params);
            log_clean(m, &effects, synced);
            (|_| (), effects)
        })
    }

    /// `ProcessVote` under the governance lock alone, off V, against the caller's DMN-tip list.
    // Core: governance/governance.cpp:818-877
    pub fn process_vote(&self, vote: &GovVote, list: &MnList) -> (VoteOutcome, Effects) {
        let mut m = self.lock();
        let outcome = m.process_vote_at(vote, list, &self.env.clock(), &self.params);
        let mut effects = Effects::default();
        self.settle(&mut m, &mut effects);
        (outcome, effects)
    }

    /// `ProcessVoteAndRelay` under the governance lock alone, off V, against the caller's DMN-tip
    /// list. Its effects go to the [`EffectsSink`] once the lock is released.
    // Core: governance/governance.cpp v24.0.6:818-828
    pub fn process_local_vote(&self, vote: &GovVote, list: &MnList) -> VoteOutcome {
        let mut m = self.lock();
        let (clock, synced) = (self.env.clock(), self.env.synced());
        let (outcome, mut effects) =
            m.process_local_vote_at(vote, list, &clock, synced, &self.params);
        self.settle(&mut m, &mut effects);
        drop(m);
        self.sink.submit(effects);
        outcome
    }

    /// `gobject submit`'s checks and relay of `obj` as one command. Its effects go to the
    /// [`EffectsSink`].
    // Core: rpc/governance.cpp:386-419 v24.0.7
    pub fn submit(self: &Arc<Self>, obj: GovObject) -> GovReply<Submitted> {
        self.command(Deliver::Sink, drop, move |this, m, chain| {
            let list = chain.dmn_list();
            let (clock, synced) = (this.env.clock(), this.env.synced());
            let lookup = AtUseCollateral::for_submitted(&obj, &*this.index, chain);
            answered(m.submit_local_at(&obj, &list, &clock, synced, &this.params, &lookup))
        })
    }

    /// `m_mn_sync.IsBlockchainSynced()` from the governance environment.
    pub fn blockchain_synced(&self) -> bool {
        self.env.blockchain_synced()
    }

    /// `GetAdjustedTime()` from the governance environment.
    // Core: timedata.h v24.0.6:78
    pub fn adjusted_time(&self) -> i64 {
        self.env.clock().adjusted
    }

    /// `NotifyMasternodeListChanged`'s `CheckAndRemove`, inline on V inside the connect or undo
    /// that changed the list: it never posts to V. It republishes before the lock is released, so
    /// the next block of the same batch pins the cleaned set, and its effects go to the
    /// [`EffectsSink`]. Nothing while the cache is not loaded (`IsValid`).
    // Core: dsnotificationinterface.cpp v24.0.2:90-96; governance/governance.cpp v24.0.2:404-410
    pub fn mn_list_changed(&self, list: &MnList) {
        let mut m = self.lock();
        if !m.superblocks().is_loaded() {
            return;
        }
        let (clock, synced) = (self.env.clock(), self.env.blockchain_synced());
        let mut effects = m.check_and_remove(list, &clock, synced, &self.params);
        log_clean(&m, &effects, synced);
        self.settle(&mut m, &mut effects);
        drop(m);
        self.sink.submit(effects);
    }

    /// `IsSuperblockTriggered`'s `UpdateSentinelVariables` on the live triggers `hashes`, which a
    /// block's query ran on its copies (`fresh`) of `pinned`'s states, at `now` over `list`; then
    /// the view is republished. A live trigger whose votes are still the pinned ones is updated
    /// as Core updates it. One whose votes moved since the pin takes the copy's flags and keeps
    /// its dirty mark: the update came before the vote, a schedule Core allows.
    // Core: governance/superblock.cpp v24.0.2:609; governance/object.cpp v24.0.2:475, :964-997
    pub(crate) fn write_back_sentinels(
        &self,
        pinned: &TriggerView,
        fresh: &BTreeMap<[u8; 32], ObjectState>,
        hashes: &[[u8; 32]],
        list: &MnList,
        now: i64,
    ) {
        let mut m = self.lock();
        let at = m.at_tip(list, now, &self.params);
        for hash in hashes {
            let (Some(live), Some(old), Some(new)) =
                (at.objects.get_mut(hash), pinned.objects.get(hash), fresh.get(hash))
            else {
                continue;
            };
            if live.current == old.current {
                live.update_sentinel(list, now, &self.params);
            } else {
                live.cached_funding = new.cached_funding;
                live.cached_endorsed = new.cached_endorsed;
                live.cached_valid = new.cached_valid;
                if new.cached_delete {
                    live.mark_for_deletion(new.deletion_time);
                }
            }
        }
        self.published.store(Arc::new(m.trigger_view()));
    }

    /// Posts `f` as one command for the governance signer: its effects and the queues drained
    /// after it go to the [`EffectsSink`] once the lock is released.
    pub(crate) fn signer_command(
        self: &Arc<Self>,
        f: impl FnOnce(&Self, &mut Manager, &dyn GovChain) -> (bool, Effects) + Send + 'static,
    ) -> GovReply<()> {
        self.command(Deliver::Sink, drop, move |this, m, chain| answered(((), f(this, m, chain).1)))
    }

    /// Posts the signer's `f`, then the tip work at `height` while governance is loaded, as one
    /// command: each takes the lock once and delivers to the [`EffectsSink`] as it releases it,
    /// and no other command runs between them. A startup kick still waiting runs its tip work
    /// first. `f` answers `false` once it took V's fatal path: its effects so far are delivered and
    /// the tip work is skipped. The answer is the tip's, `None` while unloaded or after that stop.
    // Core: active/context.cpp:111; validationinterface.cpp:215-227; init.cpp:2196, :2223,
    // :2491, :2592; dsnotificationinterface.cpp:69-71
    pub(crate) fn signer_then_tip(
        self: &Arc<Self>,
        height: i32,
        f: impl FnOnce(&Self, &mut Manager, &dyn GovChain) -> (bool, Effects) + Send + 'static,
    ) -> GovReply<Option<TipDone>> {
        let this = Arc::clone(self);
        let (tx, rx) = reply(drop);
        self.exec.post(Box::new(move |chain| {
            this.kicked_tip(chain);
            let ran = this.step(Deliver::Sink, chain, |this, m, chain| answered(f(this, m, chain)));
            tx.send((ran && this.published().is_loaded).then(|| this.tip_step(height, chain)));
        }));
        rx
    }

    /// A masternode's startup kick, governance's tip alone: its tip work runs once, as this
    /// command or ahead of the signer's next command, whichever V runs first.
    // Core: init.cpp:2485-2491, :2583-2592
    pub(crate) fn first_tip(self: &Arc<Self>, height: i32) {
        *self.first_kick.lock().unwrap_or_else(PoisonError::into_inner) = Some(height);
        let this = Arc::clone(self);
        self.exec.post(Box::new(move |chain| _ = this.kicked_tip(chain)));
    }

    fn kicked_tip(&self, chain: &dyn GovChain) -> Option<TipDone> {
        let kick = self.first_kick.lock().unwrap_or_else(PoisonError::into_inner).take();
        kick.map(|height| self.tip_step(height, chain))
    }

    pub(crate) fn tip_step(&self, height: i32, chain: &dyn GovChain) -> TipDone {
        self.step(Deliver::Sink, chain, |this, m, chain| answered(this.tip_work(height, m, chain)))
    }

    /// Posts `f` as one command. It runs under the governance lock, the queues are drained into
    /// its effects and the view is republished before the lock is released; then the effects
    /// go where `deliver` says and `f`'s answer is built. An answer the reply drops unread goes to
    /// `lost`.
    fn command<T: Send + 'static, A: FnOnce(Effects) -> T>(
        self: &Arc<Self>,
        deliver: Deliver,
        lost: impl FnOnce(T) + Send + 'static,
        f: impl FnOnce(&Self, &mut Manager, &dyn GovChain) -> (A, Effects) + Send + 'static,
    ) -> GovReply<T> {
        let this = Arc::clone(self);
        let (tx, rx) = reply(lost);
        self.exec.post(Box::new(move |chain| tx.send(this.step(deliver, chain, f))));
        rx
    }

    /// One lock session of a command: `f` under the lock, the queues drained into its effects and
    /// the view republished, then the lock released and the effects delivered.
    fn step<T, A: FnOnce(Effects) -> T>(
        &self,
        deliver: Deliver,
        chain: &dyn GovChain,
        f: impl FnOnce(&Self, &mut Manager, &dyn GovChain) -> (A, Effects),
    ) -> T {
        let mut m = self.lock();
        let (answer, mut effects) = f(self, &mut m, chain);
        self.settle(&mut m, &mut effects);
        drop(m);
        match deliver {
            Deliver::Reply => answer(effects),
            Deliver::Sink => {
                self.sink.submit(effects);
                answer(Effects::default())
            }
        }
    }

    /// Drains the relay, meta and sync-bump queues into `effects`, hands each notification to
    /// [`GovNotify`] in order and republishes when the generation moved.
    fn settle(&self, m: &mut Manager, effects: &mut Effects) {
        let relay = m.take_relay_queue();
        effects.relay_objects.extend(relay.objects);
        effects.relay_votes.extend(relay.votes);
        effects.meta.extend(m.take_meta());
        effects.sync_bumps.extend(m.take_sync_bumps());
        for line in m.take_log() {
            tracing::info!("{line}");
        }
        for notification in m.take_notifications() {
            self.notify.notify(notification);
        }
        if m.generation() != self.published.load().generation {
            self.published.store(Arc::new(m.trigger_view()));
        }
    }

    /// The time and sync state the commands read.
    pub(crate) fn env(&self) -> &dyn GovEnv {
        &*self.env
    }

    pub(crate) fn params(&self) -> &GovParams {
        &self.params
    }

    /// A panic under the lock stops the node, as Core's `assert` aborts: the state it left is
    /// never used.
    pub(crate) fn lock(&self) -> Locked<'_> {
        let guard = self.state.lock().expect("governance state poisoned");
        #[cfg(test)]
        crate::tests::note(crate::tests::Event::Lock(crate::exec::fakes::current_command()));
        Locked(guard)
    }

    /// Whether the governance lock is held, by any thread.
    #[cfg(test)]
    pub(crate) fn lock_is_held(&self) -> bool {
        matches!(self.state.try_lock(), Err(std::sync::TryLockError::WouldBlock))
    }

    /// The notification seam `new` was given.
    #[cfg(any(test, feature = "testing"))]
    pub fn notify_seam(&self) -> &Arc<dyn GovNotify> {
        &self.notify
    }

    /// The manager, for tests; recorded like every other lock.
    #[cfg(test)]
    pub(crate) fn state_for_test(&self) -> Locked<'_> {
        self.lock()
    }
}

/// `CheckAndRemove`'s trigger removals and closing summary, for a clean that ran (`synced`).
// Core: governance/superblock.cpp:541; governance/governance.cpp:516, :1059-1090
fn log_clean(m: &Manager, effects: &Effects, synced: bool) {
    if !synced || !tracing::event_enabled!(target: "gobject", tracing::Level::DEBUG) {
        return;
    }
    for data in &effects.cleaned_triggers {
        let plain = data.as_deref().map_or("nullptr".into(), String::from_utf8_lossy);
        tracing::debug!(target: "gobject", "SuperblockManager::Clean -- Removing trigger object {plain}");
    }
    tracing::debug!(target: "gobject", "CGovernanceManager::UpdateCachesAndClean -- Governance Objects: {}", counts(m));
}

/// `CGovernanceManager::ToString` after its "Governance Objects: ".
// Core: governance/governance.cpp:1162-1194
fn counts(m: &Manager) -> String {
    let all = m.objects().len();
    let (proposals, triggers) = m.objects().values().fold((0, 0), |(p, t), s| match s.obj_type {
        object::PROPOSAL => (p + 1, t),
        object::TRIGGER => (p, t + 1),
        _ => (p, t),
    });
    format!(
        "{all} (Proposals: {proposals}, Triggers: {triggers}, Other: {}; Erased: {}), Votes: {}",
        all - proposals - triggers,
        m.erased_len(),
        m.vote_index_len()
    )
}

/// An answer that takes no effects.
fn answered<T>((answer, effects): (T, Effects)) -> (impl FnOnce(Effects) -> T, Effects) {
    (move |_| answer, effects)
}

/// The governance lock held. Tests record its release.
pub(crate) struct Locked<'a>(MutexGuard<'a, Manager>);

impl Deref for Locked<'_> {
    type Target = Manager;

    fn deref(&self) -> &Manager {
        &self.0
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut Manager {
        &mut self.0
    }
}

#[cfg(test)]
impl Drop for Locked<'_> {
    fn drop(&mut self) {
        crate::tests::note(crate::tests::Event::Unlock);
    }
}
