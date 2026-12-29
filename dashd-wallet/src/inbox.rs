//! The node's events on their way to the wallets: each wallet's queue, and the thread that takes
//! the events out.

use std::collections::VecDeque;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use dash_consensus::TxRef;
use dash_consensus::primitives::BlockHash;
use dashd_wallet_api::{BlockInfo, BlockKey, ChainNotifications, MempoolRemovalReason};

use crate::{Result, lock};

/// What a wallet that is still loading may keep, in bytes of blocks and transactions.
const MAX_BUFFERED: u64 = 64 << 20;

// Core: wallet/load.cpp:157
const MINUTE: Duration = Duration::from_secs(60);

/// A call of [`ChainNotifications`], or a minute that passed.
#[derive(Clone)]
pub(crate) enum Event {
    AddedToMempool(TxRef),
    RemovedFromMempool(TxRef, MempoolRemovalReason),
    Connected(BlockInfo),
    Disconnected(BlockInfo),
    TipUpdated,
    Minute,
    Flushed(Vec<BlockHash>),
    ChainLocked(BlockKey),
    Locked(TxRef),
    Rewound(BlockKey),
    Advanced(BlockKey),
}

impl Event {
    fn blocks(&self) -> usize {
        matches!(self, Event::Connected(_) | Event::Disconnected(_)).into()
    }

    fn bytes(&self) -> u64 {
        match self {
            Event::AddedToMempool(tx) | Event::RemovedFromMempool(tx, _) | Event::Locked(tx) => {
                tx.size().into()
            }
            Event::Connected(block) | Event::Disconnected(block) => block.data.size().into(),
            _ => 0,
        }
    }
}

/// Takes a wallet's events in, one at a time and in their order.
pub(crate) trait Apply: Send + Sync {
    /// After an error, which the wallet has logged, it gets no more events.
    fn apply(&self, event: Event) -> Result<()>;

    /// [`apply`](Self::apply) panicked: refuse further work.
    fn poison(&self);
}

/// Names an attached wallet; a later one never has the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InboxId(u64);

/// What a load does next with its wallet's events.
pub(crate) enum Buffered {
    Event(Event),
    /// Events are missing, and are until [`Inboxes::keep_again`].
    Overflowed,
    Empty,
}

struct Inbox {
    id: InboxId,
    wallet: Arc<dyn Apply>,
    events: VecDeque<Event>,
    /// Counts of all its events, not of those that wait.
    queued: u64,
    applied: u64,
    /// The blocks among those queued and not applied, once it is live.
    blocks: usize,
    live: bool,
    /// Only while it is not live.
    bytes: u64,
    overflowed: bool,
}

impl Inbox {
    fn push(&mut self, event: Event) -> Option<VecDeque<Event>> {
        self.queued += 1;
        if !self.live {
            if self.overflowed {
                return None;
            }
            self.bytes += event.bytes();
            if self.bytes > MAX_BUFFERED {
                self.overflowed = true;
                self.bytes = 0;
                return Some(std::mem::take(&mut self.events));
            }
        }
        self.blocks += event.blocks();
        self.events.push_back(event);
        None
    }
}

type Waiting = (usize, Box<dyn FnOnce() + Send>);

/// One that panics does not end the wallets' thread, nor keep the others from running.
fn run_all(waiting: Vec<Waiting>) {
    for (_, f) in waiting {
        if panic::catch_unwind(AssertUnwindSafe(f)).is_err() {
            tracing::error!("what waited for the wallets panicked");
        }
    }
}

#[derive(Default)]
struct Queues {
    inboxes: Vec<Inbox>,
    attached: u64,
    /// Where the thread looks first, so that no wallet waits for another's whole queue.
    turn: usize,
    waiting: Vec<Waiting>,
    /// When the next [`Event::Minute`] comes, while the thread runs.
    minute: Option<Instant>,
    stopping: bool,
}

impl Queues {
    fn find(&mut self, id: InboxId) -> Option<&mut Inbox> {
        self.inboxes.iter_mut().find(|inbox| inbox.id == id)
    }

    /// The next event of a live wallet.
    fn next(&mut self) -> Option<(InboxId, Arc<dyn Apply>, Event)> {
        let count = self.inboxes.len();
        for at in (0..count).map(|n| (self.turn + n) % count) {
            let inbox = &mut self.inboxes[at];
            if inbox.live
                && let Some(event) = inbox.events.pop_front()
            {
                self.turn = at + 1;
                return Some((inbox.id, Arc::clone(&inbox.wallet), event));
            }
        }
        None
    }

    /// Queues a minute that has passed for the live wallets, and gives the time to the next.
    fn tick(&mut self) -> Duration {
        let now = Instant::now();
        let due = *self.minute.get_or_insert(now + MINUTE);
        if due > now {
            return due - now;
        }
        for inbox in self.inboxes.iter_mut().filter(|inbox| inbox.live) {
            inbox.push(Event::Minute);
        }
        self.minute = Some(now + MINUTE);
        MINUTE
    }

    fn backlog(&self) -> usize {
        self.inboxes.iter().filter(|inbox| inbox.live).map(|inbox| inbox.blocks).max().unwrap_or(0)
    }

    /// Takes out what waited for the backlog as it is now.
    fn caught_up(&mut self) -> Vec<Waiting> {
        let backlog = self.backlog();
        self.waiting.extract_if(.., |(n, _)| backlog <= *n).collect()
    }
}

/// Every attached wallet's queue. Its lock is a leaf: nothing is called and no wallet's lock taken
/// under it.
#[derive(Default)]
pub(crate) struct Inboxes {
    queues: Mutex<Queues>,
    /// Signalled for the thread.
    work: Condvar,
    /// Signalled when an event was applied or a wallet detached.
    progress: Condvar,
}

impl Inboxes {
    /// Keeps the events from here on for `wallet`, whose load applies them with
    /// [`next_buffered`](Self::next_buffered).
    pub fn attach(&self, wallet: Arc<dyn Apply>) -> InboxId {
        let mut queues = lock(&self.queues);
        let id = InboxId(queues.attached);
        queues.attached += 1;
        queues.inboxes.push(Inbox {
            id,
            wallet,
            events: VecDeque::new(),
            queued: 0,
            applied: 0,
            blocks: 0,
            live: false,
            bytes: 0,
            overflowed: false,
        });
        id
    }

    /// Drops the wallet's events. An event that is being applied is not waited for.
    pub fn detach(&self, id: InboxId) {
        let mut queues = lock(&self.queues);
        let at = queues.inboxes.iter().position(|inbox| inbox.id == id);
        let gone = at.map(|at| queues.inboxes.remove(at));
        let waiting = queues.caught_up();
        drop(queues);
        self.progress.notify_all();
        drop(gone);
        run_all(waiting);
    }

    /// The next event of a wallet that is loading. The load applies it before it asks again.
    pub fn next_buffered(&self, id: InboxId) -> Buffered {
        let mut queues = lock(&self.queues);
        let Some(inbox) = queues.find(id) else {
            return Buffered::Empty;
        };
        if inbox.overflowed {
            return Buffered::Overflowed;
        }
        inbox.applied = inbox.queued - inbox.events.len() as u64;
        self.progress.notify_all();
        let Some(event) = inbox.events.pop_front() else {
            return Buffered::Empty;
        };
        inbox.bytes -= event.bytes();
        Buffered::Event(event)
    }

    /// Keeps the events of a wallet that is loading again, after too many had come.
    pub fn keep_again(&self, id: InboxId) {
        if let Some(inbox) = lock(&self.queues).find(id) {
            inbox.overflowed = false;
        }
    }

    /// Has the thread apply the wallet's events from here on; false when the load has some to apply
    /// first.
    pub fn go_live(&self, id: InboxId) -> bool {
        let mut queues = lock(&self.queues);
        let Some(inbox) = queues.find(id) else {
            return true;
        };
        if !inbox.live && inbox.events.is_empty() && !inbox.overflowed {
            inbox.live = true;
            inbox.blocks = 0;
        }
        inbox.live
    }

    /// Waits until the wallet has applied every event it has now; false when it is, or becomes,
    /// detached.
    pub fn sync(&self, id: InboxId) -> bool {
        let mut queues = lock(&self.queues);
        let Some(target) = queues.find(id).map(|inbox| inbox.queued) else {
            return false;
        };
        loop {
            match queues.find(id) {
                None => return false,
                Some(inbox) if inbox.applied >= target => return true,
                Some(_) => {}
            }
            queues = self.progress.wait(queues).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// [`sync`](Self::sync) for every live wallet.
    pub fn drain(&self) {
        let queues = lock(&self.queues);
        let live = queues.inboxes.iter().filter(|inbox| inbox.live);
        let targets: Vec<_> = live.map(|inbox| (inbox.id, inbox.queued)).collect();
        let behind = |queues: &mut Queues| {
            targets
                .iter()
                .any(|&(id, target)| queues.find(id).is_some_and(|inbox| inbox.applied < target))
        };
        drop(self.progress.wait_while(queues, behind).unwrap_or_else(PoisonError::into_inner));
    }

    /// The blocks queued and not applied, for the slowest live wallet.
    pub fn backlog(&self) -> usize {
        lock(&self.queues).backlog()
    }

    /// Runs `f` once the backlog is at or below `n`; at once if it already is.
    pub fn on_backlog_below(&self, n: usize, f: Box<dyn FnOnce() + Send>) {
        let mut queues = lock(&self.queues);
        if queues.backlog() > n {
            queues.waiting.push((n, f));
            return;
        }
        drop(queues);
        f();
    }

    /// Queues `event` for one wallet, or for all.
    fn push(&self, only: Option<InboxId>, event: &Event) {
        let mut queues = lock(&self.queues);
        let wanted = |inbox: &&mut Inbox| only.is_none_or(|id| inbox.id == id);
        let dropped: Vec<_> = queues
            .inboxes
            .iter_mut()
            .filter(wanted)
            .filter_map(|inbox| inbox.push(event.clone()))
            .collect();
        drop(queues);
        self.work.notify_one();
        drop(dropped);
    }

    /// Lets [`run`](Self::run) run, after a [`stop`](Self::stop) too.
    pub fn start(&self) {
        let mut queues = lock(&self.queues);
        queues.stopping = false;
        queues.minute = Some(Instant::now() + MINUTE);
    }

    /// `MockForward`: the next minute ends `by` earlier.
    // Core: scheduler.cpp:80
    pub fn mock_forward(&self, by: Duration) {
        let mut queues = lock(&self.queues);
        if let Some(due) = queues.minute {
            queues.minute = Some(due.checked_sub(by).unwrap_or_else(Instant::now));
            queues.tick();
            self.work.notify_one();
        }
    }

    /// Applies the live wallets' events until [`stop`](Self::stop).
    pub fn run(&self) {
        loop {
            let mut queues = lock(&self.queues);
            if queues.stopping {
                return;
            }
            let wait = queues.tick();
            let Some((id, wallet, event)) = queues.next() else {
                drop(self.work.wait_timeout(queues, wait));
                continue;
            };
            drop(queues);
            self.apply(id, &*wallet, event);
        }
    }

    fn apply(&self, id: InboxId, wallet: &dyn Apply, event: Event) {
        let blocks = event.blocks();
        match panic::catch_unwind(AssertUnwindSafe(|| wallet.apply(event))) {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return self.detach(id),
            Err(_) => {
                wallet.poison();
                return self.detach(id);
            }
        }
        let mut queues = lock(&self.queues);
        if let Some(inbox) = queues.find(id) {
            inbox.applied += 1;
            inbox.blocks -= blocks;
        }
        let waiting = queues.caught_up();
        drop(queues);
        self.progress.notify_all();
        run_all(waiting);
    }

    /// The way in for the chain, for all wallets or for one.
    pub fn sink(self: &Arc<Self>, only: Option<InboxId>) -> Arc<dyn ChainNotifications> {
        let inboxes = Arc::clone(self);
        Arc::new(Sink(move |event| inboxes.push(only, &event)))
    }

    /// Ends [`run`](Self::run) after the event it is at.
    pub fn stop(&self) {
        lock(&self.queues).stopping = true;
        self.work.notify_all();
    }
}

/// Hands on what the chain tells as events.
pub(crate) struct Sink<F>(pub F);

impl<F: Fn(Event)> Sink<F> {
    fn push(&self, event: Event) {
        self.0(event);
    }
}

impl<F: Fn(Event) + Send + Sync> ChainNotifications for Sink<F> {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _accept_time: i64, _sequence: u64) {
        self.push(Event::AddedToMempool(Arc::clone(tx)));
    }

    fn transaction_removed_from_mempool(
        &self,
        tx: &TxRef,
        reason: MempoolRemovalReason,
        _sequence: u64,
    ) {
        self.push(Event::RemovedFromMempool(Arc::clone(tx), reason));
    }

    fn block_connected(&self, block: &BlockInfo) {
        self.push(Event::Connected(block.clone()));
    }

    fn block_disconnected(&self, block: &BlockInfo) {
        self.push(Event::Disconnected(block.clone()));
    }

    fn updated_block_tip(&self) {
        self.push(Event::TipUpdated);
    }

    fn chain_state_flushed(&self, locator: &[BlockHash]) {
        self.push(Event::Flushed(locator.to_vec()));
    }

    fn notify_chain_lock(&self, block: &BlockKey) {
        self.push(Event::ChainLocked(*block));
    }

    fn notify_transaction_lock(&self, tx: &TxRef) {
        self.push(Event::Locked(Arc::clone(tx)));
    }

    fn rewound(&self, to: &BlockKey) {
        self.push(Event::Rewound(*to));
    }

    fn advanced(&self, to: &BlockKey) {
        self.push(Event::Advanced(*to));
    }
}

#[cfg(test)]
mod tests;
