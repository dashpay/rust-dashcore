//! What the message thread and the scheduler know of the wallets' mixing clients: the sessions'
//! masternodes, and the queue of the worker that owns the clients. Nothing here waits for a
//! wallet.

use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use dash_coinjoin::manager::SessionMessage;
use dash_coinjoin::queue::ClientQueueSessions;
use dash_netaddr::Service;
use dash_p2p::CommandString;
use dash_p2p::policy::Throw;
use dash_p2p_core::{DsComplete, DsFinalTx, DsStatusUpdate};
use dash_primitives::{OutPoint, TxHash};
use dashd_p2p::HandlerCx;

/// The masternode's messages to a session's participants.
pub(crate) const DSSU: CommandString = CommandString::from_static("dssu");
pub(crate) const DSF: CommandString = CommandString::from_static("dsf");
pub(crate) const DSC: CommandString = CommandString::from_static("dsc");

/// The most status updates of one masternode waiting for the worker. They tell a session little;
/// the one `dsf` and the one `dsc` it gets wait however many of them there are.
const MAX_WAITING_UPDATES: usize = 16;

/// The worker's next task.
#[derive(Debug)]
pub(crate) enum Event {
    /// `DoMaintenance`, every second.
    Tick,
    /// `CheckPendingObservations`, every minute.
    CheckPending,
    /// `UpdatedBlockTip`.
    Tip(i32),
    /// The queue of this masternode is ready.
    Submit(TxHash),
    Message(Service, SessionMessage),
    Stop,
}

/// A session with a masternode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Joined {
    pub pro_tx_hash: TxHash,
    pub collateral: OutPoint,
    pub address: Service,
    /// In [`PoolState::Queue`](dash_coinjoin::pool::PoolState::Queue).
    pub waiting: bool,
}

/// What the worker has not taken yet.
#[derive(Debug, Default)]
struct Waiting {
    /// The masternodes with an [`Event::Submit`].
    submits: BTreeSet<TxHash>,
    /// The number of [`Event::Message`]s.
    messages: BTreeMap<(Service, Kind), usize>,
}

/// Of a masternode's message.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    Status,
    FinalTx,
    Complete,
}

/// The node's side of the clients.
#[derive(Clone, Debug)]
pub struct Clients(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    events: Sender<Event>,
    sessions: Mutex<Vec<Joined>>,
    waiting: Mutex<Waiting>,
    ticking: AtomicBool,
    /// Wallets that stop mixing before anything else reads or runs their clients.
    stopping: Mutex<Vec<String>>,
}

impl Clients {
    pub(crate) fn new() -> (Self, Receiver<Event>) {
        let (events, receiver) = channel();
        let inner = Inner {
            events,
            sessions: Mutex::default(),
            waiting: Mutex::default(),
            ticking: AtomicBool::new(false),
            stopping: Mutex::default(),
        };
        (Self(Arc::new(inner)), receiver)
    }

    /// The step of every second; one at a time when the worker is behind.
    // Core: coinjoin/walletman.cpp:210 CJWalletManagerImpl::DoMaintenance
    pub fn tick(&self) {
        if !self.0.ticking.swap(true, Ordering::AcqRel) {
            self.post(Event::Tick);
        }
    }

    /// The step of every minute, also when the node relays no transactions.
    // Core: coinjoin/walletman.cpp:221 CJWalletManagerImpl::CheckPendingObservations
    pub fn check_pending(&self) {
        self.post(Event::CheckPending);
    }

    /// A new tip out of the initial download.
    // Core: coinjoin/walletman.cpp:140 CJWalletManagerImpl::UpdatedBlockTip
    pub fn updated_block_tip(&self, height: i32) {
        self.post(Event::Tip(height));
    }

    /// The masternodes the wallets mix on, as of the worker's last call.
    // Core: coinjoin/walletman.cpp:181 CJWalletManagerImpl::getMixingMasternodes
    pub fn masternodes(&self) -> Vec<Service> {
        let sessions = self.0.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.iter().map(|session| session.address.clone()).collect()
    }

    /// End the worker once it has done what waits before this.
    pub fn stop(&self) {
        self.post(Event::Stop);
    }

    /// Without a worker there is nobody left to tell.
    pub(crate) fn post(&self, event: Event) {
        let _ = self.0.events.send(event);
    }

    /// The worker took `event` off its queue.
    pub(crate) fn taken(&self, event: &Event) {
        match event {
            Event::Tick => self.0.ticking.store(false, Ordering::Release),
            Event::Submit(pro_tx_hash) => {
                self.waiting().submits.remove(pro_tx_hash);
            }
            Event::Message(peer, message) => {
                let kind = match message {
                    SessionMessage::Status(_) => Kind::Status,
                    SessionMessage::FinalTx {
                        ..
                    } => Kind::FinalTx,
                    SessionMessage::Complete(_) => Kind::Complete,
                };
                if let Entry::Occupied(mut count) =
                    self.waiting().messages.entry((peer.clone(), kind))
                {
                    *count.get_mut() -= 1;
                    if *count.get() == 0 {
                        count.remove();
                    }
                }
            }
            _ => {}
        }
    }

    pub(crate) fn stop_mixing(&self, wallet: &str) {
        let mut stopping = self.0.stopping.lock().unwrap_or_else(PoisonError::into_inner);
        stopping.push(wallet.to_owned());
    }

    pub(crate) fn take_stopping(&self) -> Vec<String> {
        std::mem::take(&mut self.0.stopping.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn publish(&self, sessions: Vec<Joined>) {
        *self.0.sessions.lock().unwrap_or_else(PoisonError::into_inner) = sessions;
    }

    fn any_session(&self, f: impl FnMut(&Joined) -> bool) -> bool {
        self.0.sessions.lock().unwrap_or_else(PoisonError::into_inner).iter().any(f)
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.0.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A `dssu`, `dsf` or `dsc`, which only a masternode some session mixes on may send. From
    /// others it is not even read, nor when enough of its kind wait already.
    // Core: coinjoin/client.cpp:97 CCoinJoinClientSession::ProcessMessage
    pub(crate) fn process_message(
        &self,
        cx: &HandlerCx<'_>,
        cmd: &CommandString,
        mut payload: &[u8],
    ) -> Result<(), Throw> {
        let peer = cx.peer.addr().service.clone();
        if !self.any_session(|session| session.address == peer) {
            return Ok(());
        }
        let (kind, limit) = if *cmd == DSSU {
            (Kind::Status, MAX_WAITING_UPDATES)
        } else if *cmd == DSF {
            (Kind::FinalTx, 1)
        } else {
            (Kind::Complete, 1)
        };
        let key = (peer.clone(), kind);
        if self.waiting().messages.get(&key).is_some_and(|count| *count >= limit) {
            return Ok(());
        }
        let message = match kind {
            Kind::Status => SessionMessage::Status(cx.read::<DsStatusUpdate>(&mut payload)?),
            Kind::FinalTx => {
                let message: DsFinalTx = cx.read(&mut payload)?;
                SessionMessage::FinalTx {
                    session_id: message.session_id(),
                    tx: message.tx().clone(),
                }
            }
            Kind::Complete => SessionMessage::Complete(cx.read::<DsComplete>(&mut payload)?),
        };
        *self.waiting().messages.entry(key).or_default() += 1;
        self.post(Event::Message(peer, message));
        Ok(())
    }
}

/// As of the worker's last call. A session that changes before the worker submits its entry sends
/// none; its queue is then neither kept nor joined. A second ready queue of a masternode is an
/// ordinary one, as in Core, whose session has changed its state by then.
impl ClientQueueSessions for Clients {
    fn try_submit_denominate(&mut self, pro_tx_hash: &TxHash) -> bool {
        let submits = self
            .any_session(|session| session.waiting && session.pro_tx_hash == *pro_tx_hash)
            && self.waiting().submits.insert(*pro_tx_hash);
        if submits {
            self.post(Event::Submit(*pro_tx_hash));
        }
        submits
    }

    fn is_mixing_on(&self, collateral: &OutPoint) -> bool {
        self.any_session(|session| session.collateral == *collateral)
    }
}
