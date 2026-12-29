//! Core's ZMQ notifiers (`zmqnotificationinterface.cpp`, `zmqpublishnotifier.cpp`): the
//! notifiers `-zmqpub<type>` configures, the listener that turns each validation event into their
//! messages, and the ordered queue a publisher thread drains onto the PUB sockets.
//!
//! The listener runs on the signals thread and only encodes and enqueues: it never reads a block,
//! waits or touches a socket. A message whose body is a block (`rawblock`, `rawchainlock`,
//! `rawchainlocksig`) waits in the queue in its place, and the drain reads the block through
//! [`BlockBytes`] when it reaches it, so every message leaves in the order the events came.
//!
//! The queue is bounded: at most [`MAX_JOBS`] messages and [`MAX_BYTES`] body bytes wait. A
//! message that does not fit is dropped and counted in [`Backlog::dropped`], and its notifier's
//! sequence number still advances, as for a message the socket drops at its high-water mark.
//! Neither drop removes the notifier; only a block the drain fails to read does, as Core's
//! `TryForEachAndRemoveFailed` removes a notifier whose `Notify*` returned false.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use dash_args::{ArgsManager, RuntimeError};
use dash_consensus::{Block, BlockId, CoreSerialize as _, Tx, TxRef};
use dash_evo::locks::{ChainLockSig, IsdLock, RecoveredSig, isdlock_bytes};
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{Cont, RemovalReason, ValidationInterface};

use super::{PubContext, PubSocket, Publish};
use crate::blockchain::BlockReadError;

/// `CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM`.
// Core: v24.0.3 src/zmq/zmqabstractnotifier.h:36
pub const DEFAULT_SNDHWM: i32 = 1000;

/// The most messages waiting for the drain.
pub const MAX_JOBS: usize = 1 << 16;

/// The most body bytes waiting for the drain; a block a message waits for is not counted, as it
/// is read only when the drain reaches it.
pub const MAX_BYTES: usize = 64 << 20;

/// A ChainLock's Core serialization. The node binds it over `dash_evo::locks::clsig_bytes`, with
/// both hash schemes set to the one in force at the locked block's height.
// Core: v24.0.3 src/chainlock/chainlock.h:41-44
pub type ClsigBytes = Arc<dyn Fn(&ChainLockSig) -> Vec<u8> + Send + Sync>;

macro_rules! kinds {
    ($($kind:ident => $topic:literal,)*) => {
        /// A notifier type: what it publishes, under topic [`Kind::topic`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Kind {
            $($kind,)*
        }

        impl Kind {
            /// Every type, in the factory map's order: alphabetical by type.
            pub const ALL: [Kind; 19] = [$(Kind::$kind,)*];

            /// The message topic. The type is `pub<topic>` and the option `-zmqpub<topic>`.
            pub fn topic(self) -> &'static str {
                match self {
                    $(Kind::$kind => $topic,)*
                }
            }
        }
    };
}

// Core: v24.0.3 src/zmq/zmqnotificationinterface.cpp:45-64; src/zmq/zmqpublishnotifier.cpp:53-71
kinds! {
    HashBlock => "hashblock",
    HashChainLock => "hashchainlock",
    HashGovernanceObject => "hashgovernanceobject",
    HashGovernanceVote => "hashgovernancevote",
    HashInstantSendDoubleSpend => "hashinstantsenddoublespend",
    HashRecoveredSig => "hashrecoveredsig",
    HashTx => "hashtx",
    HashTxLock => "hashtxlock",
    RawBlock => "rawblock",
    RawChainLock => "rawchainlock",
    RawChainLockSig => "rawchainlocksig",
    RawGovernanceObject => "rawgovernanceobject",
    RawGovernanceVote => "rawgovernancevote",
    RawInstantSendDoubleSpend => "rawinstantsenddoublespend",
    RawRecoveredSig => "rawrecoveredsig",
    RawTx => "rawtx",
    RawTxLock => "rawtxlock",
    RawTxLockSig => "rawtxlocksig",
    Sequence => "sequence",
}

/// One configured notifier: a type, an address and the HWM it was configured with, and its share
/// of the address's socket until it is removed.
#[derive(Debug)]
pub struct Notifier {
    kind: Kind,
    address: String,
    hwm: i32,
    socket: Mutex<Option<PubSocket>>,
    removed: AtomicBool,
}

impl Notifier {
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The address as configured, a `unix:` prefix written as `ipc://`.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The HWM this notifier was configured with, whatever the shared socket's is.
    pub fn hwm(&self) -> i32 {
        self.hwm
    }
}

/// The block index as the listener reads it: an event's block's hash, an immutable field of its
/// entry (`CBlockIndex::GetBlockHash`).
pub trait BlockIndex: Send + Sync {
    fn block_hash(&self, id: BlockId) -> Option<BlockHash>;
}

/// The drain's block read: the block's stored bytes (`ReadBlockFromDisk`).
pub trait BlockBytes {
    /// # Errors
    ///
    /// [`BlockReadError`]: the block is not read.
    fn read_block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, BlockReadError>;
}

/// Where the drain sends a notifier's message, and gives a removed notifier's socket share back.
pub trait Sink {
    fn send(&self, notifier: &Notifier, body: &[u8], sequence: u32) -> Publish;

    fn release(&self, socket: PubSocket);
}

impl Sink for PubContext {
    fn send(&self, notifier: &Notifier, body: &[u8], sequence: u32) -> Publish {
        match &*lock(&notifier.socket) {
            Some(socket) => self.publish(socket, notifier.kind.topic().as_bytes(), body, sequence),
            None => Publish::Dropped,
        }
    }

    fn release(&self, socket: PubSocket) {
        PubContext::release(self, socket);
    }
}

/// What waits in the queue so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backlog {
    pub jobs: usize,
    pub bytes: usize,
    /// Messages dropped because the queue was full.
    pub dropped: u64,
}

enum Body {
    Ready(Vec<u8>),
    /// The block's stored bytes, then the suffix.
    Block(BlockHash, Vec<u8>),
}

impl Body {
    fn len(&self) -> usize {
        match self {
            Body::Ready(bytes) | Body::Block(_, bytes) => bytes.len(),
        }
    }
}

struct Job {
    notifier: usize,
    sequence: u32,
    body: Body,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    bytes: usize,
    dropped: u64,
    /// Each notifier's next sequence number.
    sequences: Vec<u32>,
    stopped: bool,
}

enum Event<'a> {
    Tip(BlockHash),
    ChainLock(&'a ChainLockSig),
    Tx(&'a Tx),
    /// A `sequence` message: the hash, the label, and the mempool sequence for `A` and `R`.
    Sequence([u8; 32], u8, Option<u64>),
    TxLock(&'a Tx, &'a IsdLock),
    GovernanceObject(&'a [u8; 32], &'a [u8]),
    GovernanceVote(&'a [u8; 32], &'a [u8]),
    DoubleSpend(&'a Tx, &'a Tx),
    RecoveredSig(&'a RecoveredSig),
}

/// Core's `CZMQNotificationInterface`: the notifiers in list order, the listener and the queue.
pub struct NotificationInterface {
    notifiers: Vec<Notifier>,
    index: Arc<dyn BlockIndex>,
    clsig_bytes: ClsigBytes,
    queue: Mutex<Queue>,
    ready: Condvar,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn reversed(hash: &[u8]) -> Vec<u8> {
    hash.iter().rev().copied().collect()
}

/// `SendSequenceMsg`: the hash reversed, the label, and for `A` and `R` the mempool sequence.
// Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:397-408
fn sequence_body(hash: &[u8], label: u8, mempool_sequence: Option<u64>) -> Vec<u8> {
    let mut body = reversed(hash);
    body.push(label);
    if let Some(sequence) = mempool_sequence {
        body.extend_from_slice(&sequence.to_le_bytes());
    }
    body
}

impl NotificationInterface {
    /// `CZMQNotificationInterface::Create()`: for each type in [`Kind::ALL`]'s order, a notifier
    /// per `-zmqpub<type>` address in argument order, a `unix:` prefix written as `ipc://`, with
    /// HWM `-zmqpub<type>hwm` (default [`DEFAULT_SNDHWM`]; a negative value keeps it), each bound
    /// through [`PubContext::bind`]. `None` with no address, or when any bind fails, after
    /// releasing every socket bound.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`]: an option's setting is not a string or a number.
    // Core: v24.0.3 src/zmq/zmqnotificationinterface.cpp:43-123; src/zmq/zmqabstractnotifier.h:52-56
    pub fn create(
        args: &ArgsManager,
        ctx: &PubContext,
        index: Arc<dyn BlockIndex>,
        clsig_bytes: ClsigBytes,
    ) -> Result<Option<NotificationInterface>, RuntimeError> {
        let mut configured = Vec::new();
        for kind in Kind::ALL {
            let arg = format!("-zmqpub{}", kind.topic());
            for address in args.get_args(&arg)? {
                let address = match address.strip_prefix("unix:") {
                    Some(path) => format!("ipc://{path}"),
                    None => address,
                };
                let hwm =
                    match args.get_int_arg(&format!("{arg}hwm"), DEFAULT_SNDHWM.into())? as i32 {
                        hwm if hwm >= 0 => hwm,
                        _ => DEFAULT_SNDHWM,
                    };
                configured.push((kind, address, hwm));
            }
        }
        let mut notifiers = Vec::with_capacity(configured.len());
        for (kind, address, hwm) in configured {
            match ctx.bind(&address, hwm as usize) {
                Ok(socket) => notifiers.push(Notifier {
                    kind,
                    address,
                    hwm,
                    socket: Mutex::new(Some(socket)),
                    removed: AtomicBool::new(false),
                }),
                Err(e) => {
                    tracing::debug!(target: "zmq", "Notifier pub{} failed (address = {address}): {e}", kind.topic());
                    for socket in notifiers.into_iter().filter_map(|n| {
                        n.socket.into_inner().unwrap_or_else(PoisonError::into_inner)
                    }) {
                        ctx.release(socket);
                    }
                    return Ok(None);
                }
            }
        }
        if notifiers.is_empty() {
            return Ok(None);
        }
        let queue = Queue {
            sequences: vec![0; notifiers.len()],
            ..Queue::default()
        };
        Ok(Some(NotificationInterface {
            notifiers,
            index,
            clsig_bytes,
            queue: Mutex::new(queue),
            ready: Condvar::new(),
        }))
    }

    /// The notifiers not removed, in list order (`GetActiveNotifiers`).
    pub fn notifiers(&self) -> Vec<&Notifier> {
        self.notifiers.iter().filter(|n| !n.removed.load(Ordering::Relaxed)).collect()
    }

    pub fn backlog(&self) -> Backlog {
        let queue = lock(&self.queue);
        Backlog {
            jobs: queue.jobs.len(),
            bytes: queue.bytes,
            dropped: queue.dropped,
        }
    }

    /// Ends [`run`](Self::run) once the queue is empty.
    pub fn stop(&self) {
        lock(&self.queue).stopped = true;
        self.ready.notify_all();
    }

    /// The publisher: sends each queued message in order through `sink`, reading a block body
    /// through `blocks`, until [`stop`](Self::stop) and the queue is empty. A block that is not
    /// read logs `zmqError`'s line, its `msg` the read's [`BlockReadError`], sends nothing and
    /// removes its notifier: it leaves [`notifiers`](Self::notifiers), its later messages are not
    /// sent, and its socket share goes back through [`Sink::release`].
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:227-242, :333-337, :350-357, :371-378;
    // src/zmq/zmqnotificationinterface.cpp:146-157; src/zmq/zmqutil.cpp:13-16
    pub fn run(&self, sink: &dyn Sink, blocks: &dyn BlockBytes) {
        loop {
            let job = {
                let mut queue = lock(&self.queue);
                loop {
                    if let Some(job) = queue.jobs.pop_front() {
                        queue.bytes -= job.body.len();
                        break job;
                    }
                    if queue.stopped {
                        return;
                    }
                    queue = self.ready.wait(queue).unwrap_or_else(PoisonError::into_inner);
                }
            };
            let notifier = &self.notifiers[job.notifier];
            if notifier.removed.load(Ordering::Relaxed) {
                continue;
            }
            let body = match job.body {
                Body::Ready(body) => body,
                Body::Block(hash, suffix) => match blocks.read_block_bytes(&hash) {
                    Ok(mut body) => {
                        body.extend_from_slice(&suffix);
                        body
                    }
                    Err(e) => {
                        tracing::debug!(target: "zmq", "Error: Can't read block from disk, msg: {e:?}");
                        notifier.removed.store(true, Ordering::Relaxed);
                        if let Some(socket) = lock(&notifier.socket).take() {
                            sink.release(socket);
                        }
                        continue;
                    }
                },
            };
            sink.send(notifier, &body, job.sequence);
        }
    }

    /// Each event's messages, for every notifier in list order, each with its notifier's next
    /// sequence number.
    fn enqueue(&self, events: &[Event<'_>]) {
        let mut jobs = Vec::new();
        for event in events {
            for (n, notifier) in self.notifiers.iter().enumerate() {
                if notifier.removed.load(Ordering::Relaxed) {
                    continue;
                }
                jobs.extend(self.bodies(notifier.kind, event).into_iter().map(|body| (n, body)));
            }
        }
        if jobs.is_empty() {
            return;
        }
        let mut queue = lock(&self.queue);
        for (notifier, body) in jobs {
            let sequence = queue.sequences[notifier];
            queue.sequences[notifier] = sequence.wrapping_add(1);
            if queue.jobs.len() >= MAX_JOBS || queue.bytes + body.len() > MAX_BYTES {
                queue.dropped += 1;
                continue;
            }
            queue.bytes += body.len();
            queue.jobs.push_back(Job {
                notifier,
                sequence,
                body,
            });
        }
        drop(queue);
        self.ready.notify_one();
    }

    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:244-493
    fn bodies(&self, kind: Kind, event: &Event<'_>) -> Vec<Body> {
        let hash = |bytes: &[u8]| vec![Body::Ready(reversed(bytes))];
        let raw = |bytes: Vec<u8>| vec![Body::Ready(bytes)];
        match (kind, event) {
            (Kind::HashBlock, Event::Tip(block)) => hash(block.as_bytes()),
            (Kind::RawBlock, Event::Tip(block)) => vec![Body::Block(*block, Vec::new())],
            (Kind::HashChainLock, Event::ChainLock(sig)) => hash(sig.block_hash.as_bytes()),
            (Kind::RawChainLock, Event::ChainLock(sig)) => {
                vec![Body::Block(sig.block_hash, Vec::new())]
            }
            (Kind::RawChainLockSig, Event::ChainLock(sig)) => {
                vec![Body::Block(sig.block_hash, (self.clsig_bytes)(sig))]
            }
            (Kind::HashTx, Event::Tx(tx)) | (Kind::HashTxLock, Event::TxLock(tx, _)) => {
                hash(tx.txid().as_bytes())
            }
            (Kind::RawTx, Event::Tx(tx)) | (Kind::RawTxLock, Event::TxLock(tx, _)) => {
                raw(tx.core_serialize())
            }
            (Kind::RawTxLockSig, Event::TxLock(tx, islock)) => {
                raw([tx.core_serialize(), isdlock_bytes(islock)].concat())
            }
            (Kind::Sequence, Event::Sequence(hash, label, sequence)) => {
                raw(sequence_body(hash, *label, *sequence))
            }
            (Kind::HashGovernanceObject, Event::GovernanceObject(id, _))
            | (Kind::HashGovernanceVote, Event::GovernanceVote(id, _)) => hash(&id[..]),
            (Kind::RawGovernanceObject, Event::GovernanceObject(_, bytes))
            | (Kind::RawGovernanceVote, Event::GovernanceVote(_, bytes)) => raw(bytes.to_vec()),
            (Kind::HashInstantSendDoubleSpend, Event::DoubleSpend(current, previous)) => {
                [current, previous].map(|tx| Body::Ready(reversed(tx.txid().as_bytes()))).into()
            }
            (Kind::RawInstantSendDoubleSpend, Event::DoubleSpend(current, previous)) => {
                [current, previous].map(|tx| Body::Ready(tx.core_serialize())).into()
            }
            (Kind::HashRecoveredSig, Event::RecoveredSig(sig)) => hash(&sig.msg_hash),
            (Kind::RawRecoveredSig, Event::RecoveredSig(sig)) => raw(sig.to_bytes().to_vec()),
            _ => Vec::new(),
        }
    }

    /// Each transaction's messages in `vtx` order, then the block's `sequence` message.
    // Core: v24.0.3 src/zmq/zmqnotificationinterface.cpp:196-224
    fn block(&self, block: &Block, label: u8) {
        let mut events: Vec<_> = block.txs().iter().map(|tx| Event::Tx(tx)).collect();
        events.push(Event::Sequence(*block.hash().as_bytes(), label, None));
        self.enqueue(&events);
    }
}

/// The callbacks Core's interface overrides, each enqueuing its messages.
// Core: v24.0.3 src/zmq/zmqnotificationinterface.cpp:160-259
impl ValidationInterface for NotificationInterface {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, sequence: u64) {
        self.enqueue(&[
            Event::Tx(tx),
            Event::Sequence(*tx.txid().as_bytes(), b'A', Some(sequence)),
        ]);
    }

    fn transaction_removed_from_mempool(&self, tx: &TxRef, _: RemovalReason, sequence: u64) {
        self.enqueue(&[Event::Sequence(*tx.txid().as_bytes(), b'R', Some(sequence))]);
    }

    fn notify_instant_send_double_spend_attempt(&self, tx: &TxRef, conflict: &TxRef) {
        self.enqueue(&[Event::DoubleSpend(tx, conflict)]);
    }

    /// Only outside IBD, and only when a block was connected (`new` is not the fork point).
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        if ibd || fork == Some(new) {
            return;
        }
        if let Some(hash) = self.index.block_hash(new) {
            self.enqueue(&[Event::Tip(hash)]);
        }
    }

    fn block_connected(&self, block: &Arc<Block>, _: BlockId) -> Cont {
        self.block(block, b'C');
        Cont::Done
    }

    fn block_disconnected(&self, block: &Arc<Block>, _: BlockId) {
        self.block(block, b'D');
    }

    fn notify_chain_lock(&self, _: BlockId, sig: &Arc<ChainLockSig>) {
        self.enqueue(&[Event::ChainLock(sig)]);
    }

    fn notify_transaction_lock(&self, tx: &TxRef, islock: &Arc<IsdLock>) {
        self.enqueue(&[Event::TxLock(tx, islock)]);
    }

    fn notify_recovered_sig(&self, sig: &Arc<RecoveredSig>) {
        self.enqueue(&[Event::RecoveredSig(sig)]);
    }

    fn notify_governance_object(&self, hash: &[u8; 32], object: &Arc<[u8]>) {
        self.enqueue(&[Event::GovernanceObject(hash, object)]);
    }

    fn notify_governance_vote(&self, hash: &[u8; 32], vote: &Arc<[u8]>) {
        self.enqueue(&[Event::GovernanceVote(hash, vote)]);
    }
}

#[cfg(test)]
mod tests;
