//! P3's `ValidationInterface` on V's signals (P3 §2.5): `BlockChecked` onto the processor's
//! ordered queue, and the queued half, `UpdatedBlockTip`, `BlockConnected` and `BlockDisconnected`, from the signals
//! thread (S6a); `NewPoWValidBlock` whole on V (C8), and V's waits on the queue at its release
//! points (C5) and before an accept outside IBD (C5′), through V's own condition wait (S6b).

use std::sync::Arc;

use crossbeam_channel::Receiver;
use dash_clock::Clock;
use dash_consensus::{Block, BlockId};
use dash_p2p::NetCore;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{
    self, BlockState, ChainViewHandle, Cont, NewBlock, Tickets, ValidationInterface, WaitError,
};
use dashd_p2p::Shared;
use dashd_p2p::processing::headers::MAX_BLOCKS_TO_ANNOUNCE;
use dashd_p2p::processing::seams::{EntryFacts, Interrupted, TreeRead};
use dashd_p2p::processing::signals::{ServiceWait, SignalQueue, WaitEvent};

use super::NodeChain;
use super::chain::facts;
use crate::locks::{CoinbaseJob, CoinbasePost};

/// Core's `PeerManagerImpl` as a validation listener.
pub struct Listener {
    pub(super) shared: Arc<Shared>,
    pub(super) core: Arc<NetCore>,
    pub(super) chain: Arc<NodeChain>,
    pub(super) view: ChainViewHandle,
    pub(super) clock: Arc<dyn Clock>,
    /// V's wake while it waits on P3's queue: the queue's notify hook rings it, into a channel
    /// of one slot (CH1 A-1b D67 N3, R2-2), and only V, in its one wait at a time, reads it.
    pub(super) wake: Receiver<()>,
    /// The coinbase route's worker, with the masternode services (LK1a F).
    pub(super) coinbase: Option<(Tickets, CoinbasePost)>,
}

impl Listener {
    /// The queue's notify hook rings `wake` from here on.
    pub(super) fn wake_on(queue: &SignalQueue) -> Receiver<()> {
        let (ring, wake) = crossbeam_channel::bounded(1);
        // A full slot already carries a ring.
        queue.on_notify(Box::new(move || {
            let _ = ring.try_send(());
        }));
        wake
    }

    /// One of P3's queue waits, served by V's `wait` meanwhile. Holds no lock across it: a
    /// command V serves in the wait may call `block_checked` here (D67 N2). V's error comes back
    /// as V raised it, its stop or an `AbortNode` (D67 N1).
    fn wait_on_queue(
        &self,
        wait: &mut dyn chain::ServiceWait,
        until: fn(&SignalQueue, &mut dyn ServiceWait) -> Result<(), Interrupted>,
    ) -> Result<(), WaitError> {
        let mut on_v = OnV {
            v: wait,
            wake: &self.wake,
            err: None,
        };
        until(&self.shared.signals().queue, &mut on_v)
            .map_err(|Interrupted| on_v.err.expect("`OnV` keeps V's error"))
    }
}

/// P3's [`ServiceWait`] as V's `wait_until` on the queue's wake (C5, D110).
struct OnV<'a> {
    v: &'a mut dyn chain::ServiceWait,
    wake: &'a Receiver<()>,
    err: Option<WaitError>,
}

impl ServiceWait for OnV<'_> {
    fn wait(
        &mut self,
        _event: &WaitEvent,
        done: &mut dyn FnMut() -> bool,
    ) -> Result<(), Interrupted> {
        self.v.wait_until(self.wake, done).map_err(|e| {
            self.err = Some(e);
            Interrupted
        })
    }
}

/// V's in-scope tree as P3 reads it (C8, D101 (1)).
struct VTree<'a>(&'a dyn chain::TreeRead);

impl TreeRead for VTree<'_> {
    fn lookup(&self, hash: &BlockHash) -> Option<BlockId> {
        self.0.lookup(hash)
    }

    fn entry(&self, id: BlockId) -> Option<EntryFacts> {
        self.0.entry(id).as_ref().map(facts)
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        self.0.ancestor(id, height)
    }
}

impl ValidationInterface for Listener {
    /// On V's thread. Core's `BlockChecked` acts on an invalid state or a valid one; a
    /// `state.Error` (an `AbortNode` already raised, or G2's wait, DEC-1874) takes neither branch
    /// and only erases the block's source. P3's signal has no error state, and `ibd = true` with no invalid state
    /// reaches exactly that: the valid branch needs `!IsInitialBlockDownload()` (D112).
    // Core: net_processing.cpp:2314-2343 PeerManagerImpl::BlockChecked
    fn block_checked(&self, block: &Block, state: &BlockState, ibd: bool) {
        let hash = block.hash();
        match state {
            BlockState::Valid => self.shared.block_checked(hash, None, ibd),
            BlockState::Invalid(e) => self.shared.block_checked(hash, Some(e.clone()), ibd),
            BlockState::Error(_) => self.shared.block_checked(hash, None, true),
        }
    }

    /// On V's thread, inside the accept and before the block is written: the encoding, `recent`
    /// and the visit of every fully connected peer, against V's in-scope tree (C8, D50).
    // Core: net_processing.cpp:2228-2268 PeerManagerImpl::NewPoWValidBlock
    fn new_pow_valid_block(&self, nb: &NewBlock<'_>) {
        self.shared.new_pow_valid_block(&facts(&nb.entry), nb.block, &VTree(nb.tree), nb.stamp);
    }

    /// C5: Core's `LimitValidationInterfaceQueue` at V's release points (v:3760, v:3940) and its
    /// idle point, on P3's queue: V serves meanwhile until the queue is within its bounds.
    fn release_point(&self, wait: &mut dyn chain::ServiceWait) -> Result<(), WaitError> {
        self.wait_on_queue(wait, SignalQueue::wait_for_space)
    }

    /// C5′ (DEC-240): before an accept outside IBD, V serves until no `BlockChecked` is
    /// outstanding, so the actor has applied every earlier one before the accept's
    /// `NewPoWValidBlock` (D55).
    fn before_accept(&self, wait: &mut dyn chain::ServiceWait) -> Result<(), WaitError> {
        self.wait_on_queue(wait, SignalQueue::wait_quiescent)
    }

    /// Queued. Core's `vHashes`: from the new tip back to, not including, the fork point, at most
    /// `MAX_BLOCKS_TO_ANNOUNCE`, gathered only outside IBD. Entries are immutable, so V's
    /// published index answers the walk.
    // Core: net_processing.cpp:2273-2308 PeerManagerImpl::UpdatedBlockTip
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        let hashes = announcements(&self.view, new, fork, ibd);
        self.shared.updated_block_tip(&self.core, &hashes, ibd);
    }

    /// Retains connected blocks before announcements can request their data; then the block's
    /// coinbase ChainLock goes to the `cl-cb` worker, and the signals thread holds until it is
    /// done: the listener posts and never waits (LO-9). Core runs it first, inline; nothing here
    /// reads or moves ChainLock state, so posting it last is the same. A block whose coinbase
    /// Core would not read, as every block before the blockchain is synced, is no job.
    ///
    /// While V holds commands for startup's ABC (D38) the listener takes no ticket and posts no
    /// job (DEC-1811). The hold is read as the event is dispatched, so an event dispatched after
    /// the hold ends posts its job. Core runs `ProcessCoinbaseChainLock` there too; a lock
    /// skipped so is learned later from a coinbase or by gossip, and nothing is seeded.
    // Core: net_processing.cpp:2167-2169 PeerManagerImpl::BlockConnected,
    // chainlock/handler.cpp:104-110 at v24.0.0
    fn block_connected(&self, block: &Arc<Block>, id: BlockId) -> Cont {
        self.chain.connected(block);
        self.shared.transactions_connected(block);
        self.shared.block_connected(self.clock.node_now().0);
        let Some((tickets, post)) = &self.coinbase else {
            return Cont::Done;
        };
        if self.view.holds_for_startup_abc() {
            return Cont::Done;
        }
        let Some(entry) = self.view.entry(id) else {
            return Cont::Done;
        };
        if !post.wants(entry.height) {
            return Cont::Done;
        }
        let (ticket, hold) = tickets.issue();
        post.post(CoinbaseJob {
            block: Arc::clone(block),
            id,
            height: entry.height,
            ticket,
        });
        Cont::Pending(hold)
    }

    fn block_disconnected(&self, _block: &Arc<Block>, _id: BlockId) {
        self.shared.block_disconnected();
    }
}

/// Core's `vHashes`: from `new` back to, not including, `fork`, at most `MAX_BLOCKS_TO_ANNOUNCE`,
/// newest first; none in IBD.
// Core: net_processing.cpp:2282-2295
pub(super) fn announcements(
    view: &ChainViewHandle,
    new: BlockId,
    fork: Option<BlockId>,
    ibd: bool,
) -> Vec<BlockHash> {
    let mut hashes = Vec::new();
    if ibd {
        return hashes;
    }
    let mut at = Some(new);
    while let Some(id) = at
        && Some(id) != fork
        && let Some(e) = view.entry(id)
    {
        hashes.push(e.hash);
        if hashes.len() == MAX_BLOCKS_TO_ANNOUNCE {
            break;
        }
        at = e.prev;
    }
    hashes
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use dash_clock::Clock;
    use dash_p2p::rng::FastRandom;
    use dash_types::Numeric;
    use dashd_chainstate::chain::{Cont, Outcome, ValidationInterface, genesis_block};
    use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
    use dashd_p2p::processing::seams::MasternodeSeams;
    use dashd_p2p::sim::Sim;
    use dashd_p2p::{MessageLoop, ProcessorOptions, Registry, Seams, Shared};

    use super::super::NodeChain;
    use super::super::amb::{branch, node, regtest};
    use super::super::realv_peers::delivered;
    use super::Listener;
    use crate::locks::{CoinbaseGates, CoinbasePost};

    #[test]
    fn validation_callbacks_apply_connected_payloads_and_disconnects_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let p = regtest();
        let identity = local_identity(&p, &IdentityOptions::new()).unwrap();
        let sim = Sim::new(Arc::clone(&p), identity.clone());
        let v = node.chain().unwrap().handle().clone();
        let chain = Arc::new(NodeChain::new(v.clone(), None));
        let shared = Shared::new(
            identity,
            ProcessorOptions::default(),
            Arc::clone(&chain) as _,
            MasternodeSeams::default(),
        );
        let mut lp = MessageLoop::new(
            Arc::clone(&sim.core),
            Arc::clone(&shared),
            Registry::new(),
            Seams::default(),
            FastRandom::deterministic(),
        );
        lp.logic_mut().drain_sync_signals();
        // The blockchain is not synced until the end, so no block is a job (BL-1396).
        let synced = Arc::new(AtomicBool::new(false));
        let read = Arc::clone(&synced);
        let (post, job) = CoinbasePost::probe(CoinbaseGates {
            synced: Box::new(move || read.load(Ordering::SeqCst)),
            enabled: Box::new(|| true),
            v20_height: 0,
        });
        let signals = node.chain().unwrap().signals();
        let listener: Arc<dyn ValidationInterface> = Arc::new(Listener {
            wake: Listener::wake_on(&shared.signals().queue),
            shared,
            core: Arc::clone(&sim.core),
            chain,
            view: v.view_handle(),
            clock: Arc::clone(&sim.clock) as Arc<dyn Clock>,
            coinbase: Some((signals.tickets(), post)),
        });
        signals.register(Arc::clone(&listener));
        let old = branch(&p, *genesis_block(&p).header(), 0, &[1], 1).remove(0);
        v.process_block(Arc::clone(&old), true, None, true).recv().unwrap();
        delivered(signals);
        lp.logic_mut().drain_sync_signals();
        assert!(lp.logic().recent_confirmed.contains(&old.txs()[0].txid().to_lendian()));
        v.invalidate_block(old.hash()).recv().unwrap().unwrap();
        let new = branch(&p, *genesis_block(&p).header(), 0, &[1], 2).remove(0);
        v.process_block(Arc::clone(&new), true, None, true).recv().unwrap();
        delivered(signals);
        lp.logic_mut().drain_sync_signals();
        assert!(!lp.logic().recent_confirmed.contains(&old.txs()[0].txid().to_lendian()));
        assert!(lp.logic().recent_confirmed.contains(&new.txs()[0].txid().to_lendian()));
        assert!(job().is_none(), "no block was a job");
        synced.store(true, Ordering::SeqCst);
        let id = v.view_handle().lookup(&new.hash()).expect("connected");
        assert!(matches!(listener.block_connected(&new, id), Cont::Pending(_)));
        job().expect("synced").ticket.complete(Outcome::Done);
        signals.unregister(&listener);
    }
}
