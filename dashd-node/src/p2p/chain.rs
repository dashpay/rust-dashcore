//! P3's [`ChainAccess`] over CH1-node's V (P3 §2.4, S6a): the read side through
//! [`ChainViewHandle`], `ProcessHeaders` and `ProcessBlock` through [`ChainHandle`].
//!
//! Every snapshot the processor gets is built from one published [`ChainView`], which its
//! [`ViewToken`] holds (BL-236): `status`, `valid_scripts`, `in_active_chain` and `active_at`
//! answer at that view, and `is_initial_block_download` against that view's snapshot (P3 D111
//! R1, D112). A status read of a view more than `RETAIN_AT_MOST` status writes old is
//! `SnapshotExpired`. For `status` the adapter then reads the entry again, whole, on the newest
//! view, never `None` (CH1 D68 r1 M1, D120); `valid_scripts` answers `ViewExpired` and its caller
//! restarts its whole decision on the newest snapshot (DEC-292, D121).

use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dash_chain::{EntryView, FlatFilePos, HeaderStop, IndexAccess, SnapshotExpired, Status};
use dash_clock::NodeSeconds;
use dash_consensus::{Block, BlockId};
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{
    BlockFiles, ChainHandle, ChainView, ChainViewHandle, NetAbcError, set_wait_check,
};
use dashd_p2p::processing::peer::{assert_no_header_cell, header_cells_held};
use dashd_p2p::processing::seams::{
    ActivationError, BlockOutcome, BlockPos, BlockRead, BlockSubmit, BlockWait, ChainAccess,
    ChainSnapshot, EntryFacts, EntryStatus, HeaderBatch, HeadersResult, Interrupted, LiveRead,
    TipFacts, TreeRead, Validity, ViewExpired, ViewToken, Work,
};

/// The start of `NodeBlockFiles`' hash-mismatch error, the one check of the index variant of
/// `ReadBlockFromDisk` that the position variant lacks (blockstorage.cpp:840-846).
const HASH_MISMATCH: &str = "ReadBlockFromDisk(CBlock&, CBlockIndex*)";

/// The most entries the `nChainTx != 0` memo keeps before it starts again (D112).
const TXS_MEMO_MAX: usize = 8192;

/// P3's chain over V.
pub struct NodeChain {
    v: ChainHandle,
    view: ChainViewHandle,
    /// The snapshot built for the last `view_seq` asked for: every drain of one publication
    /// shares it.
    last: Mutex<Option<(u64, Arc<ChainSnapshot>)>>,
    /// Entries found to have `nChainTx != 0` off the active chain, each with the first
    /// `view_seq` it was found at. Core never clears `nChainTx` once set
    /// (`ReceivedBlockTransactions`), so a hit holds at that view and every later one.
    txs_downloaded: Mutex<HashMap<BlockId, u64>>,
    /// Entries found not to have `nChainTx` in one view. The view sequence is exact because a
    /// later publication can make a previously missing block's transactions available.
    txs_not_downloaded: Mutex<Option<(u64, HashSet<BlockId>)>>,
    /// Status reads of an expired view, answered on the newest view (D120).
    #[cfg(test)]
    expired_reads: AtomicU64,
    /// Calls to [`NodeChain::entry_at`], including the initial status entry and walk entries.
    #[cfg(test)]
    entry_reads: AtomicU64,
    /// The last block V connected, with its hash: the one peers ask for next. It only saves a
    /// read; older ones come from `files`.
    recent: Mutex<Option<(BlockHash, Arc<Block>)>>,
    /// A reader of V's block files of its own, for blocks not in `recent` (P4b D3); none in
    /// tests that serve only connected blocks. Only `msghand` reads.
    files: Option<Mutex<Box<dyn BlockFiles>>>,
    /// Core's `fPruneMode`: `-prune`'s, fixed at init.
    prune_mode: bool,
}

/// A leaf lock: never held across a call out.
pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl NodeChain {
    pub fn new(v: ChainHandle, files: Option<Box<dyn BlockFiles>>) -> Self {
        set_wait_check(assert_no_header_cell);
        Self {
            view: v.view_handle(),
            v,
            last: Mutex::new(None),
            txs_downloaded: Mutex::new(HashMap::new()),
            txs_not_downloaded: Mutex::new(None),
            #[cfg(test)]
            expired_reads: AtomicU64::new(0),
            #[cfg(test)]
            entry_reads: AtomicU64::new(0),
            recent: Mutex::new(None),
            files: files.map(Mutex::new),
            prune_mode: false,
        }
    }

    /// The chain in prune mode or not, as `-prune` sets it.
    pub fn with_prune_mode(mut self, prune_mode: bool) -> Self {
        self.prune_mode = prune_mode;
        self
    }

    /// `BlockConnected`'s block, for [`ChainAccess::read_block`].
    pub(super) fn connected(&self, block: &Arc<Block>) {
        *lock(&self.recent) = Some((block.hash(), Arc::clone(block)));
    }

    /// The last connected block, if it is `hash`.
    fn recent(&self, hash: &BlockHash) -> Option<Arc<Block>> {
        lock(&self.recent).as_ref().filter(|(h, _)| h == hash).map(|(_, b)| Arc::clone(b))
    }

    /// P3's snapshot of `view`, built once per `view_seq`.
    fn snapshot_of(&self, view: Arc<ChainView>) -> Arc<ChainSnapshot> {
        let mut last = lock(&self.last);
        if let Some((seq, snap)) = &*last
            && *seq == view.view_seq
        {
            return Arc::clone(snap);
        }
        let t = view.snap.tip;
        let snap = Arc::new(ChainSnapshot {
            tip: TipFacts {
                tip: t.tip,
                tip_work: t.tip_work,
                tip_time: t.tip_time,
                tip_height: t.tip_height,
                tip_hash: t.tip_hash,
                best_header: t.best_header,
                best_header_hash: t.best_header_hash,
                best_header_time: t.best_header_time,
                best_header_work: t.best_header_work,
                best_header_height: t.best_header_height,
            },
            bls: view.bls,
            epoch: view.snap.epoch,
            view: ViewToken::new(Arc::clone(&view)),
        });
        *last = Some((view.view_seq, Arc::clone(&snap)));
        snap
    }

    /// The view `snap` was built from; the published one for a snapshot no adapter built.
    fn view_of(&self, snap: &ChainSnapshot) -> Arc<ChainView> {
        snap.view.get::<ChainView>().unwrap_or_else(|| self.view.view())
    }

    /// `read` at `snap`'s view; if that view has expired, on the newest one, which V's
    /// publication keeps readable (CH1 D65, D68; D120).
    fn at_view<R>(
        &self,
        snap: &ChainSnapshot,
        read: impl Fn(&ChainView) -> Result<R, SnapshotExpired>,
    ) -> R {
        if let Ok(r) = read(&self.view_of(snap)) {
            return r;
        }
        #[cfg(test)]
        self.expired_reads.fetch_add(1, Ordering::Relaxed);
        // Once, unless V writes past the bound between the load and the read.
        let mut tries = 0u32;
        loop {
            if let Ok(r) = read(&self.view.view()) {
                return r;
            }
            tries += 1;
            debug_assert!(tries < 1_000, "the newest view keeps expiring");
        }
    }

    /// `id`'s entry as `view` saw it: the view's status, and `nTx` with it. V sets `nTx`,
    /// `HAVE_DATA` and `VALID_TRANSACTIONS` in one status write (`ReceivedBlockTransactions`),
    /// and only pruning clears `HAVE_DATA`, so the view had `nTx` set exactly when its status
    /// has either (D120).
    fn entry_at(
        &self,
        view: &ChainView,
        id: BlockId,
    ) -> Result<Option<EntryView>, SnapshotExpired> {
        #[cfg(test)]
        self.entry_reads.fetch_add(1, Ordering::Relaxed);
        let (Some(mut e), Some(status)) = (self.view.entry(id), self.view.status(view, id)?) else {
            return Ok(None);
        };
        e.status = status;
        if !status.has(Status::HAVE_DATA) && validity(status) < Validity::Transactions {
            e.n_tx = 0;
        }
        Ok(Some(e))
    }

    /// Core's `HaveTxsDownloaded()` (`nChainTx != 0`, chain.h:264) as `view` saw it: V keeps
    /// `nChainTx` in its own index only, so it is derived here. Every block on `view`'s active
    /// chain has it. Off it, `ReceivedBlockTransactions` sets it when the block's transactions
    /// are in and its parent has it (validation.cpp:3593-3624), so it holds when every entry
    /// back to the active chain has `nTx` (D112).
    fn have_txs_downloaded(
        &self,
        view: &ChainView,
        e: &EntryView,
    ) -> Result<bool, SnapshotExpired> {
        let reader = self.view.reader();
        let seq = view.view_seq;
        let mut walked = Vec::new();
        let mut at = *e;
        let found = loop {
            if view.snap.active.contains(at.id, reader)
                || lock(&self.txs_downloaded).get(&at.id).is_some_and(|&s| s <= seq)
            {
                break true;
            }
            if lock(&self.txs_not_downloaded)
                .as_ref()
                .is_some_and(|(s, ids)| *s == seq && ids.contains(&at.id))
            {
                break false;
            }
            walked.push(at.id);
            if at.n_tx == 0 {
                break false;
            }
            // Genesis with its transactions.
            let Some(p) = at.prev else {
                break true;
            };
            match self.entry_at(view, p)? {
                Some(prev) => at = prev,
                None => break false,
            }
        };
        if walked.is_empty() {
            return Ok(found);
        }
        if found {
            let mut memo = lock(&self.txs_downloaded);
            if memo.len() + walked.len() > TXS_MEMO_MAX {
                memo.clear();
            }
            for id in walked {
                memo.entry(id).and_modify(|s| *s = (*s).min(seq)).or_insert(seq);
            }
        } else {
            let mut memo = lock(&self.txs_not_downloaded);
            if !memo.as_ref().is_some_and(|(memo_seq, _)| *memo_seq == seq) {
                *memo = Some((seq, HashSet::new()));
            }
            let ids = &mut memo.as_mut().expect("negative memo inserted").1;
            if ids.len() + walked.len() > TXS_MEMO_MAX {
                ids.clear();
            }
            ids.extend(walked.into_iter().take(TXS_MEMO_MAX));
        }
        Ok(found)
    }

    /// `ReadBlockFromDisk(block, pindex)` at the position a V turn captured with `id`'s entry:
    /// [`ChainAccess::read_block_at`], but a hash mismatch logs the read's own line, as the index
    /// variant does.
    // Core: node/blockstorage.cpp:838-849
    pub(super) fn read_block_by_index_at(&self, id: BlockId, pos: FlatFilePos) -> BlockRead {
        self.read(id, true, || Some(pos))
    }

    /// From the last connected block, else V's block files at `pos` (P4b D3). On a failed read
    /// the entry and V's `m_have_pruned` are read in one class R turn: `m_have_pruned &&
    /// !HAVE_DATA && nTx > 0` is Core's `IsBlockPruned`, else the read's own line is logged and
    /// it is [`BlockRead::Failed`]. `by_index` is Core's `pindex` variant, which logs a hash
    /// mismatch; the position variant leaves it to the caller. Section 7 asserts against a failed
    /// read as Core does; a panic there stops `msghand`, and the node aborts (`Net::start`).
    // Core: net_processing.cpp:2811-2829; node/blockstorage.cpp:833-846
    // Core: v24.0.2 src/node/blockstorage.cpp:446-450 IsBlockPruned
    fn read(
        &self,
        id: BlockId,
        by_index: bool,
        pos: impl FnOnce() -> Option<FlatFilePos>,
    ) -> BlockRead {
        let Some(hash) = self.view.entry(id).map(|e| e.hash) else {
            return BlockRead::Failed;
        };
        if let Some(b) = self.recent(&hash) {
            return BlockRead::Block(b);
        }
        let Some(files) = &self.files else {
            return BlockRead::Failed;
        };
        if let Some(pos) = pos() {
            match lock(files).read_block(pos, &hash) {
                Ok(block) => return BlockRead::Block(block),
                // Serving reads by position (np:2819), which checks no hash: a mismatch logs
                // only the caller's line.
                Err(e) if !by_index && e.starts_with(HASH_MISMATCH) => {}
                Err(e) => tracing::error!("{e}"),
            }
        }
        // Section 7 holds its peer's header cell, which V may be waiting for, and asserts on any
        // failure.
        if header_cells_held() > 0 {
            return BlockRead::Failed;
        }
        let pruned = self.v.query(move |q| {
            let e = q.chain.reader().entry(id)?;
            Some(q.have_pruned && !e.status.has(Status::HAVE_DATA) && e.n_tx > 0)
        });
        match pruned.recv() {
            Ok(Some(true)) => BlockRead::Pruned,
            _ => BlockRead::Failed,
        }
    }
}

/// An entry's immutable fields, as P3 reads them.
pub(super) fn facts(e: &EntryView) -> EntryFacts {
    EntryFacts {
        id: e.id,
        hash: e.hash,
        prev: e.prev,
        height: e.height,
        time: e.header.time(),
        chain_work: e.chain_work,
        header: e.header,
    }
}

/// `nStatus & BLOCK_VALID_MASK` in P3's terms.
fn validity(s: Status) -> Validity {
    match s.bits() & Status::VALID_MASK {
        Status::VALID_UNKNOWN => Validity::Unknown,
        Status::VALID_RESERVED => Validity::Reserved,
        Status::VALID_TREE => Validity::Tree,
        Status::VALID_TRANSACTIONS => Validity::Transactions,
        Status::VALID_CHAIN => Validity::Chain,
        _ => Validity::Scripts,
    }
}

impl TreeRead for NodeChain {
    fn lookup(&self, hash: &BlockHash) -> Option<BlockId> {
        self.view.lookup(hash)
    }

    fn entry(&self, id: BlockId) -> Option<EntryFacts> {
        self.view.entry(id).as_ref().map(facts)
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        self.view.ancestor(id, height)
    }
}

impl ChainAccess for NodeChain {
    /// The published view's snapshot: SB4's tip cell may be one store ahead of it, and every
    /// read here answers at a view (P3 §3.6, D47).
    fn snapshot(&self) -> Arc<ChainSnapshot> {
        self.drain_snapshot().0
    }

    fn valid_scripts(&self, snap: &ChainSnapshot, id: BlockId) -> Result<bool, ViewExpired> {
        // Never read again on the newest view: the caller restarts its decision (DEC-292).
        self.view.valid_scripts(&self.view_of(snap), id).map_err(|SnapshotExpired| ViewExpired)
    }

    fn locator(&self, id: Option<BlockId>) -> Vec<BlockHash> {
        self.view.locator(id)
    }

    fn loading_blocks(&self) -> bool {
        self.view.loading_blocks()
    }

    fn min_chain_work(&self) -> Work {
        self.view.min_chain_work()
    }

    fn is_initial_block_download(&self, snap: &ChainSnapshot, now: NodeSeconds) -> bool {
        self.view.is_initial_block_download(&self.view_of(snap).snap, now)
    }

    /// The reply's own snapshot is not P3's: the actor reads the drain after the reply (D46), so
    /// the one here is the published view's, which R3 puts at or after the reply's.
    fn process_headers(
        &self,
        batch: HeaderBatch,
        from: dash_p2p::PeerId,
    ) -> Result<HeadersResult, Interrupted> {
        let batch = dash_chain::HeaderBatch {
            headers: batch.headers,
            hashes: batch.hashes,
        };
        let r = self
            .view
            .process_headers(batch, Some(dash_chain::PeerId(from)))
            .map_err(|_| Interrupted)?;
        Ok(HeadersResult {
            last_accepted: r.last_accepted,
            invalid: match r.stop {
                Some(HeaderStop::Invalid {
                    reject,
                    ..
                }) => Some(reject),
                // SPV only.
                Some(HeaderStop::BelowAnchor {
                    ..
                })
                | None => None,
            },
            snap: self.drain_snapshot().0,
        })
    }

    /// `ProcessBlock { reply: Activated }`, with `merkle_checked` (A-4b): V's `CheckBlock` skips
    /// the merkle pass `is_block_mutated` already made.
    fn process_block(&self, req: BlockSubmit) -> Result<BlockWait, Interrupted> {
        let reply = self.v.submit_block(
            req.block,
            req.force,
            Some(dash_chain::PeerId(req.from)),
            true,
            req.merkle_checked,
        );
        Ok(BlockWait(Box::pin(async move {
            reply
                .await
                .map(|r| BlockOutcome {
                    new_block: r.new_block,
                    thrown: r.thrown,
                })
                .map_err(|_| Interrupted)
        })))
    }

    fn activate_best_chain(&self) -> Result<BlockWait<Result<(), ActivationError>>, Interrupted> {
        let reply = self.v.net_activate_best_chain();
        Ok(BlockWait(Box::pin(async move {
            reply.await.map_err(|_| Interrupted).map(|r| {
                r.map_err(|e| match e {
                    NetAbcError::Failed(state) => ActivationError::State(state),
                    NetAbcError::Thrown(what) => ActivationError::Thrown(what),
                })
            })
        })))
    }

    /// The whole read is redone on the newest view if `snap`'s has expired, so its fields never
    /// mix two views (D120).
    fn status(&self, snap: &ChainSnapshot, id: BlockId) -> Option<EntryStatus> {
        self.at_view(snap, |view| {
            let Some(e) = self.entry_at(view, id)? else {
                return Ok(None);
            };
            let s = e.status;
            let have_data = s.has(Status::HAVE_DATA);
            Ok(Some(EntryStatus {
                have_data,
                // Core: chain.h:216-225 CBlockIndex::GetBlockPos
                data_pos: have_data.then(|| BlockPos {
                    file: e.file.unwrap_or(-1),
                    pos: e.data_pos,
                }),
                validity: validity(s),
                failed: s.has(Status::FAILED_MASK),
                n_tx: e.n_tx,
                have_txs_downloaded: self.have_txs_downloaded(view, &e)?,
            }))
        })
    }

    fn in_active_chain(&self, snap: &ChainSnapshot, id: BlockId) -> bool {
        self.view_of(snap).snap.active.contains(id, self.view.reader())
    }

    fn active_at(&self, snap: &ChainSnapshot, height: u32) -> Option<BlockId> {
        self.view_of(snap).snap.active.at(height)
    }

    // Core: chain.cpp:166-181 LastCommonAncestor
    fn last_common_ancestor(&self, a: BlockId, b: BlockId) -> BlockId {
        let entry = |id| self.view.entry(id).expect("both are in the block tree");
        let (mut a, mut b) = (entry(a), entry(b));
        if a.height > b.height {
            a = entry(self.view.ancestor(a.id, b.height).expect("below a's height"));
        } else if b.height > a.height {
            b = entry(self.view.ancestor(b.id, a.height).expect("below b's height"));
        }
        while a.id != b.id {
            a = entry(a.prev.expect("a common genesis"));
            b = entry(b.prev.expect("a common genesis"));
        }
        a.id
    }

    fn drain_snapshot(&self) -> (Arc<ChainSnapshot>, u64) {
        let view = self.view.view();
        let seq = view.view_seq;
        (self.snapshot_of(view), seq)
    }

    /// C7 (b): V has published since its last synchronous signal wherever it serves a command,
    /// so one class R round trip covers the stamp (DEC-229 (b)).
    fn wait_published(&self, seq: u64) -> Result<(), Interrupted> {
        if self.view.view().view_seq >= seq {
            return Ok(());
        }
        self.view.query(|_| ()).recv().map_err(|_| Interrupted)?;
        debug_assert!(self.view.view().view_seq >= seq, "C7 (b): published before serving");
        Ok(())
    }

    /// `NodeChain::read` at the entry's position now (P4b D3).
    fn read_block(&self, id: BlockId) -> BlockRead {
        // No position: the data went between the caller's `HAVE_DATA` test and this read.
        self.read(id, true, || self.view.reader().have_data_pos(id))
    }

    /// `NodeChain::read` at the position the caller took with its `HAVE_DATA` test (P4b D16).
    fn read_block_at(&self, id: BlockId, pos: BlockPos) -> BlockRead {
        self.read(id, false, || {
            Some(FlatFilePos {
                file: pos.file,
                pos: pos.pos,
            })
        })
    }

    /// The live entry's `HAVE_DATA` and position, from one seqlocked read, then the block from
    /// the last connected block or V's block files there. A failed open logs Core's
    /// `Unable to open file` INFO line from the read; the returned `ReadBlockFromDisk:` line is
    /// carried for the caller (CH3b D244).
    // Core: net_processing.cpp:4722-4733 (GETBLOCKTXN under cs_main; read at :4737)
    fn read_live(&self, id: BlockId, failed_at: Option<BlockPos>) -> LiveRead {
        let Some(e) = self.view.entry(id).filter(|e| e.status.has(Status::HAVE_DATA)) else {
            return LiveRead::NoData;
        };
        let pos = BlockPos {
            file: e.file.unwrap_or(-1),
            pos: e.data_pos,
        };
        if failed_at == Some(pos) {
            return LiveRead::Same;
        }
        if let Some(b) = self.recent(&e.hash) {
            return LiveRead::Block(b);
        }
        let Some(files) = &self.files else {
            return LiveRead::Failed {
                pos,
                error: None,
            };
        };
        let at = FlatFilePos {
            file: pos.file,
            pos: pos.pos,
        };
        match lock(files).read_block(at, &e.hash) {
            Ok(block) => LiveRead::Block(block),
            // As `read_block_at`: by position, a mismatch is only the caller's line (np:2820).
            Err(error) if error.starts_with(HASH_MISMATCH) => LiveRead::Failed {
                pos,
                error: None,
            },
            Err(error) => LiveRead::Failed {
                pos,
                error: Some(error),
            },
        }
    }

    // Core: v24.0.2 src/net_processing.cpp:4704 (GETBLOCKS); src/node/blockstorage.h:210
    fn prune_mode(&self) -> bool {
        self.prune_mode
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use crate::test_log::logged;
    use dash_chain::{IndexAccess, SnapshotExpired, Status};
    use dash_consensus::{Block, BlsCtx, CoreSerialize as _};
    use dash_primitives::BlockHash;
    use dashd_chainstate::chain::{ChainView, genesis_block};
    use dashd_p2p::processing::seams::{
        BlockRead, ChainAccess, HeaderBatch, LiveRead, TreeRead, Validity, ViewExpired,
    };

    use super::super::amb::{branch, node, regtest};
    use super::super::listener::announcements;
    use super::{HASH_MISMATCH, NodeChain, lock, validity};
    use crate::node::Node;

    fn submit(node: &Node, blocks: &[Arc<Block>]) {
        let v = node.chain().expect("V runs").handle();
        for b in blocks {
            v.process_block(Arc::clone(b), true, None, true).recv().expect("V");
        }
    }

    #[test]
    fn validity_is_core_s_valid_mask() {
        let cases = [
            (Status::VALID_UNKNOWN, Validity::Unknown),
            (Status::VALID_RESERVED, Validity::Reserved),
            (Status::VALID_TREE, Validity::Tree),
            (Status::VALID_TRANSACTIONS, Validity::Transactions),
            (Status::VALID_CHAIN, Validity::Chain),
            (Status::VALID_SCRIPTS, Validity::Scripts),
        ];
        for (bits, v) in cases {
            assert_eq!(validity(Status(bits | Status::HAVE_DATA | Status::FAILED_CHILD)), v);
        }
    }

    /// A main branch of 3, a lighter side branch of 2 with data, and a header-only third side
    /// entry, through real V: the reads P3 takes from the adapter. The main branch holds only
    /// coinbases: V's `CoreConnector` (ND1) rejects the fillers' missing inputs, and the reorg
    /// to the side branch that would follow needs `DisconnectBlock` (CH3a a5). The side branch
    /// keeps its fillers: lighter, it is stored and never connected.
    #[test]
    fn the_adapter_reads_v_as_core_s_index() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let genesis = *genesis_block(&p).header();
        let main = branch(&p, genesis, 0, &[1, 1, 1], 0x01);
        let side = branch(&p, genesis, 0, &[2, 2, 2], 0x02);
        submit(&node, &main);
        submit(&node, &side[..2]);
        let v = node.chain().unwrap().handle().clone();
        let chain = NodeChain::new(v.clone(), None);
        let r = chain.process_headers(
            HeaderBatch {
                headers: vec![*side[2].header()],
                hashes: vec![side[2].hash()],
            },
            7,
        );
        assert!(r.expect("served").invalid.is_none());
        let id = |b: &Arc<Block>| chain.lookup(&b.hash()).expect("indexed");
        let snap = chain.snapshot();
        assert_eq!(snap.tip.tip_height, 3);

        let main_tip = chain.status(&snap, id(&main[2])).unwrap();
        assert!(main_tip.have_data && main_tip.have_txs_downloaded && !main_tip.failed);
        assert_eq!(main_tip.validity, Validity::Scripts);
        assert_eq!(main_tip.n_tx, 1);
        // Off the active chain, with every entry back to it holding transactions.
        let side2 = chain.status(&snap, id(&side[1])).unwrap();
        assert!(side2.have_data && side2.have_txs_downloaded);
        assert_eq!((side2.validity, side2.n_tx), (Validity::Transactions, 2));
        assert!(lock(&chain.txs_downloaded).contains_key(&id(&side[1])), "memoised");
        // A header only: no data, no transactions downloaded.
        let side3 = chain.status(&snap, id(&side[2])).unwrap();
        assert!(!side3.have_data && !side3.have_txs_downloaded);
        assert_eq!(side3.validity, Validity::Tree);
        // `GetBlockPos()` is null exactly without `HAVE_DATA` (chain.h:216-225); serving reads
        // only the position.
        for s in [&main_tip, &side2, &side3] {
            assert_eq!(s.data_pos.is_some(), s.have_data, "{s:?}");
        }

        let g = chain.active_at(&snap, 0).expect("genesis");
        assert_eq!(chain.last_common_ancestor(id(&main[2]), id(&side[2])), g);
        assert_eq!(chain.last_common_ancestor(id(&main[0]), id(&main[2])), id(&main[0]));
        assert!(chain.in_active_chain(&snap, id(&main[1])));
        assert!(!chain.in_active_chain(&snap, id(&side[0])));
        assert_eq!(chain.active_at(&snap, 2), Some(id(&main[1])));
        assert_eq!(chain.valid_scripts(&snap, id(&main[2])), Ok(true));
        assert_eq!(chain.valid_scripts(&snap, id(&side[1])), Ok(false));

        // `read_block` holds what `BlockConnected` gave it, nothing submitted only.
        assert!(chain.read_block(id(&main[2])).block().is_none());
        chain.connected(&main[2]);
        assert_eq!(chain.read_block(id(&main[2])).block().unwrap().hash(), main[2].hash());
        chain.connected(&main[0]);
        assert_eq!(chain.read_block(id(&main[0])).block().unwrap().hash(), main[0].hash());
        assert!(chain.read_block(id(&main[2])).block().is_none(), "only the last one");

        // The listener's `vHashes`: none in IBD, newest first, stopping at the fork.
        let view = v.view_handle();
        assert!(announcements(&view, id(&main[2]), Some(g), true).is_empty());
        assert_eq!(
            announcements(&view, id(&main[2]), Some(id(&main[0])), false),
            [main[2].hash(), main[1].hash()]
        );
        assert_eq!(announcements(&view, id(&main[2]), None, false).len(), 4);
    }

    /// P4b D3: a block other than the last connected one comes from V's block files (genesis,
    /// the active chain, a stored side branch that never connected); an entry without data is
    /// [`BlockRead::Failed`]; and [`HASH_MISMATCH`] is the start of the files' own mismatch error,
    /// which the read leaves to its caller's line.
    #[test]
    fn blocks_outside_the_cache_come_from_v_s_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let genesis = genesis_block(&p);
        let main = branch(&p, *genesis.header(), 0, &[1, 1, 1], 0x0a);
        let side = branch(&p, *genesis.header(), 0, &[2, 2, 2], 0x0b);
        submit(&node, &main);
        submit(&node, &side[..2]);
        let files = node.take_test_block_files().expect("step 7");
        let chain = NodeChain::new(node.chain().unwrap().handle().clone(), Some(files));
        let batch = HeaderBatch {
            headers: vec![*side[2].header()],
            hashes: vec![side[2].hash()],
        };
        assert!(chain.process_headers(batch, 7).expect("served").invalid.is_none());
        let id = |h: &BlockHash| chain.lookup(h).expect("indexed");

        assert!(lock(&chain.recent).is_none());
        for last in [None, Some(&main[0]), Some(&main[2])] {
            last.into_iter().for_each(|b| chain.connected(b));
            for b in std::iter::once(&genesis).chain(&main).chain(&side[..2]) {
                let read = chain.read_block(id(&b.hash())).block();
                assert_eq!(read.map(|r| r.hash()), Some(b.hash()));
                let live = chain.read_live(id(&b.hash()), None);
                assert!(matches!(live, LiveRead::Block(r) if r.hash() == b.hash()));
            }
        }
        assert!(matches!(chain.read_block(id(&side[2].hash())), BlockRead::Failed));

        let pos = chain.view.reader().have_data_pos(id(&main[0].hash())).expect("stored");
        let files = chain.files.as_ref().expect("files");
        let Err(e) = lock(files).read_block(pos, &main[1].hash()) else {
            panic!("read under another block's hash");
        };
        assert!(e.starts_with(HASH_MISMATCH), "{e}");
    }

    /// P4b D3 (review r1 N-3): faults in V's own block files, read at the position the entry
    /// still holds with `HAVE_DATA`. Bytes cut short are the read's own error, logged once as
    /// `ReadBlockFromDisk:` at error level, then [`BlockRead::Failed`]; another valid block at
    /// that position is only the caller's hash test (np:2819-2820), with no line of the read's,
    /// then [`BlockRead::Failed`] too; read by index (section 7) it is the read's own
    /// [`HASH_MISMATCH`] line (blockstorage.cpp:843).
    #[test]
    fn a_faulty_block_file_read_is_failed() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        // The transaction index would read the damaged block on its own thread and stop the node.
        let mut node =
            node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0", "-txindex=0"]);
        node.stop_net();
        let genesis = genesis_block(&p);
        let main = branch(&p, *genesis.header(), 0, &[1, 1, 1], 0x0c);
        submit(&node, &main);
        let files = node.take_test_block_files().expect("step 7");
        let chain = NodeChain::new(node.chain().unwrap().handle().clone(), Some(files));
        let target = chain.lookup(&main[0].hash()).expect("indexed");
        let pos = chain.status(&chain.snapshot(), target).unwrap().data_pos.expect("HAVE_DATA");
        assert_eq!(pos.file, 0);
        let (read, lines) = logged(|| chain.read_block_at(target, pos));
        assert_eq!(read.block().map(|b| b.hash()), Some(main[0].hash()));
        assert!(lines.is_empty(), "{lines:?}");

        let blk = dir.path().join("regtest/blocks/blk00000.dat");
        let mut file = std::fs::OpenOptions::new().write(true).open(&blk).unwrap();
        file.set_len(pos.pos + 10).unwrap();
        let (read, lines) = logged(|| chain.read_block_at(target, pos));
        assert!(matches!(read, BlockRead::Failed));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, tracing::Level::ERROR, "{lines:?}");
        assert!(lines[0].1.starts_with("ReadBlockFromDisk: "), "{lines:?}");

        // `main[1]`'s record (its size field, then its bytes) where `main[0]`'s was.
        let other = main[1].core_serialize();
        let size = u32::try_from(other.len()).unwrap().to_le_bytes();
        file.seek(SeekFrom::Start(pos.pos - 4)).unwrap();
        file.write_all(&[&size[..], &other].concat()).unwrap();
        let (read, lines) = logged(|| chain.read_block_at(target, pos));
        assert!(matches!(read, BlockRead::Failed));
        assert!(lines.is_empty(), "{lines:?}");
        let (read, lines) = logged(|| chain.read_block(target));
        assert!(matches!(read, BlockRead::Failed));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, tracing::Level::ERROR, "{lines:?}");
        assert!(lines[0].1.starts_with(HASH_MISMATCH), "{lines:?}");
        let other_id = chain.lookup(&main[1].hash()).expect("indexed");
        let (read, _) = logged(|| chain.read_block_at(other_id, pos));
        assert_eq!(read.block().map(|b| b.hash()), Some(main[1].hash()), "the bytes are main[1]'s");
    }

    /// BL-819 (CH3b D244, review r1 Opus m-1): `read_live` tests the live entry's `HAVE_DATA`
    /// before any read, as Core's `getblocktxn` does under `cs_main` (np:4722-4733), then reads
    /// after releasing it at the position it took (np:4737). An entry with no data (a header
    /// alone) is `NoData`, with nothing read and no line; a stored block is read at its position;
    /// that position as `failed_at` is `Same`, with no read; and a failed read there is `Failed`
    /// with its `ReadBlockFromDisk:` line carried to the caller. An open failure also logs
    /// Core's `Unable to open file` INFO line from the read.
    #[test]
    fn read_live_tests_the_live_entry_before_its_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        // The transaction index would read the damaged block on its own thread and stop the node.
        let mut node =
            node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0", "-txindex=0"]);
        node.stop_net();
        let genesis = genesis_block(&p);
        let main = branch(&p, *genesis.header(), 0, &[1, 1], 0x1a);
        let side = branch(&p, *genesis.header(), 0, &[2, 2], 0x1b);
        submit(&node, &main);
        submit(&node, &side[..1]);
        let files = node.take_test_block_files().expect("step 7");
        let chain = NodeChain::new(node.chain().unwrap().handle().clone(), Some(files));
        let batch = HeaderBatch {
            headers: vec![*side[1].header()],
            hashes: vec![side[1].hash()],
        };
        assert!(chain.process_headers(batch, 7).expect("served").invalid.is_none());
        let id = |h: &BlockHash| chain.lookup(h).expect("indexed");

        let (read, lines) = logged(|| chain.read_live(id(&side[1].hash()), None));
        assert!(matches!(read, LiveRead::NoData), "a header alone has no data");
        assert!(lines.is_empty(), "{lines:?}");

        let stored = id(&side[0].hash());
        let (read, lines) = logged(|| chain.read_live(stored, None));
        let LiveRead::Block(block) = read else {
            panic!("the stored block is read");
        };
        assert_eq!(block.hash(), side[0].hash());
        assert!(lines.is_empty(), "{lines:?}");
        let pos = chain.status(&chain.snapshot(), stored).unwrap().data_pos.expect("HAVE_DATA");
        assert!(matches!(chain.read_live(stored, Some(pos)), LiveRead::Same));

        let blk = dir.path().join(format!("regtest/blocks/blk{:05}.dat", pos.file));
        let file = std::fs::OpenOptions::new().write(true).open(&blk).unwrap();
        file.set_len(pos.pos + 10).unwrap();
        let (read, lines) = logged(|| chain.read_live(stored, None));
        let LiveRead::Failed {
            pos: at,
            error: Some(error),
        } = read
        else {
            panic!("a failed read, with its line");
        };
        assert_eq!(at, pos);
        assert!(error.starts_with("ReadBlockFromDisk: "), "{error}");
        assert!(lines.is_empty(), "the line is the caller's: {lines:?}");
    }

    /// D121 (S6b r1 n-3): the `HaveTxsDownloaded` memo keeps the first view that saw each entry,
    /// so a walk at a newer snapshot never answers for an older one, where the entry had no
    /// data yet.
    #[test]
    fn the_txs_memo_never_answers_for_an_older_view() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let genesis = *genesis_block(&p).header();
        let main = branch(&p, genesis, 0, &[1, 1, 1], 0x08);
        let side = branch(&p, genesis, 0, &[2, 2], 0x09);
        submit(&node, &main);
        let chain = NodeChain::new(node.chain().unwrap().handle().clone(), None);
        let batch = HeaderBatch {
            headers: side.iter().map(|b| *b.header()).collect(),
            hashes: side.iter().map(|b| b.hash()).collect(),
        };
        assert!(chain.process_headers(batch, 7).expect("served").invalid.is_none());
        let old = chain.snapshot();
        let h = chain.lookup(&side[1].hash()).expect("indexed");

        // The lighter side branch gets its data and stays off the active chain.
        submit(&node, &side);
        let new = chain.snapshot();
        assert!(chain.status(&new, h).unwrap().have_txs_downloaded);
        assert!(lock(&chain.txs_downloaded).contains_key(&h), "memoised at the newer view");
        let s = chain.status(&old, h).unwrap();
        assert!(!s.have_data && !s.have_txs_downloaded, "{s:?}");
    }

    #[test]
    fn negative_txs_walk_is_linear() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let blocks = branch(&p, *genesis_block(&p).header(), 0, &[1; 220], 0x18);
        let v = node.chain().unwrap().handle().clone();
        let chain = NodeChain::new(v.clone(), None);
        let batch = HeaderBatch {
            headers: blocks.iter().map(|b| *b.header()).collect(),
            hashes: blocks.iter().map(|b| b.hash()).collect(),
        };
        assert!(chain.process_headers(batch, 7).expect("served").invalid.is_none());
        submit(&node, &blocks[1..]);
        let snap = chain.snapshot();
        for block in &blocks {
            let id = chain.lookup(&block.hash()).expect("indexed");
            assert!(!chain.status(&snap, id).expect("status").have_txs_downloaded);
        }
        let reads = chain.entry_reads.load(Ordering::Relaxed);
        assert!(reads <= 4 * blocks.len() as u64, "{reads} reads for {} entries", blocks.len());
    }

    #[test]
    fn negative_txs_memo_is_exactly_one_view() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let genesis = *genesis_block(&p).header();
        let main = branch(&p, genesis, 0, &[1, 1, 1], 0x19);
        let side = branch(&p, genesis, 0, &[2, 2, 2], 0x1a);
        submit(&node, &main);
        let chain = NodeChain::new(node.chain().unwrap().handle().clone(), None);
        let batch = HeaderBatch {
            headers: side.iter().map(|b| *b.header()).collect(),
            hashes: side.iter().map(|b| b.hash()).collect(),
        };
        assert!(chain.process_headers(batch, 7).expect("served").invalid.is_none());
        submit(&node, &side[1..]);
        let old = chain.snapshot();
        let tip = chain.lookup(&side[2].hash()).expect("indexed");
        assert!(!chain.status(&old, tip).expect("status").have_txs_downloaded);

        // The lighter side branch gets its first block and stays off the active chain, so the
        // newer view's answer comes from the walk past the negative memo.
        submit(&node, &side[..1]);
        let new = chain.snapshot();
        assert!(!chain.in_active_chain(&new, tip));
        assert!(chain.status(&new, tip).expect("status").have_txs_downloaded);
        assert!(!chain.status(&old, tip).expect("status").have_txs_downloaded);
    }

    /// CH7 D58: P3's snapshot carries the view's scheme, the evo hooks' committed one, not SB4's
    /// `bls_ctx_for_block(tip + 1)`; at regtest's tips the two agree, so the view is edited.
    #[test]
    fn the_snapshot_carries_the_views_scheme() {
        let dir = tempfile::tempdir().unwrap();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let v = node.chain().unwrap().handle().clone();
        let chain = NodeChain::new(v.clone(), None);
        let mut view = ChainView::clone(&v.view());
        assert_eq!(view.snap.bls, BlsCtx::BASIC);
        view.bls = BlsCtx::LEGACY;
        view.view_seq += 1;
        assert_eq!(chain.snapshot_of(Arc::new(view)).bls, BlsCtx::LEGACY);
    }

    /// RP1a D68 (BL-701): before the coins attach the node's view carries Core's initial flag,
    /// legacy, though the height rule is basic (V19 at 0); the attach publishes a new view (a
    /// new `view_seq`) with the attached connector's committed scheme, so the first snapshot
    /// after it carries that scheme, not the one taken before it. An attach whose scheme is
    /// legacy still publishes.
    // Core: bls/bls.cpp:18, node/chainstate.cpp:413-433
    #[test]
    fn attach_publishes_a_view_with_the_committed_scheme() {
        use dash_clock::{Clock, MockClock};
        use dashd_chainstate::chain::{AttachCoins, MemBlockFiles, NoFlush, RecordingAbort};

        use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};

        use crate::chain::tests::fresh;
        use crate::chain::{Chain, SchemeConnector};

        for scheme in [BlsCtx::BASIC, BlsCtx::LEGACY] {
            let p = ChainParamsBuilder::new(Network::Regtest, Release::V24_0)
                .arg(ChainOption::TestActivationHeight, "v19@0")
                .build()
                .map(Arc::new)
                .expect("v19@0");
            let genesis = genesis_block(&p);
            let clock: Arc<dyn Clock> =
                Arc::new(MockClock::at(i64::from(genesis.header().raw().time()) + 60));
            let abort = Arc::new(RecordingAbort::default());
            let files = Box::new(MemBlockFiles::default());
            let mut v = Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
            let chain = NodeChain::new(v.handle().clone(), None);
            let before = chain.snapshot();
            assert_eq!(before.bls, BlsCtx::LEGACY, "the startup connector's");
            assert_eq!(chain.view_of(&before).snap.bls, BlsCtx::BASIC, "the height rule");
            let seq = chain.view_of(&before).view_seq;
            assert!(Arc::ptr_eq(&chain.snapshot(), &before), "one snapshot per view_seq");
            let coins = AttachCoins {
                connector: Box::new(SchemeConnector(scheme)),
                flush: Box::new(NoFlush),
                facade: None,
            };
            v.attach_coins(coins).expect("V takes the coins");
            let after = chain.snapshot();
            assert!(chain.view_of(&after).view_seq > seq, "{scheme:?}: a new view");
            assert_eq!(after.bls, scheme);
            assert_eq!(v.handle().view().bls, scheme);
            assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
            assert_eq!(abort.messages(), Vec::<String>::new());
        }
    }

    /// RP1a D68 (BL-701): after an empty start the committed scheme stays legacy through
    /// genesis's connect, while the published tip moves to genesis, and from the first block
    /// past genesis follows the height rule: with V19 at 1, basic from block 1; with V19 at 10,
    /// legacy through block 8, basic at 9, legacy again with 9 disconnected and basic with it
    /// reconnected. The snapshot and the view agree at every tip.
    // Core: validation.cpp:2501-2502, :2547-2550, :2927, :3283-3284, evo/specialtxman.cpp:1043-1047
    #[test]
    fn the_committed_scheme_follows_the_height_rule_past_an_empty_start() {
        let p = regtest();
        for v19 in [1, 10] {
            let dir = tempfile::tempdir().unwrap();
            let flag = format!("-testactivationheight=v19@{v19}");
            let argv = ["-connect=0", "-dnsseed=0", "-fixedseeds=0", flag.as_str()];
            let mut node = node(dir.path(), &argv);
            node.stop_net();
            let v = node.chain().unwrap().handle().clone();
            let chain = NodeChain::new(v.clone(), None);
            let scheme = || {
                let snap = chain.snapshot();
                assert_eq!(v.view().bls, snap.bls, "V19 at {v19}");
                (snap.tip.tip_height, snap.bls)
            };
            assert_eq!(scheme(), (0, BlsCtx::LEGACY), "V19 at {v19}: genesis");
            let main = branch(&p, *genesis_block(&p).header(), 0, &[1; 9], 0x0d);
            for (h, b) in (1..).zip(&main) {
                submit(&node, std::slice::from_ref(b));
                let want = if h + 1 >= v19 {
                    BlsCtx::BASIC
                } else {
                    BlsCtx::LEGACY
                };
                assert_eq!(scheme(), (h, want), "V19 at {v19}");
            }
            let nine = main[8].hash();
            assert_eq!(v.invalidate_block(nine).recv(), Ok(Ok(())));
            let disconnected = if v19 == 10 {
                BlsCtx::LEGACY
            } else {
                BlsCtx::BASIC
            };
            assert_eq!(scheme(), (8, disconnected), "V19 at {v19}: 9 disconnected");
            assert_eq!(v.reconsider_block(nine, false).recv(), Ok(Ok(())));
            assert_eq!(scheme(), (9, BlsCtx::BASIC), "V19 at {v19}: 9 reconnected");
        }
    }

    /// BL-236: a snapshot held across a publication reads its own view's statuses, `nTx` with
    /// them, and its own active chain; a new one reads the new view's. Coinbase-only blocks: V's
    /// `CoreConnector` rejects the fillers' missing inputs (T22).
    #[test]
    fn a_held_snapshot_reads_its_own_view() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let main = branch(&p, *genesis_block(&p).header(), 0, &[1; 3], 0x06);
        submit(&node, &main[..2]);
        let chain = NodeChain::new(node.chain().unwrap().handle().clone(), None);
        let batch = HeaderBatch {
            headers: vec![*main[2].header()],
            hashes: vec![main[2].hash()],
        };
        assert!(chain.process_headers(batch, 7).expect("served").invalid.is_none());
        let old = chain.snapshot();
        let h = chain.lookup(&main[2].hash()).expect("indexed");

        let header_only = |snap| {
            let s = chain.status(snap, h).expect("indexed at the view");
            assert!(!s.have_data && !s.have_txs_downloaded);
            assert_eq!((s.validity, s.n_tx), (Validity::Tree, 0));
            assert_eq!(chain.valid_scripts(snap, h), Ok(false));
            assert!(!chain.in_active_chain(snap, h));
        };
        header_only(&old);
        submit(&node, &main[2..]);
        header_only(&old);
        assert_eq!(chain.active_at(&old, 3), None);

        let new = chain.snapshot();
        let s = chain.status(&new, h).unwrap();
        assert!(s.have_data && s.have_txs_downloaded);
        assert_eq!((s.validity, s.n_tx), (Validity::Scripts, 1));
        assert_eq!(chain.valid_scripts(&new, h), Ok(true));
        assert!(chain.in_active_chain(&new, h));
        assert_eq!(chain.active_at(&new, 3), Some(h));
    }

    /// CH1 D68 r1 M1 (D120): a snapshot more than `RETAIN_AT_MOST` status writes old has
    /// expired; the adapter redoes a status read on the newest view, never `None`, and answers
    /// `valid_scripts` with `ViewExpired` so its caller restarts (DEC-292). Invalidating the
    /// active chain's first block disconnects and rewrites every block's status on the way out
    /// and back (CH3a a5, D126).
    #[test]
    fn an_expired_snapshot_reads_again_on_the_newest_view() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let main = branch(&p, *genesis_block(&p).header(), 0, &[1; 40], 0x07);
        submit(&node, &main);
        let v = node.chain().unwrap().handle().clone();
        let view = v.view_handle();
        let chain = NodeChain::new(v.clone(), None);
        let snap = chain.snapshot();
        let old = snap.view.get::<ChainView>().expect("the adapter's view");
        let (first, tip) = (main[0].hash(), chain.lookup(&main[39].hash()).unwrap());
        // Each round rewrites every block's status on the way out and back.
        let mut rounds = 0;
        while view.status(&old, tip).is_ok() {
            v.invalidate_block(first).recv().unwrap().unwrap();
            v.reconsider_block(first, false).recv().unwrap().unwrap();
            rounds += 1;
            assert!(rounds < 5_000, "never expired");
        }
        assert_eq!(view.view().snap.tip.tip_hash, main[39].hash(), "every round reconnects");
        assert_eq!(view.valid_scripts(&old, tip), Err(SnapshotExpired));

        assert_eq!(chain.valid_scripts(&snap, tip), Err(ViewExpired));
        assert_eq!(chain.valid_scripts(&chain.snapshot(), tip), Ok(true));
        let s = chain.status(&snap, tip).expect("read again, not None");
        assert!(s.have_data && s.have_txs_downloaded && !s.failed);
        assert_eq!(s.validity, Validity::Scripts);
        assert_eq!(chain.expired_reads.load(Ordering::Relaxed), 1);
        assert!(chain.in_active_chain(&snap, tip));
    }

    /// `vHashes` stops at `MAX_BLOCKS_TO_ANNOUNCE` (np:2290-2293).
    #[test]
    fn announcements_stop_at_eight() {
        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        let mut node = node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
        node.stop_net();
        let blocks = branch(&p, *genesis_block(&p).header(), 0, &[1; 12], 0x03);
        submit(&node, &blocks);
        let view = node.chain().unwrap().handle().view_handle();
        let tip = view.lookup(&blocks[11].hash()).unwrap();
        let got = announcements(&view, tip, None, false);
        let want: Vec<_> = blocks[4..].iter().rev().map(|b| b.hash()).collect();
        assert_eq!(got, want);
    }

    /// DEC-606: `getblock`'s read is Core's `GetBlockChecked` over the RPC slot's own block files,
    /// not [`NodeChain`]'s last connected block. A stored block reads back with no line; an unknown hash
    /// is `NotFound`; a header-only entry's null position, bytes cut short, and another block's
    /// record at the position are each `NotOnDisk`, with the read's own `ReadBlockFromDisk` line
    /// (the last its hash-mismatch line, blockstorage.cpp:843), while P3's reader still serves
    /// the cut block from its cache.
    // Core: rpc/blockchain.cpp:786-804 GetBlockChecked; node/blockstorage.cpp:833-846
    #[test]
    fn getblock_reads_the_slot_s_own_block_files() {
        use dashd_rpc::blockchain::{BlockReadError, NodeChain as _};

        let dir = tempfile::tempdir().unwrap();
        let p = regtest();
        // The transaction index would read the damaged block on its own thread and stop the node.
        let mut node =
            node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0", "-txindex=0"]);
        node.stop_net();
        let genesis = genesis_block(&p);
        let main = branch(&p, *genesis.header(), 0, &[1, 1, 1], 0x0e);
        let side = branch(&p, *genesis.header(), 0, &[1], 0x0f);
        submit(&node, &main);
        let v = node.chain().unwrap();
        let rpc = node.rpc_chain().chainman().expect("attached");
        let p3 = NodeChain::new(v.handle().clone(), None);
        let batch = HeaderBatch {
            headers: vec![*side[0].header()],
            hashes: vec![side[0].hash()],
        };
        assert!(p3.process_headers(batch, 7).expect("served").invalid.is_none());

        let (read, lines) = logged(|| rpc.read_block(&main[0].hash()));
        let (facts, block) = read.expect("stored");
        assert_eq!((block.hash(), facts.height, facts.confirmations), (main[0].hash(), 1, 3));
        assert!(lines.is_empty(), "{lines:?}");
        let unknown = BlockHash::from([0x11; 32]);
        assert_eq!(rpc.read_block(&unknown).err(), Some(BlockReadError::NotFound));

        let not_on_disk = |hash: &BlockHash, line: &str| {
            let (read, lines) = logged(|| rpc.read_block(hash));
            assert_eq!(read.err(), Some(BlockReadError::NotOnDisk));
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0].0, tracing::Level::ERROR, "{lines:?}");
            assert!(lines[0].1.starts_with(line), "{lines:?}");
            lines[0].1.clone()
        };
        // Core's `GetBlockPos()`: the null position, whole, for an entry without its data.
        let line = not_on_disk(&side[0].hash(), "");
        assert_eq!(
            line,
            "ReadBlockFromDisk: OpenBlockFile failed for FlatFilePos(nFile=-1, nPos=0)"
        );

        let target = p3.lookup(&main[0].hash()).expect("indexed");
        let pos = p3.status(&p3.snapshot(), target).unwrap().data_pos.expect("HAVE_DATA");
        let blk = dir.path().join("regtest/blocks/blk00000.dat");
        let mut file = std::fs::OpenOptions::new().write(true).open(&blk).unwrap();
        // `p3` holds the block as the last connected one; the RPC read never looks there.
        p3.connected(&main[0]);
        let bytes = std::fs::read(&blk).unwrap();
        file.set_len(pos.pos + 10).unwrap();
        not_on_disk(&main[0].hash(), "ReadBlockFromDisk: ");
        assert_eq!(p3.read_block(target).block().map(|b| b.hash()), Some(main[0].hash()));

        // `main[1]`'s record (its size field, then its bytes) where `main[0]`'s was.
        file.set_len(0).unwrap();
        file.write_all(&bytes).unwrap();
        let other = main[1].core_serialize();
        let size = u32::try_from(other.len()).unwrap().to_le_bytes();
        file.seek(SeekFrom::Start(pos.pos - 4)).unwrap();
        file.write_all(&[&size[..], &other].concat()).unwrap();
        not_on_disk(&main[0].hash(), HASH_MISMATCH);
    }
}
