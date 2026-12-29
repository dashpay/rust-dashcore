//! `RocksEvoStore` (CH7 §2.1): the evo column families of the chainstate database, under the evo
//! layer. V is their only writer (A1 §2.1 rule 4): the transactional rows through the layer and
//! B1, the effect rows (`llmq_snapshot`) straight to the DB (§6.2).

use std::sync::Arc;

use dash_consensus::ChainAncestry;
use dash_dml::{EvoDelta, MnListDiffRecord, StoreError};
use dash_evo::llmq::QuorumSnapshot;
use dash_params::LlmqType;
use dash_primitives::BlockHash;
use dashd_store::{KvBatch, KvEngine, KvRead};

use super::codec::{self, EvoCf, EvoCodec};
use super::layer::{EvoLayer, db_error};
use super::view::{EvoReadView, PinnedDmlView};
use crate::flush::write_failed;
use crate::store::{CoinsReadError, GuardedEngine, GuardedSnapshot, Meta};

/// The evo store over the chainstate database. Its reads go through an [`EvoReadView`], which
/// pins the layer's indexes with a DB snapshot.
pub struct RocksEvoStore<E: KvEngine> {
    db: Arc<GuardedEngine<E>>,
    codec: EvoCodec,
    /// The network's genesis block, whose evo best block reads as absent (D7).
    genesis: BlockHash,
}

impl<E: KvEngine> RocksEvoStore<E> {
    pub fn new(db: Arc<GuardedEngine<E>>, codec: EvoCodec, genesis: BlockHash) -> Self {
        Self {
            db,
            codec,
            genesis,
        }
    }

    pub fn db(&self) -> &GuardedEngine<E> {
        &self.db
    }

    pub fn codec(&self) -> &EvoCodec {
        &self.codec
    }

    /// `commit_tx`'s merge (D1, D22): `delta`'s rows into `layer`'s active index, checked against
    /// the layer and the DB as Core's `WriteDerived` checks them.
    ///
    /// # Errors
    ///
    /// [`StoreError::Inconsistent`] for a delta that disagrees with itself or a differing rewrite,
    /// and a DB read's fault; `layer` is then unchanged.
    pub fn commit(&self, layer: &mut EvoLayer, delta: &EvoDelta) -> Result<(), StoreError> {
        layer.commit(self.codec.rows(delta)?, &*self.db)
    }

    /// The layer an open starts from (D37): over the raw durable `meta.evo_tip`, read now, so the
    /// first freeze is checked as every later one. Call it after recovery and any wipe: a layer
    /// resumed before a wipe would refuse the flush at genesis that follows. The tip is the row
    /// as written, a genesis one included; only reads normalise it (D38).
    ///
    /// # Errors
    ///
    /// The meta row's read fault or corruption.
    pub fn resume_layer(&self) -> Result<EvoLayer, CoinsReadError> {
        Ok(EvoLayer::resume(Meta::read(&*self.db)?.evo_tip))
    }

    /// The evo state as of now, read through `chain` (D17, D22).
    pub fn view<'a>(
        &'a self,
        layer: &EvoLayer,
        chain: &'a dyn ChainAncestry,
    ) -> EvoReadView<'a, E> {
        self.view_with(layer, chain, || {})
    }

    /// Pins the evo layer's indexes and one DB snapshot together so DML reads can run off V.
    pub fn pin_dml(&self, layer: &EvoLayer) -> Result<PinnedDmlView, StoreError>
    where
        E: 'static,
        for<'a> GuardedSnapshot<'a, E>: Sync,
    {
        PinnedDmlView::pin(layer.indexes(), Arc::clone(&self.db), self.codec.clone())
    }

    /// [`Self::view`], running `between` after the layer's indexes are cloned and before the DB
    /// snapshot is taken: a caller that holds the layer's lock across the call holds it across
    /// both, so no flush's write and release falls between them (D94).
    pub(crate) fn view_with<'a>(
        &'a self,
        layer: &EvoLayer,
        chain: &'a dyn ChainAncestry,
        between: impl FnOnce(),
    ) -> EvoReadView<'a, E> {
        let indexes = layer.indexes();
        between();
        EvoReadView::new(chain, indexes, self.db.snapshot(), &self.codec, self.genesis)
    }

    // Core: llmq/snapshot.cpp:322 CQuorumSnapshotManager::StoreSnapshotForBlock
    /// `StoreSnapshotForBlock`: the rotation snapshot row, overwritten unconditionally and never
    /// erased (LQ1 §3.7.2), as a Buffered single-row batch: a presumed effect, whose WAL sync the
    /// next B1 waits for (§6.2, DEC-202), through `GuardedEngine::write_raw`. A failed evo
    /// snapshot write stops the node with one report (EV3 D21: store faults are not consensus
    /// rejects; CH7 D102).
    ///
    /// # Errors
    ///
    /// The guarded engine's: the write's fault, which has tripped the latch, or
    /// [`ErrorKind::ReadOnly`](dashd_store::ErrorKind::ReadOnly) when the latch refused it.
    pub fn store_quorum_snapshot(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), dashd_store::StoreError> {
        let mut b = self.db.batch();
        b.put(
            codec::cf("llmq_snapshot"),
            &codec::quorum_snapshot_key(llmq_type, cycle_base),
            &codec::encode_quorum_snapshot(snapshot),
        );
        self.db.write_raw(b)
    }

    // Core: evo/deterministicmns.cpp:1483 CDeterministicMNManager::WriteRepairedDiffs
    /// `WriteRepairedDiffs`: each block's `mn_diff` row overwritten in one raw batch outside every
    /// evo transaction, durable as [`Self::store_quorum_snapshot`]'s row is.
    ///
    /// # Errors
    ///
    /// A record the codec refuses, or the write's fault, reported once as the snapshot row's is.
    pub fn write_mn_diffs(
        &self,
        rows: &[(BlockHash, Arc<MnListDiffRecord>)],
    ) -> Result<(), StoreError> {
        let mut b = self.db.batch();
        for (block, record) in rows {
            let key = EvoCf::MnDiff.key(block);
            b.put(EvoCf::MnDiff.cf(), key.as_bytes(), &self.codec.encode_diff(record)?);
        }
        self.db.write_raw(b).map_err(|e| StoreError::read(write_failed(&self.db, &e).0))
    }

    // Core: llmq/snapshot.cpp:312 CQuorumSnapshotManager::GetSnapshotForBlock (its read)
    /// `GetSnapshotForBlock`'s read of the `llmq_snapshot` row, from the DB directly: the row's
    /// only writer is [`Self::store_quorum_snapshot`], outside every evo transaction. A row that
    /// does not decode reads as absent, as `CDBWrapper::Read` reports a row whose deserialization
    /// throws (`SnapshotRows`' contract).
    ///
    /// # Errors
    ///
    /// The read's fault; the guarded engine has tripped the latch.
    pub fn quorum_snapshot(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
    ) -> Result<Option<QuorumSnapshot>, StoreError> {
        let key = codec::quorum_snapshot_key(llmq_type, cycle_base);
        let row = self.db.get(codec::cf("llmq_snapshot"), &key).map_err(db_error)?;
        Ok(row.and_then(|bytes| codec::decode_quorum_snapshot(&bytes).ok()))
    }
}
