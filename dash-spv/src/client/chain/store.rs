//! The SPV store as the header chain's [`HeaderStore`]. The chain calls it inline, so every
//! chain call runs in one of the store's blocking jobs ([`StoreHandle::job`]).

use std::future::Future;
use std::sync::Arc;

use dash_chain::{BlockId, ChainMeta, HeaderRecord, HeaderStore, StoreError, Work};
use dash_consensus::Header;
use dash_kv::KvEngine;
use dash_primitives::BlockHash;

use super::no_wait::{SpvJoin, SubError};
use crate::error::{SpvError, StorageError};
use crate::storage::store::hdr::io::HdrIo;
use crate::storage::store::Store;
use crate::storage::SpvStore;

/// A shared handle to one `Store`: the client's `SpvStore`, or a test's store.
pub trait StoreHandle: Clone + Send + Sync + 'static {
    type Engine: KvEngine + 'static;
    type Io: HdrIo;

    fn store(&self) -> &Store<Self::Engine, Self::Io>;

    /// Runs `f` on the blocking pool as one of the store's jobs, where the store counts them. A
    /// job refused, by a stop or by a runtime shutting down, never ran: `ShuttingDown`. No job's
    /// join or abort handle is ever handed out, so a cancelled job only ever means a runtime
    /// shutdown. A chain subscriber's pump never awaits a job: there it fails at once.
    fn job<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> impl Future<Output = Result<T, SpvError>> + Send;
}

impl StoreHandle for SpvStore {
    type Engine = dash_kv_sqlite::SqliteEngine;
    type Io = crate::storage::store::hdr::io::OsIo;

    fn store(&self) -> &Store<Self::Engine, Self::Io> {
        self.inner()
    }

    fn job<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> impl Future<Output = Result<T, SpvError>> + Send {
        let store = self.clone();
        async move {
            super::no_wait::check()?;
            Ok(store.run(move |_| Ok(f())).await?)
        }
    }
}

impl<E: KvEngine + 'static, F: HdrIo> StoreHandle for Arc<Store<E, F>> {
    type Engine = E;
    type Io = F;

    fn store(&self) -> &Store<E, F> {
        self
    }

    async fn job<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, SpvError> {
        SpvJoin::new(tokio::task::spawn_blocking(f)).await.map_err(|e| match e {
            SubError::Stopped => SpvError::Storage(StorageError::ShuttingDown),
            e => e.into(),
        })
    }
}

/// The chain's store: the handle's `Store`, whose reads re-hash every record they return. The
/// chain reads no row below the anchor's window (`Store::chain_floor`): there each read finds
/// nothing, and no leaf or child list names one.
#[derive(Clone)]
pub struct SpvChainStore<H>(pub H);

impl<H: StoreHandle> SpvChainStore<H> {
    fn floor(&self) -> u32 {
        self.0.store().chain_floor()
    }

    /// `rec` re-hashed, when it is at or above the floor.
    fn floored(&self, rec: Option<HeaderRecord>) -> Result<Option<HeaderRecord>, StoreError> {
        let floor = self.floor();
        self.confirmed(rec.filter(|r| r.height >= floor).map(rehashed).transpose())
    }

    /// `read`, its failure confirmed and marked as the open's is (D52), unless marked already.
    fn confirmed<T>(&self, read: Result<T, StoreError>) -> Result<T, StoreError> {
        let s = self.0.store();
        if read.is_err() && *s.clearing() != Some(s.generation()) {
            if let Err(e) = crate::storage::mark_damaged_chain(s) {
                tracing::error!("confirming a header mismatch: {e}");
            }
        }
        read
    }

    /// `page`'s page from `from` with the ids of records below the floor taken out. A page whose
    /// every id is below the floor reads on past its last id, so an empty page is still the end.
    fn above_floor<T: Copy>(
        &self,
        mut from: BlockId,
        out: &mut [T],
        id: impl Fn(&T) -> BlockId,
        page: impl Fn(BlockId, &mut [T]) -> Result<usize, StoreError>,
    ) -> Result<usize, StoreError> {
        let floor = self.floor();
        loop {
            let got = page(from, out)?;
            if floor == 0 || got == 0 {
                return Ok(got);
            }
            let last = id(&out[got - 1]);
            let mut kept = 0;
            for i in 0..got {
                let t = out[i];
                if self.0.store().by_id(id(&t))?.is_none_or(|r| r.height >= floor) {
                    out[kept] = t;
                    kept += 1;
                }
            }
            match (kept, last.0.checked_add(1)) {
                (0, Some(next)) => from = BlockId(next),
                _ => return Ok(kept),
            }
        }
    }
}

/// `rec`, if its header hashes to the hash stored with it: no stored pair is served unchecked.
pub(super) fn rehashed(rec: HeaderRecord) -> Result<HeaderRecord, StoreError> {
    let computed = Header::new(rec.header).hash();
    if computed != rec.hash {
        return Err(StoreError::Corrupt(format!(
            "header {:?} at {} is stored as {:?} but hashes to {computed:?}",
            rec.id, rec.height, rec.hash
        )));
    }
    Ok(rec)
}

fn all_rehashed(recs: Vec<HeaderRecord>) -> Result<Vec<HeaderRecord>, StoreError> {
    recs.into_iter().map(rehashed).collect()
}

impl<H: StoreHandle> HeaderStore for SpvChainStore<H> {
    fn by_hash(&self, h: &BlockHash) -> Result<Option<HeaderRecord>, StoreError> {
        self.floored(self.confirmed(self.0.store().by_hash(h))?)
    }

    fn by_id(&self, id: BlockId) -> Result<Option<HeaderRecord>, StoreError> {
        self.floored(self.confirmed(self.0.store().by_id(id))?)
    }

    fn active_at(&self, height: u32) -> Result<Option<BlockId>, StoreError> {
        match height >= self.floor() {
            true => self.0.store().active_at(height),
            false => Ok(None),
        }
    }

    fn from_height(&self, h: u32) -> Result<Vec<HeaderRecord>, StoreError> {
        self.confirmed(self.0.store().from_height(h.max(self.floor())).and_then(all_rehashed))
    }

    fn leaves_from(&self, from: BlockId, out: &mut [(BlockId, Work)]) -> Result<usize, StoreError> {
        self.above_floor(from, out, |l| l.0, |from, out| self.0.store().leaves_from(from, out))
    }

    fn children_from(
        &self,
        prev: &BlockHash,
        from: BlockId,
        out: &mut [BlockId],
    ) -> Result<usize, StoreError> {
        self.above_floor(
            from,
            out,
            |&id| id,
            |from, out| self.0.store().children_from(prev, from, out),
        )
    }

    fn chain_meta(&self) -> Result<Option<ChainMeta>, StoreError> {
        self.0.store().chain_meta()
    }

    fn active_from(&self, lo: u32) -> Result<Vec<(u32, BlockId)>, StoreError> {
        self.0.store().active_from(lo.max(self.floor()))
    }

    fn walk_down(&self, from: BlockId, n: u32) -> Result<Vec<HeaderRecord>, StoreError> {
        let floor = self.floor();
        let recs = self.confirmed(self.0.store().walk_down(from, n))?;
        self.confirmed(all_rehashed(recs.into_iter().take_while(|r| r.height >= floor).collect()))
    }

    fn max_id(&self) -> Result<Option<BlockId>, StoreError> {
        self.0.store().max_id()
    }

    fn min_height(&self) -> Result<Option<u32>, StoreError> {
        Ok(self.0.store().min_height()?.map(|lo| lo.max(self.floor())))
    }
}
