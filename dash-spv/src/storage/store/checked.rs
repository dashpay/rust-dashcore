//! The store's engine, as every read of the store goes through it (D52). A read the engine
//! refuses as damaged ([`ErrorKind::Corruption`]) is noted; the job that made it, once it holds no
//! lock and no scan, reads again and marks the store (`block_headers::mark_refused`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use dash_kv::{Cf, ErrorKind, KvEngine, KvRead, Result, StoreError};

use super::lock;

/// An engine that notes the reads it refuses. It does not deref to the engine: a read there would
/// go unnoted, and in a module that does not import [`KvRead`] nothing would show it.
pub struct Checked<E> {
    db: E,
    /// The store's.
    generation: Arc<AtomicU64>,
    refused: Mutex<Vec<Refused>>,
    /// Tests: the next read, of this column family if one is named, fails with this kind.
    #[cfg(test)]
    pub(crate) fail_read: Mutex<Option<(Option<Cf>, ErrorKind)>>,
}

/// A read refused as damaged.
#[derive(Debug)]
pub(crate) struct Refused {
    /// Its job's thread: another job must not judge it before its own has handled the error.
    thread: ThreadId,
    /// The store's generation before the read.
    pub(crate) generation: u64,
    pub(crate) error: String,
    cf: Cf,
    read: Read,
}

#[derive(Debug)]
enum Read {
    Keys(Vec<Vec<u8>>),
    Prefix(Vec<u8>),
}

impl<E> Checked<E> {
    pub(super) fn new(db: E, generation: Arc<AtomicU64>) -> Self {
        Self {
            db,
            generation,
            refused: Mutex::default(),
            #[cfg(test)]
            fail_read: Mutex::default(),
        }
    }

    /// The calling thread's refused reads, taken.
    pub(super) fn take_refused(&self) -> Vec<Refused> {
        let me = std::thread::current().id();
        lock(&self.refused).extract_if(.., |r| r.thread == me).collect()
    }

    fn note(&self, generation: u64, e: &StoreError, cf: Cf, read: impl FnOnce() -> Read) {
        if e.kind() == Some(ErrorKind::Corruption) {
            lock(&self.refused).push(Refused {
                thread: std::thread::current().id(),
                generation,
                error: e.to_string(),
                cf,
                read: read(),
            });
        }
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn injected(&self, cf: Cf) -> Result<()> {
        match lock(&self.fail_read).take_if(|(only, _)| only.is_none_or(|c| c == cf)) {
            Some((_, kind)) => Err(StoreError::engine("test", kind, "injected read failure")),
            None => Ok(()),
        }
    }

    #[cfg(not(test))]
    #[inline(always)]
    fn injected(&self, _: Cf) -> Result<()> {
        Ok(())
    }
}

impl<E: KvRead> Checked<E> {
    /// Makes `refused`'s read once more.
    pub(super) fn read_again(&self, refused: &Refused) -> Result<()> {
        self.injected(refused.cf)?;
        match &refused.read {
            Read::Keys(keys) => {
                let keys: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
                self.db.multi_get(refused.cf, &keys).map(drop)
            }
            Read::Prefix(prefix) => {
                self.db.iter_prefix(refused.cf, prefix).try_for_each(|r| r.map(drop))
            }
        }
    }
}

impl<E: KvEngine> Checked<E> {
    /// The engine itself, for writes and its read caches.
    pub(super) fn engine(&self) -> &E {
        &self.db
    }

    pub(super) fn batch(&self) -> E::Batch {
        self.db.batch()
    }
}

impl<E: KvRead> KvRead for Checked<E> {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let generation = self.generation();
        self.injected(cf)
            .and_then(|()| self.db.get(cf, key))
            .inspect_err(|e| self.note(generation, e, cf, || Read::Keys(vec![key.to_vec()])))
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        let generation = self.generation();
        self.injected(cf).and_then(|()| self.db.multi_get(cf, keys)).inspect_err(|e| {
            self.note(generation, e, cf, || Read::Keys(keys.iter().map(|k| k.to_vec()).collect()))
        })
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        let generation = self.generation();
        let scanned = prefix.to_vec();
        self.db.iter_prefix(cf, prefix).map(move |r| {
            r.inspect_err(|e| self.note(generation, e, cf, || Read::Prefix(scanned.clone())))
        })
    }
}
