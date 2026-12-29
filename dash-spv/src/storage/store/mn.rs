//! The masternode engine's rows (SB0 §9.5): [`Subscriber::Masternodes`], its locator and its
//! three tables, written as one batch and read back for the engine's `load`.

use dash_chain::AnchorState;
use dash_kv::{Cf, Commit, KvBatch, KvEngine, KvRead};
use dash_mnlist::MnWrites;

use super::checked::Checked;
use super::hdr::io::HdrIo;
use super::schema::*;
use super::{kv, refused, Result, Store, END};

/// The store's database as dash-mnlist reads it: empty while no database exists.
pub struct MnRead<'a, E>(Option<&'a Checked<E>>);

impl<E: KvRead> KvRead for MnRead<'_, E> {
    fn get(&self, cf: Cf, key: &[u8]) -> dash_kv::Result<Option<Vec<u8>>> {
        match self.0 {
            Some(db) => db.get(cf, key),
            None => Ok(None),
        }
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> dash_kv::Result<Vec<Option<Vec<u8>>>> {
        match self.0 {
            Some(db) => db.multi_get(cf, keys),
            None => Ok(vec![None; keys.len()]),
        }
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = dash_kv::Result<(Vec<u8>, Vec<u8>)>> + 'a {
        let rows: Box<dyn Iterator<Item = _> + 'a> = match self.0 {
            Some(db) => Box::new(db.iter_prefix(cf, prefix)),
            None => Box::new(std::iter::empty()),
        };
        rows
    }
}

impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Commits the engine's writes `w` and its locator `w.locator()` in one batch, naming the
    /// locator's height. A `None` locator deletes the stored one. Refused unless the anchor is
    /// Established. Nothing is written when `w` holds no row and its locator is the one stored.
    pub fn commit_mn(&self, w: MnWrites, durability: Commit) -> Result<()> {
        self.halted()?;
        self.mn_established()?;
        let s = Subscriber::Masternodes;
        let locator = w.locator().map(|(hash, height)| encode_locator(hash.as_bytes(), height));
        self.commit_naming(
            durability,
            |st, db, _| {
                st.mn_established()?;
                let mut b = db.batch();
                let stored = kv(db.get(LOCATORS, s.locator_key()))?;
                if w.is_empty() && stored.as_deref() == locator.as_ref().map(|v| v.as_slice()) {
                    return Ok((b, None, ()));
                }
                w.write_into(&mut b, Subscriber::MN_CFS);
                Self::put_locator(&mut b, s, locator);
                Ok((b, w.locator().map(|(_, height)| height), ()))
            },
            |_, ()| {},
        )
    }

    /// Deletes the engine's rows and its locator in one Durable commit, reading none of them: one
    /// may be damaged. Refused unless the anchor is Established.
    pub fn reset_mn(&self) -> Result<()> {
        self.halted()?;
        self.commit_naming(
            Commit::Durable,
            |st, db, _| {
                st.mn_established()?;
                let mut b = db.batch();
                for cf in [MN_LISTS, MN_QUORUMS, MN_SNAPSHOTS] {
                    b.delete_range(cf, &[], &END);
                }
                b.delete(LOCATORS, Subscriber::Masternodes.locator_key());
                Ok((b, None, ()))
            },
            |_, ()| {},
        )
    }

    /// The engine's rows as committed, for `MasternodeListEngine::load` over
    /// [`Subscriber::MN_CFS`].
    pub fn mn_read(&self) -> MnRead<'_, E> {
        MnRead(self.db())
    }

    fn mn_established(&self) -> Result<()> {
        match self.view().meta {
            Some(m) if m.anchor_state == AnchorState::Established => Ok(()),
            _ => Err(refused("a masternode commit before the anchor is Established")),
        }
    }
}

#[cfg(test)]
impl<F: HdrIo> Store<dash_kv::MemoryEngine, F> {
    /// Tests: the database's next write fails, and it refuses every later one.
    pub(crate) fn fail_next_write(&self) {
        if let Some(db) = self.db() {
            db.engine().inject_failure(dash_kv::ErrorKind::Io);
        }
    }
}

#[cfg(test)]
impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Tests: the database's next read fails with `kind`.
    pub(crate) fn fail_next_read(&self, kind: dash_kv::ErrorKind) {
        *super::lock(&self.db().expect("a database").fail_read) = Some((None, kind));
    }

    /// Tests: the database's next read of `cf` fails with `kind`.
    pub(crate) fn fail_next_read_of(&self, cf: Cf, kind: dash_kv::ErrorKind) {
        *super::lock(&self.db().expect("a database").fail_read) = Some((Some(cf), kind));
    }

    /// Tests: every later write is refused, as after a failed one (D18).
    pub(crate) fn refuse_writes(&self) {
        self.latch.set("a test's write failure");
    }
}

#[cfg(test)]
impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Tests: puts (`Some`) or deletes one row of the engine's tables, Durable, as no engine
    /// wrote it.
    pub(crate) fn put_mn_row(&self, cf: Cf, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        let db = self.db().ok_or_else(|| refused("no database"))?;
        let mut b = db.batch();
        match value {
            Some(v) => b.put(cf, key, v),
            None => b.delete(cf, key),
        }
        kv(db.engine().write(b, Commit::Durable))
    }
}
