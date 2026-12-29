//! The keyed rows as an index reader sees them (IX2-0): the driver's journal, as it last
//! published it, merged over the DB, as the driver's own reads merge it.

use std::iter::Peekable;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::vec::IntoIter;

use arc_swap::ArcSwap;
use dashd_store::{Cf, KvEngine, KvRead};
use imbl::Vector;

use super::SubscriberError;
use super::data::{KeyValue, Row, RowClass, RowSchema};
use super::driver::read_err;
use crate::store::{GuardedEngine, GuardedRead};

/// A read's attempts before keyed DB writes under every one of them fail it.
const ATTEMPTS: u32 = 64;

/// The reads of one journal that walk it before the next one sorts it: a sort costs 8 to 19 walks.
const WALKS: u32 = 16;

/// The journal's keyed rows, one shared slice per entry, oldest first, and the count of the
/// commits and rewinds that have begun writing keyed rows to the DB.
#[derive(Debug, Default)]
pub(super) struct Published {
    db_epoch: u64,
    entries: Vector<Arc<Vec<Row>>>,
    sorted: Arc<Sorted>,
}

/// One journal's rows by their keys' [`head`]s, made once [`WALKS`] reads have walked it: a journal
/// with few reads never pays for a sort.
#[derive(Debug, Default)]
struct Sorted {
    walks: AtomicU32,
    /// `(head, entry, row)`, so a key's oldest row comes first.
    by_head: OnceLock<Vec<(u64, u32, u32)>>,
}

/// A key's first eight bytes, zero-padded: in key order, but one head can stand for many keys.
fn head(key: &[u8]) -> u64 {
    let mut head = [0; 8];
    let n = key.len().min(8);
    head[..n].copy_from_slice(&key[..n]);
    u64::from_be_bytes(head)
}

/// The largest head of a key starting with `prefix`.
fn last_head(prefix: &[u8]) -> u64 {
    head(prefix) | u64::MAX.checked_shr(8 * prefix.len() as u32).unwrap_or(0)
}

impl Published {
    /// The next snapshot: `edit` applied to the entries, the epoch kept.
    pub(super) fn next(&self, edit: impl FnOnce(&mut Vector<Arc<Vec<Row>>>)) -> Self {
        let mut entries = self.entries.clone();
        edit(&mut entries);
        Self {
            db_epoch: self.db_epoch,
            entries,
            sorted: Arc::default(),
        }
    }

    /// The next snapshot before a keyed DB write: the same entries, the epoch bumped.
    pub(super) fn next_epoch(&self) -> Self {
        Self {
            db_epoch: self.db_epoch + 1,
            entries: self.entries.clone(),
            sorted: Arc::clone(&self.sorted),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The rows by head, or `None` for a read that is to walk the entries.
    fn by_head(&self) -> Option<&[(u64, u32, u32)]> {
        let sorted = &*self.sorted;
        if sorted.by_head.get().is_none() && sorted.walks.fetch_add(1, Ordering::Relaxed) < WALKS {
            return None;
        }
        Some(sorted.by_head.get_or_init(|| {
            let mut rows = Vec::with_capacity(self.entries.iter().map(|e| e.len()).sum());
            for (i, e) in (0u32..).zip(&self.entries) {
                rows.extend((0u32..).zip(e.iter()).map(|(j, r)| (head(r.key()), i, j)));
            }
            rows.sort_unstable();
            rows
        }))
    }

    /// Rows holding every row whose key starts with `prefix`, is at least `from` and, with
    /// `until`, at most `until`, a key's oldest first. Others can come with them.
    fn candidates(
        &self,
        prefix: &[u8],
        from: &[u8],
        until: Option<&[u8]>,
    ) -> impl DoubleEndedIterator<Item = &Row> {
        let by_head = self.by_head();
        let walked = by_head.is_none().then(|| self.entries.iter().flat_map(|e| e.iter()));
        let rows = by_head.unwrap_or_default();
        let rows = &rows[rows.partition_point(|&(h, ..)| h < head(from))..];
        let last = until.map_or(u64::MAX, head).min(last_head(prefix));
        let found = rows[..rows.partition_point(|&(h, ..)| h <= last)]
            .iter()
            .map(|&(_, entry, row)| &self.entries[entry as usize][row as usize]);
        walked.into_iter().flatten().chain(found)
    }
}

/// `key`'s value in `cf` after `rows`, a key's oldest first: `Some` of the value, or of `None` for
/// a delete, when a row holds the key.
fn journal_value<'a>(
    rows: impl DoubleEndedIterator<Item = &'a Row>,
    cf: Cf,
    key: &[u8],
) -> Option<Option<Vec<u8>>> {
    rows.rev().find(|r| r.cf() == cf && r.key() == key).map(|r| match r {
        Row::Put(_, _, v) => Some(v.clone()),
        Row::Delete(..) => None,
    })
}

/// A point read: a keyed column family's journal value, else the DB's. `rows` hold every journal
/// row with the key, oldest first, among others.
pub(super) fn merged_read<'a, E: KvEngine>(
    engine: &GuardedEngine<E>,
    keyed: bool,
    rows: impl DoubleEndedIterator<Item = &'a Row>,
    cf: Cf,
    key: &[u8],
) -> Result<Option<Vec<u8>>, SubscriberError> {
    if keyed && let Some(v) = journal_value(rows, cf, key) {
        return Ok(v);
    }
    engine.read(cf, key).map_err(|e| read_err(engine, e.store_error()))
}

/// The DB's rows with `prefix`, with a keyed column family's journal rows applied, in key order.
/// `journal` holds every journal row in that range, a key's oldest first, among others.
pub(super) fn merged_scan<'a, R: KvRead + GuardedRead>(
    reader: &R,
    keyed: bool,
    journal: impl Iterator<Item = &'a Row>,
    cf: Cf,
    prefix: &[u8],
) -> Result<Vec<KeyValue>, SubscriberError> {
    let mut rows = Vec::new();
    merged_visit(reader, keyed, journal, cf, prefix, prefix, None, &mut |k, v| {
        rows.push((k.to_vec(), v.to_vec()));
    })?;
    Ok(rows)
}

/// Lends [`merged_scan`]'s rows from `from` on and through `until`, if given, to `visit`. The DB scan
/// stops at its first key above `until`.
#[allow(clippy::too_many_arguments)]
fn merged_visit<'a, R: KvRead + GuardedRead>(
    reader: &R,
    keyed: bool,
    journal: impl Iterator<Item = &'a Row>,
    cf: Cf,
    prefix: &[u8],
    from: &[u8],
    until: Option<&[u8]>,
    visit: &mut dyn FnMut(&[u8], &[u8]),
) -> Result<(), SubscriberError> {
    let below = |k: &[u8]| until.is_none_or(|u| k <= u);
    let wanted = |k: &[u8]| k.starts_with(prefix) && k >= from && below(k);
    let changes = journal.filter(|r| keyed && r.cf() == cf && wanted(r.key())).collect();
    let mut merge = Merge::new(changes);
    reader
        .visit_prefix_from(cf, prefix, from, &mut |k, v| {
            if !below(k) {
                return ControlFlow::Break(());
            }
            merge.stored(k, v, visit);
            ControlFlow::Continue(())
        })
        .map_err(|e| read_err(reader.engine(), &e))?;
    merge.rest(visit);
    Ok(())
}

/// Stored rows, given in key order, with changes applied.
struct Merge<'a> {
    /// The newest of each key, in key order.
    changes: Peekable<IntoIter<&'a Row>>,
}

impl<'a> Merge<'a> {
    /// `changes` has a key's oldest first.
    fn new(mut changes: Vec<&'a Row>) -> Self {
        changes.reverse();
        changes.sort_by_key(|r| r.key());
        changes.dedup_by_key(|r| r.key());
        Self {
            changes: changes.into_iter().peekable(),
        }
    }

    fn stored(&mut self, key: &[u8], value: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) {
        while let Some(change) = self.changes.next_if(|change| change.key() < key) {
            put(change, visit);
        }
        match self.changes.next_if(|change| change.key() == key) {
            Some(change) => put(change, visit),
            None => visit(key, value),
        }
    }

    fn rest(self, visit: &mut dyn FnMut(&[u8], &[u8])) {
        self.changes.for_each(|change| put(change, visit));
    }
}

fn put(change: &Row, visit: &mut dyn FnMut(&[u8], &[u8])) {
    if let Row::Put(_, key, value) = change {
        visit(key, value);
    }
}

/// An index reader's view of a subscriber's rows (IX2-0): a keyed column family's reads merge
/// the driver's journal, as last published, newest entry first, over the DB, as
/// [`SubscriberDriver::read`](super::SubscriberDriver::read) does; a journal delete hides the
/// DB's row. Every other column family reads the DB alone. The driver publishes an entry before
/// `best_block()` reports its block, and drops it only once a commit has made its rows durable or
/// a disconnect has removed them, so a block's keyed rows are readable here once `best_block()`
/// reports it.
///
/// Only a commit or a rewind writes keyed rows to the DB, and the driver bumps a DB epoch, kept
/// with the published journal, just before each of those writes. A keyed point read takes the
/// published journal, reads the DB, and is retried if the epoch moved in between, a bounded number
/// of times. A keyed scan instead takes a DB snapshot after loading the journal, rechecks the
/// epoch before scanning, and reads through that snapshot; the retry covers only the snapshot's
/// creation, however long the scan takes. When the epoch did not move, any keyed write the DB read
/// or snapshot saw began before the read took the journal. That journal is then the one published
/// after the write, or the one the write drains: a commit's drained entries hold the rows it
/// writes, so they merge to the same state over the DB before or after it, and a rewind finds the
/// journal already empty. A connect or an above-L disconnect changes only the journal, so a read
/// across one returns the state before it, with no retry.
///
/// A keyed scan pins its DB snapshot until the scan ends, and the DB keeps every row version the
/// snapshot can see until then. Each attempt also holds the journal it took until the attempt ends
/// (and through the scan for a winning attempt), so keyed journal rows can use one journal's worth
/// per read in flight beyond the journal the driver counts. A journal that is read often
/// also holds a sorted list of its rows, 16 bytes a row.
pub struct KeyedView<E> {
    engine: Arc<GuardedEngine<E>>,
    journal: Arc<ArcSwap<Published>>,
    schema: &'static RowSchema,
}

impl<E> Clone for KeyedView<E> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            journal: Arc::clone(&self.journal),
            schema: self.schema,
        }
    }
}

impl<E> std::fmt::Debug for KeyedView<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyedView").field("entries", &self.journal.load().len()).finish()
    }
}

impl<E: KvEngine> KeyedView<E> {
    pub(super) fn new(
        engine: Arc<GuardedEngine<E>>,
        journal: Arc<ArcSwap<Published>>,
        schema: &'static RowSchema,
    ) -> Self {
        Self {
            engine,
            journal,
            schema,
        }
    }

    /// The subscriber's engine, for reads of the DB alone.
    pub fn engine(&self) -> &Arc<GuardedEngine<E>> {
        &self.engine
    }

    /// The row at `key` in `cf`.
    ///
    /// # Errors
    ///
    /// A store failure, or a keyed read the driver published under on every attempt.
    pub fn read(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>, SubscriberError> {
        if self.schema.class(cf) != RowClass::Keyed {
            return merged_read(&self.engine, false, std::iter::empty(), cf, key);
        }
        self.stable(|p| merged_read(&self.engine, true, p.candidates(key, key, None), cf, key))
    }

    /// [`read`](Self::read) over a prefix, in key order.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn iter_prefix(&self, cf: Cf, prefix: &[u8]) -> Result<Vec<KeyValue>, SubscriberError> {
        self.iter_range(cf, prefix, prefix, None)
    }

    /// The rows of [`visit_range`](Self::visit_range).
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn iter_range(
        &self,
        cf: Cf,
        prefix: &[u8],
        from: &[u8],
        until: Option<&[u8]>,
    ) -> Result<Vec<KeyValue>, SubscriberError> {
        let mut rows = Vec::new();
        self.visit_range(cf, prefix, from, until, &mut |k, v| rows.push((k.to_vec(), v.to_vec())))?;
        Ok(rows)
    }

    /// Lends to `visit` [`iter_prefix`](Self::iter_prefix)'s rows whose key is at least `from` and,
    /// with `until`, at most `until`, in key order. The DB scan stops at its first key above
    /// `until`. After an error, `visit` has had some of the rows.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn visit_range(
        &self,
        cf: Cf,
        prefix: &[u8],
        from: &[u8],
        until: Option<&[u8]>,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<(), SubscriberError> {
        if self.schema.class(cf) != RowClass::Keyed {
            let none = std::iter::empty();
            return merged_visit(&*self.engine, false, none, cf, prefix, from, until, visit);
        }
        let (journal, snap) = self.stable(|p| Ok((p, self.engine.snapshot())))?;
        let rows = journal.candidates(prefix, from, until);
        merged_visit(&snap, true, rows, cf, prefix, from, until, visit)
    }

    /// `read` over one published journal, run again while the DB epoch when it returns differs
    /// from the journal's, at most [`ATTEMPTS`] times.
    fn stable<T>(
        &self,
        read: impl Fn(Arc<Published>) -> Result<T, SubscriberError>,
    ) -> Result<T, SubscriberError> {
        for _ in 0..ATTEMPTS {
            let journal = self.journal.load_full();
            let epoch = journal.db_epoch;
            let out = read(journal)?;
            if self.journal.load().db_epoch == epoch {
                return Ok(out);
            }
        }
        Err(SubscriberError::Data(format!(
            "a keyed read met a commit or rewind on each of {ATTEMPTS} attempts"
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;

    /// Keys on both sides of a head's eight bytes, over few enough values to repeat.
    fn key() -> impl Strategy<Value = Vec<u8>> {
        let byte = prop_oneof![Just(0u8), Just(1), Just(0xff)];
        (0usize..3, prop::collection::vec(byte, 0..4))
            .prop_map(|(shared, tail)| [vec![7; [0, 6, 8][shared]], tail].concat())
    }

    fn row() -> impl Strategy<Value = Row> {
        let cf = || (1u16..3).prop_map(Cf::new);
        prop_oneof![
            (cf(), key(), any::<u8>()).prop_map(|(cf, k, v)| Row::Put(cf, k, vec![v])),
            (cf(), key()).prop_map(|(cf, k)| Row::Delete(cf, k)),
        ]
    }

    /// The rows with a prefix in a range of keys, by key and then age, as a walk over every entry
    /// finds them.
    fn walked<'a>(
        rows: impl Iterator<Item = &'a Row>,
        cf: Cf,
        prefix: &[u8],
        from: &[u8],
        until: Option<&[u8]>,
    ) -> Vec<&'a Row> {
        let mut rows: Vec<_> = rows
            .filter(|r| r.cf() == cf && r.key().starts_with(prefix) && r.key() >= from)
            .filter(|r| until.is_none_or(|u| r.key() <= u))
            .collect();
        rows.sort_by_key(|r| r.key());
        rows
    }

    #[test]
    fn a_prefix_ends_at_its_last_head() {
        assert_eq!(last_head(&[]), u64::MAX);
        assert_eq!(last_head(&[1, 0xff]), 0x01ff_ffff_ffff_ffff);
        assert_eq!(last_head(&[1; 7]), 0x0101_0101_0101_01ff);
        assert_eq!(last_head(&[1; 8]), 0x0101_0101_0101_0101);
        assert_eq!(last_head(&[1; 9]), 0x0101_0101_0101_0101);
    }

    /// A journal is sorted once, by the read after [`WALKS`] walks. A new epoch keeps the count and
    /// the list, and a new entry starts over.
    #[test]
    fn a_journal_is_sorted_after_its_walks() {
        let entry =
            Arc::new(vec![Row::Delete(Cf::new(1), vec![2]), Row::Delete(Cf::new(1), vec![1])]);
        let first = Published::default().next(|v| v.push_back(Arc::clone(&entry)));
        for _ in 1..WALKS {
            assert!(first.by_head().is_none());
        }
        let bumped = first.next_epoch();
        assert!(bumped.by_head().is_none());
        let list = bumped.by_head().expect("sorted").as_ptr();
        assert_eq!(first.by_head().expect("kept").as_ptr(), list);
        assert_eq!(first.candidates(&[1], &[1], None).count(), 1);
        assert!(first.next(|v| v.push_back(entry)).by_head().is_none());
    }

    proptest! {
        /// The candidates for a scan hold every row a walk over the journal finds, a key's oldest
        /// first, before and after the journal is sorted; then none are outside the scan's heads.
        #[test]
        fn candidates_hold_the_journals_rows(
            entries in prop::collection::vec(prop::collection::vec(row(), 0..6), 0..12),
            prefix in key(),
            from in key(),
            until in prop::option::of(key()),
        ) {
            let published = Published::default().next(|v| v.extend(entries.into_iter().map(Arc::new)));
            let all = || published.entries.iter().flat_map(|e| e.iter());
            let until = until.as_deref();
            let found = || published.candidates(&prefix, &from, until);
            for walks in [0, WALKS] {
                published.sorted.walks.store(walks, Ordering::Relaxed);
                prop_assert!(published.sorted.by_head.get().is_none());
                for cf in [Cf::new(1), Cf::new(2)] {
                    prop_assert_eq!(
                        walked(found(), cf, &prefix, &from, until),
                        walked(all(), cf, &prefix, &from, until)
                    );
                    prop_assert_eq!(
                        journal_value(published.candidates(&from, &from, None), cf, &from),
                        journal_value(all(), cf, &from)
                    );
                }
            }
            let heads = head(&from)..=until.map_or(u64::MAX, head).min(last_head(&prefix));
            prop_assert!(found().all(|r| heads.contains(&head(r.key()))));
        }

        /// The merge leaves what writing the changes one by one over the stored rows leaves.
        #[test]
        fn a_merge_applies_the_changes_in_turn(
            stored in prop::collection::btree_map(key(), prop::collection::vec(any::<u8>(), 1), 0..12),
            changes in prop::collection::vec(row(), 0..64),
        ) {
            let mut want: BTreeMap<_, _> = stored.clone();
            for r in &changes {
                match r {
                    Row::Put(_, k, v) => want.insert(k.clone(), v.clone()),
                    Row::Delete(_, k) => want.remove(k),
                };
            }
            let mut merged = Vec::new();
            let mut visit = |k: &[u8], v: &[u8]| merged.push((k.to_vec(), v.to_vec()));
            let mut merge = Merge::new(changes.iter().collect());
            stored.iter().for_each(|(k, v)| merge.stored(k, v, &mut visit));
            merge.rest(&mut visit);
            prop_assert_eq!(merged, want.into_iter().collect::<Vec<_>>());
        }
    }
}
