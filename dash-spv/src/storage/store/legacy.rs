//! The height-indexed writes and reads of dash-spv's storage traits, on SB14's layout.
//!
//! - **Appends** at the tip + 1 (or anywhere on an empty store) go into the segment files under
//!   the lookup lock alone (D16), after D6's stored-header check. Their ids extend the open run
//!   (D5); nothing reaches SQLite.
//! - **An overwrite** (headers at or below the tip that differ from the active ones) lowers the
//!   tip to the first differing height (D7) and activates the new headers there, followed by the
//!   old records above them (re-activated with their ids): an overwrite below the top keeps the
//!   heights above it, as SB13 and v2 did.
//! - **A truncation** lowers the tip (D7): the records above it move off-chain, as every branch
//!   is kept (SB0 §4.4).
//! - A header already stored keeps its record and id at its height (re-activated if it is
//!   off-chain); at another height it is refused.

use std::collections::HashSet;

use dash_chain::{BlockId, Work};
use dash_kv::{Commit, KvBatch, KvEngine, KvRead};
use dash_types::Numeric as _;
use dashcore::block::Header as CoreHeader;
use dashcore::consensus::deserialize;

use super::hdr::index::HEIGHT_CAP;
use super::hdr::io::HdrIo;
use super::hdr::slot::Committed;
use super::hdr::{proof, rec_hash, rec_header, rec_prev, time_and_bits};
use super::lower::{Activate, Cap};
use super::schema::*;
use super::{
    chain_meta, id_height_in, kv, lock, put_meta, put_runs, refused, scan, sub_cf, Bounds, ByHash,
    Error, HdrWriter, Point, Result, Store, END,
};

/// A header as the legacy traits store it: its (trusted) hash and its 80 bytes.
pub type RawHeader = ([u8; 32], [u8; 80]);

/// Core's `GetSkipHeight`.
// Core: chain.cpp:86-95 GetSkipHeight (and :83 InvertLowestOne)
pub(crate) fn skip_height(height: u32) -> u32 {
    let invert_lowest_one = |n: u32| n & n.wrapping_sub(1);
    if height < 2 {
        return 0;
    }
    match height & 1 {
        1 => invert_lowest_one(invert_lowest_one(height - 1)) + 1,
        _ => invert_lowest_one(height),
    }
}

fn on_chain_store(what: &str) -> Error {
    refused(format!("{what} on a header chain's store"))
}

/// The heights a legacy truncation keeps, under the legacy rule: nothing above the top is a
/// no-op, below the lowest stored height is refused.
fn truncation(bounds: Bounds, h: u32, what: &str) -> Result<Option<Bounds>> {
    match (bounds.lo, bounds.hi) {
        (Some(lo), Some(hi)) if h < hi => match h < lo {
            true => Err(refused(format!("{what}: truncate_above({h}) below start height ({lo})"))),
            false => Ok(Some(bounds.truncated(h))),
        },
        _ => Ok(None),
    }
}

impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Stores active headers without a gap, extending or overwriting the range.
    /// An adjacent batch below the start prepends; the first write sets the start.
    /// Refused on a store a reset wrote: the header chain writes every header there.
    pub fn put_headers(&self, start: u32, headers: &[RawHeader]) -> Result<()> {
        // D18: lock-free, so the fast path keeps the lookup lock alone (D16).
        self.halted()?;
        let Some(last) = (headers.len() as u32).checked_sub(1) else {
            return Ok(());
        };
        let end = start
            .checked_add(last)
            .filter(|&e| e < HEIGHT_CAP)
            .ok_or_else(|| refused(format!("headers at {start} reach height 2^24 (D3)")))?;
        let mut own: HashSet<[u8; 32], ByHash> =
            HashSet::with_capacity_and_hasher(headers.len(), Default::default());
        for (i, (hash, _)) in headers.iter().enumerate() {
            if !own.insert(*hash) {
                return Err(refused(format!(
                    "header {:?} repeats at {} in one write",
                    dash_primitives::BlockHash::from(*hash),
                    start + i as u32
                )));
            }
        }
        self.reach(Point::AppendUnlocked);
        if self.try_append(start, headers)? {
            return Ok(());
        }
        let mut hw = self.hw();
        self.put_slow(&mut hw, start, end, headers)
    }

    /// The fast path (D16): an append at the tip + 1 (any height on an empty store) none of
    /// whose headers is stored, under the lookup lock and no writer lock. The view's read lock,
    /// taken first, keeps the `chain` marker as checked until the append lands. `false`: an
    /// overwrite, or a stored header to re-activate (the writer mutex's path).
    fn try_append(&self, start: u32, headers: &[RawHeader]) -> Result<bool> {
        let view = self.rows_read();
        if view.chain {
            return Err(on_chain_store("put_headers"));
        }
        let mut h = self.hdr();
        // Again under the lock: a write under it may have latched since `put_headers` checked.
        self.halted()?;
        match (h.start, h.tip) {
            (_, Some(t)) if start == t + 1 => {}
            (_, None) => {}
            (Some(lo), Some(_))
                if start < lo && start.checked_add(headers.len() as u32) == Some(lo) =>
            {
                return Ok(false)
            }
            (Some(lo), Some(t)) if start < lo || start > t + 1 => {
                return Err(refused(format!(
                    "headers at {start} leave a gap in the stored {lo}..={t}"
                )));
            }
            _ => return Ok(false),
        }
        // D6: a linked run on a linked store, onto a tip, needs only the `hdr_prev(tip)` probe.
        let linked_run = h.linked && h.tip.is_some() && h.links(headers);
        if linked_run && h.offchain > 0 {
            let db =
                self.db().ok_or_else(|| Error::Corrupt("off-chain records, no database".into()))?;
            let rows: Vec<_> = kv(db.iter_prefix(HDR_PREV, &h.tip_hash).collect())?;
            for (k, _) in rows {
                let id = trailing_id("hdr_prev", &k)?;
                if kv(db.get(HDR, &id_key(id)))?
                    .is_some_and(|v| v.get(..32) == Some(&headers[0].0[..]))
                {
                    return Ok(false);
                }
            }
        }
        if !linked_run {
            for (i, (hash, _)) in headers.iter().enumerate() {
                let at = start + i as u32;
                if let Some(stored) = h.find(hash)? {
                    return Err(stored_elsewhere(hash, stored, at));
                }
                if h.offchain > 0 {
                    let db = self
                        .db()
                        .ok_or_else(|| Error::Corrupt("off-chain records, no database".into()))?;
                    match id_height_in(db, hash)? {
                        Some((_, height)) if height != at => {
                            return Err(stored_elsewhere(hash, height, at));
                        }
                        Some(_) => return Ok(false),
                        None => {}
                    }
                }
            }
        }
        let mut tip = h.tip;
        // Only the first header can start a run; it is undone if no header lands.
        let saved = h.runs.open().is_none().then(|| h.runs.clone());
        for i in 0..headers.len() as u32 {
            h.runs.append(start + i, tip);
            tip = Some(start + i);
        }
        // A failure part way leaves memory ahead of the files: it latches (D18), so no slot
        // covers it and nothing lowers until a reopen. The runs cover exactly what landed, so
        // lookups keep working.
        let appended = h.append(start, headers);
        if appended.is_err() && h.tip.is_none_or(|t| t < start) {
            if let Some(runs) = saved {
                h.runs = runs;
            }
        }
        h.note(appended)?;
        drop(view);
        Ok(true)
    }

    /// The writer mutex's path: an overwrite (D7), or an append that re-activates stored
    /// headers. Everything is checked before anything changes.
    fn put_slow(
        &self,
        hw: &mut HdrWriter<F>,
        start: u32,
        end: u32,
        headers: &[RawHeader],
    ) -> Result<()> {
        self.halted()?;
        self.legacy_writable("put_headers")?;
        let (lo, tip) = {
            let h = self.hdr();
            (h.start, h.tip)
        };
        if lo.is_some_and(|lo| start < lo) {
            return self.prepend_headers(hw, start, headers);
        }
        if let (Some(lo), Some(t)) = (lo, tip) {
            if start < lo || start > t + 1 {
                return Err(refused(format!(
                    "headers at {start} leave a gap in the stored {lo}..={t}"
                )));
            }
        }
        // The first height whose header differs from the active one.
        let mut f = None;
        if let Some(t) = tip {
            let mut h = self.hdr();
            for at in start..=end.min(t) {
                if h.hash_at(at)? != headers[(at - start) as usize].0 {
                    f = Some(at);
                    break;
                }
            }
        }
        let (from, lowered) = match (f, tip) {
            (Some(f), _) => (f, true),
            (None, Some(t)) if end <= t => return Ok(()),
            (None, Some(t)) => (t + 1, false),
            (None, None) => (start, false),
        };
        let db = self.db();
        let mut list = Vec::with_capacity((end - from + 1) as usize);
        for at in from..=end {
            let (hash, header) = headers[(at - start) as usize];
            let active = self.hdr().find(&hash)?;
            let a = match active {
                Some(s) if s != at => return Err(stored_elsewhere(&hash, s, at)),
                Some(s) => Activate {
                    hash,
                    header,
                    id: self.active_id(s).map(|id| id.0),
                    stored: true,
                    row: None,
                },
                None => match db.map(|db| id_height_in(db, &hash)).transpose()?.flatten() {
                    Some((_, height)) if height != at => {
                        return Err(stored_elsewhere(&hash, height, at));
                    }
                    Some((id, _)) => Activate {
                        hash,
                        header,
                        id: Some(id.0),
                        stored: true,
                        row: None,
                    },
                    None => Activate {
                        hash,
                        header,
                        id: None,
                        stored: false,
                        row: None,
                    },
                },
            };
            list.push(a);
        }
        // An overwrite below the top keeps the old records above it, re-activated.
        if let (true, Some(t)) = (lowered, tip) {
            for at in end + 1..=t {
                let (r, id) = {
                    let mut h = self.hdr();
                    (h.rec(at)?, h.runs.id_at(at, t).expect("active"))
                };
                let row = match lock(&self.overrides).contains(&id) {
                    true => self.stored_row(dash_chain::BlockId(id))?,
                    false => None,
                };
                list.push(Activate {
                    hash: rec_hash(&r),
                    header: rec_header(&r),
                    id: Some(id),
                    stored: true,
                    row,
                });
            }
        }
        if lowered {
            self.lower(hw, from)?;
        }
        let a = self.activate(hw, from, &list)?;
        self.commit_activation(hw, a, Commit::Buffered, |_| {})
    }

    fn prepend_headers(
        &self,
        hw: &mut HdrWriter<F>,
        start: u32,
        headers: &[RawHeader],
    ) -> Result<()> {
        self.halted()?;
        let (old_start, offchain, prev) = {
            let mut h = self.hdr();
            let old_start = h.start.ok_or_else(|| refused("prepend on an empty store"))?;
            let tip = h.tip.ok_or_else(|| refused("prepend on an empty store"))?;
            if start.checked_add(headers.len() as u32) != Some(old_start) {
                return Err(refused("prepend must end immediately below the stored start"));
            }
            h.runs
                .prepend_ids(headers.len() as u32, tip)
                .ok_or_else(|| refused("prepend exhausts header ids"))?;
            // A start override also sets this anchor; the check is defensive.
            if h.anchor.is_some() {
                return Err(refused("prepend on an absolute-work anchor"));
            }
            (old_start, h.offchain, rec_prev(&h.rec(old_start)?))
        };
        if !lock(&self.overrides).is_empty() {
            return Err(refused("prepend on a store with header overrides"));
        }
        let db = self.db();
        if offchain > 0 {
            let db = db.ok_or_else(|| Error::Corrupt("off-chain records without SQLite".into()))?;
            if let Some(k) = kv(scan::first_key(db, HDR_H))? {
                let height = k.get(..4).ok_or_else(|| Error::Corrupt("short hdr_h key".into()))?;
                if read_u32("hdr_h height", height)? < old_start {
                    return Err(refused("prepend on a store with context below its start"));
                }
            }
        }
        let mut checked: Vec<RawHeader> = Vec::with_capacity(headers.len());
        let mut work = Work::from_u64(0);
        let mut time = 0;
        for (i, (given, bytes)) in headers.iter().enumerate() {
            let header: CoreHeader = deserialize(bytes)
                .map_err(|e| refused(format!("invalid prepended header: {e}")))?;
            let hash = header.block_hash().to_byte_array();
            if hash != *given {
                return Err(refused("prepended header hash differs from its bytes"));
            }
            if i > 0 && bytes[4..36] != checked[i - 1].0 {
                return Err(refused("prepended headers do not link"));
            }
            if self.hdr().find(&hash)?.is_some()
                || (offchain > 0
                    && db.map(|db| id_height_in(db, &hash)).transpose()?.flatten().is_some())
            {
                return Err(refused("prepended header is already stored"));
            }
            work += proof(bytes);
            time = time.max(time_and_bits(bytes).0);
            checked.push((hash, *bytes));
        }
        if checked.last().map(|h| h.0) != Some(prev) {
            return Err(refused("prepended headers do not join the stored start"));
        }
        if offchain > 0 {
            let db = db.ok_or_else(|| Error::Corrupt("off-chain records without SQLite".into()))?;
            for entry in db.iter_prefix(HDR_H, &be32(old_start)) {
                let (key, _) = kv(entry)?;
                let id = trailing_id("hdr_h", &key)?;
                let bytes = kv(db.get(HDR, &id_key(id)))?
                    .ok_or_else(|| Error::Corrupt("hdr_h names a missing record".into()))?;
                if prev_of(&decode_row(id.0, &bytes)?) != prev {
                    return Err(refused("off-chain root does not share the prepended ancestry"));
                }
            }
        }
        self.reach(Point::PrependChecked);
        let db = self.db_create(hw)?;
        let done = self.hdr().prepend(start, &checked);
        if matches!(done, Err(Error::Refused(_))) {
            return done;
        }
        hw.poison(done)?;
        self.reach(Point::PrependPublished);
        let done = (|| -> Result<()> {
            let raised = self.raise_files(hw, false)?;
            let slot = Self::next_slot(hw, raised.committed);
            let mut w = self.lease();
            let _fence = self.fence();
            let mut b = db.batch();
            b.put(META, meta_key::HDR_MARKER, &slot.encode());
            let runs =
                raised.runs.ok_or_else(|| Error::Corrupt("prepend snapshot has no runs".into()))?;
            put_runs(&mut b, &runs);
            let mut meta = chain_meta(self.rows_read().meta, &self.hdr())
                .ok_or_else(|| Error::Corrupt("prepend lost chain metadata".into()))?;
            meta.anchor = (checked[0].0.into(), start);
            meta.next_id = BlockId(runs.issued(raised.committed.tip()));
            let snapshot_tip = raised
                .committed
                .tip()
                .ok_or_else(|| Error::Corrupt("empty prepend snapshot".into()))?;
            meta.tip = BlockId(
                runs.id_at(snapshot_tip, snapshot_tip)
                    .ok_or_else(|| Error::Corrupt("prepend tip has no id".into()))?,
            );
            meta.best_header = meta.tip;
            put_meta(&mut b, &meta);
            if offchain > 0 {
                for row in db.iter_prefix(HDR, &[]) {
                    let (k, v) = kv(row)?;
                    let mut row = decode_row(read_u32("hdr id", &k)?, &v)?;
                    row.chain_work = (Work::from_bendian(row.chain_work) + work).to_bendian();
                    row.time_max = row.time_max.max(time);
                    b.put(HDR, &k, &encode_row(&row));
                }
            }
            self.commit(&mut w, b, Commit::Durable)?;
            let mut h = self.hdr();
            h.committed = slot.committed;
            h.runs.written_as(&runs);
            drop(h);
            self.rows_write().meta = Some(meta);
            hw.sqlite_pending = false;
            Ok(())
        })();
        hw.poison(done)
    }

    /// Lowers the tip to `h` (D7): the records above it move off-chain. Nothing above the tip is
    /// a no-op; below the start is refused, and so is a store a reset wrote.
    pub fn truncate_headers(&self, h: u32) -> Result<()> {
        let mut hw = self.hw();
        self.halted()?;
        self.legacy_writable("truncate_headers")?;
        let active = self.view().active;
        if truncation(active, h, "headers")?.is_none() {
            return Ok(());
        }
        self.lower(&mut hw, h + 1)
    }

    /// Refuses a legacy header write once a reset wrote the `chain` marker. Called under the
    /// writer mutex, which the reset holds.
    fn legacy_writable(&self, what: &str) -> Result<()> {
        match self.rows_read().chain {
            true => Err(on_chain_store(what)),
            false => Ok(()),
        }
    }

    /// The active headers at `range`, which must lie within the stored heights.
    pub fn headers(&self, range: std::ops::Range<u32>) -> Result<Vec<RawHeader>> {
        self.headers_at(range).map(|(_, raw)| raw)
    }

    pub(crate) fn headers_at(&self, range: std::ops::Range<u32>) -> Result<(u64, Vec<RawHeader>)> {
        let mut h = self.hdr();
        let generation = self.generation();
        if range.is_empty() {
            return Ok((generation, Vec::new()));
        }
        if h.start.is_none_or(|lo| range.start < lo) || h.tip.is_none_or(|hi| range.end - 1 > hi) {
            return Err(refused(format!(
                "headers {range:?} outside the stored {:?}..={:?}",
                h.start, h.tip
            )));
        }
        Ok((generation, h.recs(range)?.iter().map(|r| (rec_hash(r), rec_header(r))).collect()))
    }

    pub(crate) fn committed_header_from_file(&self, height: u32) -> Result<Option<RawHeader>> {
        let mut h = self.hdr();
        if !matches!(h.committed, Committed::Range { start, tip, .. } if height >= start && height <= tip)
        {
            return Ok(None);
        }
        #[cfg(test)]
        if self.integrity.force_damaged.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(Some(([0xff; 32], [0; 80])));
        }
        let r = h.rec_from_file(height)?;
        Ok(Some((rec_hash(&r), rec_header(&r))))
    }

    /// The height of `hash` when it is on the active chain.
    pub fn active_height_of(&self, hash: &[u8; 32]) -> Result<Option<u32>> {
        Ok(self.hdr().find(hash)?)
    }

    /// The active hash at `h`.
    pub fn active_hash(&self, h: u32) -> Result<Option<[u8; 32]>> {
        let mut hd = self.hdr();
        match hd.holds(h) {
            true => Ok(Some(hd.hash_at(h)?)),
            false => Ok(None),
        }
    }

    /// The locator a subscriber reaching `top` gets: the highest active header at or below
    /// it and `cap`, if any. Recovery drops the rows above it (D35).
    pub(super) fn locator_at(&self, top: Option<u32>, cap: Cap) -> Result<Option<[u8; 36]>> {
        let mut h = self.hdr();
        let (Some(top), Some(lo), Some(hi)) = (top, h.start, h.tip) else {
            return Ok(None);
        };
        let Some(at) = cap.clamp(top.min(hi)) else {
            return Ok(None);
        };
        if at < lo {
            return Ok(None);
        }
        Ok(Some(encode_locator(&h.hash_at(at)?, at)))
    }

    /// The height a locator names.
    pub(super) fn locator_height(locator: Option<&[u8; 36]>) -> Option<u32> {
        locator.and_then(|v| decode_locator(v).ok()).map(|(_, h)| h)
    }

    pub(super) fn put_locator(b: &mut E::Batch, s: Subscriber, locator: Option<[u8; 36]>) {
        match locator {
            Some(v) => b.put(LOCATORS, s.locator_key(), &v),
            None => b.delete(LOCATORS, s.locator_key()),
        }
    }

    /// Stores `values` at `start..` in `s`'s table, with its locator, in one Buffered
    /// `WriteSet` (SB0 §9.5). The locator names the highest active header at or below the
    /// subscriber's top ([`locator_at`](Self::locator_at)), at or below the committed tip (a raise
    /// rides the commit otherwise, §3); with none (checkpoint sync's filter header below the
    /// anchor), the previous locator stays, so recovery still rewinds rows whose branch a reorg
    /// leaves. The bounds and the locator are read under the lease (D16 (3)).
    pub fn put_sub(&self, s: Subscriber, start: u32, values: &[&[u8]]) -> Result<()> {
        self.put_sub_on(s, start, values, None).map(|_| ())
    }

    /// [`put_sub`](Self::put_sub), if the active header at `on.0` is `on.1` under the lease,
    /// which every lowering holds; `false` stores nothing.
    pub fn put_sub_on(
        &self,
        s: Subscriber,
        start: u32,
        values: &[&[u8]],
        on: Option<(u32, [u8; 32])>,
    ) -> Result<bool> {
        self.halted()?;
        let cf = sub_cf(s)?;
        let Some(last) = (values.len() as u32).checked_sub(1) else {
            return Ok(true);
        };
        let end = start.checked_add(last).ok_or_else(|| refused("heights overflow"))?;
        let mut stored = false;
        self.commit_naming(
            Commit::Buffered,
            |st, db, cap| {
                if let Some((h, hash)) = on {
                    let mut hd = st.hdr();
                    if !hd.holds(h) || hd.hash_at(h)? != hash {
                        return Ok((db.batch(), None, None));
                    }
                }
                let bounds = st.sub_bounds(s).extended(start, end);
                let locator = st.locator_at(bounds.hi, cap)?;
                let mut b = db.batch();
                for (h, v) in (start..=end).zip(values) {
                    b.put(cf, &be32(h), v);
                }
                if let Some(locator) = locator {
                    b.put(LOCATORS, s.locator_key(), &locator);
                }
                Ok((b, Self::locator_height(locator.as_ref()), Some(bounds)))
            },
            |st, bounds| {
                if let Some(bounds) = bounds {
                    st.rows_write().subs[s as usize] = bounds;
                    stored = true;
                }
            },
        )?;
        Ok(stored)
    }

    /// Removes `s`'s rows above `h`, under the legacy rule, with its locator; below its lowest
    /// stored height it removes every row, as upstream's storages do (#1104): a fork right below
    /// the first stored block must not stop the client. The bounds and the locator are read again
    /// under the lease (D16 (3)): a lowering may have rewound them.
    pub fn truncate_sub(&self, s: Subscriber, h: u32) -> Result<()> {
        self.halted()?;
        let cf = sub_cf(s)?;
        if self.sub_bounds(s).lo.is_some_and(|lo| h < lo) {
            return self.clear_sub(s, Commit::Buffered);
        }
        if truncation(self.sub_bounds(s), h, s.name())?.is_none() {
            return Ok(());
        }
        self.commit_naming(
            Commit::Buffered,
            |st, db, cap| {
                let mut b = db.batch();
                let Some(bounds) = truncation(st.sub_bounds(s), h, s.name())? else {
                    return Ok((b, None, None));
                };
                let locator = st.locator_at(bounds.hi, cap)?;
                b.delete_range(cf, &be32(h + 1), &END);
                Self::put_locator(&mut b, s, locator);
                Ok((b, Self::locator_height(locator.as_ref()), Some(bounds)))
            },
            |st, bounds| {
                if let Some(bounds) = bounds {
                    st.rows_write().subs[s as usize] = bounds;
                }
            },
        )
    }

    /// Removes every row of `s` and its locator.
    pub fn clear_sub(&self, s: Subscriber, durability: Commit) -> Result<()> {
        self.halted()?;
        let cf = sub_cf(s)?;
        if self.db().is_none() {
            return Ok(());
        }
        self.commit_naming(
            durability,
            |_, db, _| {
                let mut b = db.batch();
                b.delete_range(cf, &[], &END);
                b.delete(LOCATORS, s.locator_key());
                Ok((b, None, ()))
            },
            |st, ()| st.rows_write().subs[s as usize] = Bounds::default(),
        )
    }

    /// `s`'s values at `range`, which must lie within its stored heights; a missing row there
    /// (a sparse table's hole) is refused.
    pub fn sub_range(&self, s: Subscriber, range: std::ops::Range<u32>) -> Result<Vec<Vec<u8>>> {
        let cf = sub_cf(s)?;
        if range.is_empty() {
            return Ok(Vec::new());
        }
        // Held across the read: a writer cannot truncate the range between the check and it.
        let _fence = self.fence_read();
        let bounds = self.view().sub(s);
        if bounds.lo.is_none_or(|lo| range.start < lo)
            || bounds.hi.is_none_or(|hi| range.end - 1 > hi)
        {
            return Err(refused(format!("{} {range:?} outside the stored {bounds:?}", s.name())));
        }
        let db = self.db().ok_or_else(|| Error::Corrupt("subscriber rows, no database".into()))?;
        let keys: Vec<[u8; 4]> = range.clone().map(be32).collect();
        let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
        kv(db.multi_get(cf, &refs))?
            .into_iter()
            .zip(range)
            .map(|(v, h)| v.ok_or_else(|| refused(format!("{} has no row at {h}", s.name()))))
            .collect()
    }

    /// A row of `cf`, or `None` with no database (D4).
    fn get_row(&self, cf: dash_kv::Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.db() {
            Some(db) => kv(db.get(cf, key)),
            None => Ok(None),
        }
    }

    /// `s`'s value at `h`.
    pub fn sub_get(&self, s: Subscriber, h: u32) -> Result<Option<Vec<u8>>> {
        self.get_row(sub_cf(s)?, &be32(h))
    }

    /// `s`'s stored locator: the hash and height its data reaches.
    pub fn locator(&self, s: Subscriber) -> Result<Option<([u8; 32], u32)>> {
        match self.get_row(LOCATORS, s.locator_key())? {
            Some(v) => Ok(Some(decode_locator(&v)?)),
            None => Ok(None),
        }
    }

    fn legacy_key(key: &str) -> Vec<u8> {
        [meta_key::LEGACY, key.as_bytes()].concat()
    }

    /// Stores a legacy metadata value, in its own Buffered `WriteSet`.
    pub fn put_metadata(&self, key: &str, value: &[u8]) -> Result<()> {
        self.commit_naming(
            Commit::Buffered,
            |_, db, _| {
                let mut b = db.batch();
                b.put(META, &Self::legacy_key(key), value);
                Ok((b, None, ()))
            },
            |_, ()| {},
        )
    }

    pub fn metadata(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.get_row(META, &Self::legacy_key(key))
    }

    /// Deletes what is left of SB13 D6's masternode message log, in one Durable commit when
    /// there is anything (DEC-811): the engine is kept as a snapshot file instead (#1221), and
    /// the `mn_log` table stays, empty. `true`: rows were deleted.
    pub fn drop_mn_log(&self) -> Result<bool> {
        self.halted()?;
        let Some(db) = self.db() else {
            return Ok(false);
        };
        if kv(db.iter_prefix(MN_LOG, &[]).next().transpose())?.is_none() {
            return Ok(false);
        }
        self.commit_naming(
            Commit::Durable,
            |_, db, _| {
                let mut b = db.batch();
                b.delete_range(MN_LOG, &[], &END);
                Ok((b, None, ()))
            },
            |_, ()| {},
        )?;
        Ok(true)
    }

    /// Writes an `mn_log` row as SB13's message log did (tests: a store from before DEC-811).
    #[cfg(test)]
    pub(crate) fn put_mn_log_row(&self, height: u32, kind: u8, bytes: &[u8]) -> Result<()> {
        self.commit_naming(
            Commit::Buffered,
            |_, db, _| {
                let mut b = db.batch();
                b.put(MN_LOG, &mn_log_key(height, kind), bytes);
                Ok((b, None, ()))
            },
            |_, ()| {},
        )
    }

    /// The number of `mn_log` rows (tests).
    #[cfg(test)]
    pub(crate) fn mn_log_rows(&self) -> Result<usize> {
        let Some(db) = self.db() else {
            return Ok(0);
        };
        Ok(kv(db.iter_prefix(MN_LOG, &[]).collect::<std::result::Result<Vec<_>, _>>())?.len())
    }
}

/// The refusal of a header stored at another height.
fn stored_elsewhere(hash: &[u8; 32], stored: u32, at: u32) -> Error {
    refused(format!(
        "header {:?} is stored at {stored}, not {at}",
        dash_primitives::BlockHash::from(*hash)
    ))
}

/// `(height, kind)`: an `mn_log` key.
#[cfg(test)]
fn mn_log_key(height: u32, kind: u8) -> [u8; 5] {
    let mut k = [0; 5];
    k[..4].copy_from_slice(&height.to_be_bytes());
    k[4] = kind;
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_heights_match_core() {
        // Core: chain.cpp:86-95; the same table as dash-chain's walk.rs test.
        let got: Vec<u32> = (0..12).map(skip_height).collect();
        assert_eq!(got, [0, 0, 0, 1, 0, 1, 4, 1, 0, 1, 8, 1]);
    }
}
