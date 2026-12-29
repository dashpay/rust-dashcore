//! What the anchor driver's tests need of a real store: a memory-engine store, and one
//! off-chain record lost or stored under another hash, as a damaged store holds it.

use super::*;

impl Store<MemoryEngine> {
    pub(crate) fn in_memory(dir: &tempfile::TempDir) -> Self {
        mem_store(dir)
    }
}

impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Whether the database holds a `meta` row, read from the database itself.
    pub(crate) fn meta_stored(&self) -> bool {
        self.db().is_some_and(|db| read_meta(db).expect("a meta read").is_some())
    }

    /// Runs `f` with the store read as linked and holding no off-chain header, as the
    /// re-anchor's rule 1 asks; both are restored after.
    pub(crate) fn rule_1_bypassed<T>(&self, f: impl FnOnce() -> T) -> T {
        let held = {
            let mut h = self.hdr();
            (std::mem::replace(&mut h.linked, true), std::mem::take(&mut h.offchain))
        };
        let out = f();
        let mut h = self.hdr();
        (h.linked, h.offchain) = held;
        out
    }

    /// The ids of the active records with an override row, lowest first.
    pub(crate) fn override_ids(&self) -> Vec<u32> {
        lock(&self.overrides).iter().copied().collect()
    }

    /// The active row at `h` as the store reads it back, and the row it derives there.
    pub(crate) fn read_and_derived(&self, h: u32) -> (HeaderRow, HeaderRow) {
        (self.active_row(h).unwrap(), self.derived_at(h).unwrap())
    }

    /// Stores the `hdr` row of `id` (off-chain, or an active record's override) with its
    /// header's nonce changed, under its hash.
    pub(crate) fn corrupt_row(&self, id: BlockId) {
        let mut row = self.stored_row(id).unwrap().expect("an hdr row");
        row.header[76] ^= 1;
        let mut w = self.lease();
        let mut b = self.db().unwrap().batch();
        b.put(HDR, &id_key(id), &encode_row(&row));
        self.commit(&mut w, b, Commit::Durable).unwrap();
    }

    /// Deletes the `meta` rows, so the store's `meta` is derived again.
    pub(crate) fn drop_meta_rows(&self) {
        let m = self.rows_read().meta.expect("meta rows");
        let mut w = self.lease();
        let mut b = self.db().unwrap().batch();
        for (k, _) in meta_rows(&m) {
            b.delete(META, k);
        }
        self.commit(&mut w, b, Commit::Durable).unwrap();
        self.rows_write().meta = None;
    }

    /// Deletes the off-chain record `id`: its row and every index entry naming it.
    pub(crate) fn lose_offchain(&self, id: BlockId) {
        let row = self.stored_row(id).unwrap().expect("an off-chain row");
        let mut w = self.lease();
        let mut b = self.db().unwrap().batch();
        b.delete(HDR, &id_key(id));
        b.delete(HDR_HASH, &row.hash);
        b.delete(HDR_H, &height_id_key(row.height, id));
        b.delete(HDR_PREV, &prev_id_key(&prev_of(&row), id));
        self.commit(&mut w, b, Commit::Durable).unwrap();
    }

    /// Stores the off-chain record `id` under `hash`: its row's hash and its `hdr_hash` key.
    pub(crate) fn rekey_offchain(&self, id: BlockId, hash: [u8; 32]) {
        let row = self.stored_row(id).unwrap().expect("an off-chain row");
        let mut w = self.lease();
        let mut b = self.db().unwrap().batch();
        b.delete(HDR_HASH, &row.hash);
        b.put(HDR_HASH, &hash, &hash_value(id, row.height));
        b.put(
            HDR,
            &id_key(id),
            &encode_row(&HeaderRow {
                hash,
                ..row
            }),
        );
        self.commit(&mut w, b, Commit::Durable).unwrap();
    }
}
