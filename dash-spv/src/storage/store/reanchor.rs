//! The re-anchor of a store whose `meta` is derived (no `chain` marker, no `meta` row): at the
//! highest checkpoint whose 25 headers it holds, re-hashed and linked, every header above it to the
//! tip re-hashed and linked too, in one Durable commit of the `meta` rows, the `chain` marker and
//! the start record's override row. No header, subscriber row or locator changes.

use dash_chain::{AnchorPack, AnchorState, BlockId, HeaderRow, Work};
use dash_consensus::Header;
use dash_kv::{Commit, KvBatch, KvEngine};
use dash_primitives::BlockHash;
use dash_types::Numeric as _;

use super::hdr::io::HdrIo;
use super::hdr::{proof, time_and_bits};
use super::runs::Runs;
use super::schema::*;
use super::{chain_meta, decode_record, lock, put_meta, put_runs, Error, Point, Result, Store};

/// Why a store was not re-anchored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoReanchor {
    /// The store is not one whose `meta` is derived, or its headers are not all committed.
    #[error("not re-anchored: {0}")]
    Refused(&'static str),
    /// The active headers do not all link to the one below them, from the start up.
    #[error("the active headers do not all link")]
    Unlinked,
    /// The store holds off-chain headers.
    #[error("off-chain headers are stored")]
    OffChain,
    /// No checkpoint's 25 headers are held, each re-hashed and linked up to the checkpoint.
    #[error("no checkpoint window is held")]
    NoWindow,
    /// The highest held checkpoint's work, less the proofs above the start up to it, is below
    /// the start record's own proof.
    #[error("checkpoint {height}'s work is below the proofs held up to it")]
    WorkBelowStart {
        height: u32,
    },
    /// The active header at `height`, above the highest held checkpoint, does not re-hash to its
    /// stored hash or does not link to the one below it.
    #[error("the header at {height} does not re-hash or link")]
    Corrupt {
        height: u32,
    },
}

/// A re-anchor: the old start and the new anchor, each `(height, hash)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reanchored {
    pub from: (u32, BlockHash),
    pub to: (u32, BlockHash),
}

/// The start record's work under which the work derived at a checkpoint is the checkpoint's:
/// `checkpoint` less `above`, the proofs of the headers above the start up to the checkpoint.
/// `None` when that is below `own`, the start record's proof.
fn start_work(checkpoint: Work, above: Work, own: Work) -> Option<Work> {
    (checkpoint >= above).then(|| checkpoint - above).filter(|w| *w >= own)
}

/// `packs` at or above `floor` whose window lies inside `start..=tip`, highest first.
fn candidates(packs: &[AnchorPack], start: u32, tip: u32, floor: u32) -> Vec<&AnchorPack> {
    let lo = start.saturating_add(24).max(floor);
    let mut order: Vec<&AnchorPack> =
        packs.iter().filter(|p| p.height >= lo && p.height <= tip).collect();
    order.sort_unstable_by_key(|p| std::cmp::Reverse(p.height));
    order
}

/// What the commit writes: the checkpoint, the tip checked up to, and the start record's override
/// row.
struct Held {
    height: u32,
    hash: BlockHash,
    tip: u32,
    start: (u32, BlockHash),
    row: HeaderRow,
}

impl<E: KvEngine, F: HdrIo> Store<E, F> {
    /// Re-anchors a store whose `meta` is derived at the highest of `packs` at or above `floor`
    /// whose window it holds: one Durable commit of the `meta` rows (the checkpoint, Established;
    /// the tip, best header and next id derived), the `chain` marker, and the start record's
    /// override row, whose work makes the work derived at the checkpoint the pack's. Checked under
    /// the writer mutex, and the store's `meta` and committed tip checked again under the lease of
    /// the commit.
    pub fn reanchor(
        &self,
        packs: &[AnchorPack],
        floor: u32,
    ) -> Result<Result<Reanchored, NoReanchor>> {
        let hw = self.hw();
        self.halted()?;
        let held = match self.held_checkpoint(packs, floor)? {
            Ok(held) => held,
            Err(no) => return Ok(Err(no)),
        };
        let mut out = None;
        self.commit_naming_locked(
            Some(hw),
            Commit::Durable,
            |s, db, _| {
                let mut b = db.batch();
                if let Err(no) = s.derived_only().and_then(|()| s.committed_at(held.tip)) {
                    return Ok((b, None, Err(no)));
                }
                let mut meta = chain_meta(None, &s.hdr())
                    .ok_or_else(|| Error::Corrupt("a re-anchor with no active chain".into()))?;
                meta.anchor = (held.hash, held.height);
                meta.anchor_state = AnchorState::Established;
                put_meta(&mut b, &meta);
                b.put(META, meta_key::CHAIN, &[1]);
                b.put(HDR, &id_key(BlockId(held.row.id)), &encode_row(&held.row));
                let runs: Option<Runs> = {
                    let h = s.hdr();
                    h.runs.owed().then(|| h.runs.clone())
                };
                if let Some(runs) = &runs {
                    put_runs(&mut b, runs);
                }
                s.reach(Point::ReanchorWriting);
                Ok((b, None, Ok((meta, runs))))
            },
            |s, written| {
                out = Some(written.map(|(meta, runs)| {
                    if let Some(runs) = runs {
                        s.hdr().runs.written_as(&runs);
                    }
                    {
                        let mut rows = s.rows_write();
                        rows.meta = Some(meta);
                        rows.chain = true;
                    }
                    lock(&s.overrides).insert(held.row.id);
                    let work = Work::from_bendian(held.row.chain_work);
                    s.hdr().anchor = Some((work, held.row.time_max));
                    s.reach(Point::ReanchorWritten);
                    Reanchored {
                        from: held.start,
                        to: (held.height, held.hash),
                    }
                }));
            },
        )?;
        Ok(out.expect("the commit published"))
    }

    /// Rule 1 of the re-anchor: no `chain` marker, no `meta` row, an active chain, no override
    /// row, every active header linked to the one below it, and no off-chain header.
    fn derived_only(&self) -> Result<(), NoReanchor> {
        {
            let rows = self.rows_read();
            if rows.chain {
                return Err(NoReanchor::Refused("the chain marker is stored"));
            }
            if rows.meta.is_some() {
                return Err(NoReanchor::Refused("a meta row is stored"));
            }
        }
        let h = self.hdr();
        if h.start.is_none() {
            return Err(NoReanchor::Refused("no active header"));
        }
        if h.anchor.is_some() || !lock(&self.overrides).is_empty() {
            return Err(NoReanchor::Refused("an override row is stored"));
        }
        if !h.linked {
            return Err(NoReanchor::Unlinked);
        }
        if h.offchain > 0 {
            return Err(NoReanchor::OffChain);
        }
        Ok(())
    }

    /// The active tip is `tip` and is committed.
    fn committed_at(&self, tip: u32) -> Result<(), NoReanchor> {
        match self.hdr().tip == Some(tip) && self.covered(tip) {
            true => Ok(()),
            false => Err(NoReanchor::Refused("headers above the committed tip")),
        }
    }

    /// The highest of `packs` at or above `floor` whose window the store holds, every header above
    /// it re-hashed and linked, and the start record's override row for it.
    fn held_checkpoint(
        &self,
        packs: &[AnchorPack],
        floor: u32,
    ) -> Result<Result<Held, NoReanchor>> {
        if let Err(no) = self.derived_only() {
            return Ok(Err(no));
        }
        let (start, tip, start_hash) = {
            let h = self.hdr();
            (h.start.expect("checked"), h.tip.expect("an active chain"), h.start_hash)
        };
        let mut found = None;
        for pack in candidates(packs, start, tip, floor) {
            if self.window_held(pack)? {
                found = Some(pack);
                break;
            }
        }
        let Some(pack) = found else {
            return Ok(Err(NoReanchor::NoWindow));
        };
        if let Some(height) = self.unlinked_above(pack, tip)? {
            return Ok(Err(NoReanchor::Corrupt {
                height,
            }));
        }
        let mut row = self.derived_at(start)?;
        let own = proof(&row.header);
        let at = self.hdr().derived(pack.height)?.0;
        let Some(work) = start_work(pack.chain_work, at - own, own) else {
            return Ok(Err(NoReanchor::WorkBelowStart {
                height: pack.height,
            }));
        };
        row.chain_work = work.to_bendian();
        row.time_max = time_and_bits(&row.header).0;
        row.kind = 1;
        Ok(Ok(Held {
            height: pack.height,
            hash: pack.hash,
            tip,
            start: (start, BlockHash::from(start_hash)),
            row,
        }))
    }

    /// Whether the active headers at `pack.height − 24 ..= pack.height` are the pack's: each
    /// stored header re-hashed to the hash stored with it and to the pack's, and linked to the
    /// one below it.
    fn window_held(&self, pack: &AnchorPack) -> Result<bool> {
        let lo = pack.height - 24;
        let mut below = None;
        for (at, header) in (lo..).zip(&pack.headers) {
            match self.linked_at(at, below)? {
                Some(hash) if hash == Header::new(*header).hash() => below = Some(hash),
                _ => return Ok(false),
            }
        }
        Ok(below == Some(pack.hash))
    }

    /// The lowest height in `pack.height + 1 ..= tip` whose active header does not re-hash to the
    /// hash stored with it or does not link to the one below it.
    fn unlinked_above(&self, pack: &AnchorPack, tip: u32) -> Result<Option<u32>> {
        let mut below = pack.hash;
        for at in pack.height + 1..=tip {
            match self.linked_at(at, Some(below))? {
                Some(hash) => below = hash,
                None => return Ok(Some(at)),
            }
        }
        Ok(None)
    }

    /// The re-hash of the active header at `at`, when it is the hash stored with it and the header
    /// links to `below`.
    fn linked_at(&self, at: u32, below: Option<BlockHash>) -> Result<Option<BlockHash>> {
        let rec = decode_record(&self.active_row(at)?)?;
        let hash = Header::new(rec.header).hash();
        let linked = below.is_none_or(|b| rec.header.prev_hash() == b);
        Ok((hash == rec.hash && linked).then_some(hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_work_below_the_start_records_proof_is_none() {
        let own = Work::from(2u64);
        assert_eq!(start_work(Work::from(100u64), Work::from(98u64), own), Some(own));
        assert_eq!(start_work(Work::from(100u64), Work::from(99u64), own), None);
        assert_eq!(start_work(Work::from(100u64), Work::from(101u64), own), None);
    }

    #[test]
    fn a_pack_below_the_dgw_floor_or_the_starts_window_is_skipped() {
        let header = dash_primitives::BlockHeader::new(
            1,
            BlockHash::from([0; 32]),
            dash_primitives::MerkleRoot::from([0; 32]),
            0,
            0,
            0,
        );
        let packs: Vec<AnchorPack> = [4024, 4025, 5000, 5001, 4100]
            .into_iter()
            .map(|height| AnchorPack {
                height,
                hash: BlockHash::from([0; 32]),
                chain_work: Work::ZERO,
                headers: [header; 25],
            })
            .collect();
        let heights = |start, floor| -> Vec<u32> {
            candidates(&packs, start, 5000, floor).iter().map(|p| p.height).collect()
        };
        assert_eq!(heights(0, 4025), [5000, 4100, 4025]);
        assert_eq!(heights(0, 0), [5000, 4100, 4025, 4024]);
        assert_eq!(heights(4002, 4025), [5000, 4100], "the start's window starts above 4025");
    }
}
