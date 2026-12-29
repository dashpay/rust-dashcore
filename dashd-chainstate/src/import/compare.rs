//! The comparison of two chainstates at one tip: a fast import's and a safe one's (CH6b).
//!
//! Coins, evo rows and block file records are compared byte for byte. Five things may differ
//! between a node that followed the chain live and one that rebuilt it from the block files, and
//! are not state:
//! - where a block's undo record lies, and so an undo file's size: the record goes in when the
//!   block connects, and the two connected the blocks in different orders;
//! - how far a block outside the best chain was checked, and whether it was found invalid or in
//!   conflict with a ChainLock: the live node may have connected it once, or have kept only its
//!   header, and block files hold no verdicts;
//! - the count of registered masternodes in the list diffs of blocks below those the fast import
//!   reads (`counted_from`), where a masternode whose collateral is spent in the block that
//!   registers it is counted only at Core's next stored list;
//! - the evo rows a block left when it was disconnected, which a node writes again if the block
//!   connects again;
//! - `meta`'s flags of work in progress.

use std::collections::HashSet;

use dash_chain::{BlockIndexRecord, Status};
use dash_consensus::primitives::BlockHash;
use dash_dml::codec::{DmlRecord, NetInfoValidity, decode_record, encode_diff_record};
use dash_params::ChainSetup;
use dash_primitives::NetInfo;
use dashd_store::flatfile::BlockFileInfo;
use dashd_store::{ErrorKind, KvEngine, KvRead as _, StoreError, ValueCodec as _};

use super::cf;
use super::evo::counted_from;
use crate::store::{CoinsReadError, GuardedEngine, Meta};

/// The evo state's column families, and where a key has the hash of the block its row is of. A
/// disconnect erases the rows of the other two.
pub(super) const EVO: [(&str, Option<usize>); 7] = [
    ("mn_diff", Some(0)),
    ("mn_snapshot", Some(0)),
    ("credit_pool", Some(0)),
    ("mnhf", Some(0)),
    ("llmq_mined", None),
    ("llmq_mined_h", None),
    ("llmq_snapshot", Some(1)),
];

/// How many differences a comparison describes; the rest are only counted.
const DESCRIBED: usize = 20;

/// The rows compared and what differs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDiff {
    pub compared: u64,
    pub differences: u64,
    /// The first differences.
    pub described: Vec<String>,
}

impl StateDiff {
    pub fn is_equal(&self) -> bool {
        self.differences == 0
    }

    fn note(&mut self, difference: impl FnOnce() -> String) {
        self.differences += 1;
        if self.described.len() < DESCRIBED {
            self.described.push(difference());
        }
    }
}

type Row = (Vec<u8>, Vec<u8>);

/// Each key of `name` in either store, with its values there.
fn rows<A: KvEngine, B: KvEngine>(
    a: &GuardedEngine<A>,
    b: &GuardedEngine<B>,
    name: &str,
    mut visit: impl FnMut(&[u8], Option<&[u8]>, Option<&[u8]>),
) -> Result<(), StoreError> {
    let mut left = a.iter_prefix_uncached(cf(name), &[]);
    let mut right = b.iter_prefix_uncached(cf(name), &[]);
    let (mut l, mut r): (Option<Row>, Option<Row>) =
        (left.next().transpose()?, right.next().transpose()?);
    loop {
        let (in_a, in_b) = match (&l, &r) {
            (None, None) => return Ok(()),
            (Some(_), None) => (true, false),
            (None, Some(_)) => (false, true),
            (Some((x, _)), Some((y, _))) => (x <= y, y <= x),
        };
        let (x, y) = (l.as_ref().filter(|_| in_a), r.as_ref().filter(|_| in_b));
        let key = &x.or(y).expect("a row on one side").0;
        visit(key, x.map(|row| row.1.as_slice()), y.map(|row| row.1.as_slice()));
        if in_a {
            l = left.next().transpose()?;
        }
        if in_b {
            r = right.next().transpose()?;
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn side(value: Option<&[u8]>) -> String {
    value.map_or_else(|| "absent".into(), hex)
}

/// Compares the column families `names` byte for byte.
pub fn exact<A: KvEngine, B: KvEngine>(
    a: &GuardedEngine<A>,
    b: &GuardedEngine<B>,
    names: &[&str],
) -> Result<StateDiff, StoreError> {
    let mut diff = StateDiff::default();
    for name in names {
        rows(a, b, name, |key, x, y| {
            diff.compared += 1;
            if x != y {
                diff.note(|| format!("{name} {}: {} and {}", hex(key), side(x), side(y)));
            }
        })?;
    }
    Ok(diff)
}

/// Compares the evo rows of the best chain's blocks and cycles, and every mined commitment's, of a
/// chain `params` describe.
pub fn evo<A: KvEngine, B: KvEngine>(
    a: &GuardedEngine<A>,
    b: &GuardedEngine<B>,
    params: &ChainSetup,
) -> Result<StateDiff, StoreError> {
    let mut diff = StateDiff::default();
    let tip = Meta::read(a).map_err(CoinsReadError::into_store_error)?.tip;
    let best = tip.map(|tip| best_chain(a, tip)).transpose()?.unwrap_or_default();
    let counted = counted_from(params, (best.len() as u32).saturating_sub(1));
    for (name, block) in EVO {
        rows(a, b, name, |key, x, y| {
            if block.is_some_and(|at| key.get(at..at + 32).is_some_and(|h| !best.contains(h))) {
                return;
            }
            diff.compared += 1;
            if x != y
                && !(name == "mn_diff" && x.zip(y).is_some_and(|(x, y)| recounted(x, y, counted)))
            {
                diff.note(|| format!("{name} {}: {} and {}", hex(key), side(x), side(y)));
            }
        })?;
    }
    Ok(diff)
}

/// Takes any address: both rows are of a store whose writer has checked theirs.
struct AnyNetInfo;

impl NetInfoValidity for AnyNetInfo {
    fn is_valid(&self, _: &NetInfo) -> bool {
        true
    }
}

/// Whether two list diffs of a block below `counted` differ in the count of registered masternodes
/// alone.
pub(super) fn recounted(x: &[u8], y: &[u8], counted: u32) -> bool {
    let record = |row| match decode_record(row, &AnyNetInfo) {
        Ok(DmlRecord::Diff(record)) => Some(record),
        _ => None,
    };
    let (Some(of_x), Some(mut of_y)) = (record(x), record(y)) else {
        return false;
    };
    of_y.total_registered_after = of_x.total_registered_after;
    i64::from(of_x.height) < i64::from(counted)
        && encode_diff_record(&of_y, &AnyNetInfo).is_ok_and(|row| row.as_bytes() == x)
}

/// Compares the block index, the block files' records and the tips (see the module documentation).
pub fn block_tree<A: KvEngine, B: KvEngine>(
    a: &GuardedEngine<A>,
    b: &GuardedEngine<B>,
) -> Result<StateDiff, StoreError> {
    let mut diff = StateDiff::default();
    let read = |r: Result<Meta, CoinsReadError>| r.map_err(CoinsReadError::into_store_error);
    let (left, right) = (read(Meta::read(a))?, read(Meta::read(b))?);
    let state = |m: &Meta| (m.tip, m.evo_tip, m.head_blocks, m.last_file, m.pruned_files);
    diff.compared += 1;
    if state(&left) != state(&right) {
        diff.note(|| format!("meta: {left:?} and {right:?}"));
    }
    let best = left.tip.map(|tip| best_chain(a, tip)).transpose()?.unwrap_or_default();
    rows(a, b, "block_index", |key, x, y| {
        diff.compared += 1;
        let decode = |v: Option<&[u8]>| v.map(BlockIndexRecord::decode);
        let equal = match (decode(x), decode(y)) {
            (Some(Ok(x)), Some(Ok(y))) => same_block(&x, &y, best.contains(key)),
            // A header one node saw and the other has no block for.
            (Some(Ok(only)), None) | (None, Some(Ok(only))) => {
                !best.contains(key) && !only.status.has(Status::HAVE_DATA)
            }
            _ => false,
        };
        if !equal {
            diff.note(|| format!("block_index {}: {} and {}", hex(key), side(x), side(y)));
        }
    })?;
    rows(a, b, "block_files", |key, x, y| {
        diff.compared += 1;
        let decode = |v: Option<&[u8]>| {
            v.and_then(|v| BlockFileInfo::decode_value(v).ok()).map(|info| BlockFileInfo {
                undo_size: 0,
                ..info
            })
        };
        let (x_info, y_info) = (decode(x), decode(y));
        if x_info.is_none() || x_info != y_info {
            diff.note(|| format!("block_files {}: {} and {}", hex(key), side(x), side(y)));
        }
    })?;
    Ok(diff)
}

fn same_block(x: &BlockIndexRecord, y: &BlockIndexRecord, best: bool) -> bool {
    let place = |r: &BlockIndexRecord| (r.height, r.n_tx, r.file, r.data_pos);
    let data = |r: &BlockIndexRecord| r.status.has(Status::HAVE_DATA);
    x.header == y.header
        && x.height == y.height
        && if best {
            x.status == y.status && place(x) == place(y)
        } else {
            x.status.has(Status::ASSUMED_VALID) == y.status.has(Status::ASSUMED_VALID)
                && (!(data(x) && data(y)) || place(x) == place(y))
        }
}

/// The keys of the blocks from `tip` back to genesis, all of which the index must have.
fn best_chain<E: KvEngine>(
    db: &GuardedEngine<E>,
    tip: BlockHash,
) -> Result<HashSet<Vec<u8>>, StoreError> {
    let mut best = HashSet::new();
    let mut hash = tip;
    while hash != BlockHash::from([0; 32]) {
        let row = db.get(cf("block_index"), hash.as_bytes())?;
        let record = row.and_then(|row| BlockIndexRecord::decode(&row).ok());
        let Some(record) = record.filter(|_| best.insert(hash.as_bytes().to_vec())) else {
            return Err(StoreError::engine(
                "chainstate",
                ErrorKind::Corruption,
                format!("the best chain ends at block {hash}, {} blocks below its tip", best.len()),
            ));
        };
        hash = record.header.prev_hash();
    }
    Ok(best)
}
