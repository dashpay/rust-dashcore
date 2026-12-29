//! The X-check's `is_locks` plane (O2b-5 §6.4): dashd's IS database lock rows, read by key.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use dash_consensus::hash::sha256d;
use dash_coreimport::leveldb::LevelDbReader;
use dash_oracle_sys::{ChainHash, ChainOp, IsLockRow, Post};
use dashd_node::sut::islock::{LOCK, MINED, lock_rows};

use super::opmap::{Mapped, map};
use crate::chain::run::Traced;
use crate::chain::world::{Hash, header_hash};

/// The keys of a session's locks: each ISLOCK `trace` pushes and each lock in the rows of
/// `restore` or of a step's post. A lock's keys are its `is_i` key and its `is_m` key at every
/// height a block or header of the trace takes, and at each height a row of it has. A block's
/// height is its parent's, from `image` (hash and height) or earlier in the trace, plus one.
///
/// A lock that neither the trace nor a post holds is not read, and a second mark above a lock's
/// lowest does not show: a row has one height, the lowest.
// Core: src/instantsend/db.cpp:16-26 at v24.0.7
pub fn keys(image: &[(Hash, u32)], restore: &Post, trace: &[Traced]) -> BTreeSet<Vec<u8>> {
    let mined = |h: u32, lock: &Hash| [MINED, &(u32::MAX - h).to_be_bytes(), lock].concat();
    let mut heights: HashMap<Hash, u32> = image.iter().copied().collect();
    let mut taken = BTreeSet::new();
    let mut locks = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for Traced {
        op,
        ..
    } in trace
    {
        let b: &[u8] = match op {
            ChainOp::Block(b) => b,
            ChainOp::Header(h) => h,
            _ => {
                if let Mapped::IsLock(lock, _) = map(op, false) {
                    locks.insert(sha256d(&lock));
                }
                continue;
            }
        };
        let parent = b.get(4..36).and_then(|p| heights.get(p)).copied();
        if let (Some(parent), Some(header)) = (parent, b.get(..80).and_then(|h| h.try_into().ok()))
        {
            heights.insert(header_hash(header), parent + 1);
            taken.insert(parent + 1);
        }
    }
    let posts = trace.iter().map(|t| &t.step.post).chain([restore]);
    for IsLockRow(lock, _, height) in posts.flat_map(|p| p.is_locks.iter().flatten()) {
        locks.insert(lock.0);
        keys.extend(height.and_then(|h| u32::try_from(h).ok()).map(|h| mined(h, &lock.0)));
    }
    for lock in locks {
        keys.insert([LOCK, &lock].concat());
        keys.extend(taken.iter().map(|&h| mined(h, &lock)));
    }
    keys
}

/// dashd's lock rows at `keys`, read as [`super::llmq::dashd_llmq_s`] reads its rows.
pub fn dashd_is_locks(datadir: &Path, keys: &BTreeSet<Vec<u8>>) -> Result<Vec<IsLockRow>, String> {
    let copy = datadir.join("isdb-read");
    let clear = || match copy.exists() {
        true => std::fs::remove_dir_all(&copy).map_err(|e| format!("{}: {e}", copy.display())),
        false => Ok(()),
    };
    let read = || -> Result<Vec<IsLockRow>, String> {
        clear()?;
        super::copy_tree(&datadir.join("regtest").join("llmq").join("isdb"), &copy)?;
        let r = LevelDbReader::open_tolerant(&copy).map_err(|e| e.to_string())?;
        let found = |k: &Vec<u8>| r.get(k).map(|v| v.map(|v| (k.clone(), v))).transpose();
        let rows: Result<Vec<_>, _> = keys.iter().filter_map(found).collect();
        let row = |(hash, txid, height)| IsLockRow(ChainHash(hash), ChainHash(txid), height);
        Ok(lock_rows(rows.map_err(|e| e.to_string())?)?.into_iter().map(row).collect())
    };
    let rows = read().or_else(|first| read().map_err(|again| format!("{first}; again: {again}")));
    let cleared = clear();
    rows.and_then(|r| cleared.map(|()| r))
}

#[cfg(test)]
mod tests {
    use dash_consensus::hash::sha256d;
    use dash_oracle_sys::{ChainHash, ChainOp, IsLockRow, IsLockTx, Post, Reply};
    use serde_json::{Value, json};

    use super::keys;
    use crate::chain::run::Traced;
    use crate::chain::step::Step;
    use crate::chain::world::header_hash;

    fn post(is_locks: Vec<IsLockRow>) -> Post {
        let bare = json!({"down": true, "flush_delta": {"full": {}, "index_only": {}}, "tie": []});
        Post {
            is_locks: Some(is_locks),
            ..serde_json::from_value(bare).expect("a post")
        }
    }

    fn traced(op: ChainOp, is_locks: Vec<IsLockRow>) -> Traced {
        let reply = Reply {
            checked: Vec::new(),
            outcome: Ok(Value::Null),
        };
        let step = Step {
            reply,
            records: Vec::new(),
            events: Vec::new(),
            post: post(is_locks),
        };
        Traced {
            op,
            step,
            muhash: None,
        }
    }

    fn header(prev: [u8; 32]) -> [u8; 80] {
        let mut header = [0; 80];
        header[4..36].copy_from_slice(&prev);
        header
    }

    fn lock(hash: [u8; 32]) -> Vec<u8> {
        [b"\x04is_i".as_slice(), &hash].concat()
    }

    fn mark(h: u32, hash: [u8; 32]) -> Vec<u8> {
        [b"\x04is_m".as_slice(), &(u32::MAX - h).to_be_bytes(), &hash].concat()
    }

    /// A lock's `is_i` key, and its `is_m` key at the height of each block of the trace (its
    /// header's parent in the image or earlier in the trace), big-endian and inverted, at or
    /// below the image's top too.
    #[test]
    fn the_keys_are_each_lock_s_row_and_its_marks_at_each_trace_height() {
        let image = [([1; 32], 9), ([2; 32], 10)];
        let first = header([2; 32]);
        let push = ChainOp::IsLock {
            lock: vec![5],
            tx: IsLockTx::None,
        };
        let mut trace: Vec<_> = [
            ChainOp::Block(first.to_vec()),
            ChainOp::Header(header(header_hash(&first))),
            ChainOp::Block(header([1; 32]).to_vec()),
        ]
        .map(|op| traced(op, Vec::new()))
        .into();
        assert!(keys(&image, &post(Vec::new()), &trace).is_empty(), "no lock, no key");
        trace.push(traced(push, Vec::new()));
        let hash = sha256d(&[5]);
        let want = [lock(hash), mark(10, hash), mark(11, hash), mark(12, hash)];
        assert_eq!(keys(&image, &post(Vec::new()), &trace), want.into_iter().collect());
    }

    /// A lock only the restore's rows or only a step's hold has its keys as a pushed one has, and
    /// a mark at each height its rows have.
    #[test]
    fn a_lock_only_a_post_holds_is_read_too() {
        let (old, new) = ([7; 32], [8; 32]);
        let row = |hash, height| IsLockRow(ChainHash(hash), ChainHash([9; 32]), height);
        let block = || ChainOp::Header(header([2; 32]));
        let trace = [
            traced(block(), vec![row(old, None), row(new, Some(11))]),
            traced(block(), vec![row(old, Some(3)), row(new, Some(-1))]),
        ];
        let restore = post(vec![row(old, Some(4))]);
        let want = [lock(old), mark(3, old), mark(4, old), mark(11, old), lock(new), mark(11, new)];
        assert_eq!(keys(&[([2; 32], 10)], &restore, &trace), want.into_iter().collect());
    }
}
