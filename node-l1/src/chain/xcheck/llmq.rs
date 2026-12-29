//! The X-check's LLMQ planes (O2b-5 §6.4): `llmq_s`, dashd's evodb `llmq_S` rows read from a copy
//! of its datadir, and `mineable`, the commitments `quorum dkgstatus` says the next block carries.
//!
//! No RPC lists the `llmq_S` rows (`quorum rotationinfo` reads only the active chain's last
//! cycles), so they are read from disk: a point read at each block dashd can hold at a cycle base
//! of a rotated type. A row written again with equal bytes changes nothing either side shows.
//! Pool entries no due quorum names are not observable over RPC.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use dash_consensus::hash::sha256d;
use dash_coreimport::leveldb::LevelDbReader;
use dash_oracle_sys::{ChainOp, LlmqDue, Post};
use dash_params::LlmqType;
use dash_types::Numeric as _;
use dashcore::consensus::encode::{VarInt, serialize};
use serde_json::Value;

use crate::chain::quorum::{
    BasicSk, Due, Pick, Qc, build_commitments, enabled_types, params, read_qc_payload,
};
use crate::chain::world::{Hash, header_hash};

/// The rotated types' bytes and DKG intervals, from regtest's parameters: their cycle bases.
fn rotated() -> Vec<(u8, u32)> {
    let cycle = |t: LlmqType| params(t).filter(|p| p.use_rotation).map(|p| p.dkg_interval);
    enabled_types().into_iter().filter_map(|t| Some((t.to_base(), u32::from(cycle(t)?)))).collect()
}

/// The `llmq_S` key of `block` for type `t`: `("llmq_S", SerializeHash(t, block))`.
// Core: src/llmq/snapshot.cpp:26, :322-329 at the oracle pin (dash-oracle-sys/pins.txt)
pub fn key(t: u8, block: &Hash) -> Vec<u8> {
    let mut pair = vec![t];
    pair.extend(block);
    let mut key = b"\x06llmq_S".to_vec();
    key.extend(sha256d(&pair));
    key
}

/// The keys of every block a dashd that ran `ops` over `image` (hash and height) can hold at a
/// cycle base: the image's, and each header, block or proposal of `ops` on a block already known.
pub fn row_keys<'a>(
    image: &[(Hash, u32)],
    ops: impl IntoIterator<Item = &'a ChainOp>,
) -> BTreeSet<Vec<u8>> {
    let mut heights: HashMap<Hash, u32> = image.iter().copied().collect();
    for op in ops {
        let b: &[u8] = match op {
            ChainOp::Block(b) | ChainOp::Proposal(b) => b,
            ChainOp::Header(h) => h,
            _ => continue,
        };
        let parent = b.get(4..36).and_then(|p| heights.get(p)).copied();
        if let (Some(parent), Some(header)) = (parent, b.get(..80).and_then(|h| h.try_into().ok()))
        {
            heights.insert(header_hash(header), parent + 1);
        }
    }
    let mut keys = BTreeSet::new();
    for (t, interval) in rotated() {
        keys.extend(heights.iter().filter(|(_, h)| *h % interval == 0).map(|(b, _)| key(t, b)));
    }
    keys
}

/// The oracle's `llmq_s` hash of `rows` (in key order): SHA256 of the count, then each row's key
/// and value, each with its compact size.
pub fn rows_hash(rows: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32] {
    use bitcoin_hashes::sha256;
    let mut pre = serialize(&VarInt(rows.len() as u64));
    for (k, v) in rows {
        for bytes in [k, v] {
            pre.extend(serialize(&VarInt(bytes.len() as u64)));
            pre.extend(bytes);
        }
    }
    sha256::Hash::hash(&pre).to_byte_array()
}

/// The hash of the `llmq_S` rows at `keys` in a fresh copy of `datadir`'s evodb, removed after.
/// A copy taken while a compaction removes a table does not open: it is taken once more, and a
/// failure of both is the error, the first's included.
pub fn dashd_llmq_s(datadir: &Path, keys: &BTreeSet<Vec<u8>>) -> Result<[u8; 32], String> {
    let copy = datadir.join("evodb-read");
    let clear = || match std::fs::remove_dir_all(&copy) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", copy.display()))
        }
        _ => Ok(()),
    };
    let read = || -> Result<[u8; 32], String> {
        clear()?;
        super::copy_tree(&datadir.join("regtest").join("evodb"), &copy)?;
        let r = LevelDbReader::open_tolerant(&copy).map_err(|e| e.to_string())?;
        let found = |k: &Vec<u8>| r.get(k).map(|v| v.map(|v| (k.clone(), v))).transpose();
        let rows: Result<Vec<_>, _> = keys.iter().filter_map(found).collect();
        Ok(rows_hash(&rows.map_err(|e| e.to_string())?))
    };
    let hash = read().or_else(|first| read().map_err(|again| format!("{first}; again: {again}")));
    let cleared = clear();
    hash.and_then(|h| cleared.map(|()| h))
}

/// dashd's `mineable`: each of `quorum dkgstatus`'s `minableCommitments` (`ToJson`; bitsets
/// lowest bit first, as long as the type's size) serialized again and hashed.
// Core: src/rpc/quorums.cpp:435-445, src/llmq/core_write.cpp:15-30 at the oracle pin
pub fn dashd_mineable(status: &Value) -> Result<Vec<Hash>, String> {
    let list = status.get("minableCommitments").and_then(Value::as_array);
    let list = list.ok_or_else(|| format!("minableCommitments in {status}"))?;
    list.iter().map(|c| commitment(c).map(|qc| sha256d(&qc.to_bytes()))).collect()
}

fn field<'a>(c: &'a Value, key: &str) -> Result<&'a Value, String> {
    c.get(key).ok_or_else(|| format!("{key} in {c}"))
}

fn num<T: TryFrom<i64>>(c: &Value, key: &str) -> Result<T, String> {
    let n = field(c, key)?.as_i64().ok_or_else(|| format!("{key} in {c}"))?;
    T::try_from(n).map_err(|_| format!("{key} in {c}"))
}

fn bytes<const N: usize>(c: &Value, key: &str, reversed: bool) -> Result<[u8; N], String> {
    let text = field(c, key)?.as_str().ok_or_else(|| format!("{key} in {c}"))?;
    let mut out: [u8; N] =
        crate::l3::trial::from_hex(text)?.try_into().map_err(|_| format!("{key} in {c}"))?;
    if reversed {
        out.reverse();
    }
    Ok(out)
}

fn commitment(c: &Value) -> Result<Qc, String> {
    let llmq_type = num(c, "llmqType")?;
    let size = params(LlmqType::from_base(llmq_type)).map(|p| usize::from(p.size));
    let size = size.ok_or_else(|| format!("unknown LLMQ type {llmq_type} in {c}"))?;
    let bits = |key| {
        let text = field(c, key)?.as_str().ok_or_else(|| format!("{key} in {c}"))?;
        let b = crate::l3::trial::from_hex(text)?;
        Ok::<_, String>(
            (0..size).map(|i| b.get(i / 8).is_some_and(|x| x >> (i % 8) & 1 == 1)).collect(),
        )
    };
    Ok(Qc {
        version: num(c, "version")?,
        llmq_type,
        quorum_hash: bytes(c, "quorumHash", true)?,
        quorum_index: num(c, "quorumIndex")?,
        signers: bits("signers")?,
        valid_members: bits("validMembers")?,
        public_key: bytes(c, "quorumPublicKey", false)?,
        vvec_hash: bytes(c, "quorumVvecHash", true)?,
        quorum_sig: bytes(c, "quorumSig", false)?,
        members_sig: bytes(c, "membersSig", false)?,
    })
}

/// The session's `mineable`: per `llmq_due` entry, its pool entry's commitment hash, else that
/// of the null commitment `GetMineableCommitments` makes for it at the next height.
// Core: src/llmq/blockprocessor.cpp:951-1005 at the oracle pin
pub fn session_mineable(post: &Post) -> Option<Vec<Hash>> {
    let height = u32::try_from(post.tip.as_ref()?.0).ok()? + 1;
    let pool = &post.mineable.as_ref()?.by_quorum;
    let null = |LlmqDue(t, q, i, _): &LlmqDue| {
        let due = Due {
            llmq_type: LlmqType::from_base(*t),
            quorum_hash: q.0,
            quorum_index: i16::try_from(*i).ok()?,
            members: Vec::new(),
        };
        let no_keys = HashMap::<Hash, BasicSk>::new();
        let txs = build_commitments(&[due], height, &[Pick::Null], &no_keys).ok()?;
        Some(sha256d(&read_qc_payload(&txs[0].extra_payload)?.1.to_bytes()))
    };
    let entry = |d: &LlmqDue| pool.iter().find(|(t, q, _)| (*t, *q) == (d.0, d.1)).map(|e| e.2.0);
    post.llmq_due.as_ref()?.iter().map(|d| entry(d).or_else(|| null(d))).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;

    use dash_consensus::hash::sha256d;
    use dash_oracle_sys::{BlockAt, ChainHash, ChainOp, FlushCounts, LlmqDue, Mineable, Post};
    use dash_params::LlmqType;
    use dash_types::Numeric as _;
    use serde_json::json;

    use super::{dashd_llmq_s, dashd_mineable, key, rotated, row_keys, session_mineable};
    use crate::chain::quorum::{Qc, enabled_types, params};
    use crate::chain::world::{Hash, header_hash};
    use crate::chain::xcheck::opmap::hex;

    fn header(prev: &Hash, nonce: u8) -> [u8; 80] {
        let mut h = [0u8; 80];
        h[0] = 4;
        h[4..36].copy_from_slice(prev);
        h[76] = nonce;
        h
    }

    /// A block delivered on a header-only parent: headers first, then their blocks highest
    /// first. The heights come from the headers, so the cycle base's key is among them.
    #[test]
    fn row_keys_learn_heights_from_headers() {
        let (t, interval) = rotated()[0];
        let tip = [7u8; 32];
        let h1 = header(&tip, 1);
        let h2 = header(&header_hash(&h1), 2);
        let base = header_hash(&h2);
        let block = |h: &[u8; 80]| [h.as_slice(), &[0]].concat();
        let ops = [
            ChainOp::Header(h1),
            ChainOp::Header(h2),
            ChainOp::Block(block(&h2)),
            ChainOp::Block(block(&h1)),
        ];
        let keys = row_keys(&[(tip, 2 * interval - 2)], &ops);
        assert!(keys.contains(&key(t, &base)));
        assert!(!keys.contains(&key(t, &header_hash(&h1))));
    }

    fn bits(bits: &[bool]) -> String {
        let mut bytes = vec![0u8; bits.len().div_ceil(8)];
        for (i, b) in bits.iter().enumerate() {
            bytes[i / 8] |= u8::from(*b) << (i % 8);
        }
        hex(&bytes)
    }

    fn reversed(bytes: &[u8]) -> String {
        hex(&bytes.iter().rev().copied().collect::<Vec<_>>())
    }

    /// A non-null commitment as `quorum dkgstatus` prints it (`CFinalCommitment::ToJson` at the
    /// oracle pin) hashes as the commitment's serialization; an unknown type is an error.
    #[test]
    fn a_dkgstatus_commitment_parses_to_its_hash() {
        let t = enabled_types()[0];
        let size = usize::from(params(t).unwrap().size);
        let qc = Qc {
            version: 2,
            llmq_type: t.to_base(),
            quorum_hash: core::array::from_fn(|i| i as u8),
            quorum_index: 1,
            signers: (0..size).map(|i| i % 3 == 0).collect(),
            valid_members: (0..size).map(|i| i != 1).collect(),
            public_key: core::array::from_fn(|i| i as u8 + 1),
            vvec_hash: core::array::from_fn(|i| i as u8 + 100),
            quorum_sig: core::array::from_fn(|i| (i * 7) as u8),
            members_sig: core::array::from_fn(|i| 255 - i as u8),
        };
        let mut c = json!({
            "version": qc.version,
            "llmqType": qc.llmq_type,
            "quorumHash": reversed(&qc.quorum_hash),
            "quorumIndex": qc.quorum_index,
            "signersCount": qc.signers.iter().filter(|b| **b).count(),
            "signers": bits(&qc.signers),
            "validMembersCount": qc.valid_members.iter().filter(|b| **b).count(),
            "validMembers": bits(&qc.valid_members),
            "quorumPublicKey": hex(&qc.public_key),
            "quorumVvecHash": reversed(&qc.vvec_hash),
            "quorumSig": hex(&qc.quorum_sig),
            "membersSig": hex(&qc.members_sig),
        });
        let status = |c: &serde_json::Value| json!({ "minableCommitments": [c] });
        assert_eq!(dashd_mineable(&status(&c)), Ok(vec![sha256d(&qc.to_bytes())]));
        c["llmqType"] = json!(250);
        assert!(params(LlmqType::from_base(250)).is_none());
        let e = dashd_mineable(&status(&c)).unwrap_err();
        assert!(e.contains("unknown LLMQ type 250"), "{e}");
    }

    fn post(due: Vec<LlmqDue>, by_quorum: Vec<(u8, ChainHash, ChainHash)>) -> Post {
        Post {
            down: false,
            flush_delta: FlushCounts::default(),
            tie: Vec::new(),
            persisted: None,
            tip: Some(BlockAt(30, ChainHash([1; 32]))),
            best_header: None,
            best_invalid: None,
            candidates: None,
            utxo: None,
            index: None,
            flushes: None,
            ibd: None,
            best_cl: None,
            sporks: None,
            tips: None,
            deployments: None,
            mnl: None,
            mn_meta: None,
            credit_pool: None,
            ehf: None,
            is_locks: None,
            llmq_s: None,
            mineable: Some(Mineable {
                commitments: by_quorum.iter().map(|e| e.2).collect(),
                by_quorum,
            }),
            llmq_due: Some(due),
        }
    }

    /// A due quorum with a pool entry is mined from the pool; one without, as a null commitment.
    #[test]
    fn session_mineable_takes_a_due_quorums_pool_entry() {
        let t = enabled_types()[0].to_base();
        let (q, other, entry) = (ChainHash([2; 32]), ChainHash([3; 32]), ChainHash([4; 32]));
        let due = vec![LlmqDue(t, q, 0, None), LlmqDue(t, other, 0, None)];
        let with = session_mineable(&post(due.clone(), vec![(t, q, entry)])).unwrap();
        let without = session_mineable(&post(due, Vec::new())).unwrap();
        assert_eq!(with[0], entry.0);
        assert_ne!(without[0], entry.0);
        assert_eq!(with[1], without[1]);
    }

    /// A datadir without an evodb: both attempts fail, the first's error kept, and no copy left.
    #[test]
    fn a_failed_read_names_both_attempts_and_leaves_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let e = dashd_llmq_s(dir.path(), &BTreeSet::new()).unwrap_err();
        assert_eq!(e.matches("evodb").count(), 2, "{e}");
        assert!(e.contains("; again: "), "{e}");
        assert!(!dir.path().join("evodb-read").exists());
    }
}
