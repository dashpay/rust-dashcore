//! O2b-5q [OPUS-ONLY]: the LLMQ part of the generator's world model (O2b-5 §1.0, §1.2, §1.3).
//!
//! - [`QuorumTable`]: every non-null commitment mined on the model's blocks (the image's and,
//!   from phase 2, the generator's), with the members and the R7 quorum sk where `keys.json`
//!   gives them ([`QuorumTable::import_keys`] writes an sk only if `sk·G` is the quorum's key).
//! - The cycle table ([`QuorumTable::cycles`]) and the due slots of a new block
//!   ([`QuorumTable::due_slots`]): Core's `GetNumCommitmentsRequired` / `GetQuorumBlockHash`
//!   over the model's chain.
//! - The signing-quorum helper ([`QuorumTable::signing_quorum`]): Core's
//!   `SelectQuorumForSigning` over `ScanQuorums` of the table, for ChainLock, MNHF,
//!   asset-unlock and ISLOCK signing, with each call site's `signOffset` ([`SignSite`]), and
//!   [`QuorumTable::sign`].
//! - The commitment builder ([`build_commitments`]): null and real commitments, rotated and
//!   not, refusing an `LLMQ_TEST_V17` due before anything is built.
//! - The generator invariant ([`check_evo_block`], [`check_evo_apply`]): one commitment per
//!   (type, quorumIndex) per block, and no operator copies, repeats or moves a special
//!   transaction.
//!
//! Signatures are the basic scheme (V19 is active from height 1 on stock regtest), keys enter
//! through the base-sdk byte bags (DEC-1655).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use dash_consensus::BlockId;
use dash_consensus::hash::sha256d;
use dash_evo::llmq::{
    SIGN_HEIGHT_OFFSET, ScanEntry, commitment_version, select_from_scan, select_start_height,
};
use dash_evo::locks::sign_hash;
use dash_oracle_sys::LlmqDue;
use dash_params::{LlmqParams, LlmqType};
use dash_pkc::bls::{
    BlsPkBytes, BlsPublicKey, BlsScIetf, BlsSecretKey, BlsSigBytes, BlsSigId, BlsSignature,
    BlsSkBytes,
};
use dash_primitives::{QuorumHash, TxType};
use dash_types::Numeric as _;
use serde::Deserialize;

use super::build::{self, TxPlan};
use super::world::{Hash, World, display_hash};

/// The basic-scheme secret key every quorum and operator signature here is made with.
pub type BasicSk = BlsSecretKey<BlsScIetf>;

/// `TRANSACTION_QUORUM_COMMITMENT`.
pub fn qc_tx_type() -> u16 {
    TxType::QuorumCommitment.to_base()
}

/// `CFinalCommitmentTxPayload::CURRENT_VERSION`.
const QC_PAYLOAD_VERSION: u16 = 1;
/// The version of a special transaction.
const SPECIAL_TX_VERSION: i16 = 3;

/// The configured types stock regtest enables on S3+ (R4): `LLMQ_TEST_INSTANTSEND` is off once
/// DIP0024 quorums exist and `LLMQ_TEST_V17` never enables (testdummy FAILED), in Core's
/// configured order (`GetEnabledQuorumParams`).
pub fn enabled_types() -> Vec<LlmqType> {
    build::regtest()
        .consensus
        .llmqs
        .iter()
        .copied()
        .filter(|t| !matches!(t, LlmqType::LlmqTestV17 | LlmqType::LlmqTestInstantsend))
        .collect()
}

pub(crate) fn params(t: LlmqType) -> Option<LlmqParams> {
    build::regtest().consensus.llmq(t).copied()
}

/// `IsQuorumRotationEnabled(params, pindex)` for a block at `height`: DIP0024 active before
/// the block's cycle base.
pub(crate) fn rotation_enabled(p: &LlmqParams, height: u32) -> bool {
    let base = height - height % u32::from(p.dkg_interval);
    p.use_rotation && base >= 1 && base >= build::regtest().consensus.dip0024_height.to_u32()
}

/// Whether V19 (the basic scheme) is active for a block at `height`.
fn basic_scheme(height: u32) -> bool {
    height >= build::regtest().consensus.v19_height.to_u32()
}

/// Core's `IsMiningPhase(params, nHeight)`.
fn mining_phase(p: &LlmqParams, height: u32) -> bool {
    let start = height - height % u32::from(p.dkg_interval);
    (start + u32::from(p.dkg_mining_window_start)..=start + u32::from(p.dkg_mining_window_end))
        .contains(&height)
}

/// A `CFinalCommitment` at the byte level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qc {
    pub version: u16,
    pub llmq_type: u8,
    pub quorum_hash: Hash,
    /// Serialized only by versions 2 and 4; 0 otherwise.
    pub quorum_index: i16,
    pub signers: Vec<bool>,
    pub valid_members: Vec<bool>,
    pub public_key: [u8; 48],
    pub vvec_hash: [u8; 32],
    pub quorum_sig: [u8; 96],
    pub members_sig: [u8; 96],
}

fn indexed(version: u16) -> bool {
    version == 2 || version == 4
}

/// `DYNBITSET(bits)`: a compact size, then the bits little-endian in bytes.
fn write_bitset(bits: &[bool], out: &mut Vec<u8>) {
    assert!(bits.len() < 253, "an LLMQ_TEST* bitset");
    out.push(bits.len() as u8);
    let at = out.len();
    out.resize(at + bits.len().div_ceil(8), 0);
    for (i, _) in bits.iter().enumerate().filter(|(_, b)| **b) {
        out[at + i / 8] |= 1 << (i % 8);
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn bitset(&mut self) -> Option<Vec<bool>> {
        let [n] = self.take::<1>()?;
        if n >= 253 {
            return None;
        }
        let n = usize::from(n);
        let (bytes, rest) = self.0.split_at_checked(n.div_ceil(8))?;
        self.0 = rest;
        Some((0..n).map(|i| bytes[i / 8] >> (i % 8) & 1 == 1).collect())
    }
}

impl Qc {
    /// The wire bytes (`llmq/commitment.h`'s serialization).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(320);
        out.extend(self.version.to_le_bytes());
        out.push(self.llmq_type);
        out.extend(self.quorum_hash);
        if indexed(self.version) {
            out.extend(self.quorum_index.to_le_bytes());
        }
        write_bitset(&self.signers, &mut out);
        write_bitset(&self.valid_members, &mut out);
        out.extend(self.public_key);
        out.extend(self.vvec_hash);
        out.extend(self.quorum_sig);
        out.extend(self.members_sig);
        out
    }

    fn read(r: &mut Reader<'_>) -> Option<Qc> {
        let version = u16::from_le_bytes(r.take()?);
        let [llmq_type] = r.take()?;
        let quorum_hash = r.take()?;
        let quorum_index = if indexed(version) {
            i16::from_le_bytes(r.take()?)
        } else {
            0
        };
        Some(Qc {
            version,
            llmq_type,
            quorum_hash,
            quorum_index,
            signers: r.bitset()?,
            valid_members: r.bitset()?,
            public_key: r.take()?,
            vvec_hash: r.take()?,
            quorum_sig: r.take()?,
            members_sig: r.take()?,
        })
    }

    /// Core's `IsNull()` on the bytes the builder writes: no bit set, the key, vvec hash and
    /// both signatures all zero.
    pub fn is_null(&self) -> bool {
        !self.signers.iter().chain(&self.valid_members).any(|b| *b)
            && self.public_key == [0; 48]
            && self.vvec_hash == [0; 32]
            && self.quorum_sig == [0; 96]
            && self.members_sig == [0; 96]
    }

    /// Core's `BuildCommitmentHash(type, quorumHash, validMembers, pubKey, vvecHash)`.
    pub fn commitment_hash(&self) -> [u8; 32] {
        let mut w = vec![self.llmq_type];
        w.extend(self.quorum_hash);
        write_bitset(&self.valid_members, &mut w);
        w.extend(self.public_key);
        w.extend(self.vvec_hash);
        sha256d(&w)
    }
}

/// A `CFinalCommitmentTxPayload`: its height and commitment, `None` if the payload does not
/// read exactly.
pub fn read_qc_payload(payload: &[u8]) -> Option<(u32, Qc)> {
    let mut r = Reader(payload);
    let _version = u16::from_le_bytes(r.take()?);
    let height = u32::from_le_bytes(r.take()?);
    let qc = Qc::read(&mut r)?;
    r.0.is_empty().then_some((height, qc))
}

/// The (type, quorumIndex) a commitment payload names, read from its prefix only: a payload
/// truncated past it still names it.
pub fn qc_slot(payload: &[u8]) -> Option<(u8, i16)> {
    let mut r = Reader(payload);
    r.take::<6>()?;
    let version = u16::from_le_bytes(r.take()?);
    let [llmq_type] = r.take()?;
    r.take::<32>()?;
    let index = if indexed(version) {
        i16::from_le_bytes(r.take()?)
    } else {
        0
    };
    Some((llmq_type, index))
}

/// The quorum-commitment transaction of block `height` carrying `qc` (`GetMineableCommitmentsTx`).
pub fn qc_tx(height: u32, qc: &Qc) -> TxPlan {
    let mut payload = QC_PAYLOAD_VERSION.to_le_bytes().to_vec();
    payload.extend(height.to_le_bytes());
    payload.extend(qc.to_bytes());
    TxPlan {
        version: SPECIAL_TX_VERSION,
        tx_type: qc_tx_type(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: 0,
        extra_payload: payload,
    }
}

/// One mined, non-null commitment the model knows.
#[derive(Clone, Debug)]
pub struct QuorumRow {
    pub llmq_type: LlmqType,
    pub quorum_hash: Hash,
    pub base_height: u32,
    pub quorum_index: i16,
    /// The mining block's world id (an image block's id is its height).
    pub mined: usize,
    pub mined_height: u32,
    pub public_key: BlsPkBytes,
    /// The members' proTxHashes in Core's order, where `keys.json` gives them.
    pub members: Option<Vec<Hash>>,
    /// The quorum's threshold secret key, where `keys.json` gives one matching
    /// [`QuorumRow::public_key`] (R7).
    pub sk: Option<BasicSk>,
}

/// A `keys.json` `quorums` row (CP's BL-875 recorder; hashes in RPC order).
#[derive(Clone, Debug, Deserialize)]
pub struct QuorumKeyRecord {
    #[serde(rename = "type")]
    pub llmq_type: u8,
    pub hash: String,
    pub quorum_index: i16,
    pub base_height: u32,
    pub mined_height: u32,
    pub pk: String,
    pub sk: Option<String>,
    pub members: Vec<String>,
}

/// What [`QuorumTable::import_keys`] wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyImport {
    /// Rows given an sk.
    pub imported: usize,
    /// Rows whose record's sk does not give the quorum's key: not written.
    pub refused: Vec<(u8, Hash)>,
}

/// One cycle of a type: its start height and, per quorum index, the row mined for it on the
/// chain read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cycle {
    pub start: u32,
    pub quorums: Vec<Option<usize>>,
}

/// One quorum a new block must carry a commitment for (null or not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub llmq_type: LlmqType,
    pub quorum_hash: Hash,
    pub quorum_index: i16,
}

/// The quorum table (§1.0's world-model addition).
#[derive(Clone, Debug, Default)]
pub struct QuorumTable {
    pub rows: Vec<QuorumRow>,
}

/// The heights of a chain's blocks: `ids[h]` is the id of its block at height `h`.
struct ChainIds(Vec<usize>);

impl ChainIds {
    fn of(w: &World, tip: usize) -> ChainIds {
        let mut ids = vec![0; w.blocks[tip].height as usize + 1];
        for id in w.ancestry(tip) {
            ids[w.blocks[id].height as usize] = id;
        }
        ChainIds(ids)
    }

    fn holds(&self, w: &World, id: usize) -> bool {
        self.0.get(w.blocks[id].height as usize) == Some(&id)
    }
}

/// A scanned row as `select_from_scan` reads it.
struct Scanned<'a>(usize, &'a QuorumRow);

impl ScanEntry for Scanned<'_> {
    fn base(&self) -> BlockId {
        BlockId(self.1.base_height)
    }

    fn quorum_hash(&self) -> QuorumHash {
        QuorumHash::from(self.1.quorum_hash)
    }

    fn quorum_index(&self) -> i16 {
        self.1.quorum_index
    }
}

impl QuorumTable {
    /// Add the non-null commitments of block `id` at `height` (serialized `bytes`): each row's
    /// base height through `base_height`. A payload that does not read, or a base not known,
    /// is an error: Core's chain carries neither.
    pub fn absorb(
        &mut self,
        id: usize,
        height: u32,
        bytes: &[u8],
        base_height: impl Fn(&Hash) -> Option<u32>,
    ) -> Result<(), String> {
        let block = dash_consensus::primitives::decode_block(&mut &bytes[..])
            .map_err(|e| format!("block {height}: {e}"))?
            .into_value();
        for tx in block.txs() {
            let raw = tx.raw();
            if raw.tx_type().to_base() != qc_tx_type() {
                continue;
            }
            let (_, qc) = read_qc_payload(raw.extra_payload()).ok_or_else(|| {
                format!("block {height}: a commitment payload that does not read")
            })?;
            if qc.is_null() {
                continue;
            }
            let base = base_height(&qc.quorum_hash)
                .ok_or_else(|| format!("block {height}: a commitment for an unknown base"))?;
            self.rows.push(QuorumRow {
                llmq_type: LlmqType::from_base(qc.llmq_type),
                quorum_hash: qc.quorum_hash,
                base_height: base,
                quorum_index: qc.quorum_index,
                mined: id,
                mined_height: height,
                public_key: BlsPkBytes::from(qc.public_key),
                members: None,
                sk: None,
            });
        }
        Ok(())
    }

    /// R7: give each `keys.json` quorum its members and its sk. A record must name a row
    /// (type, hash, index, heights and key alike); its sk is written only if `sk·G` is the
    /// row's key.
    pub fn import_keys(&mut self, records: &[QuorumKeyRecord]) -> Result<KeyImport, String> {
        let mut report = KeyImport::default();
        for rec in records {
            let hash = display_hash(&rec.hash).ok_or("a quorum hash that does not read")?;
            let row = self
                .rows
                .iter_mut()
                .find(|r| r.llmq_type.to_base() == rec.llmq_type && r.quorum_hash == hash)
                .ok_or_else(|| {
                    format!("keys.json quorum {} {} is not mined", rec.llmq_type, rec.hash)
                })?;
            let pk = hex_conservative::decode_to_array::<48>(&rec.pk).map_err(|e| e.to_string())?;
            if row.public_key != BlsPkBytes::from(pk)
                || row.quorum_index != rec.quorum_index
                || row.base_height != rec.base_height
                || row.mined_height != rec.mined_height
            {
                return Err(format!(
                    "keys.json quorum {} {} differs from its commitment",
                    rec.llmq_type, rec.hash
                ));
            }
            row.members = Some(
                rec.members
                    .iter()
                    .map(|m| display_hash(m).ok_or("a member hash that does not read"))
                    .collect::<Result<_, _>>()?,
            );
            let Some(sk) = &rec.sk else {
                continue;
            };
            let raw = hex_conservative::decode_to_array::<32>(sk).map_err(|e| e.to_string())?;
            // DEC-1655: the sk and the key through their byte bags, basic scheme (V19).
            let sk = BasicSk::try_from(BlsSkBytes::from(raw)).map_err(|e| e.to_string())?;
            let key =
                BlsPublicKey::<BlsScIetf>::try_from(row.public_key).map_err(|e| e.to_string())?;
            if sk.public_key() == key {
                row.sk = Some(sk);
                report.imported += 1;
            } else {
                report.refused.push((rec.llmq_type, hash));
            }
        }
        Ok(report)
    }

    /// The rows of `t` mined on `chain`.
    fn mined_on<'a>(
        &'a self,
        w: &'a World,
        chain: &'a ChainIds,
        t: LlmqType,
    ) -> impl Iterator<Item = (usize, &'a QuorumRow)> + 'a {
        self.rows
            .iter()
            .enumerate()
            .filter(move |(_, r)| r.llmq_type == t && chain.holds(w, r.mined))
    }

    /// Whether a commitment for `(t, hash)` is mined on `tip`'s chain (`HasMinedCommitment`).
    pub fn has_mined(&self, w: &World, tip: usize, t: LlmqType, hash: &Hash) -> bool {
        self.rows
            .iter()
            .any(|r| r.llmq_type == t && &r.quorum_hash == hash && w.is_ancestor(r.mined, tip))
    }

    /// The quorums a block at `height` on `parent` must carry a commitment for, in Core's
    /// order (`GetEnabledQuorumParams`, then quorum index): `GetNumCommitmentsRequired`'s
    /// count, with `GetQuorumBlockHash` and `HasMinedCommitment` on `parent`'s chain. For
    /// S3+ heights (DIP3 active).
    pub fn due_slots(&self, w: &World, parent: usize, height: u32) -> Vec<Slot> {
        debug_assert_eq!(w.blocks[parent].height + 1, height, "a block on its parent");
        let mut out = Vec::new();
        for t in enabled_types() {
            let p = params(t).expect("an enabled type is configured");
            if !mining_phase(&p, height) {
                continue;
            }
            let count = if rotation_enabled(&p, height - 1) {
                p.signing_active_quorum_count
            } else {
                1
            };
            for index in 0..count {
                let start = height - height % u32::from(p.dkg_interval) + u32::from(index);
                let Some(base) = w.ancestor(parent, start) else {
                    break;
                };
                let hash = w.blocks[base].hash;
                if !self.has_mined(w, parent, t, &hash) {
                    out.push(Slot {
                        llmq_type: t,
                        quorum_hash: hash,
                        quorum_index: index as i16,
                    });
                }
            }
        }
        out
    }

    /// The cycle table of `t` on `tip`'s chain, newest first: each cycle start at or below
    /// `tip` that a row was mined for, with the row per quorum index.
    pub fn cycles(&self, w: &World, tip: usize, t: LlmqType) -> Vec<Cycle> {
        let Some(p) = params(t) else {
            return Vec::new();
        };
        let width = if p.use_rotation {
            usize::from(p.signing_active_quorum_count)
        } else {
            1
        };
        let chain = ChainIds::of(w, tip);
        let mut by_start: BTreeMap<u32, Vec<Option<usize>>> = BTreeMap::new();
        for (i, r) in self.mined_on(w, &chain, t) {
            let index = usize::try_from(r.quorum_index).unwrap_or(usize::MAX);
            if index >= width {
                continue;
            }
            let start = r.base_height - index as u32;
            by_start.entry(start).or_insert_with(|| vec![None; width])[index] = Some(i);
        }
        by_start
            .into_iter()
            .rev()
            .map(|(start, quorums)| Cycle {
                start,
                quorums,
            })
            .collect()
    }

    /// Core's `ScanQuorums(type, pindexStart, count)` on `start`'s chain: the rows, newest
    /// first. The start moves to its cycle's mining-window end (or the previous cycle's, before
    /// the window); non-rotated types read the newest mined commitments below it, rotated
    /// ones each index's newest, then each index's previous, and so on
    /// (`GetMinedCommitmentsIndexedUntilBlock`). Core's wider read for its cache
    /// (`keepOldConnections`) has the same first `count` rows.
    pub fn scan(&self, w: &World, start: usize, t: LlmqType, count: usize) -> Vec<usize> {
        let Some(p) = params(t) else {
            return Vec::new();
        };
        if count == 0 || !enabled_types().contains(&t) {
            return Vec::new();
        }
        let h = w.blocks[start].height;
        let interval = u32::from(p.dkg_interval);
        let cycle = h - h % interval;
        let (win_start, win_end) = (
            cycle + u32::from(p.dkg_mining_window_start),
            cycle + u32::from(p.dkg_mining_window_end),
        );
        let store_h = if h < win_start {
            if win_end < interval {
                return Vec::new();
            }
            win_end - interval
        } else {
            h.min(win_end)
        };
        let store = w.ancestor(start, store_h).expect("an ancestor below the start");
        let chain = ChainIds::of(w, store);
        let mut mined: Vec<(usize, &QuorumRow)> = self.mined_on(w, &chain, t).collect();
        mined.sort_by_key(|(_, r)| std::cmp::Reverse(r.mined_height));
        let out: Vec<usize> = if p.use_rotation {
            let per_index: Vec<Vec<usize>> = (0..p.signing_active_quorum_count)
                .map(|q| {
                    mined
                        .iter()
                        .filter(|(_, r)| r.quorum_index == q as i16)
                        .map(|(i, _)| *i)
                        .collect()
                })
                .collect();
            let mut out = Vec::new();
            for c in 0.. {
                let round: Vec<usize> =
                    per_index.iter().filter_map(|l| l.get(c).copied()).collect();
                if round.is_empty() || out.len() >= count {
                    break;
                }
                out.extend(round);
            }
            out
        } else {
            mined.iter().map(|(i, _)| *i).collect()
        };
        out.into_iter().take(count).collect()
    }

    /// The signing-quorum helper: the row Core's `SelectQuorumForSigning(params, chain, qman,
    /// selectionHash = request_id, signHeight, signOffset)` picks on `tip`'s chain
    /// (`sign_height` -1 is the tip), `None` where Core's is null. Each call site passes its
    /// type, request id, sign height and [`SignSite`], which gives its `signOffset`.
    pub fn signing_quorum(
        &self,
        w: &World,
        tip: usize,
        t: LlmqType,
        request_id: &[u8; 32],
        sign_height: i32,
        site: SignSite,
    ) -> Option<usize> {
        let p = params(t)?;
        let tip_h = i32::try_from(w.blocks[tip].height).ok()?;
        let start_h = select_start_height(tip_h, sign_height, site.sign_offset(&p))?;
        let start = w.ancestor(tip, start_h)?;
        let scanned: Vec<Scanned<'_>> = self
            .scan(w, start, t, usize::from(p.signing_active_quorum_count))
            .into_iter()
            .map(|i| Scanned(i, &self.rows[i]))
            .collect();
        let rotation = rotation_enabled(&p, start_h);
        select_from_scan(t, &p, rotation, &scanned, request_id).map(|s| s.0)
    }

    /// Row `row`'s recovered signature over `(request_id, msg_hash)`: its sk over Core's
    /// `SignHash(type, quorumHash, id, msgHash)`, basic scheme. `None` without an sk.
    pub fn sign(
        &self,
        row: usize,
        request_id: &[u8; 32],
        msg_hash: &[u8; 32],
    ) -> Option<BlsSigBytes> {
        let r = &self.rows[row];
        let sk = r.sk.as_ref()?;
        let hash = sign_hash(r.llmq_type, &QuorumHash::from(r.quorum_hash), request_id, msg_hash);
        Some(BlsSigBytes::from(sk.sign_with(&hash, BlsSigId::Basic)))
    }
}

/// The Core call site a signing quorum is selected for: it fixes `SelectQuorumForSigning`'s
/// `signOffset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignSite {
    /// A ChainLock: `SIGN_HEIGHT_OFFSET` (8).
    ChainLock,
    /// An MNHF signal: `SIGN_HEIGHT_OFFSET`.
    Mnhf,
    /// An asset unlock: `SIGN_HEIGHT_OFFSET`.
    AssetUnlock,
    /// An ISLOCK's first verification pass: offset 0 (net_instantsend.cpp:341, :144-145).
    IslockFirst,
    /// An ISLOCK's retry: the type's `dkgInterval` (net_instantsend.cpp:354, :144-145).
    IslockRetry,
}

impl SignSite {
    /// This site's `signOffset` for a quorum of `p`'s type.
    pub fn sign_offset(self, p: &LlmqParams) -> i32 {
        match self {
            SignSite::ChainLock | SignSite::Mnhf | SignSite::AssetUnlock => {
                SIGN_HEIGHT_OFFSET as i32
            }
            SignSite::IslockFirst => 0,
            SignSite::IslockRetry => i32::from(p.dkg_interval),
        }
    }
}

/// One `llmq_due` entry (Core's `ComputeQuorumMembersFromWorkBlock`, phase 2): a quorum the
/// next block must carry a commitment for, with its members in Core's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Due {
    pub llmq_type: LlmqType,
    pub quorum_hash: Hash,
    pub quorum_index: i16,
    pub members: Vec<Hash>,
}

impl From<Slot> for Due {
    fn from(s: Slot) -> Due {
        Due {
            llmq_type: s.llmq_type,
            quorum_hash: s.quorum_hash,
            quorum_index: s.quorum_index,
            members: Vec::new(),
        }
    }
}

/// Core's POST `llmq_due` as [`Due`]s, compared with no model.
pub(in crate::chain) fn core_dues(post: &[LlmqDue]) -> Result<Vec<Due>, String> {
    post.iter()
        .map(|LlmqDue(t, quorum, index, members)| {
            Ok(Due {
                llmq_type: LlmqType::from_base(*t),
                quorum_hash: quorum.0,
                quorum_index: i16::try_from(*index).map_err(|e| e.to_string())?,
                members: members.iter().flatten().map(|m| m.0).collect(),
            })
        })
        .collect()
}

/// The `llmq_due` consumer (phase 2): Core's POST `llmq_due` for the next block as [`Due`]s,
/// each with the members Core predicts from its work block in Core's order (none where Core
/// predicts none), held to the model's due slots for that block ([`QuorumTable::due_slots`]):
/// the same quorums, in the same order.
///
/// # Errors
///
/// The two disagree, or Core names a type this build does not know.
pub fn dues(post: &[LlmqDue], model: &[Slot]) -> Result<Vec<Due>, String> {
    let dues = core_dues(post)?;
    let slot = |d: &Due| (d.llmq_type.to_base(), d.quorum_hash, d.quorum_index);
    let core: Vec<_> = dues.iter().map(slot).collect();
    let ours: Vec<_> =
        model.iter().map(|s| (s.llmq_type.to_base(), s.quorum_hash, s.quorum_index)).collect();
    if core != ours {
        return Err(format!("llmq_due {core:?} is not the model's due slots {ours:?}"));
    }
    Ok(dues)
}

/// The PoSe-punish op's pick (§1.2, `evo.qc.pose_partial_valid`): every member valid and
/// signing but `punished`, whose `validMembers` bit is false. LLMQ_TEST and LLMQ_TEST_PLATFORM
/// only: a rotated quorum's minimum size is its size, so it has no partial valid set.
///
/// # Errors
///
/// [`QcBuildError::DisabledType`] for another type; [`QcBuildError::Bits`] for a `punished`
/// that is no member; [`QcBuildError::UnderMinSize`] where the rest are fewer than the type's
/// `minSize` (Core rejects that commitment `bad-qc-invalid`, commitment.cpp:153-160).
pub fn pose_punish<'k>(
    due: &Due,
    punished: usize,
    quorum_sk: &'k BasicSk,
    vvec_hash: [u8; 32],
) -> Result<Real<'k>, QcBuildError> {
    let t = due.llmq_type;
    if !matches!(t, LlmqType::LlmqTest | LlmqType::LlmqTestPlatform) {
        return Err(QcBuildError::DisabledType(t.to_base()));
    }
    let p = params(t).ok_or(QcBuildError::DisabledType(t.to_base()))?;
    let size = usize::from(p.size);
    if due.members.len() <= usize::from(p.min_size) {
        return Err(QcBuildError::UnderMinSize);
    }
    if punished >= due.members.len() {
        return Err(QcBuildError::Bits);
    }
    let bits: Vec<bool> = (0..size).map(|i| i < due.members.len() && i != punished).collect();
    Ok(Real {
        valid_members: bits.clone(),
        signers: bits,
        quorum_sk,
        vvec_hash,
    })
}

/// What the builder makes for one due quorum.
pub enum Pick<'k> {
    Null,
    Real(Real<'k>),
}

/// A real commitment: its bitsets (the quorum's size; no bit past the members), the quorum's
/// secret key (its public key goes in the commitment) and vvec hash. `membersSig` is the
/// signers' secure aggregate.
pub struct Real<'k> {
    pub valid_members: Vec<bool>,
    pub signers: Vec<bool>,
    pub quorum_sk: &'k BasicSk,
    pub vvec_hash: [u8; 32],
}

/// The members' operator secret keys, by proTxHash.
pub trait OperatorKeys {
    fn operator_sk(&self, pro_tx_hash: &Hash) -> Option<&BasicSk>;
}

impl OperatorKeys for HashMap<Hash, BasicSk> {
    fn operator_sk(&self, pro_tx_hash: &Hash) -> Option<&BasicSk> {
        self.get(pro_tx_hash)
    }
}

/// Why the builder built nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QcBuildError {
    /// A due names `LLMQ_TEST_V17` (A2-2): checked before anything is built.
    V17Due,
    /// A due names a type stock regtest does not enable on S3+ (DEC-1666 (e)).
    DisabledType(u8),
    /// Two dues name one (type, quorumIndex): the generator invariant.
    Duplicate(u8, i16),
    /// The picks are not one per due.
    PickCount,
    /// A real pick's bitsets are not the quorum's size, or set a bit past the members.
    Bits,
    /// A real pick has no signer.
    NoSigners,
    /// The signers' signatures and keys do not secure-aggregate.
    MembersAggregate,
    /// A signer whose operator key is not known.
    MissingOperatorKey(Hash),
    /// A PoSe punish would leave fewer valid members than the type's `minSize`.
    UnderMinSize,
}

impl fmt::Display for QcBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QcBuildError::V17Due => write!(f, "llmq_due names LLMQ_TEST_V17"),
            QcBuildError::DisabledType(t) => write!(f, "llmq_due names disabled type {t}"),
            QcBuildError::Duplicate(t, i) => write!(f, "two commitments for type {t} index {i}"),
            QcBuildError::PickCount => write!(f, "not one pick per due quorum"),
            QcBuildError::Bits => write!(f, "a real commitment's bitsets do not fit its quorum"),
            QcBuildError::NoSigners => write!(f, "a real commitment without signers"),
            QcBuildError::MembersAggregate => {
                write!(f, "the signers' signatures do not secure-aggregate")
            }
            QcBuildError::UnderMinSize => {
                write!(f, "a PoSe punish would leave fewer valid members than minSize")
            }
            QcBuildError::MissingOperatorKey(h) => {
                let rpc: Vec<u8> = h.iter().rev().copied().collect();
                write!(f, "no operator key for member {}", super::shape::hex(rpc))
            }
        }
    }
}

/// The commitment of `due` at `height` as `pick` says, `CFinalCommitment(params, quorumHash)`
/// for a null one, with the version of the block (`GetVersion(rotation, basic scheme)`).
pub(in crate::chain) fn build_one(
    due: &Due,
    height: u32,
    pick: &Pick<'_>,
    keys: &dyn OperatorKeys,
) -> Result<Qc, QcBuildError> {
    let t = due.llmq_type.to_base();
    let p = params(due.llmq_type).ok_or(QcBuildError::DisabledType(t))?;
    let size = usize::from(p.size);
    let version = commitment_version(rotation_enabled(&p, height - 1), basic_scheme(height));
    let mut qc = Qc {
        version,
        llmq_type: t,
        quorum_hash: due.quorum_hash,
        quorum_index: if indexed(version) {
            due.quorum_index
        } else {
            0
        },
        signers: vec![false; size],
        valid_members: vec![false; size],
        public_key: [0; 48],
        vvec_hash: [0; 32],
        quorum_sig: [0; 96],
        members_sig: [0; 96],
    };
    let Pick::Real(real) = pick else {
        return Ok(qc);
    };
    let fits =
        |bits: &[bool]| bits.len() == size && bits.iter().skip(due.members.len()).all(|b| !*b);
    if !fits(&real.valid_members) || !fits(&real.signers) {
        return Err(QcBuildError::Bits);
    }
    qc.valid_members.clone_from(&real.valid_members);
    qc.signers.clone_from(&real.signers);
    qc.public_key = BlsPkBytes::from(real.quorum_sk.public_key()).to_bytes();
    qc.vvec_hash = real.vvec_hash;
    let hash = qc.commitment_hash();
    let signing: Vec<&BasicSk> = due
        .members
        .iter()
        .zip(&real.signers)
        .filter(|(_, s)| **s)
        .map(|(m, _)| keys.operator_sk(m).ok_or(QcBuildError::MissingOperatorKey(*m)))
        .collect::<Result<_, _>>()?;
    if signing.is_empty() {
        return Err(QcBuildError::NoSigners);
    }
    // Basic scheme (V19): each member's and the quorum's signature over the commitment hash;
    // `membersSig` is their secure aggregate, as Core's `VerifySecureAggregated` reads it.
    let sigs: Vec<BlsSignature<BlsScIetf>> =
        signing.iter().map(|k| k.sign_with(&hash, BlsSigId::Basic)).collect();
    let pks: Vec<BlsPublicKey<BlsScIetf>> = signing.iter().map(|k| k.public_key()).collect();
    let members_sig = BlsSignature::secure_aggregate(
        &sigs.iter().collect::<Vec<_>>(),
        &pks.iter().collect::<Vec<_>>(),
    )
    .map_err(|_| QcBuildError::MembersAggregate)?;
    qc.members_sig = BlsSigBytes::from(members_sig).to_bytes();
    qc.quorum_sig = BlsSigBytes::from(real.quorum_sk.sign_with(&hash, BlsSigId::Basic)).to_bytes();
    Ok(qc)
}

/// The commitment builder: the quorum-commitment transactions of block `height` for `due`
/// (one per due quorum, in its order) as `picks` say.
///
/// Refuses before building anything if a due names `LLMQ_TEST_V17` (A2-2), names a type
/// stock regtest does not enable on S3+, or two dues name one (type, quorumIndex).
pub fn build_commitments(
    due: &[Due],
    height: u32,
    picks: &[Pick<'_>],
    keys: &dyn OperatorKeys,
) -> Result<Vec<TxPlan>, QcBuildError> {
    if due.iter().any(|d| d.llmq_type == LlmqType::LlmqTestV17) {
        return Err(QcBuildError::V17Due);
    }
    let enabled = enabled_types();
    let mut seen = BTreeSet::new();
    for d in due {
        if !enabled.contains(&d.llmq_type) {
            return Err(QcBuildError::DisabledType(d.llmq_type.to_base()));
        }
        if !seen.insert((d.llmq_type.to_base(), d.quorum_index)) {
            return Err(QcBuildError::Duplicate(d.llmq_type.to_base(), d.quorum_index));
        }
    }
    if picks.len() != due.len() {
        return Err(QcBuildError::PickCount);
    }
    due.iter()
        .zip(picks)
        .map(|(d, pick)| build_one(d, height, pick, keys).map(|qc| qc_tx(height, &qc)))
        .collect()
}

/// The evo plan check (DEC-1666), on one block's transactions: at most one commitment per
/// (type, quorumIndex), read from each payload's prefix (one too short to name them is not
/// counted), and no special transaction twice.
pub fn check_evo_block(txs: &[TxPlan]) -> Result<(), String> {
    let mut slots = BTreeSet::new();
    let mut special = BTreeSet::new();
    for tx in txs.iter().filter(|tx| tx.tx_type != 0) {
        if !special.insert(tx.txid()) {
            return Err(format!("special transaction type {} repeated in a block", tx.tx_type));
        }
        if tx.tx_type != qc_tx_type() {
            continue;
        }
        if let Some((t, index)) = qc_slot(&tx.extra_payload)
            && !slots.insert((t, index))
        {
            return Err(format!("two commitments for type {t} index {index} in a block"));
        }
    }
    Ok(())
}

/// The evo plan check (DEC-1666) on an operator's apply: the special transactions of the block
/// `before` the operator are all `after` it, once each and in the same order, and none `after`
/// it is one of the `parent` block's. The coinbase is the operator's to rewrite in place, but
/// not to move. A special transaction the operator builds itself is new, so it is allowed.
pub fn check_evo_apply(
    before: &[TxPlan],
    after: &[TxPlan],
    parent: &[TxPlan],
) -> Result<(), String> {
    let special = |txs: &[TxPlan]| -> Vec<[u8; 32]> {
        txs.iter().filter(|tx| tx.tx_type != 0).map(TxPlan::txid).collect()
    };
    let from_parent: BTreeSet<[u8; 32]> = special(parent).into_iter().collect();
    if let Some(tx) = after.iter().find(|tx| tx.tx_type != 0 && from_parent.contains(&tx.txid())) {
        return Err(format!("special transaction type {} taken from the parent", tx.tx_type));
    }
    if let Some(cb) = before.first().filter(|cb| cb.tx_type != 0) {
        let id = cb.txid();
        if after.iter().skip(1).any(|tx| tx.txid() == id) {
            return Err("the special coinbase moved".into());
        }
    }
    let kept = special(before.get(1..).unwrap_or_default());
    let set: BTreeSet<[u8; 32]> = kept.iter().copied().collect();
    let carried: Vec<[u8; 32]> = special(after.get(1..).unwrap_or_default())
        .into_iter()
        .filter(|id| set.contains(id))
        .collect();
    if carried != kept {
        return Err("a special transaction dropped, repeated or moved".into());
    }
    Ok(())
}

/// Cuts a block's transactions to its coinbase and its commitments (L3's carry ruling, 12-02): an
/// operator that keeps only the coinbase keeps the due commitments too, which are part of the
/// smallest valid block, so [`check_evo_apply`] holds with no exemption.
pub fn keep_coinbase_and_commitments(txs: &mut Vec<TxPlan>) {
    let mut coinbase = true;
    txs.retain(|tx| std::mem::take(&mut coinbase) || tx.tx_type == qc_tx_type());
}

/// [`check_evo_block`] over every block of a plan.
pub fn check_evo_plan<'a>(blocks: impl IntoIterator<Item = &'a [TxPlan]>) -> Result<(), String> {
    blocks.into_iter().try_for_each(check_evo_block)
}

pub mod ops;
pub mod rows;

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "sut"))]
pub(crate) mod paired;
