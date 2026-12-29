//! MNHF signals and V24's version-bits window on the evo schedules: the signal transaction a
//! generated block carries (Core's `CheckMNHFTx`, then `CMNHFManager::ProcessBlock`), the
//! signals the model's chain holds, and the bit-13 count of V24's current period.
//!
//! A signal is signed by the LLMQ_TEST quorum the signing-quorum helper names for its request
//! id, at the parent's height: the call site selects nothing itself.

use std::collections::BTreeMap;

use dash_consensus::hash::sha256d;
use dash_consensus::primitives::core_serialize;
use dash_params::{DeploymentPos, LlmqType};
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{MnHardFork, QuorumHash, TxType};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;

use super::build::{self, BlockPlan, TESTDUMMY_BIT, TxPlan, VERSION_BITS_TOP};
use super::core::Schedule;
use super::credit;
use super::quorum::SignSite;
use super::world::World;

/// A special transaction's version.
const SPECIAL_TX_VERSION: i16 = 3;
/// `MNHFTxPayload::CURRENT_VERSION`.
pub const MNHF_VERSION: u8 = 1;
/// V24's and EVO_SHARES's version bits (regtest, `useEHF`).
pub const V24_BIT: u8 = 13;
pub const EVO_SHARES_BIT: u8 = 14;
/// `VERSIONBITS_TOP_MASK`: a version signals only with the top bits `001`.
const VERSION_BITS_TOP_MASK: i32 = 0xE000_0000_u32 as i32;
/// `llmqTypeMnhf` on regtest.
pub fn mnhf_quorum() -> LlmqType {
    build::regtest().consensus.llmq_type_mnhf
}

/// The type of an MNHF signal.
pub fn signal_type() -> u16 {
    TxType::MnhfSignal.to_base()
}

/// An unsigned signal for `bit` against `quorum_hash`: payload `version`, a null signature.
pub fn unsigned_signal(version: u8, bit: u8, quorum_hash: [u8; 32]) -> (TxPlan, MnHardFork) {
    let payload =
        MnHardFork::new(version, bit, QuorumHash::from(quorum_hash), BlsSigBytes::from([0; 96]));
    let mut extra_payload = Vec::new();
    payload.encode(&mut extra_payload);
    let tx = TxPlan {
        version: SPECIAL_TX_VERSION,
        tx_type: signal_type(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: 0,
        extra_payload,
    };
    (tx, payload)
}

/// The hash Core verifies a signal's signature over: the transaction's hash with a null
/// signature in its payload.
pub fn msg_hash(unsigned: &TxPlan) -> [u8; 32] {
    sha256d(&core_serialize(&*unsigned.tx()))
}

/// The LLMQ_TEST quorum the signing-quorum helper names for a signal of `bit` in a block on
/// `parent`: its row in the model's quorum table.
pub fn signal_quorum(w: &World, parent: usize, bit: u8) -> Option<usize> {
    let (_, payload) = unsigned_signal(MNHF_VERSION, bit, [0; 32]);
    let id = *payload.request_id().as_bytes();
    w.quorums.signing_quorum(w, parent, mnhf_quorum(), &id, -1, SignSite::Mnhf)
}

/// `unsigned` (from [`unsigned_signal`]) signed by `row` of the model's quorum table over its
/// request id and [`msg_hash`]: its payload's signature set.
pub fn sign_signal(
    w: &World,
    unsigned: (TxPlan, MnHardFork),
    row: usize,
) -> Result<TxPlan, String> {
    let (mut tx, payload) = unsigned;
    let id = *payload.request_id().as_bytes();
    let sig = w.quorums.sign(row, &id, &msg_hash(&tx)).ok_or("the MNHF quorum has no sk")?;
    let signed =
        MnHardFork::new(payload.version(), payload.version_bit(), payload.quorum_hash(), sig);
    tx.extra_payload.clear();
    signed.encode(&mut tx.extra_payload);
    Ok(tx)
}

/// A valid signal of `bit` in a block on `parent`, against and signed by the quorum the helper
/// names.
pub fn valid_signal(w: &World, parent: usize, bit: u8) -> Result<TxPlan, String> {
    let row = signal_quorum(w, parent, bit).ok_or("no LLMQ_TEST quorum signs at the parent")?;
    let unsigned = unsigned_signal(MNHF_VERSION, bit, w.quorums.rows[row].quorum_hash);
    sign_signal(w, unsigned, row)
}

/// The signals `tip`'s chain holds, each bit with the height of the block that mined it
/// (`CMNHFManager`'s signals after `tip`): a block's type-7 transactions after its coinbase.
pub fn signals(w: &World, tip: usize) -> BTreeMap<u8, u32> {
    let mut out = BTreeMap::new();
    for id in w.ancestry(tip) {
        let b = &w.blocks[id];
        let Some(built) = &b.built else {
            continue;
        };
        let Ok(plan) = BlockPlan::from_block(&built.bytes) else {
            continue;
        };
        for tx in plan.txs.iter().skip(1).filter(|t| t.tx_type == signal_type()) {
            if let Some(&bit) = tx.extra_payload.get(1) {
                out.entry(bit).or_insert(b.height);
            }
        }
    }
    out
}

/// V24's deployment on regtest.
fn v24() -> &'static dash_params::Bip9Deployment {
    build::regtest().deployment(DeploymentPos::V24).expect("regtest's V24")
}

/// V24's period: its window size.
pub fn period() -> u32 {
    u32::try_from(v24().window_size).expect("V24's window")
}

/// The signalling blocks V24's first STARTED period needs to lock in (its threshold at attempt
/// 0: `nThresholdStart`).
pub fn threshold() -> u32 {
    u32::try_from(v24().threshold_start).expect("V24's threshold")
}

/// Whether a block `version` signals `bit` (`VersionBitsConditionChecker::Condition`).
pub fn signals_bit(version: i32, bit: u8) -> bool {
    version & VERSION_BITS_TOP_MASK == VERSION_BITS_TOP && version >> bit & 1 == 1
}

/// The bit-13 count of V24's period that `tip` is in: the period's first height, the blocks
/// of it on `tip`'s chain up to `tip` that signal bit 13, and how many there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub start: u32,
    pub count: u32,
    pub elapsed: u32,
}

pub fn window(w: &World, tip: usize) -> Window {
    let height = w.blocks[tip].height;
    let start = height - height % period();
    let mut count = 0;
    for id in w.ancestry(tip).take_while(|&id| w.blocks[id].height >= start) {
        let version = w.blocks[id].built.as_ref().map(|b| block_version(&b.header));
        count += u32::from(version.is_some_and(|v| signals_bit(v, V24_BIT)));
    }
    Window {
        start,
        count,
        elapsed: height - start + 1,
    }
}

/// A header's version field.
fn block_version(header: &[u8; 80]) -> i32 {
    i32::from_le_bytes(header[..4].try_into().expect("four bytes"))
}

/// The version-bits field a generated block's `SIGNAL` flag sets on `schedule`: bit 13 on S5a,
/// where V24 is STARTED and the input's blocks decide its lock-in, else testdummy's bit 28,
/// which every evo schedule's `testdummy` (FAILED) ignores.
pub fn signal_bits(schedule: Schedule) -> i32 {
    match schedule {
        Schedule::S5a => 1 << V24_BIT,
        _ => 1 << TESTDUMMY_BIT,
    }
}

/// The MNHF family's run-level census rows, read off the world as each step left it.
#[derive(Debug, Default)]
pub struct Rows {
    /// The tip the previous step left.
    tip: Option<usize>,
    /// The last tip at V24's period end that S5a's rows saw.
    ended: Option<usize>,
}

impl Rows {
    /// The rows this step makes:
    /// - `evo.mnhf.reorg_unsignal`: the tip moved off a chain that carried a signal, a kept
    ///   block's, so only where `both` sides accepted the step (MGR DEC-3126);
    /// - `evo.mnhf.v24_activate`: the tip moved from a block below V24 to one V24 is active at;
    /// - `evo.mnhf.reorg_across_activation`: the tip moved off blocks V24 is active at, back to a
    ///   chain whose fork is below V24.
    pub fn see(&mut self, w: &World, both: bool, rows: &mut Vec<&'static str>) {
        let old = self.tip.replace(w.tip).unwrap_or(w.image_tip);
        if old == w.tip {
            return;
        }
        let v24 =
            |id: usize| w.evo.as_ref().is_some_and(|e| e.mirror().eras(w.blocks[id].height).v24);
        let gone: Vec<usize> = credit::disconnected(w, old, w.tip).collect();
        if both && gone.iter().any(|&id| credit::carries(w, id, signal_type())) {
            rows.push("evo.mnhf.reorg_unsignal");
        }
        if !v24(old) && v24(w.tip) {
            rows.push("evo.mnhf.v24_activate");
        }
        let fork = gone.last().and_then(|&id| w.blocks[id].parent);
        if gone.iter().any(|&id| v24(id)) && fork.is_some_and(|f| !v24(f)) {
            rows.push("evo.mnhf.reorg_across_activation");
        }
    }

    /// S5a's `evo.mnhf.v24_lockin` and `evo.mnhf.v24_missed`: a tip at the end of V24's STARTED
    /// period, whose bit-13 count reached the threshold or fell short of it.
    pub fn period_end(&mut self, w: &World, rows: &mut Vec<&'static str>) {
        let height = w.blocks[w.tip].height;
        if height % period() != period() - 1 || self.ended.replace(w.tip) == Some(w.tip) {
            return;
        }
        if window(w, w.tip).count >= threshold() {
            rows.push("evo.mnhf.v24_lockin");
        } else {
            rows.push("evo.mnhf.v24_missed");
        }
    }
}

pub mod ops;

#[cfg(test)]
mod tests;
