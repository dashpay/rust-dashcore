//! The MNHF family's operators: each a block body on `parent` built from the valid signal with
//! one change, and the reject Core gives the block.

use super::*;
use crate::chain::build::Built;
use crate::chain::mutate::{
    Carrier, Cx, EvoCx, EvoRow, Expect, Kept, Mode, Operator, Par, Site, Stage, Variant,
};
use crate::chain::world::{Coin, Held};

/// The MNHF family's operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Version,
    BitOutOfBounds,
    Payload,
    NonEhf,
    QuorumHashUnknown,
    QuorumHashOffChain,
    MissingQuorum,
    Sig,
    DuplicatesInBlock,
    Duplicate,
}

/// Every operator.
pub const OPS: [Op; 10] = [
    Op::Version,
    Op::BitOutOfBounds,
    Op::Payload,
    Op::NonEhf,
    Op::QuorumHashUnknown,
    Op::QuorumHashOffChain,
    Op::MissingQuorum,
    Op::Sig,
    Op::DuplicatesInBlock,
    Op::Duplicate,
];

/// `VERSIONBITS_NUM_BITS`: the first bit a signal may not name.
const VERSION_BITS_NUM_BITS: u8 = 29;

impl Op {
    pub const fn name(self) -> &'static str {
        match self {
            Op::Version => "mnhf_version",
            Op::BitOutOfBounds => "mnhf_bit_oob",
            Op::Payload => "mnhf_payload",
            Op::NonEhf => "mnhf_non_ehf",
            Op::QuorumHashUnknown => "mnhf_quorum_hash_unknown",
            Op::QuorumHashOffChain => "mnhf_quorum_hash_offchain",
            Op::MissingQuorum => "mnhf_missing_quorum",
            Op::Sig => "mnhf_sig",
            Op::DuplicatesInBlock => "mnhf_dup_in_block",
            Op::Duplicate => "mnhf_dup_signalled",
        }
    }

    /// The reject Core gives the block.
    pub const fn reject(self) -> &'static str {
        match self {
            Op::Version => "bad-mnhf-version",
            Op::BitOutOfBounds => "bad-mnhf-nbit-out-of-bounds",
            Op::Payload => "bad-mnhf-payload",
            Op::NonEhf => "bad-mnhf-non-ehf",
            Op::QuorumHashUnknown | Op::QuorumHashOffChain => "bad-mnhf-quorum-hash",
            Op::MissingQuorum => "bad-mnhf-missing-quorum",
            Op::Sig => "bad-mnhf-invalid",
            Op::DuplicatesInBlock => "bad-mnhf-duplicates-in-block",
            Op::Duplicate => "bad-mnhf-duplicate",
        }
    }
}

impl Op {
    /// The census occurrence of [`Op::reject`]: `<file>:<function>#<ordinal>:<template>`, the
    /// ordinal counting the function's literal rejects in source order.
    pub const fn occurrence(self) -> &'static str {
        match self {
            Op::Version => "mnhftx.cpp:MNHFTxPayload::IsTriviallyValid#1:bad-mnhf-version",
            Op::BitOutOfBounds => {
                "mnhftx.cpp:MNHFTxPayload::IsTriviallyValid#2:bad-mnhf-nbit-out-of-bounds"
            }
            Op::Payload => "mnhftx.cpp:CheckMNHFTxImpl#2:bad-mnhf-payload",
            Op::NonEhf => "mnhftx.cpp:CheckMNHFTxImpl#3:bad-mnhf-non-ehf",
            Op::QuorumHashUnknown => "mnhftx.cpp:CheckMNHFTxImpl#4:bad-mnhf-quorum-hash",
            Op::QuorumHashOffChain => "mnhftx.cpp:CheckMNHFTxImpl#5:bad-mnhf-quorum-hash",
            Op::MissingQuorum => "mnhftx.cpp:CheckMNHFTxImpl#6:bad-mnhf-missing-quorum",
            Op::Sig => "mnhftx.cpp:CheckMNHFTxImpl#7:bad-mnhf-invalid",
            Op::DuplicatesInBlock => "mnhftx.cpp:extractSignals#1:bad-mnhf-duplicates-in-block",
            Op::Duplicate => "mnhftx.cpp:CMNHFManager::ProcessBlock#1:bad-mnhf-duplicate",
        }
    }
}

/// A signal in a block on `parent`, with each field an operator may change.
struct Spec {
    version: u8,
    bit: u8,
    quorum_hash: [u8; 32],
    lock_time: u32,
    /// The quorum that signs it.
    row: usize,
    /// Sign a message hash one bit off the signal's.
    wrong_msg: bool,
}

impl Spec {
    fn valid(w: &World, parent: usize, bit: u8) -> Result<Spec, String> {
        let row = signal_quorum(w, parent, bit).ok_or("no LLMQ_TEST quorum signs at the parent")?;
        Ok(Spec {
            version: MNHF_VERSION,
            bit,
            quorum_hash: w.quorums.rows[row].quorum_hash,
            lock_time: 0,
            row,
            wrong_msg: false,
        })
    }

    fn build(self, w: &World) -> Result<TxPlan, String> {
        let (mut tx, payload) = unsigned_signal(self.version, self.bit, self.quorum_hash);
        tx.lock_time = self.lock_time;
        let id = *payload.request_id().as_bytes();
        let mut msg = msg_hash(&tx);
        msg[0] ^= u8::from(self.wrong_msg);
        let sig = w.quorums.sign(self.row, &id, &msg).ok_or("the MNHF quorum has no sk")?;
        let signed =
            MnHardFork::new(self.version, self.bit, QuorumHash::from(self.quorum_hash), sig);
        tx.extra_payload.clear();
        signed.encode(&mut tx.extra_payload);
        Ok(tx)
    }
}

/// The body of a block on `parent` carrying `op`: the valid signal of EVO_SHARES' bit with
/// `op`'s change (V24's bit for [`Op::Duplicate`], which every cut signalled at 650). `Err`
/// where the world cannot carry it (no quorum, no side block Core holds).
pub fn body(w: &World, parent: usize, op: Op) -> Result<Vec<TxPlan>, String> {
    let bit = if op == Op::Duplicate {
        V24_BIT
    } else {
        EVO_SHARES_BIT
    };
    let mut s = Spec::valid(w, parent, bit)?;
    match op {
        Op::Version => s.version = 0,
        Op::BitOutOfBounds => s.bit = VERSION_BITS_NUM_BITS,
        Op::NonEhf => s.bit = TESTDUMMY_BIT as u8,
        Op::QuorumHashUnknown => s.quorum_hash = [0xa5; 32],
        Op::QuorumHashOffChain => s.quorum_hash = side_block(w, parent).ok_or("no side block")?,
        Op::MissingQuorum => s.quorum_hash = w.blocks[parent].hash,
        Op::Sig => s.wrong_msg = true,
        Op::Payload | Op::DuplicatesInBlock | Op::Duplicate => {}
    }
    if op == Op::DuplicatesInBlock {
        let mut second = Spec::valid(w, parent, bit)?;
        second.lock_time = 1;
        return Ok(vec![s.build(w)?, second.build(w)?]);
    }
    let mut tx = s.build(w)?;
    if op == Op::Payload {
        tx.extra_payload.pop();
    }
    Ok(vec![tx])
}

/// The hash of a block both sides hold data for that is not on `parent`'s chain.
fn side_block(w: &World, parent: usize) -> Option<[u8; 32]> {
    (0..w.blocks.len())
        .rev()
        .find(|&id| {
            let b = &w.blocks[id];
            b.held == Held::Data && !b.invalid && !w.is_ancestor(id, parent)
        })
        .map(|id| w.blocks[id].hash)
}

/// `op`'s body added to the block `plan` the generator built on `cx`'s parent, and the block
/// sealed. `plan` is left as it was where the world cannot carry `op`.
pub fn apply(op: Op, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let body = body(&cx.world(), cx.parent, op)?;
    let mut out = plan.clone();
    out.txs.extend(body);
    cx.seal(&mut out, |_| {})?;
    *plan = out;
    Ok(())
}

/// `OPS[N]`'s `EVO_BANK` row ([`Bank::ROW`]): its body on the generated block and one `@Reg`
/// variant expecting its reject, found in `ConnectBlock`'s special transaction processing. It
/// builds where [`apply`] succeeds on a copy of the block.
pub struct Bank<const N: u8>;

impl<const N: u8> Bank<N> {
    const OP: Op = OPS[N as usize];

    pub const ROW: EvoRow = EvoRow::new(Self::OPERATOR).when(Self::can_build);

    const OPERATOR: Operator = Operator {
        name: Self::OP.name(),
        rejects: &[Self::OP.reject()],
        stage: Stage::Connect,
        par: false,
        apply: Self::apply,
        variants: &[Variant {
            name: "reg",
            sites: &[Site::Reg],
            expect: Self::expect,
            carrier: Carrier::OpReturn,
            full_only: false,
        }],
    };

    fn can_build(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
        cx.evo.is_some_and(|evo| apply(Self::OP, &mut plan.clone(), evo).is_ok())
    }

    fn apply(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
        if let Err(e) = built.and_then(|evo| apply(Self::OP, plan, evo)) {
            panic!("{} past its precondition: {e}", Self::OP.name());
        }
    }

    fn expect(_: Mode, _: Par, _: Site) -> Expect {
        Expect::Reject {
            reason: Self::OP.reject(),
            occurrence: Self::OP.occurrence(),
        }
    }
}

/// The bit of the valid signal the evo bank keeps as a plain block.
pub const SIGNAL_BIT: u8 = EVO_SHARES_BIT;

/// The kept signal's operator name and census row.
pub const SIGNAL_NAME: &str = "mnhf_signal_evo_shares";
pub const SIGNAL_ROW: &str = "evo.mnhf.signal_evo_shares_stored";

/// `bit`'s valid signal added to the block `plan` the generator built on `cx`'s parent, and the
/// block sealed. `Err`, `plan` as it was, where the bit is already signalled on the parent's
/// chain or the world cannot carry the signal.
pub fn apply_signal(bit: u8, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let tx = {
        let w = cx.world();
        if signals(&w, cx.parent).contains_key(&bit) {
            return Err(format!("bit {bit} is already signalled"));
        }
        valid_signal(&w, cx.parent, bit)?
    };
    let mut out = plan.clone();
    out.txs.push(tx);
    cx.seal(&mut out, |_| {})?;
    *plan = out;
    Ok(())
}

/// A kept signal block makes no keyed output.
fn track(_: &mut World, _: &BlockPlan, _: &Built, _: u32, _: &mut Vec<Coin>) {}

fn can_signal(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
    cx.evo.is_some_and(|evo| apply_signal(SIGNAL_BIT, &mut plan.clone(), evo).is_ok())
}

fn signal(plan: &mut BlockPlan, cx: &Cx<'_>) {
    let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
    if let Err(e) = built.and_then(|evo| apply_signal(SIGNAL_BIT, plan, evo)) {
        panic!("{SIGNAL_NAME} past its precondition: {e}");
    }
}

/// Each operator's `EVO_BANK` row as a constant, for the bank's MNHF block.
pub mod bank {
    use super::{
        Bank, Carrier, EvoRow, Expect, Kept, Op, Operator, SIGNAL_NAME, SIGNAL_ROW, Site, Stage,
        Variant, can_signal, signal, track,
    };

    macro_rules! bank {
        ($($name:ident: $op:ident,)*) => {
            $(
                #[doc = concat!("[`Op::", stringify!($op), "`]'s `EVO_BANK` row.")]
                pub const $name: EvoRow = Bank::<{ Op::$op as u8 }>::ROW;
            )*
        };
    }

    bank! {
        VERSION: Version,
        BIT_OOB: BitOutOfBounds,
        PAYLOAD: Payload,
        NON_EHF: NonEhf,
        QUORUM_HASH_UNKNOWN: QuorumHashUnknown,
        QUORUM_HASH_OFFCHAIN: QuorumHashOffChain,
        MISSING_QUORUM: MissingQuorum,
        SIG: Sig,
        DUP_IN_BLOCK: DuplicatesInBlock,
        DUP_SIGNALLED: Duplicate,
    }

    /// The valid signal's row, after the operators'.
    pub const SIGNAL: EvoRow = EvoRow::new(Operator {
        name: SIGNAL_NAME,
        rejects: &[],
        stage: Stage::Connect,
        par: false,
        apply: signal,
        variants: &[Variant {
            name: "reg",
            sites: &[Site::Reg],
            expect: |_, _, _| Expect::Accept,
            carrier: Carrier::OpReturn,
            full_only: false,
        }],
    })
    .when(can_signal);

    /// The valid signal's `EVO_KEPT` declaration.
    pub const KEPT_SIGNAL: Kept = Kept {
        name: SIGNAL_NAME,
        row: Some(SIGNAL_ROW),
        track,
    };
}
