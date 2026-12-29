//! The coinbase ChainLock family's operators (DESIGN-O2b-5 §1.7): each rewrites the coinbase of
//! the block the generator sealed, from that block's draft with one change, and names the reject
//! Core gives the block.

use super::{CbCl, sign_at};
use crate::chain::build::BlockPlan;
use crate::chain::mutate::{
    Carrier, Cx, EvoCx, EvoRow, Expect, Mode, Operator, Par, Site, Stage, Variant,
};

/// The family's operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    NullAfterNonNull,
    Older,
    InvalidSig,
    SigEncoding,
    Height,
}

/// Every operator, in its `EVO_BANK` order.
pub const OPS: [Op; 5] =
    [Op::NullAfterNonNull, Op::Older, Op::InvalidSig, Op::SigEncoding, Op::Height];

impl Op {
    pub const fn name(self) -> &'static str {
        match self {
            Op::NullAfterNonNull => "cbtx_cl_null_after_nonnull",
            Op::Older => "cbtx_cl_older",
            Op::InvalidSig => "cbtx_cl_invalid_sig",
            Op::SigEncoding => "cbtx_cl_sig_encoding",
            Op::Height => "cbtx_height",
        }
    }

    /// The reject Core gives the block.
    pub const fn reject(self) -> &'static str {
        match self {
            Op::NullAfterNonNull => "bad-cbtx-null-clsig",
            Op::Older => "bad-cbtx-older-clsig",
            Op::InvalidSig => "bad-cbtx-invalid-clsig",
            Op::SigEncoding => "bad-cbtx-payload",
            Op::Height => "bad-cbtx-height",
        }
    }

    /// The census occurrence of [`Op::reject`]: `<file>:<function>#<ordinal>:<template>`, the
    /// ordinal counting the function's literal rejects in source order (at the pin:
    /// specialtxman.cpp:198, :201, :231 in `CheckCbTxBestChainlock`, :925 in
    /// `ProcessSpecialTxsInBlock`; cbtx.cpp:32 in `CheckCbTx`, reached through
    /// specialtxman.cpp:917).
    pub const fn occurrence(self) -> &'static str {
        match self {
            Op::NullAfterNonNull => "specialtxman.cpp:CheckCbTxBestChainlock#1:bad-cbtx-null-clsig",
            Op::Older => "specialtxman.cpp:CheckCbTxBestChainlock#2:bad-cbtx-older-clsig",
            Op::InvalidSig => "specialtxman.cpp:CheckCbTxBestChainlock#5:bad-cbtx-invalid-clsig",
            Op::SigEncoding => "specialtxman.cpp:ProcessSpecialTxsInBlock#2:bad-cbtx-payload",
            Op::Height => "cbtx.cpp:CheckCbTx#2:bad-cbtx-height",
        }
    }
}

/// The byte [`Op::SigEncoding`] flips and the bits it flips: the compressed point's infinity
/// flag, set on a signature whose other bytes are not all zero, which no BLS decoder takes
/// (bls/bls.h:184-197 refuses it, and the payload with it).
pub const ENCODING_FLIP: (usize, u8) = (0, 0x40);

/// A signature of the ChainLock quorum over a hash no block has, at a height whose lock the
/// block may carry on `parent` after `parent_cl` (from its height one below the parent's lock to
/// the parent's): the lock at that height for another block hash, which decodes and does not
/// verify. `None` where no quorum with an sk signs one of those heights.
fn foreign_lock(cx: &EvoCx<'_>, parent_cl: CbCl) -> Option<CbCl> {
    let w = cx.world();
    let top = w.blocks[cx.parent].height;
    let low = u64::from(top).checked_sub(parent_cl.0 + 1)?;
    (low..=u64::from(top)).rev().find_map(|h| {
        let height = u32::try_from(h).ok()?;
        let mut hash = w.blocks[w.ancestor(cx.parent, height)?].hash;
        hash[0] ^= 1;
        Some((u64::from(top - height), sign_at(&w, cx.parent, height, &hash)?))
    })
}

/// `op`'s coinbase on the block `plan` the generator built on `cx`'s parent; an error, with `plan`
/// as it was, where the world cannot carry `op` (no lock before the parent, no quorum that signs).
pub fn apply(op: Op, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let parent_cl = cx.state()?.cl.ok_or("the parent's CbTx carries no ChainLock")?;
    let mut out = plan.clone();
    match op {
        Op::NullAfterNonNull => {
            cx.seal(&mut out, |d| d.cl = None)?;
        }
        Op::Older => {
            cx.seal(&mut out, |d| d.cl = Some((parent_cl.0 + 2, parent_cl.1)))?;
        }
        Op::InvalidSig => {
            let lock = foreign_lock(cx, parent_cl).ok_or("no quorum signs a lock here")?;
            cx.seal(&mut out, |d| d.cl = Some(lock))?;
        }
        Op::SigEncoding => {
            let (at, bits) = ENCODING_FLIP;
            cx.seal(&mut out, |d| {
                if let Some((_, sig)) = &mut d.cl {
                    sig[at] ^= bits;
                }
            })?;
        }
        Op::Height => {
            let mut d = cx.seal(&mut out, |_| {})?;
            d.height += 1;
            out.txs[0].extra_payload = d.payload();
        }
    }
    *plan = out;
    Ok(())
}

/// `OPS[N]`'s `EVO_BANK` row ([`Bank::ROW`]): its coinbase on a generated block it can build on
/// (MGR DEC-3112's precondition; elsewhere the block is plain) and one `@Reg` variant expecting its
/// reject, found in `ConnectBlock`'s special transaction processing.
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

    /// Runs only where [`Self::can_build`] is true, so an operator that then cannot build is a
    /// generator fault (MGR DEC-3112).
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

/// Each operator's `EVO_BANK` row as a constant, for the bank's coinbase ChainLock block.
pub mod bank {
    use super::{Bank, EvoRow, Op};

    macro_rules! bank {
        ($($name:ident: $op:ident,)*) => {
            $(
                #[doc = concat!("[`Op::", stringify!($op), "`]'s `EVO_BANK` row.")]
                pub const $name: EvoRow = Bank::<{ Op::$op as u8 }>::ROW;
            )*
        };
    }

    bank! {
        NULL_AFTER_NONNULL: NullAfterNonNull,
        OLDER: Older,
        INVALID_SIG: InvalidSig,
        SIG_ENCODING: SigEncoding,
        HEIGHT: Height,
    }
}
