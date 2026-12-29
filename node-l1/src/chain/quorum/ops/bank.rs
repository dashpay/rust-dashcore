//! The commitment and rotation operators' `EVO_BANK` builders (§1.2, §1.3): each runs its
//! [`QC_OPS`] row on the generated block, against the model's due quorums on the block's parent.
//!
//! The generator mines the model's dues as null commitments (`due_commitments`), which carry no
//! members, so a row that needs members skips here, as a row whose target the block lacks does.

use std::collections::HashMap;

use super::{Declared, QC_OPS, QcCx, QcOp, Skip};
use crate::chain::build::BlockPlan;
use crate::chain::mutate::{
    Carrier, Cx, EvoCx, EvoRow, Expect, Mode, Operator, Par, Site, Stage, Variant,
};
use crate::chain::quorum::{BasicSk, Due};
use crate::chain::world::Hash;
use dash_testkit::keys::derive_basic_bls_key;

/// The seeds of the quorum key of a commitment the generator's builders make, and of the other
/// key `qc_quorum_sig` signs with: no recorded quorum uses either.
const QUORUM_SEED: [u8; 32] = [0x11; 32];
const OTHER_SEED: [u8; 32] = [0x22; 32];

/// The quorum key and the other key, from dash-testkit's derivation (§1.0 Keys, DEC-1666 (c)).
pub(in crate::chain) fn qc_keys() -> (BasicSk, BasicSk) {
    let sk = |seed| BasicSk::try_from(derive_basic_bls_key(seed, 0).sk).expect("a derived key");
    (sk(&QUORUM_SEED), sk(&OTHER_SEED))
}

/// Runs `f` on `evo`'s block as a [`QcCx`]: the model's due quorums on the parent, no member
/// keys, and the block's tag as both the due's pick and the salt.
fn with_qc_cx<T>(evo: &EvoCx<'_>, f: impl FnOnce(&QcCx<'_>) -> T) -> T {
    let w = evo.world();
    let height = w.blocks[evo.parent].height + 1;
    let due: Vec<Due> =
        w.quorums.due_slots(&w, evo.parent, height).into_iter().map(Due::from).collect();
    let keys: HashMap<Hash, BasicSk> = HashMap::new();
    let (quorum_sk, other_sk) = qc_keys();
    f(&QcCx {
        world: &w,
        parent: evo.parent,
        due: &due,
        pick: evo.tag as usize,
        keys: &keys,
        quorum_sk: &quorum_sk,
        other_sk: &other_sk,
        salt: evo.tag,
        delivered: None,
    })
}

/// The rows whose precondition is false on every generated block (MGR DEC-3124, DEC-3138 (1)):
/// the paired tests on Core's templates cover them. The generator mines null commitments only,
/// so no window has a mined commitment for `qc_remine_same_chain`; the off-chain hash needs a
/// block off the active chain; the model's dues carry no members, which the signature rows and
/// the old-cycle members row need.
pub const PAIRED_ONLY: [&str; 5] = [
    "qc_remine_same_chain",
    "qc_quorum_hash_offchain",
    "qc_members_sig",
    "qc_quorum_sig",
    "rot_members_from_old_cycle",
];

/// `op` on the generated block `plan`.
fn apply(op: &QcOp, plan: &mut BlockPlan, evo: &EvoCx<'_>) -> Result<(), Skip> {
    with_qc_cx(evo, |cx| (op.apply)(plan, cx))
}

/// What the builder `name` declares it does to the generated block's due commitments (MGR
/// DEC-3103): `None` for a builder that is not a [`QC_OPS`] row, declares nothing, or targets
/// no due quorum on the block. With `None` the generator holds the builder to
/// [`check_evo_apply`](crate::chain::quorum::check_evo_apply) exactly.
pub fn declared(name: &str, cx: &Cx<'_>) -> Option<Declared> {
    let op = QC_OPS.iter().find(|op| op.name == name)?;
    with_qc_cx(cx.evo?, |qc| op.declared(qc))
}

/// `QC_OPS[N]`'s `EVO_BANK` row ([`Bank::ROW`]): its builder runs the row on the generated
/// block, with one `@Reg` variant expecting its reject, found in `ConnectBlock`'s special
/// transaction processing; its precondition is the row's [`QcOp::ready`] on the block, false
/// for a [`PAIRED_ONLY`] row.
pub struct Bank<const N: usize>;

impl<const N: usize> Bank<N> {
    const OP: &'static QcOp = &QC_OPS[N];

    pub const ROW: EvoRow = EvoRow::new(Self::OPERATOR).when(Self::can_build);

    const OPERATOR: Operator = Operator {
        name: Self::OP.name,
        rejects: &[Self::OP.reject],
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
        !PAIRED_ONLY.contains(&Self::OP.name)
            && cx.evo.is_some_and(|evo| with_qc_cx(evo, |qc| Self::OP.ready(plan, qc)))
    }

    fn apply(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let built = cx.evo.ok_or(Skip("no evo context")).and_then(|evo| apply(Self::OP, plan, evo));
        if let Err(Skip(e)) = built {
            panic!("{} past its precondition: {e}", Self::OP.name);
        }
    }

    fn expect(_: Mode, _: Par, _: Site) -> Expect {
        Expect::Reject {
            reason: Self::OP.reject,
            occurrence: Self::OP.occurrence,
        }
    }
}

macro_rules! bank {
    ($($name:ident: $n:literal,)*) => {
        $(
            #[doc = concat!("`QC_OPS[", stringify!($n), "]`'s `EVO_BANK` row.")]
            pub const $name: EvoRow = Bank::<$n>::ROW;
        )*
    };
}

bank! {
    QC_MISSING: 0,
    QC_NOT_ALLOWED: 1,
    QC_REMINE_SAME_CHAIN: 2,
    QC_PREVIOUS_INTERVAL_BASE: 3,
    QC_PAYLOAD_HEIGHT: 4,
    QC_QUORUM_HASH_UNKNOWN: 5,
    QC_QUORUM_HASH_OFFCHAIN: 6,
    QC_QUORUM_HASH_NOT_BASE: 7,
    QC_INVALID_NULL: 8,
    QC_MEMBERS_SIG: 9,
    QC_QUORUM_SIG: 10,
    QC_SIGNERS_SIZE: 11,
    QC_TOO_FEW_SIGNERS: 12,
    QC_TX_VERSION: 13,
    QC_COMMITMENT_VERSION: 14,
    QC_COMMITMENT_TYPE: 15,
    QC_PAYLOAD: 16,
    CBTX_QUORUMMERKLEROOT: 17,
    ROT_WRONG_QUORUM_INDEX: 18,
    ROT_MEMBERS_FROM_OLD_CYCLE: 19,
    ROT_SIGNER_BIT_FALSE: 20,
    ROT_CYCLE_BASE_FAIL_LATE: 21,
}

#[cfg(test)]
mod tests;
