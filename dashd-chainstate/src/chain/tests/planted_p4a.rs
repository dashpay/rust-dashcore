//! O2b-5 P4a armed on `NodeEvo` (`NodeEvo::plant`): its connect builds the block's list with
//! dash-dml's flag set, so two same-block registrations whose txids are not in block order take
//! internal ids in txid order; unarmed, or armed with another bug, block order. A template memo
//! of the block is unplanted, so it stands for no build while P4a is armed. Regtest with DIP0003
//! at [`DIP3`]; the block is the one after it, before the first LLMQ mining window.

use std::sync::{Arc, Mutex};

use dash_consensus::coins::{CoinRef, CoinsView};
use dash_consensus::ctx::Deployment;
use dash_consensus::primitives::OutPoint;
use dash_consensus::{Block, BlockId, BlsCtx, Tx, TxValidationError};
use dash_dml::specialtx::QuorumSeams;
use dash_dml::{
    DmlMemo, DmlMemoCounts, DmlMemoKey, DmlMemoTally, DmlParams, DmlRules, Dmn, EvoDelta, MnList,
    MnListChange, NoTrace, PrevBlock, StoreError, build_new_list_from_block,
};
use dash_evo::EffectSink;
use dash_evo::llmq::{MemberError, QuorumMemberSource, QuorumMembers};
use dash_params::{BuriedDeployment, LlmqType};
use dash_primitives::{BlockHash, CoinbaseCommitment, TxType};

use super::node_evo::{at, attempt_facade, net_info, node_evo_on};
use super::payloads::{DIP3, regtest};
use super::support::{Mined, Rig, RigConfig, branch, with_tip_cx};
use crate::Planted;
use crate::chain::{AttemptOrigin, EvoTarget, Fatal, ValidationSignals, ViewTarget};
use crate::connect::{AttemptId, EvoHooks, SpecialTxFailure, SpecialTxRules};
use crate::evo::ev1::{DmlChecks, Ev1Checks, SpecialTxCtx};
use crate::evo::node::Ancestry;
use crate::evo::testkit;
use crate::store::CoinsReadError;

/// [`DmlChecks`], whose step 4 passes registrations: the fixture's carry no valid inputs hash
/// or keys, and the build is what P4a changes.
struct PassRegs;

impl Ev1Checks for PassRegs {
    type Payloads<'b> = <DmlChecks as Ev1Checks>::Payloads<'b>;

    fn payloads<'b>(&self, block: &'b Block) -> Self::Payloads<'b> {
        DmlChecks.payloads(block)
    }

    fn check_cbtx(
        &self,
        block: &Block,
        payloads: &Self::Payloads<'_>,
        cx: SpecialTxCtx<'_>,
    ) -> Result<Result<CoinbaseCommitment, SpecialTxFailure>, Fatal> {
        DmlChecks.check_cbtx(block, payloads, cx)
    }

    fn check_tx<'a>(
        &self,
        block: &Block,
        payloads: &Self::Payloads<'_>,
        i: usize,
        cx: SpecialTxCtx<'a>,
        quorum: Option<QuorumSeams<'a>>,
    ) -> Result<Result<(), SpecialTxFailure>, Fatal> {
        if block.txs().get(i).is_some_and(|tx| tx.tx_type() == TxType::ProviderRegister) {
            return Ok(Ok(()));
        }
        DmlChecks.check_tx(block, payloads, i, cx, quorum)
    }

    fn shared_collateral_spends(
        &self,
        tx: &Tx,
        view: &dyn CoinsView<Error = CoinsReadError>,
    ) -> Result<Result<(), TxValidationError>, Fatal> {
        DmlChecks.shared_collateral_spends(tx, view)
    }
}

/// No coin, with DIP0003's block as the best block: the tip a template's memo is made at.
struct TipCoins(BlockHash);

impl CoinsView for TipCoins {
    type Error = CoinsReadError;

    fn coin(&self, _: &OutPoint) -> Result<Option<CoinRef<'_>>, CoinsReadError> {
        Ok(None)
    }

    fn best_block(&self) -> Option<BlockHash> {
        Some(self.0)
    }
}

/// No quorum members: the template's build of the block asks for none.
struct NoMembers;

impl QuorumMemberSource for NoMembers {
    type Entry = Arc<Dmn>;
    type Error = StoreError;

    fn members(
        &self,
        _: LlmqType,
        _: BlockId,
        _: &mut dyn EffectSink,
    ) -> Result<QuorumMembers<Arc<Dmn>>, MemberError<StoreError>> {
        Ok(Vec::new().into())
    }
}

/// One connect of the two-registration block after DIP0003, through `NodeEvo` armed with
/// `planted`.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    /// The internal ids of the first and second registration in the block.
    block_order: [u64; 2],
    /// The internal ids of the lower txid, then the higher.
    txid_order: [u64; 2],
    /// The memo's counts, when the connect was handed the template's memo of the block.
    memo: Option<DmlMemoTally>,
}

/// Connects the fixture block after DIP0003 over Core's empty list, with `planted` armed on
/// the hooks and, with `memo`, the template's memo of the block, then rolls back.
fn connect_planted(planted: Option<Planted>, memo: bool) -> Run {
    let p = Arc::new(regtest(&[]));
    let blocks = branch(&p, &Mined::genesis(&p), DIP3 + 1, 0);
    let rig = Rig::with(RigConfig {
        params: Some(p.clone()),
        ..RigConfig::default()
    });
    rig.headers(&blocks);
    let ids = rig.ids(&blocks);
    let out = Arc::new(Mutex::new(None));
    let put = out.clone();
    rig.on_v(move |v| {
        let signals = ValidationSignals::default();
        let (mut evo, layer, store) = node_evo_on(&p, BlsCtx::BASIC, PassRegs, &signals);
        evo.plant(planted);
        let dip3 = &blocks[DIP3 as usize - 1];
        let height = i32::try_from(dip3.height).expect("small");
        let empty = MnList::default_pre_dip3();
        let parent = empty.clone().with_block_hash(dip3.hash()).with_height(height);
        let delta = EvoDelta {
            block: dip3.hash(),
            height: dip3.height,
            dml: Some(testkit::dml(&empty, &parent, true)),
            mined_commitments: Vec::new(),
            credit_data: None,
            credit_pool: None,
            mnhf_signals: None,
            erased_mined: Vec::new(),
            evo_tip: Some(dip3.hash()),
        };
        store.commit(&mut layer.lock(), &delta).map_err(|e| Fatal::new(e.to_string()))?;
        let (block, placed) = dash_dml::two_registrations(dip3.hash());
        let coins = TipCoins(dip3.hash());
        let r = with_tip_cx(v, |vcx, cx| -> Result<_, Fatal> {
            let prev = ids[DIP3 as usize - 1];
            let rules = SpecialTxRules::default();
            let counts = Arc::new(DmlMemoCounts::default());
            let memo = memo.then(|| {
                let dml = DmlParams::new(&p);
                let net_info = net_info(&p);
                let after = |d| cx.deployments.active_after(Some(prev), Deployment::Buried(d));
                let dml_rules = DmlRules {
                    params: &dml,
                    net_info: &net_info,
                    v19: after(BuriedDeployment::V19),
                    mn_rr: after(BuriedDeployment::MnRr),
                    v24: rules.v24,
                };
                let chain = Ancestry(cx.reader);
                let prev_block = PrevBlock {
                    id: prev,
                    hash: dip3.hash(),
                    height,
                    chain: &chain,
                };
                let built = build_new_list_from_block(
                    &block,
                    prev_block,
                    &parent,
                    &coins,
                    &NoMembers,
                    &dml_rules,
                    &mut Vec::new(),
                    &mut NoTrace,
                )
                .expect("the template's build");
                let key = DmlMemoKey::of(&block, &dml_rules).expect("a coinbase first");
                DmlMemo::new(key, built, Arc::clone(&counts))
            });
            let at = at(&blocks[DIP3 as usize], ids[DIP3 as usize], prev);
            let facade = attempt_facade(cx.params);
            let mut target = EvoTarget::Active;
            let mut att = evo.begin_attempt(
                &facade,
                vcx,
                cx,
                AttemptId::next(),
                AttemptOrigin::Tip,
                &ViewTarget::Active,
            )?;
            evo.begin_tx(&mut att, &mut target)?;
            evo.bls_ctx(&mut att, &mut target, cx.params, &at);
            let h4 = evo.process_special_txs_memo(
                &mut att,
                &mut target,
                &block,
                &at,
                rules,
                &coins,
                0,
                false,
                false,
                &mut || Ok(None),
                memo.as_ref(),
            );
            evo.finish_attempt(att)?;
            evo.rollback_tx(&mut target);
            let change: MnListChange = match h4? {
                Ok(Some(change)) => change,
                Ok(None) => panic!("the block connects with no list change"),
                Err(e) => panic!("the block does not connect: {e:?}"),
            };
            Ok((change, memo.map(|_| counts.tally())))
        })?;
        let (change, tally) = r;
        let id_of = |tx: &Tx| {
            let key = dash_dml::ProTxHash::from(*tx.txid().as_bytes());
            change.diff.added.iter().find(|d| d.pro_tx_hash == key).map(|d| d.internal_id)
        };
        let run = match [id_of(placed[0].as_ref()), id_of(placed[1].as_ref())] {
            [Some(a), Some(b)] => {
                let mut by_txid = [(placed[0].txid(), a), (placed[1].txid(), b)];
                by_txid.sort_by(|x, y| x.0.as_bytes().cmp(y.0.as_bytes()));
                Run {
                    block_order: [a, b],
                    txid_order: [by_txid[0].1, by_txid[1].1],
                    memo: tally,
                }
            }
            got => panic!("both registrations are added, got {got:?}"),
        };
        *put.lock().expect("out") = Some(run);
        Ok(())
    });
    let run = out.lock().expect("out").take().expect("V ran it");
    rig.assert_no_abort();
    run
}

/// `NodeEvo::plant(Some(Planted::P4a))` reaches the connect's build: the two registrations take
/// internal ids in txid order. Unarmed, and armed with another bug, block order.
#[test]
fn p4a_armed_on_node_evo_orders_same_block_registrations_by_txid() {
    let armed = connect_planted(Some(Planted::P4a), false);
    assert_eq!(armed.txid_order, [0, 1], "txid order when armed");
    assert_ne!(armed.block_order, [0, 1], "the fixture's txids are not in block order");

    let unarmed = connect_planted(None, false);
    assert_eq!(unarmed.block_order, [0, 1], "block order unarmed");

    let other = connect_planted(Some(Planted::P3a), false);
    assert_eq!(other.block_order, [0, 1], "another bug keeps block order");
}

/// The template's memo of the block (block order) stands for the unarmed build, and for no
/// build while P4a is armed: the armed connect builds the list with the plant (txid order), and
/// the test-support cross-check of a memo hit does not run.
#[test]
fn p4a_armed_on_node_evo_takes_no_template_memo() {
    let unarmed = connect_planted(None, true);
    assert_eq!(unarmed.block_order, [0, 1], "block order unarmed");
    let hit = DmlMemoTally {
        hits: 1,
        ..DmlMemoTally::default()
    };
    assert_eq!(unarmed.memo, Some(hit), "the memo stands for the unarmed build");

    let armed = connect_planted(Some(Planted::P4a), true);
    assert_eq!(armed.txid_order, [0, 1], "the armed connect takes the planted build");
    assert_eq!(armed.memo, Some(DmlMemoTally::default()), "the memo stands for no build");
}
