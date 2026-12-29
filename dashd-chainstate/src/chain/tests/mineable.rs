//! The facade's mineable pool and its applier (CH7b-2 C6, D14) on `special_txs` (C7):
//! `RemoveMineableCommitmentsForBlock`'s erase after `Commit()` (`llmq/blockprocessor.cpp:559-574`,
//! `validation.cpp:2928`, at v24.0.2; dashpay/dash#8104) and `UndoBlock`'s re-add
//! (`llmq/blockprocessor.cpp:551`; `AddMineableCommitment` `:852-879`, at v24.0.3), from the
//! connect's hook and H9 through the effect appliers into the pool of the facade the attempts
//! open, which each row inspects.

use std::sync::{Arc, Mutex};

use dash_consensus::primitives::{Header, P2pCommitment};
use dash_consensus::{Block, BlockId, BlsCtx};
use dash_dml::blockprocessor::{QcHashCache, commitment_hash, qc_hashes};
use dash_dml::testkit::{operator_key, operator_sig};
use dash_evo::llmq::commitment_version;
use dash_params::ChainSetup;
use dash_pkc::bls::{BlsEagerPk, BlsSchemeKind};
use dash_primitives::{
    BlockHash, BlockHeader, DynBitset, QuorumHash, QuorumVvecHash, Transaction, TxOut,
};
use dash_types::Numeric as _;

use super::evo_chain::{QC_CHAIN, decode, linked, node_config, qc_chain_params};
use super::evo_chain_cl::{remined, submit_verdict};
use super::llmq_members::{Fixture, TEST, world};
use super::node_evo::{at, connect_on, null_commitments, qc_tx, special_cbtx, tx, undo_block_on};
use super::on_v_binding::seed;
use super::support::{Mined, Rig, RigConfig, branch, with_tip_cx};
use crate::chain::seams::EvoReadCx;
use crate::chain::{EvoView, Fatal};
use crate::connect::{NodeHelper, SpecialTxFailure};
use crate::evo::cl::AttemptClVerifier;
use crate::evo::effects::FacadeMineable;
use crate::evo::ev1::DmlChecks;
use crate::llmq::facade::MembersFacade;

/// The quorum's base, and the block that mines its commitment: the first of the mining window
/// (LLMQ_TEST's interval 24, window 10 to 18).
const BASE: u32 = 48;
pub(super) const MINED: u32 = 58;
/// LLMQ_TEST's size.
const SIZE: usize = 3;

/// The first `n` of `size` bits set.
pub(super) fn bits(size: usize, n: usize) -> DynBitset {
    let mut data = vec![0u8; size.div_ceil(8)];
    for i in 0..n {
        data[i / 8] |= 1 << (i % 8);
    }
    DynBitset::new(u64::try_from(size).expect("small"), data).expect("sized, no padding bits set")
}

/// How the block at [`MINED`] is connected.
#[derive(Clone, Copy, Debug)]
enum Connect {
    /// Connected and committed.
    Commit,
    /// `fJustCheck` (`ConnectBlock`'s for `TestBlockValidity` and `VerifyDB`).
    JustCheck,
}

/// What a run saw: the connect's verdict, the pool after it, and, when the run undid the block,
/// the pool after the undo.
type Seen = (Option<[u8; 32]>, [bool; 3]);

/// The pool's world: regtest with DIP0003, V19 and DIP0024 from 2 and no V20, each DIP0003
/// block's list holding masternodes 1 to 9 up to [`MINED`]'s parent, and the facade the attempts
/// open, whose pool the mineable applier writes.
pub(super) struct Pool {
    p: Arc<ChainSetup>,
    rig: Rig,
    blocks: Vec<Mined>,
    ids: Vec<BlockId>,
    facade: Arc<MembersFacade>,
}

impl Pool {
    pub(super) fn new() -> Pool {
        let p = Arc::new(Fixture::rotated().params);
        let blocks = branch(&p, &Mined::genesis(&p), MINED, 5);
        let rig = Rig::with(RigConfig {
            params: Some(p.clone()),
            ..RigConfig::default()
        });
        rig.headers(&blocks);
        let ids = rig.ids(&blocks);
        let facade = world(&p).facade;
        Pool {
            p,
            rig,
            blocks,
            ids,
            facade,
        }
    }

    fn base_hash(&self) -> BlockHash {
        self.blocks[BASE as usize - 1].hash()
    }

    /// LLMQ_TEST's commitment for the quorum based at [`BASE`], every member valid and the first
    /// `signers` signing: `Verify(checkSigs = false)` holds from 2 (`minSize`), and the signers
    /// decide which of two commitments for the quorum the pool keeps (LQ2 D8).
    pub(super) fn qc(&self, signers: usize) -> P2pCommitment {
        let scheme = BlsSchemeKind::Basic;
        P2pCommitment::with_objects(
            commitment_version(false, true),
            TEST,
            QuorumHash::from(*self.base_hash().as_bytes()),
            None,
            bits(SIZE, signers),
            bits(SIZE, SIZE),
            BlsEagerPk::new(operator_key(9, scheme).get(), scheme),
            QuorumVvecHash::from([0x11; 32]),
            operator_sig(9, &[1; 32]),
            operator_sig(8, &[2; 32]),
        )
    }

    /// The pool before each run: `Q'` (one signer) for the quorum, then `Q` (two), so the quorum's
    /// entry names `Q` and only `Q`'s hash is held (`:869-871` at v24.0.3, dashpay/dash#8085).
    fn seed(&self) {
        let mut pool = self.facade.mineable();
        pool.add(&self.qc(1));
        pool.add(&self.qc(2));
    }

    /// H4's verdict on the block at [`MINED`] mining `qc` in a type-6 transaction of payload
    /// height `payload_height`, beside the miner's null commitments for the other types, judged
    /// and rolled back. With `check`, the block's CbTx checks and signature checks run (a CbTx
    /// coinbase then). A step-4 reject is labelled, as it carries its transaction (`stm:933-934` at
    /// v24.0.0).
    pub(super) fn verdict(&self, qc: P2pCommitment, payload_height: u32, check: bool) -> String {
        let (p, blocks, ids) = (self.p.clone(), self.blocks.clone(), self.ids.clone());
        let facade = self.facade.clone();
        let out = Arc::new(Mutex::new(None));
        let put = out.clone();
        self.rig.on_v(move |v| {
            let applier = Box::new(FacadeMineable(facade.clone()));
            let (mut evo, layer, store) =
                super::node_evo::node_evo_with_mineable(&p, BlsCtx::BASIC, DmlChecks, applier);
            let n = MINED as usize - 1;
            seed(&store, &layer, &blocks[..n]);
            let at = at(&blocks[n], ids[n], ids[n - 1]);
            let r = with_tip_cx(v, |vcx, cx| -> Result<_, Fatal> {
                let mined = null_commitments(cx, &store, &layer, ids[n - 1], MINED);
                let coinbase = if check {
                    special_cbtx(2, MINED, 0, 0)
                } else {
                    tx(1, 0, true, 0)
                };
                let mut txs = vec![coinbase];
                txs.extend(mined.iter().map(|other| match other.llmq_type() {
                    TEST => qc_tx(payload_height, &qc),
                    _ => qc_tx(MINED, other),
                }));
                let body = Block::new(Header::new(BlockHeader::default()), txs);
                let h4 = connect_on(&mut evo, &facade, vcx, cx, &body, &at, false, check, false)?;
                Ok(match h4 {
                    Ok(Ok(_)) => "connects".to_owned(),
                    Ok(Err(SpecialTxFailure::Invalid(e)))
                        if e.debug_message().starts_with("Special Transaction check failed") =>
                    {
                        format!("step 4: {}", e.reject_reason())
                    }
                    Ok(Err(SpecialTxFailure::Invalid(e))) => e.reject_reason().to_owned(),
                    other => format!("{other:?}"),
                })
            })?;
            *put.lock().expect("out") = Some(r);
            Ok(())
        });
        let r = out.lock().expect("out").take().expect("V ran it");
        self.rig.assert_no_abort();
        r
    }

    /// The commitment the quorum's entry names, and whether `Q'`, `Q` and `Q''` (three signers)
    /// are held by hash.
    fn seen(facade: &MembersFacade, qcs: &[P2pCommitment; 3]) -> Seen {
        let pool = facade.mineable();
        let entry = pool.best_for(TEST, &qcs[1].quorum_hash()).map(|qc| commitment_hash(qc));
        (entry, qcs.each_ref().map(|qc| pool.has(&commitment_hash(qc))))
    }

    fn hash(&self, signers: usize) -> Option<[u8; 32]> {
        Some(commitment_hash(&self.qc(signers)))
    }

    /// On V, over a fresh `NodeEvo` (DmlChecks, the facade's pool as its mineable applier)
    /// committed to each list below [`MINED`]: H4 on the block at [`MINED`] mining `Q` beside the
    /// miner's null commitments for the other types, as `connect` has it, and the pool after it;
    /// then, with `undo` (and `Q''` added first when `better`), H9 on it and the pool after.
    fn run(&self, connect: Connect, undo: bool, better: bool) -> (String, Seen, Option<Seen>) {
        let (p, blocks, ids) = (self.p.clone(), self.blocks.clone(), self.ids.clone());
        let facade = self.facade.clone();
        let qcs = [self.qc(1), self.qc(2), self.qc(3)];
        let out = Arc::new(Mutex::new(None));
        let put = out.clone();
        self.rig.on_v(move |v| {
            let applier = Box::new(FacadeMineable(facade.clone()));
            let (mut evo, layer, store) =
                super::node_evo::node_evo_with_mineable(&p, BlsCtx::BASIC, DmlChecks, applier);
            let n = MINED as usize - 1;
            seed(&store, &layer, &blocks[..n]);
            let m = &blocks[n];
            let at = at(m, ids[n], ids[n - 1]);
            let r = with_tip_cx(v, |vcx, cx| -> Result<_, Fatal> {
                let mut mined = null_commitments(cx, &store, &layer, ids[n - 1], MINED);
                let ours =
                    mined.iter().position(|qc| qc.llmq_type() == TEST).expect("TEST's window");
                mined[ours] = qcs[1].clone();
                let mut txs = vec![tx(1, 0, true, 0)];
                txs.extend(mined.iter().map(|qc| qc_tx(MINED, qc)));
                let body = Block::new(Header::new(BlockHeader::default()), txs);
                let (just_check, commit) = match connect {
                    Connect::Commit => (false, true),
                    Connect::JustCheck => (true, false),
                };
                let h4 =
                    connect_on(&mut evo, &facade, vcx, cx, &body, &at, just_check, false, commit)?;
                let verdict = match h4 {
                    Ok(Ok(_)) => "connects".to_owned(),
                    Ok(Err(SpecialTxFailure::Invalid(e))) => e.reject_reason().to_owned(),
                    other => format!("{other:?}"),
                };
                let connected = Pool::seen(&facade, &qcs);
                let undone = if undo {
                    if better {
                        facade.mineable().add(&qcs[2].clone());
                    }
                    let parent = blocks[n - 1].hash();
                    let r = undo_block_on(&mut evo, &facade, vcx, cx, &body, &at, &parent)?;
                    assert_eq!(r.map_err(|f| f.0), Ok(true), "H9 undid it");
                    Some(Pool::seen(&facade, &qcs))
                } else {
                    None
                };
                Ok((verdict, connected, undone))
            })?;
            *put.lock().expect("out") = Some(r);
            Ok(())
        });
        let r = out.lock().expect("out").take().expect("V ran it");
        self.rig.assert_no_abort();
        r
    }

    /// The commitment hashes `with_qc` reads as active after the block at [`MINED`]'s parent and
    /// after the block itself, once H4 has committed it mining `Q`.
    fn with_qc_around_the_mined_block(&self) -> [Option<Vec<[u8; 32]>>; 2] {
        let (p, blocks, ids) = (self.p.clone(), self.blocks.clone(), self.ids.clone());
        let facade = self.facade.clone();
        let qc = self.qc(2);
        let out = Arc::new(Mutex::new(None));
        let put = out.clone();
        self.rig.on_v(move |v| {
            let applier = Box::new(FacadeMineable(facade.clone()));
            let (mut evo, layer, store) =
                super::node_evo::node_evo_with_mineable(&p, BlsCtx::BASIC, DmlChecks, applier);
            let n = MINED as usize - 1;
            seed(&store, &layer, &blocks[..n]);
            let at = at(&blocks[n], ids[n], ids[n - 1]);
            let r = with_tip_cx(v, |vcx, cx| -> Result<_, Fatal> {
                let mut mined = null_commitments(cx, &store, &layer, ids[n - 1], MINED);
                let ours = mined.iter().position(|q| q.llmq_type() == TEST).expect("TEST's window");
                mined[ours] = qc.clone();
                let mut txs = vec![tx(1, 0, true, 0)];
                txs.extend(mined.iter().map(|q| qc_tx(MINED, q)));
                let body = Block::new(Header::new(BlockHeader::default()), txs);
                let h4 = connect_on(&mut evo, &facade, vcx, cx, &body, &at, false, false, true)?;
                assert!(matches!(h4, Ok(Ok(_))), "{h4:?}");
                let read = EvoReadCx {
                    reader: cx.reader,
                    deployments: cx.deployments,
                };
                let view = EvoView::over(&evo, read, Some(ids[n]));
                let bls = dash_consensus::ctx::bls_ctx_for_block(&p, MINED + 1);
                let active = |prev: BlockId| {
                    view.with_qc(bls, |qc| {
                        let mut cache = QcHashCache::new();
                        qc_hashes(&qc.llmq, qc.mined, &mut cache, prev).expect("reads")
                    })
                    .expect("evo state")
                    .plain
                    .get(&TEST.to_base())
                    .cloned()
                };
                Ok([active(ids[n - 1]), active(ids[n])])
            })?;
            *put.lock().expect("out") = Some(r);
            Ok(())
        });
        let r = out.lock().expect("out").take().expect("V ran it");
        self.rig.assert_no_abort();
        r
    }
}

/// MN0-2b-2 commit 1 (OD-CP-19 Q1): `with_qc`'s `mined` is the committed layer's. After H4
/// commits the block at [`MINED`] mining `Q`, `GetQcHashes` through it names `Q` after that
/// block, and nothing for the type after its parent.
#[test]
fn with_qc_reads_the_committed_mined_commitment() {
    let p = Pool::new();
    let got = p.with_qc_around_the_mined_block();
    assert_eq!(got, [None, Some(vec![commitment_hash(&p.qc(2))])]);
}

/// Row 1: a committed connect erases the quorum's entry and `Q`'s hash after `Commit()`
/// (`validation.cpp:2928` at v24.0.2); `Q'`'s was erased when `Q` replaced it (dashpay/dash#8085).
/// Row 4: undoing it re-adds `Q` through `add`, so the entry names `Q` again and its hash is back.
#[test]
fn a_connect_erases_the_mined_commitment_and_its_undo_re_adds_it() {
    let p = Pool::new();
    p.seed();
    let (verdict, connected, undone) = p.run(Connect::Commit, true, false);
    assert_eq!(verdict, "connects");
    assert_eq!(connected, (None, [false, false, false]), "row 1");
    assert_eq!(undone, Some((p.hash(2), [false, true, false])), "row 4");
}

/// The non-null commitments `m` mines, in its transactions' order.
fn signed_commitments(m: &Mined) -> Vec<P2pCommitment> {
    m.block.txs()[1..]
        .iter()
        .filter_map(|tx| match tx.payload() {
            Some(Ok(p)) => match p.commitment() {
                Some(qc) if !qc.is_null() => Some(qc.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Whether each of `qcs` is held by hash and named by its quorum's entry.
fn held(facade: &MembersFacade, qcs: &[P2pCommitment]) -> Vec<(bool, bool)> {
    let pool = facade.mineable();
    qcs.iter()
        .map(|qc| {
            let hash = commitment_hash(qc);
            let entry =
                pool.best_for(qc.llmq_type(), &qc.quorum_hash()).map(|qc| commitment_hash(qc));
            (pool.has(&hash), entry == Some(hash))
        })
        .collect()
}

/// Row 2b (BL-860): a block failing after special-tx processing leaves the pool: the erase is
/// `RemoveMineableCommitmentsForBlock`'s after `Commit()` (`validation.cpp:2928` at v24.0.2,
/// dashpay/dash#8104), which `ConnectBlock`'s coinbase amount check (`bad-cb-amount`,
/// `validation.cpp:2860` at v24.0.2) never reaches. On setup-dashd's masternode network over the
/// node's connector and `NodeEvo`, the first block mining a signed commitment is connected, then
/// invalidated, so its undo returns its commitments to the pool (row 4). The same block paying
/// its coinbase one duff more, re-solved, is `bad-cb-amount`, and its commitments stay pooled.
#[test]
fn a_block_failing_after_special_txs_leaves_the_pool() {
    let p = qc_chain_params();
    let blocks = decode(QC_CHAIN);
    let last = blocks.iter().map(|b| i64::from(b.header().time())).max().expect("blocks");
    let after_genesis = last - i64::from(Mined::genesis(&p).time()) + 86_400;
    let cl = Box::new(AttemptClVerifier::default());
    let (cfg, kept) = node_config(
        p.clone(),
        after_genesis,
        RigConfig::default(),
        DmlChecks,
        cl,
        Box::new(NodeHelper),
        |b| b,
    );
    let facade = cfg.facade.clone().expect("the node's facade");
    let rig = Rig::with(cfg);
    let main = linked(&rig.genesis, blocks);
    let b = main.iter().find(|m| !signed_commitments(m).is_empty()).expect("a signed commitment");
    let qcs = signed_commitments(b);
    for m in &main[..b.height as usize] {
        rig.accept(m);
    }
    assert_eq!(held(&facade, &qcs), vec![(false, false); qcs.len()], "mined");
    assert_eq!(rig.v.invalidate_block(b.hash()).recv(), Ok(Ok(())));
    assert_eq!(held(&facade, &qcs), vec![(true, true); qcs.len()], "re-added by the undo");

    let overpaid = remined(&p, b, |cb| {
        let mut outputs = cb.outputs().clone();
        outputs[0] = TxOut::from_duffs(outputs[0].value() + 1, outputs[0].script_pubkey().clone());
        *cb = Transaction::new(
            cb.version(),
            cb.tx_type(),
            cb.inputs().clone(),
            outputs,
            cb.lock_time(),
            cb.extra_payload().clone(),
        );
    });
    assert_eq!(signed_commitments(&overpaid), qcs);
    assert_eq!(submit_verdict(&rig, &overpaid), "bad-cb-amount");
    assert_eq!(held(&facade, &qcs), vec![(true, true); qcs.len()], "row 2b");
    kept.assert_no_abort(&rig);
}

/// Row 3: `fJustCheck` returns before the erase (`validation.cpp:2894-2895`, `:2928`, at v24.0.2),
/// so the pool is as seeded (P-3).
#[test]
fn a_check_only_connect_leaves_the_pool() {
    let p = Pool::new();
    p.seed();
    let (verdict, connected, _) = p.run(Connect::JustCheck, false, false);
    assert_eq!(verdict, "connects");
    assert_eq!(connected, (p.hash(2), [false, true, false]), "row 3");
}

/// Row 5: an undo under a better entry, `Q''` with more signers than `Q`, leaves the entry, and
/// `Q`'s hash stays absent: Core's `AddMineableCommitment` returns without inserting (`:867` not
/// taken, `:875`, at v24.0.3), as `add` does (P-2).
#[test]
fn an_undo_under_a_better_entry_leaves_it() {
    let p = Pool::new();
    p.seed();
    let (_, _, undone) = p.run(Connect::Commit, true, true);
    assert_eq!(undone, Some((p.hash(3), [false, false, true])), "row 5");
}
