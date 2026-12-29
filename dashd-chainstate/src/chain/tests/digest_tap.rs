//! `DigestTap` on V: the log of a reorg into a block the connector rejects (O9a-2), and each
//! `D.res` the seam's disconnect results map to (O8 §4.4).

use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex};

use dash_consensus::{Block, BlockId};
use dash_dml::{BuiltList, DmlMemo, DmlMemoCounts, DmlMemoKey, DmlParams, DmlRules, MnList};
use dash_primitives::{BlockHash, TxOut};
use dash_statedigest::{
    Chain, FileKind, Hash256, Header, Kind, Lines, Origin, Outcome, Record, Value, Writer,
};

use super::abc::Rejects;
use super::support::{Mined, Rig, RigConfig, branch, child, regtest};
use crate::chain::digest_tap::DigestTap;
use crate::chain::{
    BlockConnector, BlockStatusWriter, ConnectCx, ConnectOutcome, DisconnectResult, Fatal,
    NullConnector, ProposalChecks, SchemeGuardHolder, VContext, VerifyDbArgs, VerifyDbResult,
    ViewTarget, genesis_block,
};
use crate::connect::{SuperblockTemplate, TemplateGovernance};

/// The log, shared with the test after the tap moves into V.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn header() -> Header {
    Header {
        file: FileKind::Digest,
        src: Writer::Rdashd,
        ver: b"test".to_vec(),
        chain: Chain::Regtest,
        run: b"1-1".to_vec(),
    }
}

/// The records after the log's `H`, which must be [`header`]'s.
fn outcomes(out: &Shared) -> Vec<Outcome> {
    let log = out.0.lock().unwrap().clone();
    let mut records = Lines::new(&log).map(|(_, r)| r.unwrap());
    assert_eq!(records.next(), Some(Record::Header(header())));
    records
        .map(|r| match r {
            Record::Outcome(o) => o,
            other => panic!("{other:?}"),
        })
        .collect()
}

fn hash(m: &Mined) -> Hash256 {
    Hash256::from_hex(m.hash().to_string().as_bytes()).unwrap()
}

/// Chain work `2·n` (regtest's `0x207fffff` proves 2 per block), display order.
fn work(n: u8) -> Value {
    let mut bytes = [0u8; 32];
    bytes[31] = 2 * n;
    Value::hash(&Hash256::from_display_bytes(bytes))
}

#[test]
fn the_tap_logs_each_connect_and_disconnect_in_order() {
    let p = regtest();
    let genesis = Mined {
        block: genesis_block(&p),
        height: 0,
    };
    let a1 = child(&p, &genesis, 0);
    let side = branch(&p, &genesis, 3, 1);
    let out = Shared::default();
    let tap =
        DigestTap::new(Rejects(HashSet::from([side[1].hash()])), out.clone(), header()).unwrap();
    let rig = Rig::with(RigConfig {
        connector: Some(Box::new(tap)),
        ..RigConfig::default()
    });
    rig.accept(&a1);
    rig.headers(&side);
    rig.accept(&side[0]);
    rig.accept(&side[2]);
    rig.accept(&side[1]);
    rig.sync();

    let outcomes = outcomes(&out);
    let seen: Vec<(Kind, i64, Hash256)> =
        outcomes.iter().map(|o| (o.kind(), o.id.h, o.id.b)).collect();
    assert_eq!(
        seen,
        [
            (Kind::Connect, 0, hash(&genesis)),
            (Kind::Connect, 1, hash(&a1)),
            (Kind::Disconnect, 1, hash(&a1)),
            (Kind::Connect, 1, hash(&side[0])),
            (Kind::Reject, 2, hash(&side[1])),
            (Kind::Disconnect, 1, hash(&side[0])),
            (Kind::Connect, 1, hash(&a1)),
        ]
    );
    for (n, o) in outcomes.iter().enumerate() {
        assert_eq!(o.id.org, Origin::Tip);
        assert_eq!(o.x().get("seq"), Some(&Value::Int(n as i64 + 1)), "one seq for C, R, D");
        assert!(o.o().get("fx").is_none(), "effects are not observed");
    }

    let [g, c, ..] = &outcomes[..] else {
        unreachable!()
    };
    assert_eq!(g.s().get("prev"), Some(&Value::Null), "genesis");
    assert_eq!(g.s().get("work"), Some(&work(1)));
    assert_eq!(c.s().get("prev"), Some(&Value::hash(&hash(&genesis))));
    assert_eq!(c.s().get("work"), Some(&work(2)));
    let header = a1.block.header();
    for (key, value) in [
        ("ver", i64::from(header.version())),
        ("time", header.time().into()),
        ("bits", header.bits().into()),
        ("nonce", header.nonce().into()),
        ("ntx", 1),
    ] {
        assert_eq!(c.s().get(key), Some(&Value::Int(value)), "{key}");
    }
    assert_eq!(c.s().iter().count(), 8, "the header keys only");

    let r = outcomes[4].s();
    assert_eq!(r.get("res"), Some(&Value::string("invalid")));
    assert_eq!(r.get("cls"), Some(&Value::string("consensus")));
    assert_eq!(r.get("why"), Some(&Value::string("bad-cb-amount")));
    assert_eq!(outcomes[2].s().get("res"), Some(&Value::string("ok")));
}

/// The null connector, but every disconnect returns `result`.
struct Disconnects(Result<DisconnectResult, Fatal>);

impl BlockConnector for Disconnects {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        _: &ConnectCx<'_>,
        _: &mut VContext,
        _: ViewTarget<'_>,
        _: &Block,
        _: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        self.0.clone()
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        b: &Block,
        prev: BlockId,
        pow: bool,
        merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, b, prev, pow, merkle)
    }
}

/// O8 §4.4 (CH3a D133): the tap's `D.res` is `unclean` for `DISCONNECT_UNCLEAN`, and `failed` for
/// `DISCONNECT_FAILED` and for an exception out of `DisconnectBlock`, as O8's patch writes them
/// (`AttemptScope::Disconnected`). The first two only end `InvalidateBlock`'s walk (`v:3966`), so
/// the tap goes on with the next connect; the `Fatal` stops V.
#[test]
fn the_tap_records_an_unclean_and_a_failed_disconnect() {
    const THROWN: &str = "DisconnectBlock threw";
    let cases = [
        (Ok(DisconnectResult::Unclean), "unclean"),
        (Ok(DisconnectResult::Failed), "failed"),
        (Err(Fatal::new(THROWN)), "failed"),
    ];
    for (result, res) in cases {
        let thrown = result.is_err();
        let p = regtest();
        let genesis = Mined {
            block: genesis_block(&p),
            height: 0,
        };
        let a1 = child(&p, &genesis, 0);
        let a2 = child(&p, &a1, 0);
        let out = Shared::default();
        let tap = DigestTap::new(Disconnects(result), out.clone(), header()).unwrap();
        let mut rig = Rig::with(RigConfig {
            connector: Some(Box::new(tap)),
            ..RigConfig::default()
        });
        rig.accept(&a1);
        let invalidated = rig.v.invalidate_block(a1.hash()).recv();
        let mut want: Vec<(Kind, i64, BlockHash)> = vec![
            (Kind::Connect, 0, genesis.hash()),
            (Kind::Connect, 1, a1.hash()),
            (Kind::Disconnect, 1, a1.hash()),
        ];
        if !thrown {
            assert_eq!(invalidated, Ok(Ok(())), "{res}");
            rig.accept(&a2);
            want.push((Kind::Connect, 2, a2.hash()));
        }
        let exit = rig.stop();
        assert_eq!(exit.fatal.map(|f| f.0), thrown.then(|| THROWN.to_owned()), "{res}");
        let outcomes = outcomes(&out);
        let seen: Vec<(Kind, i64, Hash256)> =
            outcomes.iter().map(|o| (o.kind(), o.id.h, o.id.b)).collect();
        let want: Vec<_> = want
            .iter()
            .map(|(k, h, b)| (*k, *h, Hash256::from_hex(b.to_string().as_bytes()).unwrap()))
            .collect();
        assert_eq!(seen, want, "{res}");
        let d = &outcomes[2];
        assert_eq!(d.id.org, Origin::Tip);
        assert_eq!(d.s().get("res"), Some(&Value::string(res)), "thrown {thrown}");
    }
}

/// A scheme guard call [`GuardExits`] records.
#[derive(Debug, PartialEq, Eq)]
enum GuardCall {
    Open(SchemeGuardHolder),
    Commit,
    Exit(bool),
}

/// The null connector, but every disconnect returns `result`, and every scheme guard call is
/// recorded.
struct GuardExits {
    result: Result<DisconnectResult, Fatal>,
    calls: Arc<Mutex<Vec<GuardCall>>>,
}

impl BlockConnector for GuardExits {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        _: &ConnectCx<'_>,
        _: &mut VContext,
        _: ViewTarget<'_>,
        _: &Block,
        _: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        self.result.clone()
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        b: &Block,
        prev: BlockId,
        pow: bool,
        merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, b, prev, pow, merkle)
    }

    fn open_scheme_guard(&mut self, holder: SchemeGuardHolder) {
        self.calls.lock().unwrap().push(GuardCall::Open(holder));
    }

    fn commit_scheme_guard(&mut self) {
        self.calls.lock().unwrap().push(GuardCall::Commit);
    }

    fn exit_scheme_guard(&mut self, log: bool) {
        self.calls.lock().unwrap().push(GuardCall::Exit(log));
    }
}

/// CH3a D192, CH5 D1: the tap forwards every scheme guard call. `ConnectTip` opens, commits after
/// its flush and exits its guard; VerifyDB's walk opens and exits its own; `DisconnectTip` opens
/// and exits its guard once, committing it only after a clean disconnect's flush, whatever the
/// disconnect answered, and the exit logs unless the answer is one of Core's asserts or a coins
/// read fault, after which Core's process has ended (CH3b D231, BL-781).
#[test]
fn the_tap_forwards_the_scheme_guards_calls() {
    use GuardCall::{Commit, Exit, Open};
    use SchemeGuardHolder::{Tip, Walk};

    let cases = [
        (Ok(DisconnectResult::Ok), true),
        (Ok(DisconnectResult::Unclean), true),
        (Ok(DisconnectResult::Failed), true),
        (Err(Fatal::new("DisconnectBlock threw")), true),
        (Err(Fatal::assert("DisconnectBlock asserted")), false),
        (Err(Fatal::read_failed("a coins read failed")), false),
    ];
    for (result, log) in cases {
        let case = format!("{result:?}");
        let p = regtest();
        let genesis = Mined {
            block: genesis_block(&p),
            height: 0,
        };
        let a1 = child(&p, &genesis, 0);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let clean = matches!(result, Ok(DisconnectResult::Ok));
        let inner = GuardExits {
            result,
            calls: calls.clone(),
        };
        let tap = DigestTap::new(inner, Shared::default(), header()).unwrap();
        let mut rig = Rig::with(RigConfig {
            connector: Some(Box::new(tap)),
            ..RigConfig::default()
        });
        rig.accept(&a1);
        let args = VerifyDbArgs {
            level: 3,
            depth: 1,
        };
        assert_eq!(rig.v.verify_db(args).recv(), Ok(VerifyDbResult::Success), "{case}");
        let _ = rig.v.invalidate_block(a1.hash()).recv();
        drop(rig.stop());
        let mut want = vec![Open(Tip), Commit, Exit(true), Open(Walk), Exit(true), Open(Tip)];
        if clean {
            want.push(Commit);
        }
        want.push(Exit(log));
        let calls = calls.lock().unwrap();
        assert!(calls.ends_with(&want), "{case}: {calls:?}");
    }
}

/// A connector whose active coins a template reads (OD-CP-134 nit): the tap forwards the read,
/// where the trait's default would answer a node without coins.
struct TipCoins;

impl BlockConnector for TipCoins {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        b: &Block,
        prev: BlockId,
        pow: bool,
        merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, b, prev, pow, merkle)
    }

    fn with_tip_coins(&self, _: &mut crate::chain::TipCoinsCall<'_>) -> Result<Option<()>, Fatal> {
        Err(Fatal::new("the inner connector's coins read"))
    }
}

#[test]
fn the_tap_forwards_a_templates_coins_read() {
    let tap = DigestTap::new(TipCoins, Shared::default(), header()).unwrap();
    assert_eq!(
        tap.with_tip_coins(&mut |_| ()).map_err(|f| f.0),
        Err("the inner connector's coins read".to_owned())
    );
}

struct TemplateGov;

impl TemplateGovernance for TemplateGov {
    fn superblock_for_template(&self, _: u32, _: &MnList) -> Result<SuperblockTemplate, Fatal> {
        Ok(SuperblockTemplate::Triggered(vec![TxOut::from_duffs(1, vec![0x51].into())]))
    }
}

struct Governed {
    gov: TemplateGov,
}

impl BlockConnector for Governed {
    fn template_governance(&self) -> Option<&dyn TemplateGovernance> {
        Some(&self.gov)
    }

    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, block, prev, check_pow, check_merkle)
    }
}

#[test]
fn the_tap_forwards_template_governance() {
    let tap = DigestTap::new(
        Governed {
            gov: TemplateGov,
        },
        Shared::default(),
        header(),
    )
    .unwrap();
    assert!(tap.template_governance().is_some());
}

/// A connector that counts a hit on each memo `TestBlockValidity` hands it.
struct MemoSeen;

impl BlockConnector for MemoSeen {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, block, prev, check_pow, check_merkle)
    }

    fn test_block_validity_memo(
        &mut self,
        _: &ConnectCx<'_>,
        _: &mut VContext,
        _: &dyn ProposalChecks,
        _: &Block,
        _: BlockId,
        _: bool,
        _: bool,
        memo: Option<&DmlMemo>,
    ) -> Result<ConnectOutcome, Fatal> {
        if let Some(memo) = memo {
            memo.counts().hit();
        }
        Ok(ConnectOutcome::Connected)
    }
}

/// A1 §2.13: the tap forwards `CreateNewBlock`'s memo to the connector it wraps, where the
/// trait's default would drop it.
#[test]
fn the_tap_forwards_a_templates_dml_memo() {
    let p = regtest();
    let genesis = Mined {
        block: genesis_block(&p),
        height: 0,
    };
    let next = child(&p, &genesis, 0);
    let tap = DigestTap::new(MemoSeen, Shared::default(), header()).unwrap();
    let rig = Rig::with(RigConfig {
        connector: Some(Box::new(tap)),
        ..RigConfig::default()
    });
    let counts = Arc::new(DmlMemoCounts::default());
    let net_info = crate::evo::node::node_net_info(&p, false).expect("regtest's NetInfo rules");
    let rules = DmlRules {
        params: &DmlParams::new(&p),
        net_info: &net_info,
        v19: false,
        mn_rr: false,
        v24: false,
    };
    let key = DmlMemoKey::of(&next.block, &rules).expect("a coinbase");
    let built = BuiltList {
        list: MnList::scratch(),
        payee: None,
        lines: false,
    };
    let memo = Arc::new(DmlMemo::new(key, built, Arc::clone(&counts)));
    let answer = rig.v.test_block_validity_memo(next.block.clone(), false, false, Some(memo));
    assert_eq!(answer.recv().expect("V replies"), Ok(crate::chain::BlockState::Valid));
    assert_eq!(counts.tally().hits, 1, "the inner connector got the memo");
}
