use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use dash_dml::{Dmn, MnList, MnType, testkit};
use dash_governance::GovParams;
use dash_governance::exception::{ExceptionType, GovException};
use dash_governance::manager::{
    GovClock, Manager, StoreState, Submitted, VoteOutcome as ManagerVoteOutcome,
};
use dash_governance::strings::{hash_hex, hex_str};
use dash_governance::tally::{ObjectState, VoteFile, VoteInstance, outpoint_key};
use dash_governance::{object, vote};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_primitives::{
    BlockHash, GovObject, GovObjectType, GovVote, OutPoint, TxHash, VoteOutcome, VoteSignal,
};
use dash_types::Numeric;

use super::{
    GovernanceChainRead, GovernanceRead, NodeGovernanceRead, TimeOffset, atoi_u32,
    register_governance_check_commands, register_governance_commands,
};
use crate::UniValue;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError,
};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;
use crate::testutil::FakeControl;

mod wallet;

/// Proposal_1 of the GV1b recordings (R1): valid on regtest.
const PROPOSAL: &str = "7b2274797065223a20312c20226e616d65223a202250726f706f73616c5f31222c202273746172745f65706f6368223a20313730303030323437342c2022656e645f65706f6368223a20313730303038383837342c20227061796d656e745f616d6f756e74223a20332e332c20227061796d656e745f61646472657373223a20227969463845775970336172503344706e7234704e6e5a795575483470345262363642222c202275726c223a202268747470733a2f2f646173682e6f7267227d";
const T: i64 = 1_700_002_474;

/// `node.govman` over a manager, recording each call in order.
struct FakeGov {
    manager: Mutex<Manager>,
    params: GovParams,
    list: Arc<MnList>,
    now: AtomicI64,
    last_diff: AtomicI64,
    calls: Mutex<Vec<&'static str>>,
    vote_answer: Mutex<Option<ManagerVoteOutcome>>,
    vote_seen: Mutex<Vec<(GovVote, bool)>>,
    blockchain_synced: AtomicBool,
    submit_answer: Mutex<Option<Submitted>>,
    submitted: Mutex<Vec<GovObject>>,
}

impl FakeGov {
    fn call(&self, name: &'static str) {
        self.calls.lock().unwrap().push(name);
    }

    fn take_calls(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl GovernanceRead for FakeGov {
    fn tip_list(&self) -> Arc<MnList> {
        self.call("tip");
        Arc::clone(&self.list)
    }
    fn block_until_synced(&self) {
        self.call("wait");
    }
    fn read(&self, f: &mut dyn FnMut(&Manager, &GovParams)) {
        self.call("read");
        f(&self.manager.lock().unwrap(), &self.params);
    }
    fn last_diff_time(&self) -> i64 {
        self.call("last");
        self.last_diff.load(Ordering::SeqCst)
    }
    fn update_last_diff_time(&self) {
        self.call("update");
        self.last_diff.store(self.now.load(Ordering::SeqCst), Ordering::SeqCst);
    }
    fn vote_raw(
        &self,
        vote: &GovVote,
        _list: &MnList,
        use_voting_key: bool,
    ) -> Option<ManagerVoteOutcome> {
        self.call("vote_raw");
        self.vote_seen.lock().unwrap().push((vote.clone(), use_voting_key));
        self.vote_answer.lock().unwrap().clone()
    }
    fn vote(&self, vote: &GovVote, _list: &MnList) -> ManagerVoteOutcome {
        self.call("vote");
        self.vote_seen.lock().unwrap().push((vote.clone(), true));
        self.vote_answer.lock().unwrap().clone().expect("an answer")
    }
    fn blockchain_synced(&self) -> bool {
        self.blockchain_synced.load(Ordering::SeqCst)
    }
    fn adjusted_time(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
    fn submit(&self, obj: GovObject) -> Option<Submitted> {
        self.call("submit");
        self.submitted.lock().unwrap().push(obj);
        self.submit_answer.lock().unwrap().clone()
    }
}

struct FakeChain {
    tip: Option<(i32, Arc<MnList>)>,
    reads: AtomicUsize,
}

impl GovernanceChainRead for FakeChain {
    fn tip(&self) -> Option<(i32, Arc<MnList>)> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.tip.clone()
    }
}

struct NoOffset;

impl TimeOffset for NoOffset {
    fn time_offset(&self) -> i64 {
        0
    }
}

struct Slot(Option<Arc<FakeGov>>);

impl NodeGovernanceRead for Slot {
    fn govman(&self) -> Option<Arc<dyn GovernanceRead>> {
        self.0.clone().map(|g| g as _)
    }
}

fn params() -> GovParams {
    let chain = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    GovParams::from_chain_params(&chain).unwrap()
}

fn collateral(n: u8) -> OutPoint {
    OutPoint::new(TxHash::from([n; 32]), 0)
}

fn gov_object(time: i64, data: Vec<u8>, ty: GovObjectType, signer: Option<u8>) -> GovObject {
    let outpoint = signer.map_or(OutPoint::new(TxHash::from([0; 32]), u32::MAX), collateral);
    GovObject::new(
        TxHash::from([0; 32]),
        1,
        time,
        TxHash::from([0x5c; 32]),
        data,
        ty,
        outpoint,
        Vec::new(),
    )
}

fn gov_vote(parent: [u8; 32], mn: u8, outcome: i32, signal: i32, time: i64) -> GovVote {
    GovVote::new(
        collateral(mn),
        TxHash::from_lendian(parent),
        VoteOutcome::new(outcome as u32),
        VoteSignal::new(signal as u32),
        time,
        Vec::new(),
    )
}

/// Three held objects (a proposal with four votes, one from a masternode not in the list; a
/// trigger; an unparsable object of unknown type and non-UTF-8 data) and one erased hash, over a
/// list of a regular masternode 1 and an evonode 2.
struct Fixture {
    gov: Arc<FakeGov>,
    chain: Arc<FakeChain>,
    server: Arc<RpcServer>,
    proposal: [u8; 32],
    trigger: [u8; 32],
    other: [u8; 32],
}

fn fixture() -> Fixture {
    fixture_with([testkit::dmn(1, MnType::Regular), testkit::dmn(2, MnType::Evo)])
}

/// [`fixture`] over a list of `masternodes`.
fn fixture_with(masternodes: impl IntoIterator<Item = Arc<Dmn>>) -> Fixture {
    let p = params();
    let mut list = MnList::new(BlockHash::from([0; 32]), 200, 0);
    masternodes.into_iter().for_each(|dmn| list.insert_for_tests(dmn));
    let proposal = gov_object(T, hex(PROPOSAL), GovObjectType::Proposal, None);
    let trigger = gov_object(T + 10, br#"{"type":2}"#.to_vec(), GovObjectType::Trigger, Some(1));
    let other = gov_object(T - 100, vec![0xff, b'{'], GovObjectType::Unknown(0), None);
    let mut objects = BTreeMap::new();
    let p_hash = object::hash(&proposal);
    let votes = [
        (1, vote::OUTCOME_YES, vote::SIGNAL_FUNDING, T + 6),
        (2, vote::OUTCOME_NO, vote::SIGNAL_FUNDING, T + 6),
        (2, vote::OUTCOME_YES, vote::SIGNAL_VALID, T + 7),
        (9, vote::OUTCOME_YES, vote::SIGNAL_FUNDING, T + 8),
    ];
    let mut st = ObjectState::new(object::PROPOSAL, p_hash);
    for (mn, outcome, signal, time) in votes {
        let instance = VoteInstance {
            outcome,
            last_update: time,
            creation_time: time,
        };
        st.current.entry(outpoint_key(&collateral(mn))).or_default().insert(signal, instance);
    }
    st.file = VoteFile::from_list(votes.map(|(mn, o, s, t)| gov_vote(p_hash, mn, o, s, t)));
    objects.insert(p_hash, (proposal, st));
    let t_hash = object::hash(&trigger);
    objects.insert(t_hash, (trigger, ObjectState::new(object::TRIGGER, t_hash)));
    let o_hash = object::hash(&other);
    objects.insert(o_hash, (other, ObjectState::new(0, o_hash)));
    let mut m = Manager::new();
    m.import_state(StoreState {
        erased: BTreeMap::from([([7; 32], T)]),
        objects,
        ..StoreState::default()
    });
    m.init_on_load(&GovClock::new(T, T), &p);
    let list = Arc::new(list);
    let gov = Arc::new(FakeGov {
        manager: Mutex::new(m),
        params: p,
        list: Arc::clone(&list),
        now: AtomicI64::new(T + 5),
        last_diff: AtomicI64::new(0),
        calls: Mutex::default(),
        vote_answer: Mutex::new(None),
        vote_seen: Mutex::default(),
        blockchain_synced: AtomicBool::new(true),
        submit_answer: Mutex::new(Some(Submitted::Added)),
        submitted: Mutex::default(),
    });
    let chain = Arc::new(FakeChain {
        tip: Some((200, list)),
        reads: AtomicUsize::new(0),
    });
    Fixture {
        server: server_with(Slot(Some(Arc::clone(&gov))), Arc::clone(&chain)),
        gov,
        chain,
        proposal: p_hash,
        trigger: t_hash,
        other: o_hash,
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn server(slot: Slot) -> Arc<RpcServer> {
    server_with(
        slot,
        Arc::new(FakeChain {
            tip: None,
            reads: AtomicUsize::new(0),
        }),
    )
}

fn server_with(slot: Slot, chain: Arc<FakeChain>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_governance_commands(&server, Arc::new(slot), chain);
    register_governance_check_commands(&server, Arc::new(NoOffset), Some(params()));
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, params: &str) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: "gobject".into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

fn text(server: &RpcServer, params: &str) -> String {
    call(server, params).unwrap_or_else(|e| panic!("{params}: {e:?}")).write()
}

fn error(server: &RpcServer, params: &str) -> (i32, String) {
    let err = call(server, params).unwrap_err();
    let message = match &err {
        RpcError::Json {
            message,
            ..
        }
        | RpcError::Type(message)
        | RpcError::Runtime(message) => message.clone(),
    };
    (err.code(), message)
}

fn keys(v: &str) -> Vec<String> {
    match UniValue::read(v.as_bytes()).unwrap() {
        UniValue::Obj(entries) => entries.into_iter().map(|(k, _)| k).collect(),
        other => panic!("{}", other.write()),
    }
}

/// The proposal's `ListObjects` entry, every key in Core's order.
fn proposal_entry(f: &Fixture) -> String {
    let data = String::from_utf8(hex(PROPOSAL)).unwrap().replace('"', "\\\"");
    format!(
        r#"{{"DataHex":"{PROPOSAL}","DataString":"{data}","Hash":"{}","CollateralHash":"{}","ObjectType":1,"CreationTime":{T},"fBlockchainValidity":true,"IsValidReason":"","fCachedValid":true,"fCachedFunding":false,"fCachedDelete":false,"fCachedEndorsed":false,"AbsoluteYesCount":-3,"YesCount":1,"NoCount":4,"AbstainCount":0}}"#,
        hash_hex(&f.proposal),
        "5c".repeat(32),
    )
}

/// The bare command, and any subcommand not served (a wallet one too), answer -8; no command at
/// all is the server's arity error.
// Core: rpc/governance.cpp v24.0.2:827-859; rpc/server.cpp v24.0.2:499-518
#[test]
fn bare_gobject_and_unknown_subcommands_are_invalid() {
    let f = fixture();
    for params in [r#"["foo"]"#, r#"["list-prepared"]"#, r#"["vote-many"]"#] {
        assert_eq!(
            error(&f.server, params),
            (RPC_INVALID_PARAMETER, "Must be a valid command".to_owned()),
            "{params}"
        );
    }
    let help = dash_rpc_spec::command("gobject").unwrap().help;
    assert_eq!(error(&f.server, "[]"), (RPC_MISC_ERROR, help.to_owned()));
    let help = dash_rpc_spec::command("gobject check").unwrap().help;
    assert_eq!(error(&f.server, r#"["check"]"#), (RPC_MISC_ERROR, help.to_owned()));
    assert!(f.gov.take_calls().is_empty());
}

/// `count`'s two modes and its bad mode; the erased map and the vote index count too.
// Core: rpc/governance.cpp v24.0.2:56-67; governance/governance.cpp v24.0.2:1058-1120
#[test]
fn count_answers_json_all_and_the_mode_error() {
    let f = fixture();
    let json = r#"{"objects_total":3,"proposals":1,"triggers":1,"other":1,"erased":1,"votes":4}"#;
    assert_eq!(text(&f.server, r#"["count"]"#), json);
    assert_eq!(text(&f.server, r#"["count","json"]"#), json);
    assert_eq!(
        text(&f.server, r#"["count","all"]"#),
        r#""Governance Objects: 3 (Proposals: 1, Triggers: 1, Other: 1; Erased: 1), Votes: 4""#
    );
    for mode in ["JSON", ""] {
        assert_eq!(
            error(&f.server, &format!(r#"["count","{mode}"]"#)),
            (RPC_INVALID_PARAMETER, "mode can be 'json' or 'all'".to_owned())
        );
    }
    assert_eq!(f.gov.take_calls(), ["read", "read", "read"]);
}

/// A bad signal or type is a string result, read before the manager.
// Core: rpc/governance.cpp v24.0.2:692-704
#[test]
fn list_and_diff_answer_bad_signals_and_types_as_strings() {
    let f = fixture();
    let signal = r#""Invalid signal, should be 'valid', 'funding', 'delete', 'endorsed' or 'all'""#;
    let ty = r#""Invalid type, should be 'proposals', 'triggers' or 'all'""#;
    for command in ["list", "diff"] {
        assert_eq!(text(&f.server, &format!(r#"["{command}","Valid"]"#)), signal);
        assert_eq!(text(&f.server, &format!(r#"["{command}","x","bogus"]"#)), signal);
        assert_eq!(text(&f.server, &format!(r#"["{command}","all","proposal"]"#)), ty);
        assert_eq!(text(&f.server, &format!(r#"["{command}","valid",""]"#)), ty);
    }
    assert!(f.gov.take_calls().is_empty());
    assert_eq!(f.gov.last_diff.load(Ordering::SeqCst), 0);
}

/// Each signal and type filter, the entry's keys in Core's order with the funding counts, hash
/// order, and the lossy `DataString` of non-UTF-8 data (DEC-2381 Q7).
// Core: rpc/governance.cpp v24.0.2:625-656; governance/object.cpp v24.0.2:603-624, :679-687
#[test]
fn list_filters_and_renders_in_cores_order() {
    let f = fixture();
    let mut all = [f.proposal, f.trigger, f.other];
    all.sort();
    let all: Vec<String> = all.iter().map(hash_hex).collect();
    let listed = |params: &str| keys(&text(&f.server, params));
    assert_eq!(listed(r#"["list"]"#), all);
    assert_eq!(listed(r#"["list","valid","all"]"#), all);
    assert_eq!(listed(r#"["list","all"]"#), all);
    assert!(listed(r#"["list","funding"]"#).is_empty());
    assert!(listed(r#"["list","endorsed"]"#).is_empty());
    assert_eq!(listed(r#"["list","delete"]"#), [hash_hex(&f.trigger)]);
    assert_eq!(listed(r#"["list","all","proposals"]"#), [hash_hex(&f.proposal)]);
    assert_eq!(listed(r#"["list","all","triggers"]"#), [hash_hex(&f.trigger)]);
    assert!(listed(r#"["list","delete","proposals"]"#).is_empty());
    assert_eq!(
        text(&f.server, r#"["list","all","proposals"]"#),
        format!(r#"{{"{}":{}}}"#, hash_hex(&f.proposal), proposal_entry(&f))
    );
    let all = text(&f.server, r#"["list","all","all"]"#);
    let signer =
        format!(r#""CreationTime":{},"SigningMasternode":"{}-0","#, T + 10, "01".repeat(32));
    assert!(all.contains(&signer), "{all}");
    let other = format!(
        r#""{}":{{"DataHex":"ff7b","DataString":"{}{{","Hash":"{}","CollateralHash":"{}","ObjectType":0,"CreationTime":{},"fBlockchainValidity":false,"IsValidReason":"Object data unparsable","fCachedValid":true,"#,
        hash_hex(&f.other),
        char::REPLACEMENT_CHARACTER,
        hash_hex(&f.other),
        "5c".repeat(32),
        T - 100,
    );
    assert!(all.contains(&other), "{all}");
    let calls = f.gov.take_calls();
    assert_eq!(calls.len(), 11 * 4);
    assert!(calls.chunks(4).all(|c| c == ["tip", "wait", "read", "update"]), "{calls:?}");
}

/// `diff` lists the objects created at or after the last `list` or `diff`, and both set the
/// last-diff time after the read.
// Core: rpc/governance.cpp v24.0.2:625-634, :709
#[test]
fn diff_after_list_returns_only_newer_objects() {
    let f = fixture();
    let listed = |params: &str| keys(&text(&f.server, params));
    assert_eq!(listed(r#"["diff","all"]"#).len(), 3);
    assert_eq!(f.gov.take_calls(), ["last", "tip", "wait", "read", "update"]);
    assert_eq!(f.gov.last_diff.load(Ordering::SeqCst), T + 5);
    f.gov.last_diff.store(0, Ordering::SeqCst);
    assert_eq!(listed(r#"["list","all"]"#).len(), 3);
    assert_eq!(f.gov.last_diff.load(Ordering::SeqCst), T + 5);
    assert_eq!(listed(r#"["diff","all"]"#), [hash_hex(&f.trigger)]);
    assert_eq!(listed(r#"["diff","valid","triggers"]"#), [hash_hex(&f.trigger)]);
    assert!(listed(r#"["diff","all","proposals"]"#).is_empty());
    f.gov.now.store(T + 10, Ordering::SeqCst);
    assert_eq!(listed(r#"["diff","all"]"#), [hash_hex(&f.trigger)]);
    f.gov.now.store(T + 11, Ordering::SeqCst);
    assert_eq!(listed(r#"["diff","all"]"#), [hash_hex(&f.trigger)]);
    assert!(listed(r#"["diff","all"]"#).is_empty());
    assert_eq!(listed(r#"["list","all"]"#).len(), 3);
}

/// `get`: the state with `fLocalValidity`, then each signal's counts; an unknown hash and a bad
/// one are -8, after the txindex wait.
// Core: rpc/governance.cpp v24.0.2:737-770
#[test]
fn get_renders_the_state_and_the_four_results() {
    let f = fixture();
    let entry = proposal_entry(&f)
        .replace("fBlockchainValidity", "fLocalValidity")
        .replace(r#","AbsoluteYesCount":-3,"YesCount":1,"NoCount":4,"AbstainCount":0}"#, "");
    let want = format!(
        r#"{entry},"FundingResult":{{"AbsoluteYesCount":-3,"YesCount":1,"NoCount":4,"AbstainCount":0}},"ValidResult":{{"AbsoluteYesCount":4,"YesCount":4,"NoCount":0,"AbstainCount":0}},"DeleteResult":{{"AbsoluteYesCount":0,"YesCount":0,"NoCount":0,"AbstainCount":0}},"EndorsedResult":{{"AbsoluteYesCount":0,"YesCount":0,"NoCount":0,"AbstainCount":0}}}}"#
    );
    assert_eq!(text(&f.server, &format!(r#"["get","{}"]"#, hash_hex(&f.proposal))), want);
    assert_eq!(f.gov.take_calls(), ["wait", "tip", "read"]);
    let unknown = "ab".repeat(32);
    assert_eq!(
        error(&f.server, &format!(r#"["get","{unknown}"]"#)),
        (RPC_INVALID_PARAMETER, "Unknown governance object".to_owned())
    );
    assert_eq!(
        error(&f.server, r#"["get","xyz"]"#),
        (RPC_INVALID_PARAMETER, "GovObj hash must be of length 64 (not 3, for 'xyz')".to_owned())
    );
    let bad = "g".repeat(64);
    assert_eq!(
        error(&f.server, &format!(r#"["get","{bad}"]"#)),
        (RPC_INVALID_PARAMETER, format!("GovObj hash must be hexadecimal string (not '{bad}')"))
    );
    assert_eq!(f.gov.take_calls(), ["wait", "tip", "read"]);
}

/// `getcurrentvotes`: every vote of a masternode in the list by outpoint then signal; a filter
/// only with both txid and vout, read by `LocaleIndependentAtoi<uint32_t>`; a null outpoint
/// filters nothing.
// Core: rpc/governance.cpp v24.0.2:773-825; governance/governance.cpp v24.0.2:568-604;
// governance/vote.cpp v24.0.2:135-143
#[test]
fn getcurrentvotes_filters_by_collateral_and_renders_votes() {
    let f = fixture();
    let p = hash_hex(&f.proposal);
    let entry = |mn: u8, outcome, signal, time, weight| {
        let hash = vote::hash(&gov_vote(f.proposal, mn, outcome, signal, time));
        format!(
            r#""{}":"{}-0:{time}:{}:{}:{weight}""#,
            hash_hex(&hash),
            hex_str(&[mn; 32]),
            vote::outcome_to_string(outcome),
            vote::signal_to_string(signal),
        )
    };
    let one = entry(1, vote::OUTCOME_YES, vote::SIGNAL_FUNDING, T + 6, 1);
    let two = format!(
        "{},{}",
        entry(2, vote::OUTCOME_NO, vote::SIGNAL_FUNDING, T + 6, 4),
        entry(2, vote::OUTCOME_YES, vote::SIGNAL_VALID, T + 7, 4)
    );
    let all = format!("{{{one},{two}}}");
    let votes = |extra: &str| text(&f.server, &format!(r#"["getcurrentvotes","{p}"{extra}]"#));
    assert_eq!(votes(""), all);
    let mn2 = "02".repeat(32);
    let zero = "00".repeat(32);
    assert_eq!(votes(&format!(r#","{mn2}""#)), all);
    assert_eq!(votes(&format!(r#","{mn2}",null"#)), all);
    assert_eq!(votes(&format!(r#","{mn2}","0""#)), format!("{{{two}}}"));
    assert_eq!(votes(&format!(r#","{mn2}","""#)), format!("{{{two}}}"));
    assert_eq!(votes(&format!(r#","{mn2}"," +0x""#)), format!("{{{two}}}"));
    assert_eq!(votes(&format!(r#","{mn2}","-1""#)), format!("{{{two}}}"));
    assert_eq!(votes(&format!(r#","{}","0""#, "01".repeat(32))), format!("{{{one}}}"));
    assert_eq!(votes(&format!(r#","{mn2}","12abc""#)), "{}");
    assert_eq!(votes(&format!(r#","{mn2}","99999999999""#)), "{}");
    assert_eq!(votes(&format!(r#","{}","0""#, "09".repeat(32))), "{}");
    assert_eq!(votes(&format!(r#","{zero}","4294967295""#)), all);
    assert_eq!(votes(&format!(r#","{zero}","99999999999""#)), all);
    assert_eq!(votes(&format!(r#","{zero}","0""#)), "{}");
    let unknown = format!(r#"["getcurrentvotes","{}"]"#, "ab".repeat(32));
    assert_eq!(
        error(&f.server, &unknown),
        (RPC_INVALID_PARAMETER, "Unknown governance-hash".to_owned())
    );
    assert_eq!(
        error(&f.server, r#"["getcurrentvotes","00"]"#),
        (
            RPC_INVALID_PARAMETER,
            "Governance hash must be of length 64 (not 2, for '00')".to_owned()
        )
    );
    let bad = format!(r#"["getcurrentvotes","{p}","","0"]"#);
    assert_eq!(
        error(&f.server, &bad),
        (
            RPC_INVALID_PARAMETER,
            "Masternode Collateral hash must be of length 64 (not 0, for '')".to_owned()
        )
    );
    assert_eq!(votes(r#","""#), all);
    assert!(text(&f.server, &format!(r#"["getcurrentvotes","{}"]"#, hash_hex(&f.trigger))) == "{}");
}

/// `LocaleIndependentAtoi<uint32_t>`: trimmed, one `+`, leading digits, saturating; a sign or no
/// digit is 0.
// Core: util/strencodings.h v24.0.2:119-145
#[test]
fn atoi_u32_is_cores() {
    let cases = [
        ("", 0),
        ("0", 0),
        ("7", 7),
        (" \t7\n", 7),
        ("+7", 7),
        ("+-7", 0),
        ("-7", 0),
        ("-0", 0),
        ("12abc", 12),
        ("abc", 0),
        ("0x10", 0),
        ("4294967295", u32::MAX),
        ("4294967296", u32::MAX),
        ("99999999999999999999999", u32::MAX),
        ("000000000000004294967295", u32::MAX),
        ("++1", 0),
        (" + 1", 0),
    ];
    for (s, want) in cases {
        assert_eq!(atoi_u32(s), want, "{s:?}");
    }
}

/// Before init constructs `govman`, every read is Core's failed `CHECK_NONFATAL`; argument
/// errors come first.
#[test]
fn absent_govman_is_an_internal_bug() {
    let server = server(Slot(None));
    let hash = "ab".repeat(32);
    let get = format!(r#"["get","{hash}"]"#);
    for params in [r#"["count"]"#, r#"["list"]"#, r#"["diff"]"#, get.as_str()] {
        let (code, message) = error(&server, params);
        assert_eq!(code, RPC_MISC_ERROR, "{params}");
        assert!(message.starts_with("Internal bug detected: node.govman\n"), "{params}: {message}");
    }
    assert_eq!(
        error(&server, r#"["count","x"]"#),
        (RPC_INVALID_PARAMETER, "mode can be 'json' or 'all'".to_owned())
    );
    assert_eq!(
        error(&server, r#"["get","00"]"#),
        (RPC_INVALID_PARAMETER, "GovObj hash must be of length 64 (not 2, for '00')".to_owned())
    );
    let (_, message) = error(&server, &format!(r#"["getcurrentvotes","{hash}","{hash}","1"]"#));
    assert!(message.starts_with("Internal bug detected: node.govman\n"), "{message}");
    assert_eq!(
        error(&server, r#"["getcurrentvotes","ab"]"#),
        (
            RPC_INVALID_PARAMETER,
            "Governance hash must be of length 64 (not 2, for 'ab')".to_owned()
        )
    );
    assert_eq!(
        text(&server, r#"["diff","all","x"]"#),
        r#""Invalid type, should be 'proposals', 'triggers' or 'all'""#
    );
}

/// `submit` checks in Core's order: the sync state, the hashes and numbers, a trigger, the
/// proposal's data, then the chain; it hands over an unsigned object of the data's type.
// Core: rpc/governance.cpp v24.0.7:326-423
#[test]
fn submit_checks_in_cores_order_and_maps_the_outcomes() {
    let f = fixture();
    let fee = "5c".repeat(32);
    let args = |parent: &str, revision: &str, time: &str, data: &str, fee: &str| {
        format!(r#"["submit","{parent}",{revision},{time},"{data}","{fee}"]"#)
    };
    let valid = args("0", "1", &T.to_string(), PROPOSAL, &fee);
    let invalid = |m: &str| (RPC_INVALID_PARAMETER, m.to_owned());

    f.gov.blockchain_synced.store(false, Ordering::SeqCst);
    let m = "Must wait for client to sync with masternode network. Try again in a minute or so.";
    let unsynced = (crate::protocol::RPC_CLIENT_IN_INITIAL_DOWNLOAD, m.to_owned());
    assert_eq!(error(&f.server, &args("00", "1.5", "1.5", "", "ab")), unsynced);
    f.gov.blockchain_synced.store(true, Ordering::SeqCst);

    let trigger: String = br#"{"type":2}"#.iter().map(|b| format!("{b:02x}")).collect();
    let bad_data: String = br#"{"type":1}"#.iter().map(|b| format!("{b:02x}")).collect();
    let m = "fee-txid must be of length 64 (not 2, for 'ab')";
    assert_eq!(error(&f.server, &args("00", "1.5", "1.5", &trigger, "ab")), invalid(m));
    let m = "parent-hash must be of length 64 (not 2, for '00')";
    assert_eq!(error(&f.server, &args("00", "1.5", "1.5", &trigger, &fee)), invalid(m));
    for (revision, time) in [("1.5", "1"), ("1", "1.5")] {
        let (_, m) = error(&f.server, &args("0", revision, time, &trigger, &fee));
        assert_eq!(m, "JSON integer out of range");
    }
    assert!(f.gov.take_calls().is_empty());
    assert_eq!(
        error(&f.server, &args("0", "1", "1", &trigger, &fee)),
        invalid("Submission of triggers is not available")
    );
    let (code, m) = error(&f.server, &args("0", "1", "1", &bad_data, &fee));
    assert_eq!(code, RPC_INVALID_PARAMETER);
    assert!(m.starts_with("Invalid proposal data, error messages: "), "{m}");
    assert_eq!(f.gov.take_calls(), ["read"]);
    assert!(f.gov.submitted.lock().unwrap().is_empty());

    for outcome in [Submitted::Added, Submitted::Postponed] {
        *f.gov.submit_answer.lock().unwrap() = Some(outcome);
        assert_eq!(text(&f.server, &valid), format!(r#""{}""#, hash_hex(&f.proposal)));
        assert_eq!(f.gov.take_calls(), ["read", "wait", "submit"]);
        let obj = f.gov.submitted.lock().unwrap().pop().unwrap();
        assert_eq!(object::hash(&obj), f.proposal);
        assert_eq!(obj, gov_object(T, hex(PROPOSAL), GovObjectType::Proposal, None));
    }
    *f.gov.submit_answer.lock().unwrap() = Some(Submitted::Invalid("why".into()));
    let m = format!("Governance object is not valid - {} - why", hash_hex(&f.proposal));
    assert_eq!(error(&f.server, &valid), (RPC_INTERNAL_ERROR, m));
    *f.gov.submit_answer.lock().unwrap() = None;
    let (code, _) = error(&f.server, &valid);
    assert_eq!(code, crate::protocol::RPC_DATABASE_ERROR);
}

fn call_voteraw(server: &RpcServer, params: &str) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: "voteraw".into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

fn voteraw_error(server: &RpcServer, params: &str) -> (i32, String) {
    let err = call_voteraw(server, params).unwrap_err();
    let message = match &err {
        RpcError::Json {
            message,
            ..
        }
        | RpcError::Type(message)
        | RpcError::Runtime(message) => message.clone(),
    };
    (err.code(), message)
}

/// `voteraw` refuses bad arguments in Core's order before touching governance or the chain;
/// object, time/base64, masternode, `IsValid` and intake outcomes follow in order.
// Core: rpc/governance.cpp v24.0.6:861-942; governance/object.cpp v24.0.6:326-333
#[test]
fn voteraw_checks_in_cores_order_and_maps_outcomes() {
    let f = fixture();
    let mn1 = "01".repeat(32);
    let prop = hash_hex(&f.proposal);
    let trig = hash_hex(&f.trigger);
    let args = |mn: &str, idx: &str, obj: &str, sig: &str, out: &str, t: &str, b64: &str| {
        format!(r#"["{mn}",{idx},"{obj}","{sig}","{out}",{t},"{b64}"]"#)
    };

    // Argument errors before any governance read or chain read, in Core's order.
    let help = dash_rpc_spec::command("voteraw").unwrap().help;
    assert_eq!(voteraw_error(&f.server, "[]"), (RPC_MISC_ERROR, help.to_owned()));
    assert_eq!(
        voteraw_error(&f.server, &args("zz", "2147483648", "00", "bad", "none", "1.5", "!")),
        (
            RPC_INVALID_PARAMETER,
            "mn collateral tx hash must be of length 64 (not 2, for 'zz')".to_owned(),
        )
    );
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "2147483648", "00", "bad", "none", "1.5", "!")),
        (RPC_MISC_ERROR, "JSON integer out of range".to_owned())
    );
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", "00", "bad", "none", "1.5", "!")),
        (
            RPC_INVALID_PARAMETER,
            "Governance hash must be of length 64 (not 2, for '00')".to_owned(),
        )
    );
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &prop, "bad", "none", "1.5", "!")),
        (
            RPC_INVALID_PARAMETER,
            "Invalid vote signal. Please use one of the following: (funding|valid|delete|endorsed)"
                .to_owned(),
        )
    );
    for bad_outcome in ["none", "maybe"] {
        assert_eq!(
            voteraw_error(&f.server, &args(&mn1, "0", &prop, "funding", bad_outcome, "1.5", "!")),
            (
                RPC_INVALID_PARAMETER,
                "Invalid vote outcome. Please use one of the following: 'yes', 'no' or 'abstain'"
                    .to_owned(),
            )
        );
    }
    assert!(f.gov.take_calls().is_empty());
    assert_eq!(f.chain.reads.load(Ordering::SeqCst), 0);

    // Absent govman is checked after signal/outcome and before object lookup.
    let no_gov = server(Slot(None));
    let (code, message) =
        voteraw_error(&no_gov, &args(&mn1, "0", &prop, "funding", "yes", "1", "AAAA"));
    assert_eq!(code, RPC_MISC_ERROR);
    assert!(message.starts_with("Internal bug detected: node.govman\n"), "{message}");

    // Unknown object stops at read: time, base64, chain tip and vote_raw never run.
    let unknown = "ab".repeat(32);
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &unknown, "funding", "yes", "1.5", "!")),
        (RPC_INVALID_PARAMETER, "Governance object not found".to_owned())
    );
    assert_eq!(f.gov.take_calls(), ["read"]);
    assert_eq!(f.chain.reads.load(Ordering::SeqCst), 0);

    // Bad time and malformed base64 stop after read, before chain tip and vote_raw.
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &prop, "funding", "yes", "1.5", "!")),
        (RPC_MISC_ERROR, "JSON integer out of range".to_owned())
    );
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &prop, "funding", "yes", "100", "bad!")),
        (RPC_INVALID_ADDRESS_OR_KEY, "Malformed base64 encoding".to_owned())
    );
    assert_eq!(f.gov.take_calls(), ["read", "read"]);
    assert_eq!(f.chain.reads.load(Ordering::SeqCst), 0);

    // Absent chain tip (dmnman) is an internal bug after base64.
    let no_chain = server_with(
        Slot(Some(Arc::clone(&f.gov))),
        Arc::new(FakeChain {
            tip: None,
            reads: AtomicUsize::new(0),
        }),
    );
    let (code, message) =
        voteraw_error(&no_chain, &args(&mn1, "0", &prop, "funding", "yes", "100", "AAAA"));
    assert_eq!(code, RPC_MISC_ERROR);
    assert!(message.starts_with("Internal bug detected: node.dmnman\n"), "{message}");
    assert_eq!(f.gov.take_calls(), ["read"]);

    // Missing masternode reads tip once and never calls vote_raw.
    let missing = "cc".repeat(32);
    assert_eq!(
        voteraw_error(&f.server, &args(&missing, "0", &prop, "funding", "yes", "100", "AAAA")),
        (RPC_INTERNAL_ERROR, format!("Failure to find masternode in list : {missing}-0"))
    );
    assert_eq!(f.gov.take_calls(), ["read"]);
    assert_eq!(f.chain.reads.swap(0, Ordering::SeqCst), 1);

    // IsValid failure (`vote_raw` -> None) answers "Failure to verify vote.".
    *f.gov.vote_answer.lock().unwrap() = None;
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &prop, "funding", "yes", "100", "AAAA")),
        (RPC_INTERNAL_ERROR, "Failure to verify vote.".to_owned())
    );
    assert_eq!(f.gov.take_calls(), ["read", "vote_raw"]);
    assert_eq!(f.chain.reads.swap(0, Ordering::SeqCst), 1);

    // Intake refusal with exception -> "Error voting : <message>".
    *f.gov.vote_answer.lock().unwrap() = Some(ManagerVoteOutcome {
        hash: [0; 32],
        result: Err(GovException::new(
            ExceptionType::TemporaryError,
            "Masternode voting too often",
            0,
        )),
        to_request: None,
    });
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &prop, "valid", "no", "100", "AAAA")),
        (
            RPC_INTERNAL_ERROR,
            "Error voting : GOVERNANCE_EXCEPTION_TEMPORARY_ERROR:Masternode voting too often"
                .to_owned(),
        )
    );
    assert_eq!(f.chain.reads.swap(0, Ordering::SeqCst), 1);

    // Intake Ok(false) (known vote) -> "Error voting : GOVERNANCE_EXCEPTION_NONE:".
    *f.gov.vote_answer.lock().unwrap() = Some(ManagerVoteOutcome {
        hash: [0; 32],
        result: Ok(false),
        to_request: None,
    });
    assert_eq!(
        voteraw_error(&f.server, &args(&mn1, "0", &trig, "funding", "abstain", "100", "AAAA")),
        (RPC_INTERNAL_ERROR, "Error voting : GOVERNANCE_EXCEPTION_NONE:".to_owned())
    );
    assert_eq!(f.chain.reads.swap(0, Ordering::SeqCst), 1);

    // Acceptance -> "Voted successfully"; check use_voting_key across proposal/trigger/signals.
    *f.gov.vote_answer.lock().unwrap() = Some(ManagerVoteOutcome {
        hash: [0; 32],
        result: Ok(true),
        to_request: None,
    });
    assert_eq!(
        call_voteraw(&f.server, &args(&mn1, "0", &prop, "funding", "yes", "100", "AAAA"))
            .unwrap()
            .write(),
        r#""Voted successfully""#
    );
    assert_eq!(f.chain.reads.swap(0, Ordering::SeqCst), 1);
    let seen = std::mem::take(&mut *f.gov.vote_seen.lock().unwrap());
    let keys: Vec<bool> = seen.iter().map(|(_, voting)| *voting).collect();
    assert_eq!(keys, [true, false, false, true]);
    assert_eq!(seen[0].0.sig(), &[0, 0, 0]);
}

/// Core logs a vote signal or outcome it does not know, and data that is no JSON object with a
/// type; "none" is an outcome it knows.
// Core: governance/vote.cpp:93-125; governance/object.cpp:634-656 v24.0.7
#[test]
fn unreadable_arguments_are_logged_as_core_logs_them() {
    let f = fixture();
    let lines = |params: &str| {
        let info = |m: &tracing::Metadata<'_>| *m.level() == tracing::Level::INFO;
        crate::testutil::logged(info, || error(&f.server, params)).1
    };
    assert_eq!(
        lines(r#"["check","7b7d"]"#),
        [
            "CGovernanceObject::LoadData -- Error parsing JSON, e.what() = JSON value of type null is not of expected type number"
        ]
    );
    let vote_params = |signal: &str, outcome: &str| {
        let info = |m: &tracing::Metadata<'_>| *m.level() == tracing::Level::INFO;
        let (signal, outcome) = (UniValue::from(signal), UniValue::from(outcome));
        crate::testutil::logged(info, || super::vote_params(&signal, &outcome).is_ok())
    };
    assert_eq!(vote_params("funding", "yes"), (true, vec![]));
    assert_eq!(vote_params("funding", "none"), (false, vec![]));
    assert_eq!(
        vote_params("bad", "maybe"),
        (
            false,
            vec!["CGovernanceVoting::ConvertVoteSignal -- ERROR: Unknown signal bad".to_owned()]
        )
    );
    assert_eq!(
        vote_params("funding", "maybe"),
        (
            false,
            vec![
                "CGovernanceVoting::ConvertVoteOutcome -- ERROR: Unknown outcome maybe".to_owned()
            ]
        )
    );
}
