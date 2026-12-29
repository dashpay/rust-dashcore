use std::sync::{Arc, Mutex};

use dash_evo::spork::{SPORK_OFF, SporkHash, SporkId};

use super::{MnSync, NodeSporks, NodeSync, SporkRead, SporkRelay, register_dash_commands};
use crate::UniValue;
use crate::protocol::{
    RPC_CLIENT_P2P_DISABLED, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TYPE_ERROR, RpcError,
};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;
use crate::testutil::FakeControl;

/// A sync at BLOCKCHAIN that records the calls `next` and `reset` make.
#[derive(Default)]
struct FakeSync {
    asset: Mutex<i32>,
    calls: Mutex<Vec<String>>,
}

impl MnSync for FakeSync {
    fn asset_id(&self) -> i32 {
        *self.asset.lock().unwrap()
    }
    fn asset_name(&self) -> &'static str {
        match self.asset_id() {
            1 => "MASTERNODE_SYNC_BLOCKCHAIN",
            4 => "MASTERNODE_SYNC_GOVERNANCE",
            _ => "MASTERNODE_SYNC_FINISHED",
        }
    }
    fn asset_start_time(&self) -> i64 {
        1_700_000_036
    }
    fn attempt(&self) -> i32 {
        2
    }
    fn is_blockchain_synced(&self) -> bool {
        self.asset_id() > 1
    }
    fn is_synced(&self) -> bool {
        self.asset_id() == 999
    }
    fn switch_to_next_asset(&self) {
        self.calls.lock().unwrap().push("next".into());
        let mut asset = self.asset.lock().unwrap();
        *asset = if *asset == 1 {
            4
        } else {
            999
        };
    }
    fn reset(&self, force: bool) {
        self.calls.lock().unwrap().push(format!("reset({force})"));
        *self.asset.lock().unwrap() = 1;
    }
}

/// The node's slot: empty until init constructs the sync.
#[derive(Default)]
struct Slot(Option<Arc<FakeSync>>);

impl NodeSync for Slot {
    fn mn_sync(&self) -> Option<Arc<dyn MnSync>> {
        self.0.clone().map(|s| s as _)
    }
}

/// A `sporkman` with SPORK_19 at 0 and SPORK_23 at 1_700_000_000, active from that time on.
/// `UpdateSpork` records its call and returns `signed`.
#[derive(Default)]
struct FakeSporks {
    now: i64,
    signed: Option<SporkHash>,
    updates: Mutex<Vec<(SporkId, i64)>>,
}

impl SporkRead for FakeSporks {
    fn value(&self, id: SporkId) -> i64 {
        match id {
            SporkId::SPORK_19_CHAINLOCKS_ENABLED => 0,
            SporkId::SPORK_23_QUORUM_POSE => 1_700_000_000,
            _ => SPORK_OFF,
        }
    }
    fn is_active(&self, id: SporkId) -> bool {
        self.value(id) < self.now
    }
    fn update(&self, id: SporkId, value: i64) -> Option<SporkHash> {
        self.updates.lock().unwrap().push((id, value));
        self.signed
    }
}

/// The node's `peerman`: the hashes relayed, or absent.
#[derive(Default)]
struct FakeRelay {
    absent: bool,
    relayed: Mutex<Vec<SporkHash>>,
}

impl SporkRelay for FakeRelay {
    fn relay_spork(&self, hash: &SporkHash) -> Option<()> {
        if self.absent {
            return None;
        }
        self.relayed.lock().unwrap().push(*hash);
        Some(())
    }
}

/// The node's `sporkman` slot: empty until init constructs it.
#[derive(Default)]
struct SporkSlot(Option<Arc<FakeSporks>>);

impl NodeSporks for SporkSlot {
    fn sporkman(&self) -> Option<Arc<dyn SporkRead>> {
        self.0.clone().map(|s| s as _)
    }
}

fn server(slot: Arc<Slot>) -> Arc<RpcServer> {
    with_sporks(slot, Arc::default())
}

fn with_sporks(slot: Arc<Slot>, sporks: Arc<SporkSlot>) -> Arc<RpcServer> {
    with_relay(slot, sporks, Arc::default())
}

fn with_relay(slot: Arc<Slot>, sporks: Arc<SporkSlot>, relay: Arc<FakeRelay>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_dash_commands(&server, slot, sporks, relay);
    server.start();
    server.set_warmup_finished();
    server
}

fn message(err: &RpcError) -> String {
    match err {
        RpcError::Json {
            message,
            ..
        }
        | RpcError::Type(message)
        | RpcError::Runtime(message) => message.clone(),
    }
}

fn mnsync(server: &RpcServer, params: &str) -> Result<UniValue, RpcError> {
    call(server, "mnsync", params)
}

fn call(server: &RpcServer, method: &str, params: &str) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: method.into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

/// `status` has Core's six keys in its order; `next` and `reset` answer Core's strings after
/// `SwitchToNextAsset()` and `Reset(true)`; any other mode is `"failure"` and changes nothing.
// Core: rpc/node.cpp:95-149
#[test]
fn mnsync_modes_answer_cores_values() {
    let slot = Arc::new(Slot(Some(Arc::new(FakeSync {
        asset: Mutex::new(1),
        ..FakeSync::default()
    }))));
    let server = server(Arc::clone(&slot));
    let status = |s: &RpcServer| mnsync(s, r#"["status"]"#).unwrap().write();
    assert_eq!(
        status(&server),
        r#"{"AssetID":1,"AssetName":"MASTERNODE_SYNC_BLOCKCHAIN","AssetStartTime":1700000036,"Attempt":2,"IsBlockchainSynced":false,"IsSynced":false}"#
    );
    let text = |params| mnsync(&server, params).unwrap().write();
    assert_eq!(text(r#"["next"]"#), r#""sync updated to MASTERNODE_SYNC_GOVERNANCE""#);
    assert_eq!(text(r#"["next"]"#), r#""sync updated to MASTERNODE_SYNC_FINISHED""#);
    assert!(status(&server).contains(r#""IsBlockchainSynced":true,"IsSynced":true"#));
    assert_eq!(text(r#"["STATUS"]"#), r#""failure""#);
    assert_eq!(text(r#"[""]"#), r#""failure""#);
    assert_eq!(text(r#"["reset"]"#), r#""success""#);
    assert_eq!(*slot.0.as_ref().unwrap().calls.lock().unwrap(), ["next", "next", "reset(true)"]);
    assert!(status(&server).starts_with(r#"{"AssetID":1,"#));
}

/// The server's checks: no mode or two arguments throw the help text, and a mode that is not a
/// string is a type error, before the handler runs.
// Core: rpc/util.cpp:525-551 RPCHelpMan::HandleRequest
#[test]
fn mnsync_argument_errors_are_cores() {
    let slot = Arc::new(Slot(Some(Arc::default())));
    let server = server(Arc::clone(&slot));
    let help = dash_rpc_spec::command("mnsync").unwrap().help;
    for params in ["[]", r#"["status","x"]"#] {
        let err = mnsync(&server, params).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR, "{params}");
        assert_eq!(message(&err), help, "{params}");
    }
    let err = mnsync(&server, "[1]").unwrap_err();
    assert_eq!(err.code(), RPC_TYPE_ERROR);
    assert_eq!(
        message(&err),
        "Wrong type passed:\n{\n    \"Position 1 (mode)\": \"JSON value of type number is not of expected type string\"\n}"
    );
    assert!(slot.0.as_ref().unwrap().calls.lock().unwrap().is_empty());
}

/// Without the sync, `CHECK_NONFATAL(node.mn_sync)` fails whatever the mode.
#[test]
fn mnsync_without_the_sync_is_an_internal_bug() {
    let server = server(Arc::new(Slot(None)));
    for mode in ["status", "other"] {
        let err = mnsync(&server, &format!(r#"["{mode}"]"#)).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR);
        let text = message(&err);
        assert!(text.starts_with("Internal bug detected: node.mn_sync\n"), "{text}");
        assert!(text.contains("(mnsync)\nrdashd v0.0.0\n"), "{text}");
    }
}

fn spork_server(now: i64) -> Arc<RpcServer> {
    let sporks = SporkSlot(Some(Arc::new(FakeSporks {
        now,
        ..FakeSporks::default()
    })));
    with_sporks(Arc::default(), Arc::new(sporks))
}

/// `show` and `active` list the five `sporkDefs` by name in Core's order, with
/// `GetSporkValue` and `IsSporkActive`; any other command is null.
// Core: rpc/node.cpp:156-204; spork.h:66-72
#[test]
fn spork_show_and_active_answer_cores_objects() {
    let server = spork_server(1_700_000_000);
    let spork = |params| call(&server, "spork", params).unwrap().write();
    assert_eq!(
        spork(r#"["show"]"#),
        r#"{"SPORK_2_INSTANTSEND_ENABLED":4070908800,"SPORK_17_QUORUM_DKG_ENABLED":4070908800,"SPORK_19_CHAINLOCKS_ENABLED":0,"SPORK_21_QUORUM_ALL_CONNECTED":4070908800,"SPORK_23_QUORUM_POSE":1700000000}"#
    );
    assert_eq!(
        spork(r#"["active"]"#),
        r#"{"SPORK_2_INSTANTSEND_ENABLED":false,"SPORK_17_QUORUM_DKG_ENABLED":false,"SPORK_19_CHAINLOCKS_ENABLED":true,"SPORK_21_QUORUM_ALL_CONNECTED":false,"SPORK_23_QUORUM_POSE":false}"#
    );
    let later = spork_server(1_700_000_001);
    let active = call(&later, "spork", r#"["active"]"#).unwrap().write();
    assert!(active.ends_with(r#""SPORK_23_QUORUM_POSE":true}"#), "{active}");
    for other in [r#"["SHOW"]"#, r#"[""]"#, r#"["sporkupdate"]"#] {
        assert_eq!(spork(other), "null", "{other}");
    }
}

/// No command or two arguments throw the help text, and a command that is not a string is a
/// type error.
// Core: rpc/util.cpp:525-551 RPCHelpMan::HandleRequest
#[test]
fn spork_argument_errors_are_cores() {
    let server = spork_server(0);
    let help = dash_rpc_spec::command("spork").unwrap().help;
    for params in ["[]", r#"["show","x"]"#] {
        let err = call(&server, "spork", params).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR, "{params}");
        assert_eq!(message(&err), help, "{params}");
    }
    let err = call(&server, "spork", "[1]").unwrap_err();
    assert_eq!(err.code(), RPC_TYPE_ERROR);
    assert_eq!(
        message(&err),
        "Wrong type passed:\n{\n    \"Position 1 (command)\": \"JSON value of type number is not of expected type string\"\n}"
    );
}

/// Without `sporkman`, `CHECK_NONFATAL(node.sporkman)` fails whatever the command.
#[test]
fn spork_without_the_sporkman_is_an_internal_bug() {
    let server = server(Arc::default());
    for command in ["show", "other"] {
        let err = call(&server, "spork", &format!(r#"["{command}"]"#)).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR);
        let text = message(&err);
        assert!(text.starts_with("Internal bug detected: node.sporkman\n"), "{text}");
        assert!(text.contains("(spork)\nrdashd v0.0.0\n"), "{text}");
    }
}

/// A `sporkupdate` server over a `sporkman` whose `UpdateSpork` returns `signed` (none when
/// `sporks` is `None`), and its relay.
fn update_server(
    sporks: Option<Option<SporkHash>>,
    relay: FakeRelay,
) -> (Arc<RpcServer>, Option<Arc<FakeSporks>>, Arc<FakeRelay>) {
    let sporks = sporks.map(|signed| {
        Arc::new(FakeSporks {
            signed,
            ..FakeSporks::default()
        })
    });
    let relay = Arc::new(relay);
    let slot = Arc::new(SporkSlot(sporks.clone()));
    (with_relay(Arc::default(), slot, Arc::clone(&relay)), sporks, relay)
}

const SIGNED: SporkHash = [7; 32];

/// A signed update is relayed once, with `UpdateSpork`'s hash, and answers `"success"`.
// Core: v24.0.2 src/rpc/node.cpp:236-242
#[test]
fn sporkupdate_relays_the_signed_spork_and_succeeds() {
    let (server, sporks, relay) = update_server(Some(Some(SIGNED)), FakeRelay::default());
    let reply = call(&server, "sporkupdate", r#"["SPORK_19_CHAINLOCKS_ENABLED",0]"#).unwrap();
    assert_eq!(reply.write(), r#""success""#);
    assert_eq!(
        *sporks.unwrap().updates.lock().unwrap(),
        [(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 0)]
    );
    assert_eq!(*relay.relayed.lock().unwrap(), [SIGNED]);
}

/// A refused update (no `-sporkkey`, or a signed time too far ahead) is null and relays nothing,
/// even without the peer manager: `EnsurePeerman` is reached only after a signed update.
// Core: v24.0.2 src/rpc/node.cpp:236-244
#[test]
fn sporkupdate_refused_is_null_and_relays_nothing() {
    for absent in [false, true] {
        let (server, sporks, relay) = update_server(
            Some(None),
            FakeRelay {
                absent,
                ..FakeRelay::default()
            },
        );
        let reply = call(&server, "sporkupdate", r#"["SPORK_2_INSTANTSEND_ENABLED",-1]"#).unwrap();
        assert_eq!(reply.write(), "null", "absent={absent}");
        assert_eq!(
            *sporks.unwrap().updates.lock().unwrap(),
            [(SporkId::SPORK_2_INSTANTSEND_ENABLED, -1)]
        );
        assert!(relay.relayed.lock().unwrap().is_empty());
    }
}

/// A signed update without the peer manager is `EnsurePeerman`'s error; the spork stays stored.
// Core: v24.0.2 src/rpc/node.cpp:240; src/rpc/server_util.cpp:142-148
#[test]
fn sporkupdate_signed_without_the_peerman_is_p2p_disabled() {
    let relay = FakeRelay {
        absent: true,
        ..FakeRelay::default()
    };
    let (server, sporks, _) = update_server(Some(Some(SIGNED)), relay);
    let err = call(&server, "sporkupdate", r#"["SPORK_23_QUORUM_POSE",5]"#).unwrap_err();
    assert_eq!(err.code(), RPC_CLIENT_P2P_DISABLED);
    assert_eq!(message(&err), "Error: Peer-to-peer functionality missing or disabled");
    assert_eq!(sporks.unwrap().updates.lock().unwrap().len(), 1);
}

/// An unknown name, by Core's exact, case-sensitive `GetSporkIDByName`, is "Invalid spork name"
/// before the node or the value is looked at: without `sporkman`, and with a value that is not an
/// integer.
// Core: v24.0.2 src/rpc/node.cpp:226-233; src/spork.cpp:198-207
#[test]
fn sporkupdate_invalid_name_wins_over_the_node_and_the_value() {
    let (with, sporks, relay) = update_server(Some(Some(SIGNED)), FakeRelay::default());
    let (without, ..) = update_server(None, FakeRelay::default());
    for server in [&with, &without] {
        for params in [
            r#"["SPORK_2",0]"#,
            r#"["spork_2_instantsend_enabled",0]"#,
            r#"["",0]"#,
            r#"["SPORK_2_INSTANTSEND_ENABLED ",0]"#,
            r#"["NOSUCH",1.5]"#,
            r#"["NOSUCH",1e300]"#,
        ] {
            let err = call(server, "sporkupdate", params).unwrap_err();
            assert_eq!(err.code(), RPC_INVALID_PARAMETER, "{params}");
            assert_eq!(message(&err), "Invalid spork name", "{params}");
        }
    }
    assert!(sporks.unwrap().updates.lock().unwrap().is_empty());
    assert!(relay.relayed.lock().unwrap().is_empty());
}

/// Without `sporkman`, `CHECK_NONFATAL(node.sporkman)` fails for a known name, whatever the value.
// Core: v24.0.2 src/rpc/node.cpp:232-233
#[test]
fn sporkupdate_without_the_sporkman_is_an_internal_bug() {
    let (server, ..) = update_server(None, FakeRelay::default());
    for params in [r#"["SPORK_2_INSTANTSEND_ENABLED",0]"#, r#"["SPORK_23_QUORUM_POSE",1.5]"#] {
        let err = call(&server, "sporkupdate", params).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR, "{params}");
        let text = message(&err);
        assert!(text.starts_with("Internal bug detected: node.sporkman\n"), "{text}");
        assert!(text.contains("(sporkupdate)\nrdashd v0.0.0\n"), "{text}");
    }
}

/// The value: the server's type check refuses a non-number, and `getInt<int64_t>` a number that is
/// not an `int64_t` ("JSON integer out of range"), before `UpdateSpork`. Missing or extra
/// arguments throw the help text.
// Core: v24.0.2 src/rpc/node.cpp:236; univalue/include/univalue.h:136-147
#[test]
fn sporkupdate_value_errors_are_cores() {
    let (server, sporks, relay) = update_server(Some(Some(SIGNED)), FakeRelay::default());
    let err = call(&server, "sporkupdate", r#"["SPORK_2_INSTANTSEND_ENABLED","0"]"#).unwrap_err();
    assert_eq!(err.code(), RPC_TYPE_ERROR);
    assert_eq!(
        message(&err),
        "Wrong type passed:\n{\n    \"Position 2 (value)\": \"JSON value of type string is not of expected type number\"\n}"
    );
    for value in ["1.5", "9223372036854775808", "1e3", "-0.5"] {
        let params = format!(r#"["SPORK_2_INSTANTSEND_ENABLED",{value}]"#);
        let err = call(&server, "sporkupdate", &params).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR, "{value}");
        assert_eq!(message(&err), "JSON integer out of range", "{value}");
    }
    let help = dash_rpc_spec::command("sporkupdate").unwrap().help;
    for params in
        ["[]", r#"["SPORK_2_INSTANTSEND_ENABLED"]"#, r#"["SPORK_2_INSTANTSEND_ENABLED",0,1]"#]
    {
        let err = call(&server, "sporkupdate", params).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR, "{params}");
        assert_eq!(message(&err), help, "{params}");
    }
    assert!(sporks.unwrap().updates.lock().unwrap().is_empty());
    assert!(relay.relayed.lock().unwrap().is_empty());
    let reply =
        call(&server, "sporkupdate", r#"["SPORK_2_INSTANTSEND_ENABLED",-9223372036854775808]"#);
    assert_eq!(reply.unwrap().write(), r#""success""#);
}
