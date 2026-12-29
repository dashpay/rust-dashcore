use std::collections::BTreeMap;

use dash_dml::MnList;
use dash_primitives::{AddrV2, CollateralShare, NIEntry, NIPurpose, NetInfo, NetInfoV2, ServiceV2};

use super::*;
use crate::core_write::dmn::tests::p2pkh;
use crate::core_write::evo::{key_address_text, lazy_key_text, script_address_text};

const PAID_TIME: u32 = 1_700_000_007;

/// An Evo node (1) paid at 7, an unpaid Evo node (2) banned at 8 whose collateral coin is
/// missing, and a Regular node (3) of two share owners, the second rewarded at its refund script,
/// with two extended network entries.
const TIP: i32 = 28;

/// `evo_dmn(n, ip)` paid to `p2pkh(0x70 + n)`, then changed by `f`.
fn with(n: u8, ip: u8, f: &dyn Fn(&mut Dmn, &mut dash_dml::MnCold)) -> Arc<Dmn> {
    let mut dmn = evo_dmn(n, ip);
    let mut cold = (*dmn.cold).clone();
    cold.script_payout = p2pkh(0x70 + n);
    f(&mut dmn, &mut cold);
    dmn.cold = Arc::new(cold);
    Arc::new(dmn)
}

fn dmns() -> [Arc<Dmn>; 3] {
    let paid = with(1, 4, &|dmn, _| {
        dmn.hot.last_paid_height = 7;
        dmn.hot.consecutive_payments = 2;
    });
    let banned = with(2, 5, &|dmn, _| {
        dmn.hot.pose_penalty = 66;
        dmn.hot.ban_if_not_banned(8);
    });
    let shared = with(3, 6, &|dmn, cold| {
        dmn.mn_type.0 = 0;
        cold.version = 3;
        cold.script_payout = Vec::new();
        (cold.platform_p2p_port, cold.platform_http_port) = (0, 0);
        let service = |ip| NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 2, 3, ip]), 19999));
        let entries = vec![(NIPurpose::CoreP2p, vec![service(6), service(7)])];
        cold.net_info = Arc::new(NetInfo::Extended(NetInfoV2::new(1, entries)));
        cold.shares = vec![
            CollateralShare::new(1, p2pkh(0x40).into(), p2pkh(0x41).into(), [0x51; 20].into()),
            CollateralShare::new(1, p2pkh(0x42).into(), Vec::new().into(), [0x52; 20].into()),
        ];
    });
    [paid, banned, shared]
}

fn tip_at(tip_height: i32, dmns: &[Arc<Dmn>]) -> MnListTip {
    let mut list = MnList::new(BlockHash::from([7; 32]), tip_height, dmns.len() as u32);
    for dmn in dmns {
        list.try_add(Arc::clone(dmn), true).unwrap();
    }
    let collateral_scripts = dmns
        .iter()
        .filter(|dmn| !dmn.hot.is_banned())
        .map(|dmn| (dmn.pro_tx_hash, p2pkh(0x30 + dmn.collateral.index() as u8)))
        .collect();
    MnListTip {
        list: Arc::new(list),
        tip_height,
        superblock_cycle: 20,
        collateral_scripts,
        paid_times: BTreeMap::from([(7, PAID_TIME)]),
    }
}

fn node_at(tip_height: i32) -> Arc<FakeNode> {
    Arc::new(FakeNode {
        tip: Some(tip_at(tip_height, &dmns())),
        ..Default::default()
    })
}

fn server_of(node: Arc<FakeNode>, service: bool) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    crate::commands::register_control_commands(&server);
    register_masternode_commands(&server, node, Arc::<FakeNet>::default(), params(service), false);
    server.start();
    server.set_warmup_finished();
    server
}

fn outpoint(dmn: &Dmn) -> String {
    format!("{}-{}", dmn.collateral.txid(), dmn.collateral.index())
}

fn address(script: Vec<u8>) -> String {
    script_address_text(&script, &params(false)).unwrap()
}

fn owner(dmn: &Dmn) -> String {
    key_address_text(&dmn.cold.key_id_owner, &params(false))
}

fn share_owner(dmn: &Dmn, i: usize) -> String {
    key_address_text(&dmn.cold.shares[i].key_id_owner(), &params(false))
}

/// The outpoints of a reply, in its order.
fn outpoints(reply: &UniValue) -> Vec<String> {
    keys(reply).into_iter().map(str::to_owned).collect()
}

fn value<'a>(reply: &'a UniValue, dmn: &Dmn) -> &'a UniValue {
    let UniValue::Obj(fields) = reply else {
        panic!("{}", reply.write())
    };
    &fields.iter().find(|(k, _)| *k == outpoint(dmn)).unwrap().1
}

/// Every masternode in `ForEachMN(onlyValid=false)` order.
fn core_order() -> Vec<String> {
    let tip = tip_at(TIP, &dmns());
    tip.list.core_order().iter().map(|h| outpoint(tip.list.get(h).unwrap())).collect()
}

/// `masternode count` over a list with regular and Evo nodes, valid and banned.
// Core: rpc/masternode.cpp v24.0.2:117-138
#[test]
fn count_breaks_the_tip_list_down_by_type_and_validity() {
    let [paid, banned, shared] = dmns();
    let banned_regular = with(4, 8, &|dmn, _| {
        dmn.mn_type.0 = 0;
        dmn.hot.ban_if_not_banned(9);
    });
    let node = Arc::new(FakeNode {
        tip: Some(tip_at(TIP, &[paid, banned, shared, banned_regular])),
        ..Default::default()
    });
    let server = server_of(Arc::clone(&node), false);
    let reply = call(&server, "masternode", r#"["count"]"#).unwrap();
    assert_eq!(
        reply.write(),
        r#"{"total":4,"enabled":2,"detailed":{"regular":{"total":2,"enabled":1},"evo":{"total":2,"enabled":1}}}"#
    );
    assert_eq!(call(&server, "masternode count", "[]").unwrap(), reply);
    assert_eq!(*node.tip_reads.lock().unwrap(), [false, false]);
    let err = call(&server, "masternode count", "[1]").unwrap_err();
    assert!(message(&err).starts_with("masternode count\n"), "{}", message(&err));
}

/// Each mode's value, unfiltered, for every masternode in Core's order.
// Core: rpc/masternode.cpp v24.0.2:704-806
#[test]
fn each_mode_prints_cores_format() {
    let [paid, banned, shared] = dmns();
    let server = server_of(node_at(TIP), false);
    let list = |mode: &str| call(&server, "masternodelist", &format!(r#"["{mode}"]"#)).unwrap();
    let paid_payee = address(p2pkh(0x71));
    let banned_payee = address(p2pkh(0x72));
    let shared_payee = format!("{}, {}", address(p2pkh(0x41)), address(p2pkh(0x42)));
    for mode in ["addr", "full", "info", "json", "owneraddress", "votingaddress", "lastpaidtime"] {
        assert_eq!(outpoints(&list(mode)), core_order(), "{mode}");
    }
    for mode in ["lastpaidblock", "payee", "pubkeyoperator", "status", "recent"] {
        assert_eq!(outpoints(&list(mode)), core_order(), "{mode}");
    }
    let addr = list("addr");
    assert_eq!(value(&addr, &paid).write(), r#""1.2.3.4:19999""#);
    let full = list("full");
    assert_eq!(
        value(&full, &paid).get_str().unwrap(),
        format!("           ENABLED 0 {paid_payee} {PAID_TIME}      7 1.2.3.4:19999")
    );
    assert_eq!(
        value(&full, &banned).get_str().unwrap(),
        format!("       POSE_BANNED 66 {banned_payee}          0      0 1.2.3.5:19999")
    );
    let info = list("info");
    assert_eq!(
        value(&info, &shared).get_str().unwrap(),
        format!("           ENABLED 0 {shared_payee} 1.2.3.6:19999 1.2.3.7:19999")
    );
    assert_eq!(value(&list("payee"), &shared).get_str().unwrap(), shared_payee);
    assert_eq!(value(&list("status"), &banned).get_str().unwrap(), "POSE_BANNED");
    assert_eq!(value(&list("status"), &paid).get_str().unwrap(), "ENABLED");
    assert_eq!(value(&list("lastpaidblock"), &paid).write(), "7");
    assert_eq!(value(&list("lastpaidtime"), &paid).write(), PAID_TIME.to_string());
    assert_eq!(value(&list("lastpaidblock"), &banned).write(), "0");
    assert_eq!(value(&list("lastpaidtime"), &banned).write(), "0");
    assert_eq!(value(&list("owneraddress"), &paid).get_str().unwrap(), owner(&paid));
    assert_eq!(
        value(&list("owneraddress"), &shared).get_str().unwrap(),
        format!("{}, {}", share_owner(&shared, 0), share_owner(&shared, 1))
    );
    let voting = key_address_text(&paid.cold.key_id_voting, &params(false));
    assert_eq!(value(&list("votingaddress"), &paid).get_str().unwrap(), voting);
    let operator = lazy_key_text(&paid.cold.pub_key_operator);
    assert_eq!(value(&list("pubkeyoperator"), &paid).get_str().unwrap(), operator);

    let json = list("json");
    assert_eq!(call(&server, "masternodelist", "[]").unwrap(), json);
    assert_eq!(call(&server, "masternode", r#"["list"]"#).unwrap(), json);
    assert_eq!(call(&server, "masternode list", r#"["JSON",""]"#).unwrap(), json);
    assert_eq!(list("recent"), json);
    let entry = value(&json, &paid);
    assert_eq!(
        entry.write(),
        format!(
            r#"{{"proTxHash":"{}","addresses":{{"core_p2p":["1.2.3.4:19999"],"platform_https":["1.2.3.4:443"],"platform_p2p":["1.2.3.4:26656"]}},"payee":"{paid_payee}","status":"ENABLED","type":"Evo","platformNodeID":"{}","pospenaltyscore":0,"consecutivePayments":2,"lastpaidtime":{PAID_TIME},"lastpaidblock":7,"owneraddress":"{}","votingaddress":"{voting}","collateraladdress":"{}","pubkeyoperator":"{operator}"}}"#,
            paid.pro_tx_hash,
            "00".repeat(20),
            owner(&paid),
            address(p2pkh(0x31)),
        )
    );
    let entry = value(&json, &shared);
    assert_eq!(
        keys(entry),
        [
            "proTxHash",
            "addresses",
            "payee",
            "status",
            "type",
            "pospenaltyscore",
            "consecutivePayments",
            "lastpaidtime",
            "lastpaidblock",
            "owneraddress",
            "votingaddress",
            "collateraladdress",
            "pubkeyoperator"
        ]
    );
    let evo = list("evo");
    let evo_order: Vec<_> = core_order().into_iter().filter(|o| *o != outpoint(&shared)).collect();
    assert_eq!(outpoints(&evo), evo_order);
    assert_eq!(value(&evo, &paid), value(&json, &paid));
}

/// A spent or unknown collateral coin prints "UNKNOWN".
// Core: rpc/masternode.cpp v24.0.2:689-696
#[test]
fn a_missing_collateral_coin_prints_unknown() {
    let [_, banned, _] = dmns();
    let json = call(&server_of(node_at(TIP), false), "masternodelist", "[]").unwrap();
    let UniValue::Obj(fields) = value(&json, &banned) else {
        panic!()
    };
    let collateral = &fields.iter().find(|(k, _)| k == "collateraladdress").unwrap().1;
    assert_eq!(collateral.get_str().unwrap(), "UNKNOWN");
}

/// Each mode's filter: a match on the text the mode allows, or on the outpoint; the
/// outpoint-only modes ignore their value.
// Core: rpc/masternode.cpp v24.0.2:713-805
#[test]
fn each_mode_filters_as_core() {
    let [paid, banned, shared] = dmns();
    let server = server_of(node_at(TIP), false);
    let filtered = |mode: &str, filter: &str| {
        let params = UniValue::Arr(vec![mode.into(), filter.into()]).write();
        outpoints(&call(&server, "masternodelist", &params).unwrap())
    };
    let [paid_o, banned_o, shared_o] = [&paid, &banned, &shared].map(|d| outpoint(d));
    let paid_payee = address(p2pkh(0x71));
    for mode in ["addr", "full", "info", "json", "recent", "evo"] {
        assert_eq!(filtered(mode, "1.2.3.5"), std::slice::from_ref(&banned_o), "{mode}");
    }
    for mode in ["full", "info", "json", "payee"] {
        assert_eq!(filtered(mode, &paid_payee), std::slice::from_ref(&paid_o), "{mode}");
    }
    for mode in ["full", "info", "json", "status"] {
        assert_eq!(filtered(mode, "BANNED"), std::slice::from_ref(&banned_o), "{mode}");
    }
    assert_eq!(filtered("json", "UNKNOWN"), std::slice::from_ref(&banned_o));
    assert_eq!(filtered("json", &share_owner(&shared, 1)), std::slice::from_ref(&shared_o));
    assert_eq!(filtered("full", &PAID_TIME.to_string()), std::slice::from_ref(&paid_o));
    for (mode, own) in [
        ("lastpaidblock", "7".to_owned()),
        ("lastpaidtime", PAID_TIME.to_string()),
        ("owneraddress", owner(&paid)),
        ("votingaddress", key_address_text(&paid.cold.key_id_voting, &params(false))),
        ("pubkeyoperator", lazy_key_text(&paid.cold.pub_key_operator)[..16].to_owned()),
    ] {
        assert!(filtered(mode, &own).is_empty(), "{mode}");
    }
    let modes = [
        "addr",
        "full",
        "info",
        "json",
        "owneraddress",
        "votingaddress",
        "lastpaidtime",
        "lastpaidblock",
        "payee",
        "pubkeyoperator",
        "status",
        "recent",
        "evo",
    ];
    for mode in modes {
        assert_eq!(
            filtered(mode, &format!("-{}", paid.collateral.index())),
            std::slice::from_ref(&paid_o)
        );
        assert!(filtered(mode, "no such text").is_empty(), "{mode}");
    }
}

/// An unknown mode answers -8 after lower-casing, before the list is read.
// Core: rpc/masternode.cpp v24.0.2:641-651
#[test]
fn an_unknown_mode_is_refused_lower_cased() {
    let node = node_at(TIP);
    let server = server_of(Arc::clone(&node), false);
    for method in ["masternodelist", "masternode list"] {
        let err = call(&server, method, r#"["FOO","x"]"#).unwrap_err();
        assert_eq!(err.code(), RPC_INVALID_PARAMETER);
        assert_eq!(message(&err), "strMode foo not found");
    }
    assert!(node.tip_reads.lock().unwrap().is_empty());
    let err = call(&server, "masternodelist", "[1]").unwrap_err();
    assert_eq!(err.code(), RPC_TYPE_ERROR);
    let status = call(&server, "masternodelist", r#"["Status"]"#).unwrap();
    assert_eq!(outpoints(&status), core_order());
    assert_eq!(*node.tip_reads.lock().unwrap(), [true]);
}

/// `recent` keeps a masternode banned exactly one superblock cycle before the tip, and drops it
/// one block later; `json` keeps it at both.
// Core: rpc/masternode.cpp v24.0.2:679-683
#[test]
fn recent_drops_a_ban_older_than_one_superblock_cycle() {
    let [_, banned, _] = dmns();
    let recent = |tip: i32| {
        let server = server_of(node_at(tip), false);
        let json = outpoints(&call(&server, "masternodelist", r#"["json"]"#).unwrap());
        assert_eq!(json, core_order());
        outpoints(&call(&server, "masternodelist", r#"["recent"]"#).unwrap())
    };
    assert_eq!(recent(28), core_order());
    let dropped: Vec<_> = core_order().into_iter().filter(|o| *o != outpoint(&banned)).collect();
    assert_eq!(recent(29), dropped);
}

/// `-deprecatedrpc=service` adds `address`, and an Evo node's platform ports.
// Core: rpc/masternode.cpp v24.0.2:762-772
#[test]
fn deprecated_service_adds_the_address_and_platform_ports() {
    let [paid, _, shared] = dmns();
    let json = call(&server_of(node_at(TIP), true), "masternodelist", "[]").unwrap();
    let evo = value(&json, &paid);
    assert_eq!(
        keys(evo)[..9],
        [
            "proTxHash",
            "address",
            "addresses",
            "payee",
            "status",
            "type",
            "platformNodeID",
            "platformP2PPort",
            "platformHTTPPort"
        ]
    );
    let UniValue::Obj(fields) = evo else {
        panic!()
    };
    let get = |k: &str| fields.iter().find(|(key, _)| key == k).unwrap().1.write();
    assert_eq!(get("address"), r#""1.2.3.4:19999""#);
    assert_eq!(get("platformP2PPort"), "26656");
    assert_eq!(get("platformHTTPPort"), "443");
    assert_eq!(
        keys(value(&json, &shared))[..5],
        ["proTxHash", "address", "addresses", "payee", "status"]
    );
}

/// A payout script without a destination fails Core's `NONFATAL_UNREACHABLE`, in every mode.
// Core: rpc/masternode.cpp v24.0.2:272-284
#[test]
fn a_payout_without_a_destination_is_an_internal_bug() {
    let [paid, ..] = dmns();
    let mut bad = (*paid).clone();
    let mut cold = (*bad.cold).clone();
    cold.script_payout = vec![0x51];
    bad.cold = Arc::new(cold);
    let node = Arc::new(FakeNode {
        tip: Some(tip_at(TIP, &[Arc::new(bad)])),
        ..Default::default()
    });
    let server = server_of(node, false);
    for mode in ["status", "json"] {
        let err = call(&server, "masternodelist", &format!(r#"["{mode}"]"#)).unwrap_err();
        assert_eq!(err.code(), RPC_MISC_ERROR);
        let text = message(&err);
        assert!(text.starts_with("Internal bug detected: Unreachable code reached (non-fatal)\n"));
        assert!(text.contains("(GetOwnerPayoutsString)"), "{text}");
    }
}

/// A list read that fails answers as `protx` does.
#[test]
fn a_failed_list_read_answers_as_protx_info() {
    let node = Arc::new(FakeNode {
        list_error: Some(EvoError::Unavailable),
        ..Default::default()
    });
    let server = server_of(node, false);
    let count = call(&server, "masternode count", "[]").unwrap_err();
    let list = call(&server, "masternodelist", "[]").unwrap_err();
    assert_eq!(count.to_object(), crate::evo::info_error(EvoError::Unavailable).to_object());
    assert_eq!(list.to_object(), count.to_object());
}
