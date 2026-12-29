// SPDX-License-Identifier: MIT
use dash_dml::specialtx::reasons::BAD_PROTX_PLATFORM_NODEID;
use dash_dml::testkit::dmn_with;
use dash_dml::{MnCold, MnType};
use dash_pkc::bls::BlsLazyPk;
use dash_primitives::{
    CollateralShare, NetInfo, PayoutShare, PlatformNodeId, ProUpRegTx, ProUpRevTx, ProUpServTx,
};
use dash_types::Numeric as _;
use dashd_wallet_api::IsMine;
use dashd_wallet_api::fake::FakeScript;

use super::super::payload::Network as NetworkFields;
use super::super::request::{Endpoints, Platform};
use super::*;
use crate::evo::bls;

/// The operator's secret, and one that is not the registered key's.
const OPERATOR: u8 = 0x11;
const OTHER_OPERATOR: u8 = 0x12;
/// Addresses the wallet has no coins of.
const OPERATOR_PAYOUT: u8 = 6;
const OTHER: u8 = 7;
const SHARE_REWARD: u8 = 8;

const NOT_THE_KEY: &str = "the operator key does not belong to the registered public key";
const NO_ARRAY: &str = "payouts array requires provider transaction version 3";

fn secret(n: u8) -> String {
    hex(&[n; 32])
}

fn operator(n: u8, scheme: BlsSchemeKind) -> BlsLazyPk {
    BlsLazyPk::from_value(bls::public_key(&[n; 32]), scheme)
}

fn operator_hex(n: u8, scheme: BlsSchemeKind) -> String {
    hex(&operator(n, scheme).to_bytes())
}

/// A masternode of `version` with the keys of [`OPERATOR`], [`OWNER`] and [`VOTING`], which pays
/// [`PAYOUT`] and serves at 127.0.0.1:12001. The operator may name an address of its own.
pub(super) fn masternode(
    version: ProTxVersion,
    mn_type: MnType,
    change: impl FnOnce(&mut MnCold),
) -> Arc<Dmn> {
    let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let evo = mn_type == MnType::Evo;
    let platform = evo.then_some(Platform {
        node_id: [0x81; 20],
        p2p: Endpoints::Port(22_200),
        https: Endpoints::Port(22_201),
    });
    let core = ["127.0.0.1:12001".to_owned()];
    let rules = net_info_rules(&params);
    let net = NetworkFields::new(&core, platform.as_ref(), false, version, &rules).unwrap();
    dmn_with(1, mn_type, |dmn, cold| {
        dmn.operator_reward = 100;
        dmn.collateral = coin(if evo {
            EVO
        } else {
            REGULAR
        });
        cold.version = i32::from(u16::from(version));
        cold.key_id_owner = key(OWNER).key_id().into();
        cold.key_id_voting = key(VOTING).key_id().into();
        cold.pub_key_operator =
            operator(OPERATOR, BlsSchemeKind::from_legacy(version == ProTxVersion::LegacyBls));
        cold.platform_p2p_port = net.p2p_port.unwrap_or(0);
        cold.platform_http_port = net.https_port.unwrap_or(0);
        cold.net_info = Arc::new(net.info);
        if version >= ProTxVersion::CoreV24 {
            cold.payouts = vec![share(PAYOUT, 10_000)];
        } else {
            cold.script_payout = dest(PAYOUT).script();
        }
        change(cold);
    })
}

fn share(n: u8, reward: u16) -> PayoutShare {
    PayoutShare::new(dest(n).script().into(), reward)
}

/// A node with `dmn`, and a wallet that has the owner's key too.
fn rig(v24: bool, dmn: Arc<Dmn>) -> Rig {
    let rig = Rig::at(v24);
    rig.wallet.put_key(&key(OWNER), None);
    rig.state().masternode = Some(dmn);
    rig
}

fn regular(v24: bool, version: ProTxVersion) -> Rig {
    rig(v24, masternode(version, MnType::Regular, |_| {}))
}

pub(super) fn pro_tx() -> String {
    dash_dml::testkit::pro_tx(1).to_string()
}

pub(super) fn payload(tx: &Tx) -> SpecialPayload {
    tx.payload().unwrap().unwrap().payload().clone()
}

fn service(tx: &Tx) -> ProUpServTx {
    match payload(tx) {
        SpecialPayload::ProviderUpdateService(p) => p,
        _ => panic!("a service update"),
    }
}

fn registrar(tx: &Tx) -> ProUpRegTx {
    match payload(tx) {
        SpecialPayload::ProviderUpdateRegistrar(p) => p,
        _ => panic!("a registrar update"),
    }
}

fn revocation(tx: &Tx) -> ProUpRevTx {
    match payload(tx) {
        SpecialPayload::ProviderUpdateRevoke(p) => p,
        _ => panic!("a revocation"),
    }
}

/// Runs `command` with `args` and [`FEE`]'s address as the fee source, sent and not sent. Both
/// give one transaction, which [`FakeNode`]'s check accepted with its signature.
#[track_caller]
pub(super) fn accepted(rig: &Rig, command: &str, args: &str) -> Tx {
    let fee = address(FEE);
    rig.funds_fee();
    let raw = rig.ok(command, &format!(r#"{args},"{fee}",false"#));
    assert!(rig.state().broadcast.is_empty());
    for submit in ["", ",true"] {
        rig.funds_fee();
        let txid = rig.ok(command, &format!(r#"{args},"{fee}"{submit}"#));
        let sent = rig.state().broadcast.pop().unwrap();
        assert_eq!(sent.txid().to_string(), txid);
        assert_eq!(encode_hex_tx(sent.raw()), raw);
    }
    let tx = decoded(&raw);
    assert!(signed(&tx));
    assert_eq!(tx.outputs().len(), 1, "the dummy output is gone");
    // The fee was for a transaction of this type and size, which spends the first coin tried.
    for template in rig.wallet.edit(|data| std::mem::take(&mut data.templates)) {
        assert_eq!(template.tx_type(), tx.tx_type());
        assert_eq!(template.extra_payload().len(), tx.extra_payload().len());
        assert_eq!(template.inputs().len(), 1);
        assert_eq!(template.inputs()[0].prevout(), coin(LARGE));
    }
    tx
}

const LEGACY: ProTxVersion = ProTxVersion::LegacyBls;
const BASIC: ProTxVersion = ProTxVersion::BasicBls;
pub(super) const EXTENDED: ProTxVersion = ProTxVersion::CoreV24;

/// Each version of the chain and of the masternode, with the argument forms of Core's test
/// framework.
// Core: test/functional/test_framework/test_framework.py MasternodeInfo.update_service
#[test]
fn a_service_update_has_the_chains_version() {
    // Before V19, after it, and after V24.
    let cases = [
        (false, true, LEGACY, LEGACY),
        (false, false, LEGACY, BASIC),
        (false, false, BASIC, BASIC),
        (true, false, LEGACY, EXTENDED),
        (true, false, BASIC, EXTENDED),
        (true, false, EXTENDED, EXTENDED),
    ];
    for (v24, before_v19, stored, version) in cases {
        let rig = regular(v24, stored);
        rig.state().before_v19 = before_v19;
        let operator = address(OPERATOR_PAYOUT);
        for (core, payout) in
            [(r#"["127.0.0.2:12001"]"#, ""), (r#""127.0.0.2:12001""#, operator.as_str())]
        {
            let args = format!(r#""{}",{core},"{}","{payout}""#, pro_tx(), secret(OPERATOR));
            let p = service(&accepted(&rig, "update_service", &args));
            assert_eq!(p.version(), version);
            assert_eq!(p.pro_tx_hash().to_string(), pro_tx());
            assert_eq!(primary(p.net_info()).to_string(), "127.0.0.2:12001");
            let script = if payout.is_empty() {
                Vec::new()
            } else {
                dest(OPERATOR_PAYOUT).script()
            };
            assert_eq!(p.script_operator_payout().as_bytes(), script);
        }
    }

    // The operator's payout stays when none is given.
    let dmn = masternode(BASIC, MnType::Regular, |cold| {
        cold.script_operator_payout = dest(OPERATOR_PAYOUT).script();
    });
    let args = format!(r#""{}","127.0.0.2:12001","{}",null"#, pro_tx(), secret(OPERATOR));
    let p = service(&accepted(&rig(true, dmn), "update_service", &args));
    assert_eq!(p.script_operator_payout().as_bytes(), dest(OPERATOR_PAYOUT).script());
}

#[test]
fn an_evonode_names_its_platform_addresses() {
    let cases = [
        (false, BASIC, "22200,22201"),
        (false, BASIC, r#""22200","22201""#),
        (true, BASIC, "22200,22201"),
        (true, EXTENDED, r#"["127.0.0.1:22200"],["127.0.0.1:22201"]"#),
        (true, EXTENDED, r#""127.0.0.1:22200","22201""#),
    ];
    for (v24, stored, platform) in cases {
        let rig = rig(v24, masternode(stored, MnType::Evo, |_| {}));
        let args = format!(
            r#""{}",["127.0.0.1:12001"],"{}","{NODE_ID}",{platform},"""#,
            pro_tx(),
            secret(OPERATOR)
        );
        let p = service(&accepted(&rig, "update_service_evo", &args));
        assert_eq!(p.version() == EXTENDED, v24);
        let mut node_id = crate::request::parse_hex(NODE_ID).unwrap();
        node_id.reverse();
        let node_id: [u8; 20] = node_id.try_into().unwrap();
        assert_eq!(p.platform_node_id(), Some(PlatformNodeId::from(node_id)));
        let ports = (p.platform_p2p_port(), p.platform_http_port());
        if v24 {
            assert_eq!(ports, (None, None));
            let NetInfo::Extended(info) = p.net_info() else {
                panic!("an extended net info");
            };
            assert_eq!(info.groups().len(), 3);
        } else {
            assert_eq!(ports, (Some(22_200), Some(22_201)));
        }
    }
}

/// What a registrar update writes, by the chain, the masternode and the arguments.
// Core: test/functional/test_framework/test_framework.py MasternodeInfo.update_registrar;
// feature_protx_version.py
#[test]
fn a_registrar_update_changes_what_it_is_given() {
    let basic = |n| operator_hex(n, BlsSchemeKind::Basic);
    let legacy = |n| operator_hex(n, BlsSchemeKind::Legacy);
    let (other, payout, voting) = (address(OTHER), address(PAYOUT), address(STRANGER));
    let two = format!(
        r#"[{{"address":"{other}","reward":7000}},{{"address":"{payout}","reward":3000}}]"#
    );
    let one = format!(r#"[{{"address":"{other}","reward":10000}}]"#);
    let other = format!(r#""{other}""#);
    let (voting, other, one, two) = (voting.as_str(), other.as_str(), one.as_str(), two.as_str());
    let kept = vec![(PAYOUT, 10_000)];
    let changed = vec![(OTHER, 10_000)];
    let both = vec![(OTHER, 7_000), (PAYOUT, 3_000)];
    struct Case<'a> {
        chain: (bool, &'a str),
        stored: (ProTxVersion, MnType),
        /// The operator key, the voting address and the payouts.
        args: (String, &'a str, &'a str),
        version: ProTxVersion,
        operator: String,
        payouts: &'a Vec<(u8, u16)>,
    }
    let case = |chain, stored, args, version, operator, payouts| Case {
        chain,
        stored,
        args,
        version,
        operator,
        payouts,
    };
    let regular = |version| (version, MnType::Regular);
    let evo = |version| (version, MnType::Evo);
    let keep = || (String::new(), "", r#""""#);
    let cases = [
        case((false, ""), regular(BASIC), keep(), BASIC, basic(OPERATOR), &kept),
        case(
            (false, ""),
            regular(BASIC),
            (basic(OTHER_OPERATOR), voting, other),
            BASIC,
            basic(OTHER_OPERATOR),
            &changed,
        ),
        // The legacy command keeps a legacy masternode, and the other one moves it.
        case((false, "_legacy"), regular(LEGACY), keep(), LEGACY, legacy(OPERATOR), &kept),
        case(
            (false, "_legacy"),
            regular(LEGACY),
            (legacy(OTHER_OPERATOR), voting, other),
            LEGACY,
            legacy(OTHER_OPERATOR),
            &changed,
        ),
        case((false, ""), regular(LEGACY), keep(), BASIC, basic(OPERATOR), &kept),
        case((true, ""), regular(LEGACY), keep(), EXTENDED, basic(OPERATOR), &kept),
        case((true, ""), regular(BASIC), keep(), EXTENDED, basic(OPERATOR), &kept),
        case(
            (true, ""),
            regular(BASIC),
            (String::new(), voting, two),
            EXTENDED,
            basic(OPERATOR),
            &both,
        ),
        // An EvoNode with addresses stays at its version until a service update raises it.
        case((true, ""), evo(BASIC), keep(), BASIC, basic(OPERATOR), &kept),
        case(
            (true, ""),
            evo(BASIC),
            (basic(OPERATOR), "", other),
            BASIC,
            basic(OPERATOR),
            &changed,
        ),
        case((true, ""), evo(BASIC), (String::new(), "", one), BASIC, basic(OPERATOR), &changed),
        // A new operator key clears the addresses.
        case(
            (true, ""),
            evo(BASIC),
            (basic(OTHER_OPERATOR), "", one),
            EXTENDED,
            basic(OTHER_OPERATOR),
            &changed,
        ),
        case((true, ""), evo(EXTENDED), keep(), EXTENDED, basic(OPERATOR), &kept),
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let (v24, suffix) = case.chain;
        let (stored, mn_type) = case.stored;
        let rig = rig(v24, masternode(stored, mn_type, |_| {}));
        let (operator, voting, payouts) = case.args;
        let args = format!(r#""{}","{operator}","{voting}",{payouts}"#, pro_tx());
        let p = registrar(&accepted(&rig, &format!("update_registrar{suffix}"), &args));
        check_registrar(&p, case.version, case.payouts, i);
        assert_eq!(hex(p.pub_key_operator().as_bytes().as_bytes()), case.operator, "{i}");
        let voting = if voting.is_empty() {
            VOTING
        } else {
            STRANGER
        };
        assert_eq!(*p.key_id_voting().as_bytes(), key(voting).key_id(), "{i}");
        assert_eq!(p.sig().as_slice().len(), COMPACT_SIGNATURE_SIZE);
    }

    // Every payout of a masternode that has several is kept.
    let dmn = masternode(EXTENDED, MnType::Regular, |cold| {
        cold.payouts = vec![share(OTHER, 7_000), share(PAYOUT, 3_000)];
    });
    let args = format!(r#""{}","","","""#, pro_tx());
    let p = registrar(&accepted(&rig(true, dmn), "update_registrar", &args));
    check_registrar(&p, EXTENDED, &both, usize::MAX);
}

#[track_caller]
fn check_registrar(p: &ProUpRegTx, version: ProTxVersion, payouts: &[(u8, u16)], case: usize) {
    assert_eq!(p.version(), version, "{case}");
    if version < EXTENDED {
        assert_eq!(p.script_payout().as_bytes(), dest(payouts[0].0).script(), "{case}");
        assert!(p.payouts().is_empty(), "{case}");
    } else {
        let expected: Vec<_> = payouts.iter().map(|(n, reward)| share(*n, *reward)).collect();
        assert_eq!(p.payouts().to_vec(), expected, "{case}");
        assert!(p.script_payout().as_bytes().is_empty(), "{case}");
    }
}

#[test]
fn a_revocation_has_the_chains_version() {
    let cases = [
        (false, true, LEGACY, LEGACY),
        (false, false, BASIC, BASIC),
        (true, false, LEGACY, EXTENDED),
        (true, false, EXTENDED, EXTENDED),
    ];
    for (v24, before_v19, stored, version) in cases {
        let rig = regular(v24, stored);
        rig.state().before_v19 = before_v19;
        for (reason, expected) in [("null", 0), ("0", 0), ("1", 1), ("3", 3)] {
            let args = format!(r#""{}","{}",{reason}"#, pro_tx(), secret(OPERATOR));
            let p = revocation(&accepted(&rig, "revoke", &args));
            assert_eq!((p.version(), p.reason().to_base()), (version, expected));
            assert_eq!(p.pro_tx_hash().to_string(), pro_tx());
        }
    }
    // An EvoNode is revoked at the chain's version too.
    let rig = rig(true, masternode(BASIC, MnType::Evo, |_| {}));
    let args = format!(r#""{}","{}",2"#, pro_tx(), secret(OPERATOR));
    assert_eq!(revocation(&accepted(&rig, "revoke", &args)).version(), EXTENDED);
}

/// Updates that Core's own nodes made, asked for again of a masternode with our keys: the payload
/// that reaches the check is Core's, byte for byte, up to its signature.
#[test]
fn cores_own_updates_are_rebuilt() {
    macro_rules! core {
        ($name:literal) => {
            include_str!(concat!("../../../../../dashd-p2p/tests/fixtures/core-bloom/", $name))
        };
    }
    let cases = [
        core!("dip2-proupservtx.hex"),
        core!("dip2-proupregtx.hex"),
        core!("dip2-prouprevtx.hex"),
        core!("v24-proupservtx-v3.hex"),
        core!("v24-proupregtx-payouts.hex"),
    ];
    let pay_to = |script: &[u8]| {
        extract_destination(script).map_or(String::new(), |d| encode_destination(&d, &regtest()))
    };
    for raw in cases {
        let tx = decoded(raw.trim());
        let (secret, fee) = (secret(OPERATOR), address(FEE));
        let (hash, version, command, args, signature) = match payload(&tx) {
            SpecialPayload::ProviderUpdateService(p) => {
                let core = primary(p.net_info());
                let payout = pay_to(p.script_operator_payout().as_bytes());
                let args = format!(r#"["{core}"],"{secret}","{payout}""#);
                (p.pro_tx_hash(), p.version(), "update_service", args, 96)
            }
            SpecialPayload::ProviderUpdateRegistrar(p) => {
                let operator = hex(p.pub_key_operator().as_bytes().as_bytes());
                let voting = p.key_id_voting().to_base58c(regtest().pubkey_address);
                let entry = |s: &PayoutShare| {
                    let address = pay_to(s.script_payout().as_bytes());
                    format!(r#"{{"address":"{address}","reward":{}}}"#, s.reward())
                };
                let (command, payouts) = if p.version() == LEGACY {
                    let address = pay_to(p.script_payout().as_bytes());
                    ("update_registrar_legacy", format!(r#""{address}""#))
                } else {
                    let entries: Vec<_> = p.payouts().iter().map(entry).collect();
                    ("update_registrar", format!("[{}]", entries.join(",")))
                };
                let args = format!(r#""{operator}","{voting}",{payouts}"#);
                (p.pro_tx_hash(), p.version(), command, args, 1 + COMPACT_SIGNATURE_SIZE)
            }
            SpecialPayload::ProviderUpdateRevoke(p) => {
                let args = format!(r#""{secret}",{}"#, p.reason().to_base());
                (p.pro_tx_hash(), p.version(), "revoke", args, 96)
            }
            _ => panic!("an update"),
        };
        let mut dmn = (*masternode(version, MnType::Regular, |_| {})).clone();
        dmn.pro_tx_hash = ProTxHash::from(*hash.as_bytes());
        let rig = rig(version == EXTENDED, Arc::new(dmn));
        rig.state().before_v19 = version == LEGACY;
        rig.funds_as(&tx);
        // Past the check, the chain does not have the coins the inputs spend.
        let error = rig.call(command, &format!(r#""{hash}",{args},"{fee}""#)).unwrap_err();
        assert_eq!(error.0, -4, "{command}: {error:?}");
        let checked = rig.state().checked.pop().unwrap();
        let unsigned = |tx: &Tx| {
            let payload = tx.extra_payload();
            payload[..payload.len() - signature].to_vec()
        };
        assert_eq!(hex(&unsigned(&checked)), hex(&unsigned(&tx)), "{command}");
        assert_eq!(checked.tx_type(), tx.tx_type());
    }
}

/// Without a fee source: the operator's payout, then the owner's first, then the first share's.
/// The wallet has coins of none of them, so the error names the address chosen.
#[test]
fn the_fee_source_falls_back_in_cores_order() {
    let service = |payout: &str| {
        let secret = secret(OPERATOR);
        ("update_service", format!(r#""{}","127.0.0.1:12001","{secret}"{payout}"#, pro_tx()))
    };
    let given = format!(r#","{}""#, address(OPERATOR_PAYOUT));
    let revoke = ("revoke", format!(r#""{}","{}""#, pro_tx(), secret(OPERATOR)));
    let no_change: fn(&mut MnCold) = |_| {};
    let operator: fn(&mut MnCold) = |cold| {
        cold.script_operator_payout = dest(OPERATOR_PAYOUT).script();
    };
    let two: fn(&mut MnCold) = |cold| cold.payouts = vec![share(OTHER, 1), share(PAYOUT, 9_999)];
    fn shared(cold: &mut MnCold, reward: Vec<u8>) {
        let refund = dest(OTHER).script().into();
        let owner = key(OWNER).key_id().into();
        cold.payouts.clear();
        cold.shares = vec![CollateralShare::new(1_000 * DASH, refund, reward.into(), owner)];
    }
    let reward: fn(&mut MnCold) = |cold| shared(cold, dest(SHARE_REWARD).script());
    let refund: fn(&mut MnCold) = |cold| shared(cold, Vec::new());
    let registrar = ("update_registrar", format!(r#""{}","","","""#, pro_tx()));
    let new_payout = format!(r#""{}","","","{}""#, pro_tx(), address(OTHER));
    let cases = [
        (service(&given), BASIC, operator, OPERATOR_PAYOUT),
        (service(&given), BASIC, no_change, OPERATOR_PAYOUT),
        (service(""), BASIC, operator, OPERATOR_PAYOUT),
        (service(""), BASIC, no_change, PAYOUT),
        (service(""), EXTENDED, two, OTHER),
        (service(""), EXTENDED, reward, SHARE_REWARD),
        (service(""), EXTENDED, refund, OTHER),
        (revoke.clone(), BASIC, operator, OPERATOR_PAYOUT),
        (revoke.clone(), BASIC, no_change, PAYOUT),
        (revoke.clone(), EXTENDED, two, OTHER),
        (revoke.clone(), EXTENDED, refund, OTHER),
        // The registrar's update looks at its own first payout only.
        (registrar.clone(), BASIC, operator, PAYOUT),
        (registrar.clone(), EXTENDED, two, OTHER),
        (("update_registrar", new_payout), BASIC, operator, OTHER),
    ];
    for ((command, args), version, change, from) in cases {
        let rig = rig(true, masternode(version, MnType::Regular, change));
        let message = format!("No funds at specified address {}", address(from));
        rig.err(command, &args, -32603, &message);
    }

    let nothing: fn(&mut MnCold) = |cold| cold.script_payout.clear();
    let strange: fn(&mut MnCold) = |cold| cold.script_operator_payout = vec![0x51];
    let no_source = "No source of funds specified";
    let cases = [
        (
            service(""),
            nothing,
            -8,
            "masternode has no default fee source; specify feeSourceAddress",
        ),
        (revoke.clone(), nothing, -8, "No payout or fee source addresses found, can't revoke"),
        (registrar, nothing, -8, "masternode has no payout address"),
        (service(""), strange, -32603, no_source),
        (revoke, strange, -32603, no_source),
    ];
    for ((command, args), change, code, message) in cases {
        let rig = rig(true, masternode(BASIC, MnType::Regular, change));
        rig.err(command, &args, code, message);
    }
}

/// Core's argument errors, each with the later arguments bad too: the first one answers.
#[test]
fn argument_errors_are_cores_in_cores_order() {
    let quoted = |s: &str| format!(r#""{s}""#);
    let rig = regular(true, BASIC);
    let refused =
        |rig: &Rig, command: &str, right: &[String], value: &str, code: i32, message: &str| {
            let mut args = right.to_vec();
            args.push(value.to_owned());
            let most = match command {
                "update_service_evo" => 9,
                "revoke" => 5,
                _ => 6,
            };
            args.resize(most, quoted("x"));
            // The type of a number is checked before any value.
            if command == "revoke" && right.len() < 2 {
                args[2] = "9".into();
            }
            rig.err(command, &args.join(","), code, message);
            assert!(rig.state().checked.is_empty());
        };
    let short = "proTxHash must be of length 64 (not 2, for 'ab')";
    for command in
        ["update_service", "update_service_evo", "update_registrar", "update_registrar_legacy"]
    {
        refused(&rig, command, &[], r#""ab""#, -8, short);
    }
    refused(&rig, "revoke", &[], r#""ab""#, -8, short);

    // The secret does not come back in the error.
    let bad_key = "operatorKey must be a valid BLS secret key";
    let too_large = "ff".repeat(32);
    let zero = "00".repeat(32);
    let bad_keys = ["", "x", &too_large, &zero, &secret(OPERATOR)[2..]].map(quoted);
    let fee_source = "Invalid Dash address: x";
    let submit = "submit must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow \
                  legacy boolean parsing.";

    let hash = quoted(&pro_tx());
    for command in ["update_service", "update_service_evo"] {
        let first = [hash.clone()];
        let text = "Invalid param for coreP2PAddrs[0], cannot be empty";
        refused(&rig, command, &first, r#""""#, -8, text);
        refused(&rig, command, &first, "[]", -8, "Invalid param for coreP2PAddrs, cannot be empty");
        let text = "Invalid param for coreP2PAddrs, must be string or array";
        refused(&rig, command, &first, "1", -8, text);
        let text = "Invalid param for coreP2PAddrs[1], must be string";
        refused(&rig, command, &first, r#"["",1]"#, -8, text);
        let two = [hash.clone(), quoted("x")];
        for key in &bad_keys {
            refused(&rig, command, &two, key, -8, bad_key);
        }
    }
    let mut right = vec![hash.clone(), quoted("x"), quoted(&secret(OPERATOR))];
    let mut evo = right.clone();
    let text = "invalid operator payout address: x";
    refused(&rig, "update_service", &right, r#""x""#, -5, text);
    right.push(quoted(""));
    refused(&rig, "update_service", &right, r#""x""#, -5, fee_source);
    refused(&rig, "update_service", &right, r#""""#, -5, "Invalid Dash address: ");
    right.push("null".into());
    refused(&rig, "update_service", &right, r#""x""#, -8, submit);

    let text = "platformNodeID must be hexadecimal string";
    refused(&rig, "update_service_evo", &evo, r#""x""#, -8, text);
    evo.push(quoted(NODE_ID));
    let text = "Invalid param for platformP2PAddrs, must be a valid port [1-65535]";
    refused(&rig, "update_service_evo", &evo, "0", -8, text);
    evo.push("22200".into());
    let text = "Invalid param for platformHTTPSAddrs, must be a valid port [1-65535]";
    refused(&rig, "update_service_evo", &evo, "65536", -8, text);
    evo.push("22201".into());
    let text = "invalid operator payout address: x";
    refused(&rig, "update_service_evo", &evo, r#""x""#, -5, text);
    evo.push("null".into());
    refused(&rig, "update_service_evo", &evo, r#""x""#, -5, fee_source);
    evo.push("null".into());
    refused(&rig, "update_service_evo", &evo, r#""x""#, -8, submit);

    let mut right = vec![hash.clone()];
    for command in ["update_registrar", "update_registrar_legacy"] {
        let text = "operator BLS address must be a valid BLS public key, not x";
        refused(&rig, command, &right, r#""x""#, -8, text);
    }
    right.push(quoted(""));
    let text = "voting address must be a valid P2PKH address, not x";
    refused(&rig, "update_registrar", &right, r#""x""#, -8, text);
    right.push(quoted(""));
    refused(&rig, "update_registrar", &right, r#""x""#, -5, "invalid payout address: x");
    let text = "payouts must contain at least one entry";
    refused(&rig, "update_registrar", &right, "[]", -8, text);
    let nine = format!("[{}]", ["1"; 9].join(","));
    let text = "payouts must not contain more than 8 entries";
    refused(&rig, "update_registrar", &right, &nine, -8, text);
    // The command's version, not the masternode's, decides whether an array is read.
    refused(&rig, "update_registrar_legacy", &right, "[]", -8, NO_ARRAY);
    let before = regular(false, BASIC);
    refused(&before, "update_registrar", &right, "[]", -8, NO_ARRAY);
    right.push(quoted(""));
    refused(&rig, "update_registrar", &right, r#""x""#, -5, fee_source);
    right.push("null".into());
    refused(&rig, "update_registrar", &right, r#""x""#, -8, submit);

    let mut right = vec![hash];
    for key in &bad_keys {
        refused(&rig, "revoke", &right, key, -8, bad_key);
    }
    right.push(quoted(&secret(OPERATOR)));
    for reason in ["-1", "4"] {
        let text = format!("invalid reason {reason}, must be between 0 and 3");
        refused(&rig, "revoke", &right, reason, -8, &text);
    }
    right.push("null".into());
    refused(&rig, "revoke", &right, r#""x""#, -5, fee_source);
    right.push("null".into());
    refused(&rig, "revoke", &right, r#""x""#, -8, submit);

    let setup = Setup {
        v24: true,
        descriptors: false,
        legacy_mn: false,
    };
    let message = "DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC";
    refused(&setup.rig(), "update_registrar_legacy", &[], r#""ab""#, -1, message);
}

/// The errors of a service update after its arguments, each with what the later ones look at bad
/// too.
#[test]
fn service_errors_are_cores_in_cores_order() {
    let args = |hash: &str, core: &str, n: u8, platform: &str| {
        format!(r#""{hash}",{core},"{}"{platform},null,null"#, secret(n))
    };
    let unknown = "ab".repeat(32);
    let platform = |id: &str, addresses: &str| format!(r#","{id}",{addresses}"#);
    let node = |addresses: &str| platform(NODE_ID, addresses);
    let bad = r#""127.0.0.1:0""#;
    // Nothing to pay from either, which is the last thing looked at.
    let no_payout = |cold: &mut MnCold| cold.script_payout.clear();

    let rig_of = |v24, mn_type| rig(v24, masternode(BASIC, mn_type, no_payout));
    let regular = rig_of(true, MnType::Regular);
    let evo = rig_of(true, MnType::Evo);
    let old_evo = rig_of(false, MnType::Evo);
    let (one, two) = ("update_service", "update_service_evo");
    let missing = format!("masternode with proTxHash {unknown} not found");
    let not = |name: &str| format!("masternode with proTxHash {} is not a {name}", pro_tx());
    let set = r#""127.0.0.1:12001""#;
    let ports = node("22200,22201");
    let empty = |field: &str| format!("Invalid param for {field}, cannot be empty");
    let port_only = "Invalid param for platformP2PAddrs, this ProTx version only accepts a bare \
                     port number; the \"ADDR:PORT\" / address-array form requires upgrading to a \
                     version 3 ProTx";
    let invalid_core = "Error setting coreP2PAddrs[0] to '127.0.0.1:0' (invalid port)".to_owned();
    let null_id = platform(&"0".repeat(40), "22200,22201");
    let cases: Vec<(&Rig, &str, String, i32, String)> = vec![
        (&regular, one, args(&unknown, bad, OTHER_OPERATOR, ""), -1, missing.clone()),
        (&evo, two, args(&unknown, bad, OTHER_OPERATOR, &ports), -1, missing),
        (&evo, one, args(&pro_tx(), bad, OTHER_OPERATOR, ""), -1, not("Regular")),
        (&regular, two, args(&pro_tx(), bad, OTHER_OPERATOR, &ports), -1, not("Evo")),
        (&regular, one, args(&pro_tx(), bad, OTHER_OPERATOR, ""), -8, NOT_THE_KEY.into()),
        (&regular, one, args(&pro_tx(), bad, OPERATOR, ""), -8, invalid_core.clone()),
        (&evo, two, args(&pro_tx(), bad, OPERATOR, &node("[],[]")), -8, invalid_core),
        (
            &regular,
            one,
            args(&pro_tx(), r#"["127.0.0.1:12001",""]"#, OPERATOR, ""),
            -8,
            "Invalid param for coreP2PAddrs[1], cannot be empty".into(),
        ),
        (
            &evo,
            two,
            args(&pro_tx(), set, OPERATOR, &node(r#"[],"""#)),
            -8,
            empty("platformP2PAddrs"),
        ),
        (
            &evo,
            two,
            args(&pro_tx(), set, OPERATOR, &node(r#"22200,"""#)),
            -8,
            empty("platformHTTPSAddrs"),
        ),
        // The empty field answers before the form that a version 2 payload cannot hold.
        (
            &old_evo,
            two,
            args(&pro_tx(), set, OPERATOR, &node(r#""","""#)),
            -8,
            empty("platformP2PAddrs"),
        ),
        (
            &old_evo,
            two,
            args(&pro_tx(), set, OPERATOR, &node(r#""127.0.0.1:22200",22201"#)),
            -8,
            port_only.into(),
        ),
        (&evo, two, args(&pro_tx(), set, OPERATOR, &null_id), -1, BAD_PROTX_PLATFORM_NODEID.into()),
        (
            &evo,
            two,
            args(&pro_tx(), set, OPERATOR, &ports),
            -8,
            "masternode has no default fee source; specify feeSourceAddress".into(),
        ),
    ];
    for (rig, command, args, code, message) in cases {
        rig.err(command, &args, code, &message);
        assert!(rig.state().checked.is_empty());
    }

    // The group order is a secret Core reads as valid. It is no masternode's.
    let order = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
    let args = format!(r#""{}",{set},"{order}""#, pro_tx());
    regular.err(one, &args, -8, NOT_THE_KEY);
    let order = bls::parse_secret(order, "operatorKey").unwrap();
    for legacy in [false, true] {
        assert_eq!(bls::sign(&order, &[1; 32], legacy), None);
    }
}

#[test]
fn registrar_errors_are_cores_in_cores_order() {
    let fee = address(FEE);
    let args = |hash: &str, operator: &str, payouts: &str| {
        format!(r#""{hash}","{operator}","",{payouts},"{fee}""#)
    };
    let shares = |rewards: &[u16]| {
        let entry = |(n, reward): (u8, &u16)| {
            format!(r#"{{"address":"{}","reward":{reward}}}"#, address(n))
        };
        format!("[{}]", (OTHER..).zip(rewards).map(entry).collect::<Vec<_>>().join(","))
    };
    // A wallet without the owner's key, which is the last thing looked at.
    let without_key = |v24, dmn| {
        let rig = Rig::at(v24);
        rig.state().masternode = Some(dmn);
        rig
    };
    let dmn = |version, mn_type| masternode(version, mn_type, |_| {});
    let unknown = "ab".repeat(32);
    let shared = masternode(EXTENDED, MnType::Regular, |cold| {
        let script = || dest(OTHER).script().into();
        let owner = key(OWNER).key_id().into();
        cold.payouts.clear();
        cold.shares = vec![CollateralShare::new(DASH, script(), Vec::new().into(), owner)];
    });
    let nothing = masternode(BASIC, MnType::Regular, |cold| cold.script_payout.clear());
    // A revocation leaves a null key, which the list may hold under either scheme.
    let revoked = |version| {
        masternode(version, MnType::Regular, |cold| {
            cold.pub_key_operator = BlsLazyPk::new(BlsSchemeKind::Legacy);
            cold.payouts.clear();
            cold.script_payout.clear();
        })
    };
    let basic = |mn_type| dmn(BASIC, mn_type);
    let (command, legacy) = ("update_registrar", "update_registrar_legacy");
    let encoding = "operator key encoding does not match ProTx version";
    let upgrade = "payout shares require the EvoNode to be upgraded first with protx \
                   update_service_evo listing its Platform addresses";
    let no_payout = "masternode has no payout address";
    let missing = format!("masternode {unknown} not found");
    let is_shared = "masternode is shared; use protx shared_update_share or protx \
                     shared_update_registrar_prepare";
    let not_ours =
        format!("Private key for owner address {} not found in your wallet", address(OWNER));
    let (regular, evo) = (MnType::Regular, MnType::Evo);
    let keep = args(&pro_tx(), "", r#""""#);
    let cases: Vec<(Arc<Dmn>, &str, String, i32, &str)> = vec![
        (Arc::clone(&shared), command, args(&unknown, "", r#""""#), -8, &missing),
        (shared, command, keep.clone(), -8, is_shared),
        // The key of a basic masternode does not fit the legacy command's version.
        (basic(regular), legacy, keep.clone(), -8, encoding),
        // A null key goes by its state's version.
        (revoked(ProTxVersion::LegacyBls), command, keep.clone(), -8, encoding),
        (revoked(BASIC), command, keep.clone(), -8, no_payout),
        (revoked(EXTENDED), command, keep.clone(), -8, no_payout),
        (revoked(BASIC), legacy, keep.clone(), -8, encoding),
        (nothing, command, keep.clone(), -8, no_payout),
        (basic(evo), command, args(&pro_tx(), "", &shares(&[5_000, 5_000])), -8, upgrade),
        (basic(evo), command, args(&pro_tx(), "", &shares(&[5_000])), -8, upgrade),
        (basic(regular), command, keep.clone(), -1, &not_ours),
        (basic(evo), command, args(&pro_tx(), "", &shares(&[10_000])), -1, &not_ours),
    ];
    for (dmn, command, args, code, message) in cases {
        let rig = without_key(true, dmn);
        rig.err(command, &args, code, message);
        assert!(rig.state().checked.is_empty());
    }
    // The two reads of the chain disagree about V24.
    let rig = without_key(true, basic(regular));
    rig.state().v24_ends_after_first_read = true;
    rig.err(command, &args(&pro_tx(), "", &shares(&[10_000])), -8, NO_ARRAY);

    // A script the wallet can spend, whose key it cannot use.
    let rig = without_key(true, basic(regular));
    rig.wallet.edit(|data| {
        let known = FakeScript {
            mine: IsMine::SPENDABLE,
            solving: None,
            parent_descriptor: None,
            timestamp: None,
        };
        data.scripts.insert(dest(OWNER).script(), known);
    });
    rig.funds_fee();
    rig.err(command, &keep, -32603, "failed to sign special tx");
    assert!(rig.state().checked.is_empty());
}

#[test]
fn revocation_errors_are_cores_in_cores_order() {
    let nothing = |cold: &mut MnCold| cold.script_payout.clear();
    let rig = rig(true, masternode(BASIC, MnType::Regular, nothing));
    let unknown = "ab".repeat(32);
    let args = format!(r#""{unknown}","{}""#, secret(OTHER_OPERATOR));
    rig.err("revoke", &args, -8, &format!("masternode {unknown} not found"));
    let args = format!(r#""{}","{}""#, pro_tx(), secret(OTHER_OPERATOR));
    rig.err("revoke", &args, -8, NOT_THE_KEY);
    assert!(rig.state().checked.is_empty());
}

/// The check's refusal and the broadcast's reach the caller of each command.
#[test]
fn the_nodes_refusals_are_passed_on() {
    let (pro_tx, secret, fee) = (pro_tx(), secret(OPERATOR), address(FEE));
    let commands = [
        ("update_service", format!(r#""{pro_tx}","127.0.0.1:12001","{secret}","","{fee}""#)),
        ("update_registrar", format!(r#""{pro_tx}","","","","{fee}""#)),
        ("revoke", format!(r#""{pro_tx}","{secret}",0,"{fee}""#)),
    ];
    for (command, args) in commands {
        let rig = regular(true, BASIC);
        rig.funds_fee();
        rig.state().refusal = Some(SpecialTxRefusal::Dip3NotActive {
            activation_height: 432,
            tip_height: Some(430),
        });
        rig.err(command, &args, -25, NOT_ACTIVE);
        rig.state().refusal = None;
        rig.funds_fee();
        rig.state().broadcast_error = Some(RpcError::new(-26, "min relay fee not met"));
        rig.err(command, &args, -26, "min relay fee not met");
        assert!(rig.state().broadcast.is_empty());
    }
    // Our own check's: a payout to the owner's key.
    let rig = regular(true, BASIC);
    rig.funds_fee();
    let args = format!(r#""{pro_tx}","","","{}","{fee}""#, address(OWNER));
    rig.err("update_registrar", &args, -1, "bad-protx-payee-reuse");
}

/// `EnsureWalletIsUnlocked` answers before the arguments are read. Later the service's own check
/// does, in its own words.
#[test]
fn a_locked_wallet_refuses_updates() {
    let rig = regular(true, BASIC);
    rig.encrypt();
    let six = r#""x","x","x","x","x","x""#;
    for (command, args) in [
        ("update_service", six),
        ("update_service_evo", six),
        ("update_registrar", six),
        ("update_registrar_legacy", six),
        ("revoke", r#""x","x""#),
    ] {
        rig.err(command, args, -13, PREFIXED);
    }

    let (pro_tx, secret, fee) = (pro_tx(), secret(OPERATOR), address(FEE));
    let service = format!(r#""{pro_tx}","127.0.0.1:12001","{secret}","","{fee}""#);
    let registrar = format!(r#""{pro_tx}","","","","{fee}""#);
    let revoke = format!(r#""{pro_tx}","{secret}",0,"{fee}""#);
    // Locked at the snapshot, then at the check that comes before the inputs are signed.
    let cases = [
        ("update_service", &service, [0, 2]),
        ("update_registrar", &registrar, [0, 1]),
        ("revoke", &revoke, [0, 1]),
    ];
    for (command, args, lock_at) in cases {
        for lock_at in lock_at {
            let rig = regular(true, BASIC);
            rig.encrypt();
            rig.unlock(false);
            rig.funds_fee();
            rig.state().lock_at = Some(lock_at);
            rig.err(command, args, -13, UNPREFIXED);
            assert_eq!(rig.state().calls.len(), lock_at + 1, "{command}");
        }
    }
}
