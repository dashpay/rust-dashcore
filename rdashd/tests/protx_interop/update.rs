//! Updates of a masternode and of an EvoNode by `update_service`, `update_service_evo`,
//! `update_registrar` and `revoke`, under the rules before and after V24.

use serde_json::{Value, json};

use crate::common::net::{as_i64, as_str, field, try_field};
use crate::nodes::{Pair, UNKNOWN};
use crate::register::{Masternode, Platform, payouts_arg};

/// The addresses one maker's transactions under one version spend from.
struct Coins {
    regular: String,
    evo: String,
    fees: String,
    /// The operator's payout address, from which `revoke` pays its fee by default.
    operator: String,
}

pub fn flow(pair: &Pair) {
    let versions = [2, 3];
    let coins = versions.map(|_| {
        [0, 1].map(|maker| Coins {
            regular: pair.address(maker),
            evo: pair.address(maker),
            fees: pair.address(maker),
            operator: pair.address(maker),
        })
    });
    // Paid at once, before a collateral exists that a later payment could select.
    for who in [0, 1] {
        let payments: Vec<(&str, u32)> = coins
            .iter()
            .flat_map(|makers| {
                let own = &makers[who];
                [
                    (own.regular.as_str(), 1001),
                    (&own.evo, 4001),
                    (&own.fees, 10),
                    (&own.operator, 1),
                ]
            })
            .collect();
        pair.fund(who, &payments);
    }
    let [before, after] = &coins;
    let old = [0, 1].map(|maker| {
        regular_node(pair, maker, &before[maker], 2);
        evo_node(pair, maker, &before[maker], 2)
    });
    pair.activate_v24();
    for (maker, (hash, evo)) in old.into_iter().enumerate() {
        regular_node(pair, maker, &after[maker], 3);
        let (_, newer) = evo_node(pair, maker, &after[maker], 3);
        raise_evo_version(pair, maker, &after[maker], &hash, evo, &newer.service);
    }
}

/// Registers a masternode, changes everything an update can change, then revokes it.
fn regular_node(pair: &Pair, maker: usize, coins: &Coins, version: i64) {
    let checker = 1 - maker;
    let mut masternode = Masternode::new(pair, maker);
    masternode.operator_reward = 10;
    let collateral = pair.address(maker);
    let args = [vec![json!(collateral)], masternode.args(version), vec![json!(coins.regular)]];
    let hash = pair.protx_text(maker, "register_fund", args.concat());
    let info = pair.step(maker, &hash, &hash);
    masternode.check(&info, version);
    pair.collateral(&info, 1000, Some(&collateral));

    let service = |hash: &str, service: &str, secret: &str| {
        json!([hash, [service], secret, coins.operator, coins.fees])
    };
    let taken = std::mem::replace(&mut masternode.service, pair.service());
    let secret = &masternode.operator.secret;
    let args = service(&hash, &masternode.service, secret);
    let txid = pair.protx_text(maker, "update_service", args);
    let info = pair.step(maker, &txid, &hash);
    masternode.check(&info, version);
    assert_eq!(as_str(field(field(&info, "state"), "operatorPayoutAddress")), coins.operator);

    let other = pair.operator();
    pair.both_fail(
        "update_service",
        service(UNKNOWN, &taken, secret),
        -1,
        &format!("masternode with proTxHash {UNKNOWN} not found"),
    );
    let wrong_key = "the operator key does not belong to the registered public key";
    pair.both_fail("update_service", service(&hash, &taken, &other.secret), -8, wrong_key);

    masternode.voting = pair.address(maker);
    masternode.payouts = match version {
        2 => vec![(pair.address(maker), 10_000)],
        _ => vec![(pair.address(maker), 6_000), (pair.address(checker), 4_000)],
    };
    let args = json!([hash, "", masternode.voting, payouts_arg(&masternode.payouts), coins.fees]);
    let no_key =
        format!("Private key for owner address {} not found in your wallet", masternode.owner);
    pair.fails(checker, "update_registrar", args.clone(), -1, &no_key);
    let txid = pair.protx_text(maker, "update_registrar", args);
    masternode.check(&pair.step(maker, &txid, &hash), version);

    let old = std::mem::replace(&mut masternode.operator, other);
    let args = json!([hash, masternode.operator.public, "", "", coins.fees]);
    let txid = pair.protx_text(maker, "update_registrar", args);
    let info = pair.step(maker, &txid, &hash);
    let state = field(&info, "state");
    assert_eq!(as_str(field(state, "pubKeyOperator")), masternode.operator.public);
    assert!(as_i64(field(state, "PoSeBanHeight")) > 0);
    assert!(try_field(field(state, "addresses"), "core_p2p").is_none());
    assert!(try_field(state, "operatorPayoutAddress").is_none());
    let args = service(&hash, &masternode.service, &old.secret);
    pair.both_fail("update_service", args, -8, wrong_key);

    let args = service(&hash, &masternode.service, &masternode.operator.secret);
    let txid = pair.protx_text(maker, "update_service", args);
    masternode.check(&pair.step(maker, &txid, &hash), version);

    let secret = &masternode.operator.secret;
    pair.both_fail(
        "revoke",
        json!([hash, secret, 9]),
        -8,
        "invalid reason 9, must be between 0 and 3",
    );
    pair.both_fail(
        "revoke",
        json!([UNKNOWN, secret, 1]),
        -8,
        &format!("masternode {UNKNOWN} not found"),
    );
    let txid = pair.protx_text(maker, "revoke", json!([hash, secret, 1]));
    let info = pair.step(maker, &txid, &hash);
    let state = field(&info, "state");
    assert_eq!(as_i64(field(state, "revocationReason")), 1);
    assert!(as_i64(field(state, "PoSeBanHeight")) > 0);
    assert_eq!(as_str(field(state, "pubKeyOperator")), "0".repeat(96));
}

/// The arguments of `update_service_evo` that bring a node to what `evo` holds.
fn evo_service(hash: &str, evo: &Masternode, fees: &str, version: i64) -> Vec<Value> {
    let platform = evo.platform.as_ref().expect("an EvoNode");
    [
        vec![json!(hash), json!([evo.service]), json!(evo.operator.secret)],
        platform.args(version),
        vec![json!(""), json!(fees)],
    ]
    .concat()
}

/// Registers an EvoNode, then changes its addresses and its voting key.
fn evo_node(pair: &Pair, maker: usize, coins: &Coins, version: i64) -> (String, Masternode) {
    let mut evo = Masternode::new(pair, maker);
    evo.platform = Some(Platform::new(pair));
    let collateral = pair.address(maker);
    let args = [vec![json!(collateral)], evo.args(version), vec![json!(coins.evo)]].concat();
    let hash = pair.protx_text(maker, "register_fund_evo", args);
    let info = pair.step(maker, &hash, &hash);
    evo.check(&info, version);
    pair.collateral(&info, 4000, Some(&collateral));

    evo.service = pair.service();
    evo.platform = Some(Platform::new(pair));
    let args = evo_service(&hash, &evo, &coins.fees, version);
    let txid = pair.protx_text(maker, "update_service_evo", args);
    evo.check(&pair.step(maker, &txid, &hash), version);

    evo.voting = pair.address(maker);
    let args = json!([hash, "", evo.voting, "", coins.fees]);
    let txid = pair.protx_text(maker, "update_registrar", args);
    evo.check(&pair.step(maker, &txid, &hash), version);
    (hash, evo)
}

/// After V24, an EvoNode of version 2 keeps its version until `update_service_evo` lists its
/// Platform addresses. `taken` is another masternode's service address.
fn raise_evo_version(
    pair: &Pair,
    maker: usize,
    coins: &Coins,
    hash: &str,
    mut evo: Masternode,
    taken: &str,
) {
    let several = payouts_arg(&[(pair.address(maker), 5_000), (pair.address(maker), 5_000)]);
    pair.both_fail(
        "update_registrar",
        json!([hash, "", "", several, coins.fees]),
        -8,
        "payout shares require the EvoNode to be upgraded first with protx update_service_evo \
         listing its Platform addresses",
    );

    evo.voting = pair.address(maker);
    let args = json!([hash, "", evo.voting, "", coins.fees]);
    let txid = pair.protx_text(maker, "update_registrar", args);
    evo.check(&pair.step(maker, &txid, hash), 2);

    evo.service = taken.to_owned();
    let args = evo_service(hash, &evo, &coins.fees, 3);
    pair.fails(maker, "update_service_evo", args, -1, "bad-protx-dup-netinfo-entry");

    evo.service = pair.service();
    let args = evo_service(hash, &evo, &coins.fees, 3);
    let txid = pair.protx_text(maker, "update_service_evo", args);
    evo.check(&pair.step(maker, &txid, hash), 3);
}
