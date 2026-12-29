//! Shared masternodes whose share owners' keys are spread over both wallets: registration,
//! updates, and the three ways to dissolve one.

use serde_json::{Value, json};

use crate::common::net::{Json, as_array, as_i64, as_str, field, try_field};
use crate::nodes::{Operator, Pair, UNKNOWN, outpoint};
use crate::register::{Platform, address};

const COIN: u64 = 100_000_000;

/// The shares of a regular masternode in DASH; an EvoNode's are four times as much. The maker's
/// wallet owns the first and the last, the checker's the other.
const SHARES: [u64; 3] = [500, 300, 200];

/// An early period no test block gets past, and its penalty in DASH.
const EARLY: (u32, u64) = (1000, 50);

const OPERATOR_REWARD: u32 = 5;

/// The addresses one maker's shared masternodes are paid from: for each, one of the maker's
/// wallet and one of the checker's. The last is an EvoNode.
type Inputs = [[String; 2]; 4];

struct Shared {
    hash: String,
    /// In DASH.
    amounts: [u64; 3],
    early: (u32, u64),
    platform: Option<Platform>,
    service: String,
    operator: Operator,
    voting: String,
    owners: [String; 3],
    refunds: [String; 3],
    rewards: [String; 3],
}

pub fn flow(pair: &Pair) {
    let fees = [0, 1].map(|who| pair.address(who));
    let inputs: [Inputs; 2] =
        [0, 1].map(|maker| [(); 4].map(|()| [pair.address(maker), pair.address(1 - maker)]));
    // Paid at once, before a collateral exists that a later payment could select.
    for who in [0, 1] {
        let mut payments = vec![(fees[who].as_str(), 10)];
        for ([maker, _], dash) in inputs[who].iter().zip([701, 701, 701, 2801]) {
            payments.push((maker, dash));
        }
        for ([_, checker], dash) in inputs[1 - who].iter().zip([301, 301, 301, 1201]) {
            payments.push((checker, dash));
        }
        pair.fund(who, &payments);
    }

    let funding = pair.text(0, "createrawtransaction", json!([[], { fees[0].as_str(): 1 }]));
    let operator = pair.operator().public;
    pair.both_fail(
        "shared_register_prepare",
        json!([funding, [], [pair.service()], operator, fees[0], 0, 0, 0]),
        -8,
        "shared masternode registration requires provider transaction version 3",
    );
    pair.activate_v24();

    for (maker, [first, second, third, _]) in inputs.iter().enumerate() {
        let shared = register(pair, maker, prepare(pair, maker, first, EARLY, None));
        let shared = updates(pair, maker, &fees, shared);
        unanimous_dissolution(pair, maker, &shared);

        let shared = register(pair, maker, prepare(pair, maker, second, EARLY, None));
        early_dissolution(pair, maker, &shared);

        let shared = register(pair, maker, prepare(pair, maker, third, (0, 0), None));
        free_dissolution(pair, maker, &shared, "199.99900000");
    }

    let prepared = [0, 1].map(|maker| {
        let platform = Some(Platform::new(pair));
        let prepared = prepare(pair, maker, &inputs[maker][3], (0, 0), platform);
        pair.both_fail(
            "shared_register_prepare_evo",
            prepared.1.clone(),
            -8,
            "EvoNode shared registration requires the evo_shares deployment to be active",
        );
        prepared
    });
    pair.activate_evo_shares();
    for (maker, prepared) in prepared.into_iter().enumerate() {
        let shared = register(pair, maker, prepared);
        free_dissolution(pair, maker, &shared, "799.99900000");
    }
}

/// Both wallets' signatures for `tx`, each of the shares it owns.
fn sign_on_both(pair: &Pair, maker: usize, tx: &str, kind: &str) -> [Vec<Value>; 2] {
    [(maker, vec![0, 2]), (1 - maker, vec![1])].map(|(who, shares)| {
        let signed = pair.protx(who, "shared_sign", json!([tx]));
        assert_eq!(as_str(field(&signed, "type")), kind);
        let signatures = as_array(field(&signed, "signatures"));
        let signed: Vec<i64> =
            signatures.iter().map(|entry| as_i64(field(entry, "shareIndex"))).collect();
        assert_eq!(signed, shares, "node {who}");
        signatures
            .iter()
            .map(|entry| serde_json::from_str(&entry.write()).expect("a signature entry"))
            .collect()
    })
}

/// A masternode both wallets pay for, an EvoNode with `platform`, and the arguments of the
/// command that prepares its registration.
fn prepare(
    pair: &Pair,
    maker: usize,
    inputs: &[String; 2],
    early: (u32, u64),
    platform: Option<Platform>,
) -> (Shared, Vec<Value>) {
    let checker = 1 - maker;
    let holders = [maker, checker, maker];
    let refunds = holders.map(|who| pair.address(who));
    let mut shared = Shared {
        hash: String::new(),
        amounts: SHARES.map(|dash| match platform {
            Some(_) => 4 * dash,
            None => dash,
        }),
        early,
        platform,
        service: pair.service(),
        operator: pair.operator(),
        voting: pair.address(maker),
        owners: holders.map(|who| pair.address(who)),
        rewards: refunds.clone(),
        refunds,
    };
    shared.rewards[1] = pair.address(checker);

    let [(txid_a, vout_a), (txid_b, vout_b)] =
        [pair.coin(maker, &inputs[0]), pair.coin(checker, &inputs[1])];
    let change = [pair.address(maker), pair.address(checker)];
    let funding = pair.text(
        maker,
        "createrawtransaction",
        json!([
            [{"txid": txid_a, "vout": vout_a}, {"txid": txid_b, "vout": vout_b}],
            [{ change[0].as_str(): "0.9999" }, { change[1].as_str(): "0.9999" }],
        ]),
    );
    let mut table: Vec<Value> = (0..3)
        .map(|i| {
            json!({
                "amount": shared.amounts[i] * COIN,
                "ownerAddress": shared.owners[i],
                "refundAddress": shared.refunds[i],
            })
        })
        .collect();
    table[1]["rewardAddress"] = json!(shared.rewards[1]);
    let mut args = vec![
        json!(funding),
        json!(table),
        json!([shared.service]),
        json!(shared.operator.public),
        json!(shared.voting),
        json!(OPERATOR_REWARD),
        json!(early.0),
        json!(early.1 * COIN),
    ];
    if let Some(platform) = &shared.platform {
        args.extend(platform.args(3));
    }
    (shared, args)
}

/// Registers what [`prepare`] made: the maker prepares the transaction, both sign the terms, the
/// checker combines them, and both sign their inputs.
fn register(pair: &Pair, maker: usize, (mut shared, args): (Shared, Vec<Value>)) -> Shared {
    let checker = 1 - maker;
    let (command, dash) = match shared.platform {
        Some(_) => ("shared_register_prepare_evo", 4000),
        None => ("shared_register_prepare", 1000),
    };
    let prepared = pair.protx(maker, command, args);
    assert_eq!(as_i64(field(&prepared, "collateralIndex")), 2);
    assert_eq!(try_field(&prepared, "warning").is_some(), shared.early.1 == 0);
    let tx = as_str(field(&prepared, "tx"));

    let signatures = sign_on_both(pair, maker, tx, "registration");
    pair.both_fail(
        "shared_combine",
        json!([tx, signatures[0]]),
        -8,
        "a registration requires a signature from every share",
    );
    let combined = pair.protx_text(checker, "shared_combine", json!([tx, signatures.concat()]));
    let partly = pair.rpc(maker, "signrawtransactionwithwallet", json!([combined]));
    assert_eq!(field(&partly, "complete").get_bool(), Ok(false));
    let partly = as_str(field(&partly, "hex"));
    let signed = pair.rpc(checker, "signrawtransactionwithwallet", json!([partly]));
    assert_eq!(field(&signed, "complete").get_bool(), Ok(true));
    let tx = as_str(field(&signed, "hex"));
    shared.hash = pair.text(maker, "sendrawtransaction", json!([tx]));

    let info = pair.step(maker, &shared.hash, &shared.hash);
    shared.check(&info);
    assert_eq!(outpoint(&info), (shared.hash.clone(), 2));
    pair.collateral(&info, dash, None);
    pair.owned(maker, &shared.hash, [true, true, false, true]);
    pair.owned(checker, &shared.hash, [true, false, false, true]);
    let state = field(&info, "state");
    assert_eq!(as_i64(field(state, "PoSeBanHeight")), -1);
    assert_eq!(address(state, "core_p2p"), shared.service);
    if let Some(platform) = &shared.platform {
        platform.check(state);
    }
    shared
}

impl Shared {
    fn check(&self, info: &Json) {
        let kind = match self.platform {
            Some(_) => "Evo",
            None => "Regular",
        };
        assert_eq!(as_str(field(info, "type")), kind);
        assert_eq!(field(info, "operatorReward").write(), OPERATOR_REWARD.to_string());
        let state = field(info, "state");
        assert_eq!(as_i64(field(state, "earlyPeriodBlocks")), i64::from(self.early.0));
        assert_eq!(as_i64(field(state, "earlyPenalty")), (self.early.1 * COIN) as i64);
        assert_eq!(as_i64(field(state, "version")), 3);
        assert_eq!(as_str(field(state, "votingAddress")), self.voting);
        assert_eq!(as_str(field(state, "pubKeyOperator")), self.operator.public);
        let shares = as_array(field(state, "shares"));
        assert_eq!(shares.len(), SHARES.len());
        for (i, share) in shares.iter().enumerate() {
            assert_eq!(as_i64(field(share, "amount")), (self.amounts[i] * COIN) as i64);
            assert_eq!(as_str(field(share, "ownerAddress")), self.owners[i]);
            assert_eq!(as_str(field(share, "refundAddress")), self.refunds[i]);
            assert_eq!(as_str(field(share, "rewardAddress")), self.rewards[i]);
        }
    }
}

/// The checker moves its share's reward; then both change the operator and voting keys in a
/// transaction the maker pays for.
fn updates(pair: &Pair, maker: usize, fees: &[String; 2], mut shared: Shared) -> Shared {
    let checker = 1 - maker;
    pair.both_fail(
        "update_registrar",
        json!([shared.hash, "", "", ""]),
        -8,
        "masternode is shared; use protx shared_update_share or protx \
         shared_update_registrar_prepare",
    );
    pair.both_fail(
        "shared_update_share",
        json!([UNKNOWN, 1, fees[0], fees[0]]),
        -8,
        "shared masternode not found",
    );
    shared.rewards[1] = pair.address(checker);
    let args = json!([shared.hash, 1, shared.rewards[1], fees[checker]]);
    let txid = pair.protx_text(checker, "shared_update_share", args);
    shared.check(&pair.step(checker, &txid, &shared.hash));

    shared.operator = pair.operator();
    shared.voting = pair.address(maker);
    let args = json!([shared.hash, shared.operator.public, shared.voting, fees[maker]]);
    let prepared = pair.protx(maker, "shared_update_registrar_prepare", args);
    let tx = as_str(field(&prepared, "tx"));
    let signatures = sign_on_both(pair, maker, tx, "registrarUpdate").concat();
    pair.fails(
        checker,
        "shared_combine",
        json!([tx, signatures, true]),
        -4,
        "a shared registrar update must be combined by the wallet that funded it",
    );
    let txid = pair.protx_text(maker, "shared_combine", json!([tx, signatures, true]));
    let info = pair.step(maker, &txid, &shared.hash);
    shared.check(&info);
    assert!(as_i64(field(field(&info, "state"), "PoSeBanHeight")) > 0);
    shared
}

/// Every owner signs, so nobody pays the penalty of the early period. The checker sends it.
fn unanimous_dissolution(pair: &Pair, maker: usize, shared: &Shared) {
    let checker = 1 - maker;
    let prepared = pair.protx(maker, "shared_dissolve_prepare", json!([shared.hash, 0]));
    let tx = as_str(field(&prepared, "tx"));
    let signatures = sign_on_both(pair, maker, tx, "dissolution").concat();
    let args = json!([tx, signatures, true]);
    let txid = pair.protx_text(checker, "shared_combine", args);
    pair.removal(checker, &txid, &shared.hash);
    assert_eq!(received(pair, maker, &shared.refunds[0]), "499.99900000");
    assert_eq!(received(pair, checker, &shared.refunds[1]), "300.00000000");
    assert_eq!(received(pair, maker, &shared.refunds[2]), "200.00000000");
}

/// The checker leaves alone in the early period and pays the penalty to the other shares.
fn early_dissolution(pair: &Pair, maker: usize, shared: &Shared) {
    let checker = 1 - maker;
    pair.fails(
        checker,
        "shared_dissolve",
        json!([shared.hash, 0]),
        -5,
        "private key for the actor share's owner address not found in this wallet",
    );
    pair.fails(
        checker,
        "shared_dissolve",
        json!([shared.hash, 1, 100_000, true, false]),
        -8,
        "a unilateral dissolution during the early period must pay the penalty; pass submit=false \
         to build a standby for later",
    );
    let txid = pair.protx_text(checker, "shared_dissolve", json!([shared.hash, 1]));
    pair.removal(checker, &txid, &shared.hash);
    assert_eq!(received(pair, maker, &shared.refunds[0]), "535.71428571");
    assert_eq!(received(pair, checker, &shared.refunds[1]), "249.99900000");
    assert_eq!(received(pair, maker, &shared.refunds[2]), "214.28571429");
}

/// The maker leaves alone where no early period applies, and pays the fee alone.
fn free_dissolution(pair: &Pair, maker: usize, shared: &Shared, refund: &str) {
    let txid = pair.protx_text(maker, "shared_dissolve", json!([shared.hash, 2]));
    pair.removal(maker, &txid, &shared.hash);
    assert_eq!(received(pair, maker, &shared.refunds[2]), refund);
}

/// The confirmed DASH `address` of `who`'s wallet has received.
fn received(pair: &Pair, who: usize, address: &str) -> String {
    pair.rpc(who, "getreceivedbyaddress", json!([address])).write()
}
