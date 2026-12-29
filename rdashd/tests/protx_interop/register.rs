//! Registrations of masternodes and EvoNodes by `register_fund`, `register`, and
//! `register_prepare` with `register_submit`, under the rules before and after V24.

use serde_json::{Value, json};

use crate::common::net::{Json, as_array, as_i64, as_str, field, try_field};
use crate::nodes::{Operator, Pair, outpoint};

/// An EvoNode's Platform fields.
pub struct Platform {
    pub node_id: String,
    pub p2p: u16,
    pub https: u16,
}

impl Platform {
    pub fn new(pair: &Pair) -> Platform {
        Platform {
            node_id: pair.operator().public[..40].to_owned(),
            p2p: pair.port(),
            https: pair.port(),
        }
    }

    /// The fields as arguments: version 2 takes ports, version 3 lists of addresses.
    pub fn args(&self, version: i64) -> Vec<Value> {
        let endpoint = |port: u16| match version {
            2 => json!(port.to_string()),
            _ => json!([format!("127.0.0.1:{port}")]),
        };
        vec![json!(self.node_id), endpoint(self.p2p), endpoint(self.https)]
    }

    pub fn check(&self, state: &Json) {
        assert_eq!(as_str(field(state, "platformNodeID")), self.node_id);
        assert_eq!(address(state, "platform_p2p"), format!("127.0.0.1:{}", self.p2p));
        assert_eq!(address(state, "platform_https"), format!("127.0.0.1:{}", self.https));
    }
}

/// What a masternode's `protx info` must hold.
pub struct Masternode {
    pub service: String,
    pub owner: String,
    pub operator: Operator,
    pub voting: String,
    /// In percent.
    pub operator_reward: u32,
    /// Addresses and their parts of 10000.
    pub payouts: Vec<(String, i64)>,
    pub platform: Option<Platform>,
}

impl Masternode {
    /// A masternode with keys of `maker`'s wallet and one payout.
    pub fn new(pair: &Pair, maker: usize) -> Masternode {
        Masternode {
            service: pair.service(),
            owner: pair.address(maker),
            operator: pair.operator(),
            voting: pair.address(maker),
            operator_reward: 0,
            payouts: vec![(pair.address(maker), 10_000)],
            platform: None,
        }
    }

    /// The arguments every registration takes after its collateral.
    pub fn args(&self, version: i64) -> Vec<Value> {
        let mut args = vec![
            json!([self.service]),
            json!(self.owner),
            json!(self.operator.public),
            json!(self.voting),
            json!(self.operator_reward),
            payouts_arg(&self.payouts),
        ];
        if let Some(platform) = &self.platform {
            args.extend(platform.args(version));
        }
        args
    }

    pub fn check(&self, info: &Json, version: i64) {
        let kind = match self.platform {
            Some(_) => "Evo",
            None => "Regular",
        };
        assert_eq!(as_str(field(info, "type")), kind);
        assert_eq!(field(info, "operatorReward").write(), self.operator_reward.to_string());
        let state = field(info, "state");
        assert_eq!(as_i64(field(state, "version")), version);
        assert_eq!(as_str(field(state, "ownerAddress")), self.owner);
        assert_eq!(as_str(field(state, "votingAddress")), self.voting);
        assert_eq!(as_str(field(state, "pubKeyOperator")), self.operator.public);
        assert_eq!(as_i64(field(state, "PoSeBanHeight")), -1);
        assert_eq!(address(state, "core_p2p"), self.service);
        assert_eq!(payouts(state), self.payouts);
        if let Some(platform) = &self.platform {
            platform.check(state);
        }
    }
}

/// One payout as an address, several as a list.
pub fn payouts_arg(payouts: &[(String, i64)]) -> Value {
    match payouts {
        [(address, 10_000)] => json!(address),
        _ => payouts
            .iter()
            .map(|(address, reward)| json!({"address": address, "reward": reward}))
            .collect(),
    }
}

fn payouts(state: &Json) -> Vec<(String, i64)> {
    if let Some(address) = try_field(state, "payoutAddress") {
        return vec![(as_str(address).to_owned(), 10_000)];
    }
    as_array(field(state, "payouts"))
        .iter()
        .map(|payout| {
            (as_str(field(payout, "address")).to_owned(), as_i64(field(payout, "reward")))
        })
        .collect()
}

/// The first address a state lists for `purpose`.
pub fn address<'a>(state: &'a Json, purpose: &str) -> &'a str {
    as_str(&as_array(field(field(state, "addresses"), purpose))[0])
}

/// The suffix of an EvoNode's commands and the collateral in DASH, for each type of masternode.
const TYPES: [(&str, u32); 2] = [("", 1000), ("_evo", 4000)];

/// The addresses one maker's registrations of one type under one version spend from.
struct Coins {
    /// Pays `register_fund`.
    funded: String,
    /// The collateral of `register`, in the maker's wallet.
    collateral: String,
    /// The collateral of `register_prepare`, in the other node's wallet.
    foreign: String,
    fees: String,
}

impl Coins {
    fn new(pair: &Pair, maker: usize) -> Coins {
        Coins {
            funded: pair.address(maker),
            collateral: pair.address(maker),
            foreign: pair.address(1 - maker),
            fees: pair.address(maker),
        }
    }
}

pub fn flow(pair: &Pair) {
    let versions = [2, 3];
    let coins = versions.map(|_| [0, 1].map(|maker| TYPES.map(|_| Coins::new(pair, maker))));
    // Paid at once, before a collateral exists that a later payment could select.
    for who in [0, 1] {
        let mut payments = Vec::new();
        for makers in &coins {
            for (i, (_, dash)) in TYPES.into_iter().enumerate() {
                let own = &makers[who][i];
                payments.extend([
                    (own.funded.as_str(), dash + 1),
                    (&own.collateral, dash),
                    (&own.fees, 10),
                    (&makers[1 - who][i].foreign, dash),
                ]);
            }
        }
        pair.fund(who, &payments);
    }
    for (makers, version) in coins.iter().zip(versions) {
        if version == 3 {
            pair.activate_v24();
        }
        for (maker, types) in makers.iter().enumerate() {
            refusals(pair, maker, &types[0], version);
            for (coins, (suffix, dash)) in types.iter().zip(TYPES) {
                registrations(pair, maker, coins, version, suffix, dash);
            }
        }
    }
}

fn registrations(pair: &Pair, maker: usize, coins: &Coins, version: i64, suffix: &str, dash: u32) {
    let checker = 1 - maker;
    let evo = !suffix.is_empty();
    let new = || {
        let mut masternode = Masternode::new(pair, maker);
        masternode.platform = evo.then(|| Platform::new(pair));
        masternode
    };
    let command = |name: &str| format!("{name}{suffix}");

    let mut masternode = new();
    masternode.operator_reward = 10;
    let collateral = pair.address(maker);
    let args = |masternode: &Masternode| {
        [vec![json!(collateral)], masternode.args(version), vec![json!(coins.funded)]].concat()
    };
    if version == 3 {
        let several = vec![(pair.address(maker), 7_500), (pair.address(checker), 2_500)];
        let single = std::mem::replace(&mut masternode.payouts, several);
        if evo {
            let args = args(&masternode);
            pair.fails(maker, "register_fund_evo", args, -1, "bad-protx-payouts-evo");
            masternode.payouts = single;
        }
    }
    let hash = pair.protx_text(maker, &command("register_fund"), args(&masternode));
    let info = pair.step(maker, &hash, &hash);
    masternode.check(&info, version);
    pair.collateral(&info, dash, Some(&collateral));
    pair.owned(maker, &hash, [true; 4]);
    pair.owned(checker, &hash, [false, false, false, masternode.payouts.len() > 1]);

    let masternode = new();
    let coin = pair.coin(maker, &coins.collateral);
    let args = [
        vec![json!(coin.0), json!(coin.1)],
        masternode.args(version),
        vec![json!(coins.fees), json!(false)],
    ];
    let tx = pair.protx_text(maker, &command("register"), args.concat());
    let decoded = pair.rpc(checker, "decoderawtransaction", json!([tx]));
    let txid = as_str(field(&decoded, "txid"));
    for who in [maker, checker] {
        assert!(!pair.in_mempool(who, txid), "node {who} has a transaction nobody sent");
    }
    let hash = pair.text(checker, "sendrawtransaction", json!([tx]));
    assert_eq!(hash, txid);
    let info = pair.step(maker, &hash, &hash);
    masternode.check(&info, version);
    assert_eq!(outpoint(&info), coin);
    pair.collateral(&info, dash, Some(&coins.collateral));
    pair.owned(maker, &hash, [true; 4]);
    pair.owned(checker, &hash, [false; 4]);

    let masternode = new();
    let coin = pair.coin(checker, &coins.foreign);
    let args =
        [vec![json!(coin.0), json!(coin.1)], masternode.args(version), vec![json!(coins.fees)]];
    let prepared = pair.protx(maker, &command("register_prepare"), args.concat());
    assert_eq!(as_str(field(&prepared, "collateralAddress")), coins.foreign);
    let (tx, message) = (as_str(field(&prepared, "tx")), as_str(field(&prepared, "signMessage")));
    let sign = |address: &str| pair.text(checker, "signmessage", json!([address, message]));
    let wrong = sign(&pair.address(checker));
    pair.fails(maker, "register_submit", json!([tx, wrong]), -1, "bad-protx-sig");
    let hash = pair.protx_text(maker, "register_submit", json!([tx, sign(&coins.foreign)]));
    let info = pair.step(maker, &hash, &hash);
    masternode.check(&info, version);
    assert_eq!(outpoint(&info), coin);
    pair.collateral(&info, dash, Some(&coins.foreign));
    pair.owned(maker, &hash, [true, true, false, true]);
    pair.owned(checker, &hash, [false, false, true, false]);
}

/// Calls that fail before anything is sent, the same on both nodes.
fn refusals(pair: &Pair, maker: usize, coins: &Coins, version: i64) {
    let masternode = Masternode::new(pair, maker);
    let [service, owner, operator, voting, reward, payout] =
        <[Value; 6]>::try_from(masternode.args(version)).expect("six arguments");
    let collateral = json!(pair.address(maker));
    let args = |collateral: &Value, payouts: &Value, fees: &str| {
        json!([collateral, service, owner, operator, voting, reward, payouts, fees])
    };

    pair.both_fail(
        "register_fund",
        args(&json!("nowhere"), &payout, &coins.fees),
        -5,
        "invalid collateral address: nowhere",
    );
    let (payouts, error) = match version {
        2 => (
            json!([{"address": payout, "reward": 10_000}]),
            "payouts array requires provider transaction version 3",
        ),
        _ => (json!([]), "payouts must contain at least one entry"),
    };
    pair.both_fail("register_fund", args(&collateral, &payouts, &coins.fees), -8, error);
    let empty = pair.address(maker);
    pair.both_fail(
        "register_fund",
        args(&collateral, &payout, &empty),
        -32603,
        &format!("No funds at specified address {empty}"),
    );
}
