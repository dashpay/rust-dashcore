//! Masternode stories of the PRD (§2), each a comparison of rdashd's wallet commands with dashd
//! v24's: registrations of every kind (US-MN-02, US-MN-16, US-PLAT-01), the wallets that hold one
//! of a masternode's keys (US-MN-17), updates and the end of a ban (US-MN-05, US-MN-06), and
//! shared masternodes (US-SHR-01, -02, -05, -06). `common::both` keeps the two nodes alike.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::cell::Cell;

use common::both::{Both, Coin, Kind, NOBODY, OTHER_PHRASE, PHRASE, outpoints};
use common::mine::hex;
use common::net::{Json, as_array, as_i64, as_str, field, try_field};
use dash_testkit::keys::derive_basic_bls_key;
use serde_json::{Value, json};

/// The first height under V24's rules, a multiple of the deployment's window.
const V24_HEIGHT: i64 = 300;

/// The first height at which an EvoNode may have shared collateral, as [`V24_HEIGHT`].
const EVO_SHARES_HEIGHT: i64 = 400;

/// The blocks that pay the tests, before V20 lowers the reward from 500 DASH.
const REWARDS: u32 = 68;

/// Each type's suffix of the commands' names and its collateral in DASH.
const TYPES: [(&str, u32); 2] = [("", 1000), ("_evo", 4000)];

/// The secret key at `m/9'/5'/3'/3'/0'` of a phrase, and its public key in the legacy and the basic
/// encoding.
// key-wallet/src/tests/masternode_key_tests.rs derives it from the phrase, as dashj does.
const FROM_SEED: (&str, [&str; 2]) = (
    "0461b8370ac28e7d7c453ab769d6edc97e9a79e400ae100bfbbf7ea9d834fd2c",
    [
        "8efa464e7d58cfd90f3bb1bac18598928ffc7c112d4c64455c0ec72915fcab770a402c439ccc728288f3369ebbd530a5",
        "aefa464e7d58cfd90f3bb1bac18598928ffc7c112d4c64455c0ec72915fcab770a402c439ccc728288f3369ebbd530a5",
    ],
);

const COIN: u64 = 100_000_000;

/// Longer than a miner waits for a transaction's InstantSend lock.
const INSTANT_SEND_SECS: u64 = 601;

/// The version of a provider transaction, by the rules it needs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    /// Before V24, from the `_legacy` commands.
    Legacy = 1,
    /// Before V24.
    Basic = 2,
    Extended = 3,
}

/// An operator's keys in hex. It has no `Debug`, so that no output shows the secret key.
struct Operator {
    secret: String,
    public: String,
}

/// An EvoNode's Platform fields.
struct Platform {
    node_id: String,
    ports: [u16; 2],
}

impl Platform {
    fn args(&self, version: Version) -> Vec<Value> {
        let [p2p, https] = self.ports.map(|port| match version {
            Version::Extended => json!([format!("127.0.0.1:{port}")]),
            _ => json!(port.to_string()),
        });
        vec![json!(self.node_id), p2p, https]
    }
}

struct Twins {
    both: Both,
    operators: Cell<u32>,
    ports: Cell<u16>,
}

impl Twins {
    /// The chain has [`REWARDS`] coins of `bank`'s wallet, and V24 is not active.
    fn start(options: &[&str]) -> Twins {
        let [v24, shares] = [("v24", V24_HEIGHT), ("evo_shares", EVO_SHARES_HEIGHT)]
            .map(|(name, height)| format!("-vbparams={name}:0:999999999999:{height}:10:8:6:5:0"));
        let chain = [
            "-keypool=20",
            "-dip3params=2:2",
            "-testactivationheight=v20@170",
            "-testactivationheight=mn_rr@170",
            &v24,
            &shares,
        ];
        let twins = Twins {
            both: Both::start(&[&chain, options].concat()),
            operators: Cell::new(0),
            ports: Cell::new(20_000),
        };
        twins.both.restore("bank", Kind::Descriptors, PHRASE);
        let address = twins.both.address("bank", "rewards");
        twins.both.mine(REWARDS, &address);
        twins.both.mine(100, NOBODY);
        twins
    }

    /// `bank` pays each address its DASH, in one block; the coins in the same order.
    fn pay(&self, payments: &[(&str, u32)]) -> Vec<Coin> {
        let rewards = self.both.ok("bank", "getaddressesbylabel", json!(["rewards"]));
        let Json::Obj(rewards) = rewards else {
            panic!("the addresses of a label are an object")
        };
        let coins = self.both.coins("bank", &rewards[0].0);
        let paid: u32 = payments.iter().map(|(_, dash)| dash).sum();
        let left = 500 * coins.len() as u32 - paid - 1;
        let outputs: Vec<_> = payments
            .iter()
            .chain([&(NOBODY, left)])
            .map(|&(address, dash)| json!({ address: dash }))
            .collect();
        let tx = self.both.signed("bank", &coins, json!(outputs));
        let txid = self.land(&tx);
        (0..payments.len() as i64)
            .map(|vout| Coin {
                txid: txid.clone(),
                vout,
            })
            .collect()
    }

    /// Every node takes `tx` into its mempool, and a block has it.
    fn land(&self, tx: &str) -> String {
        let txid = self.both.send_raw(tx);
        self.confirm(&txid);
        txid
    }

    /// A block has `txid`, which the miner has in its mempool.
    // `generateblock` takes no provider transaction: its coinbase has the list without it.
    fn confirm(&self, txid: &str) {
        self.both.later(INSTANT_SEND_SECS);
        let block = self.both.mine(1, NOBODY).pop().expect("a block");
        let block = self.both.ok("", "getblock", json!([block]));
        assert!(as_array(field(&block, "tx")).iter().any(|tx| as_str(tx) == txid), "{txid}");
    }

    /// Mines until the next block's height is `next`.
    fn mine_before(&self, next: i64) {
        let height = self.height();
        assert!(height < next, "the chain is at {height} already");
        if height < next - 1 {
            self.both.mine((next - 1 - height) as u32, NOBODY);
        }
    }

    fn height(&self) -> i64 {
        self.both.miner.block_count()
    }

    fn port(&self) -> u16 {
        self.ports.set(self.ports.get() + 1);
        self.ports.get()
    }

    fn service(&self) -> String {
        format!("127.0.0.1:{}", self.port())
    }

    fn platform(&self) -> Platform {
        Platform {
            node_id: self.operator(Version::Basic).public[..40].to_owned(),
            ports: [self.port(), self.port()],
        }
    }

    /// An operator key no other masternode of the test has.
    fn operator(&self, version: Version) -> Operator {
        self.operators.set(self.operators.get() + 1);
        let key = derive_basic_bls_key(&[0x57; 32], self.operators.get());
        self.operator_of(hex(key.sk.as_bytes()), version)
    }

    fn operator_of(&self, secret: String, version: Version) -> Operator {
        let legacy = version == Version::Legacy;
        let params = if legacy {
            json!(["fromsecret", secret, true])
        } else {
            json!(["fromsecret", secret])
        };
        let keys = self.both.ok("", "bls", params);
        Operator {
            public: as_str(field(&keys, "public")).to_owned(),
            secret,
        }
    }

    fn protx(&self, wallet: &str, command: &str, args: Value) -> Json {
        self.both.ok(wallet, "protx", params(command, args))
    }

    fn protx_text(&self, wallet: &str, command: &str, args: Value) -> String {
        as_str(&self.protx(wallet, command, args)).to_owned()
    }

    fn refused(&self, wallet: &str, command: &str, args: Value, reason: &str) {
        self.both.refused(wallet, "protx", params(command, args), reason);
    }

    /// What each node makes of a command that adds inputs and change: dashd's transaction, then
    /// rdashd's. Core puts the change at a random place, so everything but the order of the outputs
    /// and what depends on it is the same, and so is the rest of the reply.
    #[track_caller]
    fn built(&self, wallet: &str, command: &str, args: Value) -> [String; 2] {
        self.prepared(wallet, command, args).each_ref().map(transaction)
    }

    /// As [`Twins::built`]; the whole replies.
    #[track_caller]
    fn prepared(&self, wallet: &str, command: &str, args: Value) -> [Json; 2] {
        let params = params(command, args);
        let replies = self.both.nodes.each_ref().map(|node| {
            Both::ask(node, wallet, "protx", &params).unwrap_or_else(|e| panic!("{command}: {e:?}"))
        });
        let [theirs, ours] = replies.each_ref().map(|reply| {
            let rest = without(reply, &["tx"]);
            (self.normal(&transaction(reply)), rest.map(|rest| rest.write()))
        });
        assert_eq!(ours, theirs, "rdashd's {command}, then dashd's");
        replies
    }

    /// The arguments of `register_submit` for a reply of `register_prepare`; `bank` has the
    /// collateral.
    fn sign_registration(&self, prepared: &Json) -> Value {
        let [tx, address, message] =
            ["tx", "collateralAddress", "signMessage"].map(|key| as_str(field(prepared, key)));
        let signature = self.both.text("bank", "signmessage", json!([address, message]));
        json!([tx, signature])
    }

    /// `tx` as both nodes decode it, without the input scripts and with its outputs sorted.
    fn normal(&self, tx: &str) -> String {
        let tx = self.both.ok("", "decoderawtransaction", json!([tx]));
        let mut outputs = as_array(field(&tx, "vout")).to_vec();
        let mut dropped = vec!["txid", "hash", "size", "vsize", "weight", "vin", "vout", "hex"];
        let mut lines = Vec::new();
        for input in as_array(field(&tx, "vin")) {
            lines.push(without(input, &["scriptSig"]).expect("an input").write());
        }
        if let Some(payload) = try_field(&tx, "proRegTx") {
            // The registration's own collateral is one of the outputs in random order.
            if as_str(field(payload, "collateralHash")) == "0".repeat(64) {
                let index = as_i64(field(payload, "collateralIndex")) as usize;
                lines.push(format!("collateral {}", field(&outputs[index], "value").write()));
                lines.push(without(payload, &["collateralIndex"]).expect("a payload").write());
                dropped.extend(["proRegTx", "extraPayload"]);
            }
        }
        for output in &mut outputs {
            *output = without(output, &["n"]).expect("an output");
        }
        outputs.sort_by_cached_key(Json::write);
        lines.extend(outputs.iter().map(Json::write));
        lines.push(without(&tx, &dropped).expect("a transaction").write());
        lines.join("\n")
    }

    /// The masternode as each of `wallets` sees it, and their lists. Returns what the first tells.
    #[track_caller]
    fn compare(&self, wallets: &[&str], hash: &str) -> Json {
        for kind in ["registered", "valid"] {
            self.protx("bank", "list", json!([kind]));
            self.protx("bank", "list", json!([kind, true]));
        }
        let mut infos = wallets.iter().map(|wallet| {
            self.protx(wallet, "list", json!(["wallet"]));
            self.protx(wallet, "list", json!(["wallet", true]));
            self.protx(wallet, "info", json!([hash]))
        });
        let first = infos.next().expect("a wallet");
        infos.for_each(drop);
        first
    }

    fn listed(&self, wallet: &str, kind: &str, hash: &str) -> bool {
        let list = self.protx(wallet, "list", json!([kind]));
        as_array(&list).iter().any(|entry| as_str(entry) == hash)
    }
}

/// The parameters of `protx command`.
fn params(command: &str, args: Value) -> Value {
    let Value::Array(mut params) = args else {
        panic!("protx {command}: the arguments are not a list")
    };
    params.insert(0, json!(command));
    Value::Array(params)
}

/// `tx` with another payload than its legacy registration, whose length takes one byte.
fn with_payload(tx: &str, payload: &str) -> String {
    let starts = |at: &usize| {
        let len = tx.len() / 2 - at - 1;
        len < 0xfd && tx[2 * at..].starts_with(&format!("{len:02x}010000000000"))
    };
    let at = (0..tx.len() / 2).rev().find(starts).expect("a payload of version 1");
    format!("{}{:02x}{payload}", &tx[..2 * at], payload.len() / 2)
}

/// The transaction of a reply, which is all of it or its `tx`.
fn transaction(reply: &Json) -> String {
    let tx = match reply {
        Json::Str(tx) => tx,
        reply => as_str(field(reply, "tx")),
    };
    tx.to_owned()
}

/// `value` without the fields `dropped`; nothing when it is no object.
fn without(value: &Json, dropped: &[&str]) -> Option<Json> {
    let Json::Obj(fields) = value else {
        return None;
    };
    let left = fields.iter().filter(|(key, _)| !dropped.contains(&key.as_str()));
    Some(Json::Obj(left.cloned().collect()))
}

fn value(json: &Json) -> Value {
    serde_json::from_str(&json.write()).expect("JSON")
}

fn state<'a>(info: &'a Json, key: &str) -> &'a Json {
    field(field(info, "state"), key)
}

/// The wallets that hold one kind of a masternode's keys each, and the flag that tells of it.
const ROLES: [(&str, &str, &str); 4] = [
    ("owner", OTHER_PHRASE, "hasOwnerKey"),
    (
        "voting",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "hasVotingKey",
    ),
    ("payout", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "ownsPayeeScript"),
    (
        "collateral",
        "enemy check owner stumble unaware debris suffer peanut good fabric bleak outside",
        "ownsCollateral",
    ),
];

const KINDS: [Kind; 2] = [Kind::Descriptors, Kind::Legacy];

fn role_wallet(role: &str, kind: Kind) -> String {
    format!("{role}-{kind:?}")
}

/// A new address of `role`'s two wallets, which have the same keys.
fn role_address(both: &Both, role: &str) -> String {
    let [address, legacy] = KINDS.map(|kind| both.address(&role_wallet(role, kind), ""));
    assert_eq!(address, legacy);
    address
}

/// The arguments every registration takes after its collateral, with the keys of [`ROLES`].
fn registration(t: &Twins, version: Version, operator: &Operator, evo: bool) -> Vec<Value> {
    let [owner, voting, payout] =
        ["owner", "voting", "payout"].map(|role| role_address(&t.both, role));
    let payouts = match version {
        Version::Extended => json!([
            {"address": payout, "reward": 7500},
            {"address": NOBODY, "reward": 2500},
        ]),
        _ => json!(payout),
    };
    let mut args = vec![
        json!([t.service()]),
        json!(owner),
        json!(operator.public),
        json!(voting),
        json!("12.34"),
        payouts,
    ];
    if evo {
        args.extend(t.platform().args(version));
    }
    args
}

/// US-MN-02, US-MN-16, US-MN-17, US-PLAT-01: both wallets make the same registration with every
/// command, before and after V24; both nodes take rdashd's and dashd's; and a wallet with any one
/// of the masternode's keys tells the same of it. The first operator key is one from a seed.
#[test]
fn registrations_and_the_wallets_that_watch_them() {
    let t = Twins::start(&["-deprecatedrpc=legacy_mn"]);
    let both = &t.both;
    for (role, phrase, _) in ROLES {
        for kind in KINDS {
            both.restore(&role_wallet(role, kind), kind, phrase);
        }
    }
    let watchers: Vec<_> = ROLES
        .iter()
        .flat_map(|(role, ..)| KINDS.map(|kind| role_wallet(role, kind)))
        .chain(["bank".to_owned()])
        .collect();
    let watchers: Vec<_> = watchers.iter().map(String::as_str).collect();

    let runs = [
        (Version::Legacy, "_legacy", 1000),
        (Version::Basic, "", 1000),
        (Version::Basic, "_evo", 4000),
        (Version::Extended, "", 1000),
        (Version::Extended, "_evo", 4000),
    ];
    // Paid at once, before a collateral exists that a later payment could select.
    let addresses = runs.map(|_| [(); 3].map(|()| both.address("bank", "")));
    let [fees, late_fees] = [(); 2].map(|()| both.address("bank", ""));
    let owner_fees = role_address(both, "owner");
    let mut payments = vec![(fees.as_str(), 1), (&late_fees, 1), (&owner_fees, 1)];
    for ([funds, collateral, second], (.., dash)) in addresses.iter().zip(runs) {
        payments.extend([(funds.as_str(), dash + 1), (collateral, dash), (second, dash)]);
    }
    let coins = t.pay(&payments);

    let mut hashes: Vec<String> = Vec::new();
    // A registration made before V24 and never sent, and the arguments of its command.
    let mut late: Option<(String, Vec<Value>)> = None;
    for (i, (version, suffix, _)) in runs.into_iter().enumerate() {
        if version == Version::Extended && t.height() < V24_HEIGHT {
            t.mine_before(V24_HEIGHT);
            let (tx, args) = late.take().expect("the first run's");
            let reason = "bad-protx-version-disallowed";
            both.refused("", "sendrawtransaction", json!([tx, 0]), reason);
            let reply = both.ok("", "testmempoolaccept", json!([[tx], 0]));
            assert_eq!(as_str(field(&as_array(&reply)[0], "reject-reason")), reason);
            t.refused(
                "bank",
                "register_legacy",
                json!([&args[..], &[json!(false)]].concat()),
                reason,
            );
            // The preparation asks no rules; the transaction is refused once it is signed.
            for prepared in t.prepared("bank", "register_prepare_legacy", json!(args)) {
                t.refused("bank", "register_submit", t.sign_registration(&prepared), reason);
            }
            let operator = t.operator(Version::Legacy);
            let args = [
                vec![json!(role_address(both, "collateral"))],
                registration(&t, Version::Legacy, &operator, false),
                vec![json!(addresses[i][0]), json!(false)],
            ];
            t.refused("bank", "register_fund_legacy", json!(args.concat()), reason);
            let list = json!([{"address": NOBODY, "reward": 10_000}]);
            let reason = "payouts array requires provider transaction version 3";
            let mut args = args.concat();
            args[6] = list.clone();
            t.refused("bank", "register_fund_legacy", json!(args), reason);
            let update = json!([hashes[0], operator.public, "", list, owner_fees, false]);
            t.refused("bank", "update_registrar_legacy", update, reason);

            // A legacy masternode may still have a legacy update, a basic one may not.
            let update = |hash: &str| json!([hash, operator.public, "", "", owner_fees, false]);
            for kind in KINDS {
                let (owner, command) = (role_wallet("owner", kind), "update_registrar_legacy");
                t.built(&owner, command, update(&hashes[0]));
                t.refused(&owner, command, update(&hashes[1]), "bad-protx-version-downgrade");
            }
        }
        let evo = suffix == "_evo";
        if version == Version::Extended && evo {
            // Several payouts of an EvoNode need this too.
            t.mine_before(EVO_SHARES_HEIGHT);
        }
        let command = |name: &str| format!("{name}{suffix}");
        let operator = if i == 1 {
            let (secret, [legacy, basic]) = FROM_SEED;
            assert_eq!(t.operator_of(secret.into(), Version::Legacy).public, legacy);
            let operator = t.operator_of(secret.into(), Version::Basic);
            assert_eq!(operator.public, basic);
            operator
        } else {
            t.operator(version)
        };

        let collateral = role_address(both, "collateral");
        let args = [
            vec![json!(collateral)],
            registration(&t, version, &operator, evo),
            vec![json!(addresses[i][0]), json!(false)],
        ];
        let txs = t.built("bank", &command("register_fund"), json!(args.concat()));
        let hash = t.land(&txs[i % 2]);
        let info = t.compare(&watchers, &hash);
        assert_eq!(as_i64(state(&info, "version")), version as i64);
        assert_eq!(field(&info, "operatorReward").write(), "12.34");
        for (role, _, flag) in ROLES {
            for wallet in KINDS.map(|kind| role_wallet(role, kind)) {
                let info = t.protx(&wallet, "info", json!([hash]));
                let Json::Obj(flags) = field(&info, "wallet") else {
                    panic!("the wallet part is an object")
                };
                let set: Vec<_> = flags
                    .iter()
                    .filter(|(_, value)| value.get_bool() == Ok(true))
                    .map(|(key, _)| key.as_str())
                    .collect();
                assert_eq!(set, [flag], "{wallet}");
                assert!(t.listed(&wallet, "wallet", &hash), "{wallet}");
            }
        }
        assert!(!t.listed("bank", "wallet", &hash));
        hashes.push(hash);

        // The two coins of the collateral's size, after the three fees' coins and this run's funds.
        let [first, second] = [3 * i + 4, 3 * i + 5].map(|at| &coins[at]);
        let external = |coin: &Coin, fees: &str| {
            [
                vec![json!(coin.txid), json!(coin.vout)],
                registration(&t, version, &t.operator(version), evo),
                vec![json!(fees)],
            ]
            .concat()
        };
        let args = json!(external(first, &fees));
        let prepared = t.prepared("bank", &command("register_prepare"), args);
        let prepared = &prepared[(i + 1) % 2];
        assert_eq!(as_str(field(prepared, "collateralAddress")), addresses[i][1]);
        if version == Version::Legacy {
            let mut args = external(first, &fees);
            let mut spelled = |first: &str, rest: &str| {
                args[4] = json!(format!("{first}{rest}"));
                json!(args)
            };
            // Flags that Core drops, on a key and on its negative; `x` past the prime; `x` of 1, off
            // the curve.
            let (_, [key, _]) = FROM_SEED;
            let past = "ff".repeat(47);
            let one = format!("{}01", "00".repeat(46));
            for (first, rest) in [
                ("ae", &key[2..]),
                ("4e", &key[2..]),
                ("6e", &key[2..]),
                ("1f", &past),
                ("9f", &past),
                ("00", &one),
                ("80", &one),
            ] {
                t.prepared("bank", "register_prepare_legacy", spelled(first, rest));
            }
            for first in ["ce", "ee"] {
                let args = spelled(first, &key[2..]);
                let reason = "must be a valid BLS public key";
                t.refused("bank", "register_prepare_legacy", args, reason);
            }

            let mut signed = t.sign_registration(prepared);
            let tx = as_str(field(prepared, "tx")).to_owned();
            for (payload, reason) in [
                ("0400", "bad-protx-version"),
                ("0000", "bad-protx-version"),
                ("040000", "transaction payload not deserializable"),
            ] {
                signed[0] = json!(with_payload(&tx, payload));
                t.refused("bank", "register_submit", signed.clone(), reason);
            }
        }
        let hash = t.protx_text("bank", "register_submit", t.sign_registration(prepared));
        both.relay("bank", &hash);
        t.confirm(&hash);
        t.compare(&watchers, &hash);
        assert!(t.listed("bank", "wallet", &hash));

        let fees = if version == Version::Legacy {
            &late_fees
        } else {
            &fees
        };
        let args = external(second, fees);
        let submit = json!([&args[..], &[json!(false)]].concat());
        let txs = t.built("bank", &command("register"), submit);
        if version == Version::Legacy {
            late = Some((txs[1].clone(), args));
        } else {
            let hash = t.land(&txs[(i + 1) % 2]);
            t.compare(&watchers, &hash);
        }
    }
    t.both.stop();
}

/// US-MN-05, US-MN-06, US-MN-16, US-PLAT-01: both wallets make the same updates. A new operator key
/// bans the masternode, and the operator's next update ends the ban alike whichever node made it.
#[test]
fn updates_and_the_end_of_a_ban() {
    let t = Twins::start(&["-deprecatedrpc=legacy_mn"]);
    let both = &t.both;
    let runs = [
        (Version::Legacy, 0),
        (Version::Basic, 0),
        (Version::Basic, 1),
        (Version::Extended, 0),
        (Version::Extended, 1),
    ];
    let addresses = runs.map(|_| [(); 2].map(|()| both.address("bank", "")));
    let payments: Vec<_> = addresses
        .iter()
        .zip(runs)
        .flat_map(|([funds, fees], (_, evo))| [(funds.as_str(), TYPES[evo].1 + 1), (fees, 1)])
        .collect();
    t.pay(&payments);

    for ([funds, fees], (version, evo)) in addresses.iter().zip(runs) {
        if version == Version::Extended && t.height() < V24_HEIGHT {
            t.mine_before(V24_HEIGHT);
        }
        let legacy = if version == Version::Legacy {
            "_legacy"
        } else {
            ""
        };
        let suffix = TYPES[evo].0;
        let own = || both.address("bank", "");
        let mut operator = t.operator(version);
        let mut args = vec![
            json!(own()),
            json!([t.service()]),
            json!(own()),
            json!(operator.public),
            json!(own()),
            json!(10),
            json!(own()),
        ];
        if evo == 1 {
            args.extend(t.platform().args(version));
        }
        args.extend([json!(funds), json!(false)]);
        let command = format!("register_fund{legacy}{suffix}");
        let hash = t.land(&t.built("bank", &command, json!(args))[0]);
        t.compare(&["bank"], &hash);

        for maker in [0, 1] {
            let new = t.operator(version);
            let args = json!([hash, new.public, own(), "", fees, false]);
            let command = format!("update_registrar{legacy}");
            let txs = t.built("bank", &command, args);
            t.land(&txs[maker]);
            let banned = t.compare(&["bank"], &hash);
            assert_eq!(as_i64(state(&banned, "PoSeBanHeight")), t.height());
            assert_eq!(as_str(state(&banned, "pubKeyOperator")), new.public);
            assert!(!t.listed("bank", "valid", &hash));

            let service = |secret: &str| {
                let mut args = vec![json!(hash), json!([t.service()]), json!(secret)];
                if evo == 1 {
                    args.extend(t.platform().args(version));
                }
                args.extend([json!(own()), json!(fees), json!(false)]);
                json!(args)
            };
            let command = format!("update_service{suffix}");
            let reason = "the operator key does not belong to the registered public key";
            t.refused("bank", &command, service(&operator.secret), reason);
            operator = new;
            let txs = t.built("bank", &command, service(&operator.secret));
            both.mine(5, NOBODY);
            t.land(&txs[maker]);
            let revived = t.compare(&["bank"], &hash);
            assert_eq!(as_i64(state(&revived, "PoSeBanHeight")), -1);
            assert_eq!(as_i64(state(&revived, "PoSePenalty")), 0);
            assert_eq!(as_i64(state(&revived, "PoSeRevivedHeight")), t.height());
            assert!(t.listed("bank", "valid", &hash));
        }

        let payouts = match version {
            Version::Extended => json!([
                {"address": own(), "reward": 6000},
                {"address": own(), "reward": 4000},
            ]),
            _ => json!(own()),
        };
        let args = json!([hash, "", own(), payouts, fees, false]);
        let command = format!("update_registrar{legacy}");
        if version == Version::Extended && evo == 1 {
            t.refused("bank", &command, args.clone(), "bad-protx-payouts-evo");
            t.mine_before(EVO_SHARES_HEIGHT);
        }
        let txs = t.built("bank", &command, args);
        t.land(&txs[1]);
        let info = t.compare(&["bank"], &hash);
        assert_eq!(as_i64(state(&info, "PoSeBanHeight")), -1);

        let args = json!([hash, operator.secret, 2, fees, false]);
        let txs = t.built("bank", "revoke", args);
        t.land(&txs[1]);
        let info = t.compare(&["bank"], &hash);
        assert_eq!(as_i64(state(&info, "revocationReason")), 2);
        assert_eq!(as_i64(state(&info, "PoSeBanHeight")), t.height());
    }
    t.both.stop();
}

/// The shares of a regular masternode in DASH; an EvoNode's are four times as much. `bank` owns the
/// first and the last, `friend` the other.
const SHARES: [u64; 3] = [500, 300, 200];
const HOLDERS: [&str; 3] = ["bank", "friend", "bank"];

struct Shared {
    hash: String,
    refunds: [String; 3],
    rewards: [String; 3],
}

/// Both wallets' signatures for `tx`, compared with their terms and warnings.
fn sign(t: &Twins, tx: &str, kind: &str, warned: bool) -> Vec<Value> {
    ["bank", "friend"]
        .into_iter()
        .flat_map(|wallet| {
            let signed = t.protx(wallet, "shared_sign", json!([tx]));
            assert_eq!(as_str(field(&signed, "type")), kind);
            assert_eq!(try_field(&signed, "warning").is_some(), warned, "{kind}");
            assert!(matches!(field(&signed, "terms"), Json::Obj(terms) if !terms.is_empty()));
            as_array(field(&signed, "signatures")).iter().map(value).collect::<Vec<_>>()
        })
        .collect()
}

/// `bank` and `friend` register a masternode they both pay for, an EvoNode with `platform`.
fn share(t: &Twins, coins: &[Coin], early: (u32, u64), platform: Option<Platform>) -> Shared {
    let both = &t.both;
    let evo = platform.is_some();
    let (suffix, times) = if evo {
        ("_evo", 4)
    } else {
        ("", 1)
    };
    let own = || HOLDERS.map(|wallet| both.address(wallet, ""));
    let [owners, refunds, mut rewards] = [own(), own(), own()];
    let mut table: Vec<Value> = (0..3)
        .map(|i| {
            json!({
                "amount": times * SHARES[i] * COIN,
                "ownerAddress": owners[i],
                "refundAddress": refunds[i],
            })
        })
        .collect();
    // The other shares are paid at their refund address.
    table[1]["rewardAddress"] = json!(rewards[1]);
    for i in [0, 2] {
        rewards[i] = refunds[i].clone();
    }
    let change = both.address("bank", "");
    let funding = json!([outpoints(coins), [{ change: "0.99" }]]);
    let funding = both.text("bank", "createrawtransaction", funding);
    let mut args = vec![
        json!(funding),
        json!(table),
        json!([t.service()]),
        json!(t.operator(Version::Extended).public),
        json!(both.address("bank", "")),
        json!("5.5"),
        json!(early.0),
        json!(early.1 * COIN),
    ];
    if let Some(platform) = platform {
        args.extend(platform.args(Version::Extended));
    }
    let command = format!("shared_register_prepare{suffix}");
    let prepared = t.protx("bank", &command, json!(args));
    let warned = early.1 == 0;
    assert_eq!(as_str(field(&prepared, "consentHash")).len(), 64);
    assert!(matches!(field(&prepared, "terms"), Json::Obj(terms) if !terms.is_empty()));
    assert_eq!(try_field(&prepared, "warning").is_some(), warned);
    let tx = as_str(field(&prepared, "tx"));
    let decoded = both.ok("", "decoderawtransaction", json!([tx]));
    assert_eq!(as_array(field(field(&decoded, "proRegTx"), "shares")).len(), 3);

    let signatures = sign(t, tx, "registration", warned);
    let mut tx = t.protx_text("friend", "shared_combine", json!([tx, signatures]));
    for (wallet, complete) in [("bank", false), ("friend", true)] {
        let signed = both.ok(wallet, "signrawtransactionwithwallet", json!([tx]));
        assert_eq!(field(&signed, "complete").get_bool(), Ok(complete));
        tx = as_str(field(&signed, "hex")).to_owned();
    }
    both.ok("", "decoderawtransaction", json!([tx]));
    let hash = t.land(&tx);
    let info = t.compare(&HOLDERS[..2], &hash);
    assert_eq!(as_i64(state(&info, "earlyPeriodBlocks")), i64::from(early.0));
    for wallet in ["bank", "friend"] {
        assert!(t.listed(wallet, "wallet", &hash));
    }
    Shared {
        hash,
        refunds,
        rewards,
    }
}

/// What the masternodes have paid each wallet, compared; `paid` addresses have got something.
fn compare_rewards(t: &Twins, shared: &[Shared]) {
    for wallet in ["bank", "friend"] {
        t.both.ok(wallet, "listtransactions", json!(["*", 10_000, 0, true]));
        t.both.ok(wallet, "listreceivedbyaddress", json!([0, true]));
    }
    for masternode in shared {
        let info = t.compare(&HOLDERS[..2], &masternode.hash);
        assert!(as_i64(state(&info, "lastPaidHeight")) > 0);
        for (wallet, address) in HOLDERS.iter().zip(&masternode.rewards) {
            let params = json!([address, 0, false, true]);
            let got = t.both.ok(wallet, "getreceivedbyaddress", params).write();
            assert!(got.parse::<f64>().unwrap() > 0.0, "{address} got {got}");
        }
    }
}

/// US-SHR-01, -02, -05, -06: both wallets make, sign and describe a shared masternode alike, tell
/// the same of its rewards, and both nodes take a dissolution that was signed 1,000 blocks earlier.
#[test]
fn shared_masternodes_and_a_dissolution_signed_long_before() {
    let t = Twins::start(&[]);
    let both = &t.both;
    both.restore("friend", Kind::Legacy, OTHER_PHRASE);

    let runs = [1, 1, 1, 4];
    let addresses = runs.map(|_| ["bank", "friend"].map(|wallet| both.address(wallet, "")));
    let fees = ["bank", "friend"].map(|wallet| both.address(wallet, ""));
    let mut payments = vec![(fees[0].as_str(), 1), (&fees[1], 1)];
    for ([bank, friend], times) in addresses.iter().zip(runs) {
        payments.extend([(bank.as_str(), 700 * times), (friend, 300 * times + 1)]);
    }
    let coins = t.pay(&payments);
    let coins: Vec<_> = coins[2..].chunks(2).collect();

    let reason = "DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC";
    let args = json!([fees[0], [t.service()], fees[0], "", "", 0, fees[0]]);
    t.refused("bank", "register_fund_legacy", args, reason);

    t.mine_before(V24_HEIGHT);
    // Its early period is over before the dissolutions are sent.
    let early = (900, 50);
    let mut all = vec![
        share(&t, coins[0], early, None),
        share(&t, coins[1], early, None),
        share(&t, coins[2], (0, 0), None),
    ];
    t.mine_before(EVO_SHARES_HEIGHT);
    all.push(share(&t, coins[3], (0, 0), Some(t.platform())));

    // Updates of the third: a share's reward address, then the operator's and the voting key.
    let hash = all[2].hash.clone();
    all[2].rewards[1] = both.address("friend", "");
    let args = json!([hash, 1, all[2].rewards[1], fees[1], false]);
    t.land(&t.built("friend", "shared_update_share", args)[1]);
    t.compare(&HOLDERS[..2], &hash);
    let operator = t.operator(Version::Extended);
    let args = json!([hash, operator.public, both.address("bank", ""), fees[0]]);
    for tx in t.built("bank", "shared_update_registrar_prepare", args) {
        let signatures = sign(&t, &tx, "registrarUpdate", false);
        let combined = json!([tx, signatures]);
        t.protx("bank", "shared_combine", combined);
    }
    both.mine(8, NOBODY);
    compare_rewards(&t, &all);

    // An unanimous dissolution, signed and not sent.
    let prepared = t.protx("bank", "shared_dissolve_prepare", json!([all[0].hash, 0]));
    let tx = as_str(field(&prepared, "tx"));
    let signatures = sign(&t, tx, "dissolution", false);
    t.protx("friend", "shared_combine", json!([tx, signatures]));
    for fee in [250_000, 1_000_000] {
        t.protx("bank", "shared_dissolve_prepare", json!([all[0].hash, 1, fee]));
    }
    let free = json!([all[0].hash, 1, 0]);
    t.refused("bank", "shared_dissolve_prepare", free, "fee must be positive");
    // The one input's sequence, now a relative lock.
    assert_eq!(&tx[82..92], "00ffffffff", "{tx}");
    let locked = format!("{}01000000{}", &tx[..84], &tx[92..]);
    t.refused("bank", "shared_sign", json!([locked, false]), "delays when it can confirm");
    t.protx("bank", "shared_sign", json!([locked, true]));

    let args = |masternode: &Shared, actor: usize, fee: u32, penalty: Option<bool>| {
        let mut args = vec![json!(masternode.hash), json!(actor), json!(fee), json!(false)];
        args.extend(penalty.map(|penalty| json!(penalty)));
        json!(args)
    };
    t.refused("bank", "shared_dissolve", args(&all[0], 0, 1_000_001, None), "consensus ceiling");
    let standby = [
        ("friend", args(&all[0], 1, 1_000_000, Some(true))),
        ("bank", args(&all[1], 2, 100_000, Some(false))),
        ("bank", args(&all[2], 0, 100_000, None)),
        ("friend", args(&all[3], 1, 100_000, None)),
    ]
    .map(|(wallet, args)| t.protx_text(wallet, "shared_dissolve", args));
    for tx in &standby {
        both.ok("", "decoderawtransaction", json!([tx]));
    }
    let allowed = |tx: &str| {
        let reply = both.ok("", "testmempoolaccept", json!([[tx], 0]));
        field(&as_array(&reply)[0], "allowed").is_true()
    };
    assert_eq!(standby.each_ref().map(|tx| allowed(tx)), [true, false, true, true]);
    both.refused("", "sendrawtransaction", json!([standby[1], 0]), "bad-prodis-penalty-floor");

    let signed = t.height();
    for _ in 0..10 {
        both.mine(100, NOBODY);
    }
    compare_rewards(&t, &all);
    for (masternode, tx) in all.iter().zip(&standby) {
        t.land(tx);
        t.refused("bank", "info", json!([masternode.hash]), "not found");
        assert!(!t.listed("bank", "registered", &masternode.hash));
        for (wallet, address) in HOLDERS.iter().zip(&masternode.refunds) {
            both.ok(wallet, "getreceivedbyaddress", json!([address, 0, false, true]));
        }
    }
    assert!(t.height() > signed + 1000);
    for wallet in ["bank", "friend"] {
        both.ok(wallet, "listtransactions", json!(["*", 10_000, 0, true]));
    }
    t.both.stop();
}
