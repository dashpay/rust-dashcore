//! Random payments, blocks, reorganizations, locks and loads, and what dashd v24.0.7 says after
//! each. `contrib/node/wl2a-coins/capture.py` recorded them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, Tx, TxHash, decode_tx_exact};
use dash_signing::key_io::{KeyIoParams, encode_destination, extract_destination};
use dashd_wallet_api::{
    CoinFilter, CreateOptions, IsMine, MempoolRemovalReason, WalletChain as _, WalletOps, WalletTx,
    flags,
};
use serde_json::{Map, Value, json};

use crate::Options;
use crate::spk::SpkParams;
use crate::tests::ledger::{Rig, rig_with};
use crate::tests::{KEYPOOL, hd, params};

/// Depths are recorded up to this one.
const DEEP: i32 = 7;

type Txids = BTreeSet<String>;

fn text(json: &Value) -> &str {
    json.as_str().expect("a string")
}

fn number(json: &Value) -> u32 {
    json.as_u64().and_then(|n| n.try_into().ok()).expect("a small number")
}

fn list(json: &Value) -> impl Iterator<Item = &Value> {
    json.as_array().expect("a list").iter()
}

fn sorted<T: Ord>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut items: Vec<T> = items.into_iter().collect();
    items.sort_unstable();
    items
}

fn name(outpoint: &OutPoint) -> String {
    format!("{}:{}", outpoint.txid(), outpoint.index())
}

struct Replay {
    rig: Rig,
    io: KeyIoParams,
    dust: i64,
    /// Every transaction so far.
    txs: BTreeMap<String, TxRef>,
}

impl Replay {
    fn new(head: &Value) -> Replay {
        let rig = rig_with(
            Options::default(),
            CreateOptions {
                avoid_reuse: head["avoid_reuse"] == true,
                ..CreateOptions::default()
            },
        );
        let salt = text(&head["salt"]);
        let byte = |n| u8::from_str_radix(&salt[2 * n..2 * n + 2], 16).expect("hex");
        // The text of a uint256 is its bytes backwards.
        rig.with(|ops| ops.set_coinjoin_salt(std::array::from_fn(|n| byte(31 - n))));
        if head["broadcast"] == false {
            rig.chain.refuse_broadcasts(Some("-walletbroadcast=0"));
        }
        let replay = Replay {
            rig,
            io: SpkParams::new(&params(), KEYPOOL, &hd()).io.clone(),
            dust: head["dust"].as_i64().expect("a number"),
            txs: BTreeMap::new(),
        };
        replay.protect();
        replay
    }

    /// A load with the threshold for dust.
    fn protect(&self) {
        self.rig.rules(|rules| rules.dust_protection_threshold = self.dust);
        self.rig.apply(|state| state.lock_at_load());
    }

    fn address(&self, script: &[u8]) -> String {
        encode_destination(&extract_destination(script).expect("an address"), &self.io)
    }

    fn learn(&mut self, hex: &Value) -> TxRef {
        let hex = text(hex);
        let byte = |n| u8::from_str_radix(&hex[n..n + 2], 16).expect("hex");
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(byte).collect();
        let tx: Tx = decode_tx_exact(&bytes).expect("a transaction").into_value();
        let tx = Arc::new(tx);
        self.txs.insert(tx.txid().to_string(), tx.clone());
        tx
    }

    fn txid(&self, txid: &Value) -> TxHash {
        self.txs[text(txid)].txid()
    }

    fn outpoint(&self, at: &Value) -> OutPoint {
        OutPoint::new(self.txid(&at[0]), number(&at[1]))
    }

    fn mempool(&self) -> Txids {
        let there = self.txs.iter().filter(|(_, tx)| self.rig.chain.is_in_mempool(&tx.txid()));
        there.map(|(txid, _)| txid.clone()).collect()
    }

    /// The fake chain's mempool keeps what depends on a transaction that is gone.
    fn drop_all_but(&self, kept: &Txids) {
        for txid in self.mempool().difference(kept) {
            let txid = self.txs[txid].txid();
            self.rig.chain.remove_from_mempool(&txid, MempoolRemovalReason::Conflict);
        }
    }

    /// `mempool` is what dashd's has afterwards.
    fn act(mut self, step: &Value, mempool: &Txids) -> Replay {
        // The order of the keys depends on serde_json's features.
        let option = |key: &str| ["reorg", "stored"].contains(&key);
        let mut actions = step.as_object().expect("a step").iter().filter(|(key, _)| !option(key));
        let (action, value) = actions.next().expect("an action");
        match action.as_str() {
            "address" | "change" => {
                let given = self.rig.with(|ops| match action.as_str() {
                    "address" => ops.new_destination("", None),
                    _ => ops.new_change_destination(),
                });
                assert_eq!(self.address(&given), *value);
            }
            "mempool" => {
                let tx = self.learn(value);
                self.rig.chain.add_to_mempool(tx);
            }
            "commit" => {
                let tx = self.learn(value);
                self.rig.commit(&tx);
            }
            "blocks" => {
                let depth = step.get("reorg").map(number);
                let blocks = list(value)
                    .map(|txs| list(txs).map(|tx| self.learn(tx)).collect::<Vec<_>>())
                    .collect::<Vec<_>>();
                if let Some(depth) = depth {
                    self.rig.chain.reorg(depth, blocks);
                    self.drop_all_but(mempool);
                } else {
                    let mined = blocks.iter().flatten().map(|tx| tx.txid().to_string());
                    self.drop_all_but(&mined.chain(mempool.iter().cloned()).collect());
                    for txs in blocks {
                        self.rig.chain.mine(txs);
                    }
                }
            }
            "lock" => {
                let (at, stored) = (self.outpoint(value), step["stored"] == true);
                assert!(self.rig.with(|ops| ops.lock_coin(&at, stored)));
            }
            "unlock" => {
                let at = self.outpoint(value);
                assert!(self.rig.with(|ops| ops.unlock_coin(&at, true)));
            }
            "abandon" => {
                let txid = self.txid(value);
                self.rig.with(|ops| ops.abandon(&txid));
            }
            "load" => {
                self.rig = self.rig.reload();
                // The fake chain takes back every transaction that the wallet offers.
                self.drop_all_but(mempool);
                self.protect();
            }
            _ => panic!("{action}"),
        }
        self
    }

    fn says(&self) -> Value {
        let tip = self.rig.chain.tip().expect("a tip").height;
        self.rig.with(|ops| {
            let balance = |depth, avoid_reuse| ops.balances(depth, avoid_reuse, false);
            let (all, unused) = (balance(0, false), balance(0, true));
            let mut balances = json!({
                "trusted": unused.trusted,
                "untrusted_pending": unused.untrusted_pending,
                "immature": unused.immature,
                "coinjoin": unused.coinjoin,
            });
            let mut at_depth = Vec::new();
            if ops.flags() & flags::AVOID_REUSE == 0 {
                at_depth
                    .extend([1, 2, 6].map(|depth| json!([depth, balance(depth, true).trusted])));
            } else {
                let sum = |all: &dashd_wallet_api::Balances| all.trusted + all.untrusted_pending;
                balances["used"] = (sum(&all) - sum(&unused)).into();
                for depth in [1, 2, 6] {
                    let sums = [false, true]
                        .map(|reuse| json!([depth, reuse, balance(depth, reuse).trusted]));
                    at_depth.extend(sums);
                }
            }
            let every = CoinFilter {
                only_safe: false,
                min_amount: 0,
                only_spendable: false,
                ..CoinFilter::default()
            };
            let unspent = ops.available_coins(&every).into_iter().map(|coin| {
                let depth = coin.depth.min(DEEP);
                let value = json!([
                    coin.value,
                    depth,
                    coin.spendable,
                    coin.solvable,
                    coin.safe,
                    coin.reused,
                    coin.coinjoin_rounds
                ]);
                (name(&coin.outpoint), value)
            });
            let safe = CoinFilter {
                only_safe: true,
                min_depth: 1,
                max_depth: 100,
                ..every.clone()
            };
            let safe = ops.available_coins(&safe);
            let groups = ops.address_groupings();
            let sums: BTreeMap<_, _> = ops.address_balances().into_iter().collect();
            let group_balances = groups.iter().flatten().map(|script| {
                (self.address(script), json!(sums.get(script).copied().unwrap_or_default()))
            });
            let mut txs = Vec::new();
            ops.txs_ordered(&mut |tx| {
                txs.push(tx.clone());
                true
            });
            let addresses = |group: &Vec<_>| -> Vec<String> {
                sorted(group.iter().map(|script: &Vec<u8>| self.address(script)))
            };
            Ok(json!({
                "tip": tip,
                "mempool": self.mempool(),
                "balances": balances,
                "at_depth": at_depth,
                "unspent": unspent.collect::<Map<_, _>>(),
                "safe": sorted(safe.iter().map(|coin| name(&coin.outpoint))),
                "locked": sorted(ops.locked_coins().iter().map(name)),
                "groups": sorted(groups.iter().map(addresses)),
                "group_balances": group_balances.collect::<Map<_, _>>(),
                "txs": txs
                    .iter()
                    .map(|tx| (tx.tx.txid().to_string(), of_tx(ops, tx)))
                    .collect::<Map<_, _>>(),
            }))
        })
    }
}

/// What was recorded of `gettransaction`.
// Core: wallet/rpc/transactions.cpp ListTransactions, WalletTxToJSON
fn of_tx(ops: &dyn WalletOps, tx: &WalletTx) -> Value {
    let (mine, depth) = (IsMine::SPENDABLE, ops.depth(tx));
    let debit = ops.debit(tx, mine);
    let paid: i64 = tx.tx.outputs().iter().map(|output| output.value()).sum();
    let fee = if debit > 0 {
        paid - debit
    } else {
        0
    };
    let amounts = ops.amounts(tx, mine, false);
    assert_eq!(amounts.fee, -fee);
    let kind = match tx.tx.is_coinbase() {
        false => "receive",
        true if depth < 1 => "orphan",
        true if ops.blocks_to_maturity(tx) > 0 => "immature",
        true => "generate",
    };
    let sent = amounts.sent.iter().map(|out| (out.vout, "send", -out.amount));
    let received = amounts.received.iter().map(|out| (out.vout, kind, out.amount));
    json!([
        depth.min(DEEP),
        (depth <= 0).then(|| ops.is_trusted(tx)),
        ops.credit(tx, mine) - debit - fee,
        fee,
        sorted(sent.chain(received.filter(|_| depth >= 0))),
    ])
}

/// Where they differ, down to the entries of the tables.
fn differences(ours: &Value, dashd: &Value) -> Vec<String> {
    let (Value::Object(ours), Value::Object(dashd)) = (ours, dashd) else {
        return (ours != dashd).then(|| format!("{ours} {dashd}")).into_iter().collect();
    };
    let keys: BTreeSet<_> = ours.keys().chain(dashd.keys()).collect();
    let differing = keys.into_iter().flat_map(|key| {
        let [ours, dashd] = [ours, dashd].map(|says| says.get(key).unwrap_or(&Value::Null));
        differences(ours, dashd).into_iter().map(move |what| format!("{key}: {what}"))
    });
    differing.collect()
}

fn replay(recorded: &str) {
    let mut lines = recorded.lines().map(|line| serde_json::from_str::<Value>(line).expect("JSON"));
    let mut replay = Replay::new(&lines.next().expect("a head"));
    let empty = ["group_balances", "txs", "unspent"].map(|key| (key.to_owned(), json!({})));
    let mut expected = Map::from_iter(empty);
    for (n, line) in lines.enumerate() {
        for (key, value) in line["says"].as_object().expect("an object") {
            let Value::Object(changes) = value else {
                expected.insert(key.clone(), value.clone());
                continue;
            };
            let old = expected.entry(key).or_insert_with(|| json!({}));
            let old = old.as_object_mut().expect("an object");
            for (key, value) in changes {
                match value {
                    Value::Null => drop(old.remove(key)),
                    _ => drop(old.insert(key.clone(), value.clone())),
                }
            }
        }
        let mempool = list(&expected["mempool"]).map(|txid| text(txid).to_owned()).collect();
        for step in list(&line["do"]) {
            replay = replay.act(step, &mempool);
        }
        let says = replay.says();
        let differs = differences(&says, &expected.clone().into());
        assert!(differs.is_empty(), "after step {n}, ours and dashd's: {differs:#?}");
    }
    // A load forgets the locks that are not stored, and locks dust again.
    replay.rig.rules(|rules| rules.dust_protection_threshold = 0);
    replay.rig.with(|ops| ops.unlock_all_coins());
    replay.rig.check_file();
}

#[test]
fn as_dashd_with_reused_addresses_left_out() {
    replay(include_str!("../../../../contrib/node/wl2a-coins/dashd-1.jsonl"));
}

#[test]
fn as_dashd() {
    replay(include_str!("../../../../contrib/node/wl2a-coins/dashd-2.jsonl"));
}
