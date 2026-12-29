//! Does the same sequence of wallet calls leave the same balances, coins, history and keypool on
//! rdashd as on dashd v24? Random walks: two wallets on each node, one with descriptors and one
//! legacy, pay each other and strangers, lose payments to conflicts and reorganizations, and are
//! locked, encrypted, reloaded, killed, restored from backups and given keys, in an order that a
//! seed picks. After every step the two nodes' answers must be the same.
//!
//! Core picks some things at random, so these calls go by rules and not by dashd's answer:
//! - `send`, `fundrawtransaction` and `walletcreatefundedpsbt` that choose the coins themselves: which coins, and the order of the
//!   outputs. The inputs are coins of the wallet that were not locked, the fee is within Core's
//!   bounds, inputs equal outputs plus fee, and change goes to a new change address, the same on
//!   both nodes. Neither node keeps the payment; one of the two is then sent on both.
//! - `sendall`: the order of the inputs.
//! - The order among the payments that a wallet can have met in the mempool together.
//! - When a wallet sends its unconfirmed payments again. The walk moves both nodes' timers past
//!   that moment at once.
//! - Which blocks a wallet reads again after a crash: those since the node last saved its chain. A
//!   kill comes one block after both nodes have saved theirs.
//! - Which of two payments that spend the same coin is in the mempool after a start that loads the
//!   mempool: the wallets send theirs again while it loads. A start with a payment that isn't in
//!   the mempool doesn't load it.
//! - The lock time of a payment less than eight hours after the tip. The clock goes on further
//!   than that after every block.
//!
//! `setcoinjoinrounds`, `setcoinjoinamount` and mixing are not here.
//!
//! `WALLET_WALK_SEED`, `WALLET_WALK_STEPS` and `WALLET_WALK_ONLY` (step numbers) choose another
//! walk, for a run of one of the walks; a failure names its own.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::both::{Both, Coin, Kind, LATER, NOBODY, OTHER_PHRASE, PHRASE, outpoints};
use common::net::{Json, Node, RpcError, as_array, as_i64, as_str, field};
use serde_json::{Value, json};

const WALLETS: [(&str, Kind, &str); 2] =
    [("d", Kind::Descriptors, PHRASE), ("l", Kind::Legacy, OTHER_PHRASE)];
const PASSPHRASE: &str = "a passphrase";

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("below a usize")
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        (!items.is_empty()).then(|| &items[self.below(items.len())])
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

#[derive(Clone)]
struct Payment {
    wallet: &'static str,
    txid: String,
    /// What it spends, with the amounts.
    coins: Vec<(Coin, i64)>,
}

struct Walk {
    both: Both,
    random: Random,
    /// Addresses by wallet.
    addresses: BTreeMap<&'static str, Vec<String>>,
    /// Relayed or not.
    payments: Vec<Payment>,
    encrypted: Vec<&'static str>,
    backups: usize,
    /// `d` has a key whose older payments no scan has looked for yet.
    late_key: bool,
    /// Change addresses that were given out.
    changes: BTreeSet<String>,
    /// The kinds of call and what came of them.
    seen: BTreeSet<String>,
}

fn duffs(amount: &Json) -> i64 {
    let amount: f64 = amount.write().parse().expect("an amount");
    (amount * 1e8).round() as i64
}

fn dash(duffs: i64) -> String {
    format!("{}.{:08}", duffs / 100_000_000, duffs % 100_000_000)
}

impl Walk {
    fn new(seed: u64) -> Walk {
        let both = Both::start(&["-keypool=5"]);
        for (wallet, kind, phrase) in WALLETS {
            both.restore(wallet, kind, phrase);
        }
        let mut walk = Walk {
            both,
            random: Random(seed),
            addresses: BTreeMap::new(),
            payments: Vec::new(),
            encrypted: Vec::new(),
            backups: 0,
            late_key: false,
            changes: BTreeSet::new(),
            seen: BTreeSet::new(),
        };
        for (wallet, ..) in WALLETS {
            let address = walk.address(wallet);
            walk.both.mine(3, &address);
        }
        walk.both.mine(100, NOBODY);
        walk
    }

    fn address(&mut self, wallet: &'static str) -> String {
        let label = ["", "one", "two"][self.random.below(3)];
        let address = self.both.address(wallet, label);
        self.addresses.entry(wallet).or_default().push(address.clone());
        address
    }

    fn some_address(&mut self, wallet: &'static str) -> String {
        if self.random.chance(2) {
            return self.address(wallet);
        }
        let known = &self.addresses[wallet];
        known[self.random.below(known.len())].clone()
    }

    fn unlock(&self, wallet: &str) {
        if self.encrypted.contains(&wallet) {
            self.both.ok(wallet, "walletpassphrase", json!([PASSPHRASE, 90_000_000]));
        }
    }

    /// Up to three of the wallet's coins with their amounts.
    fn some_coins(&mut self, wallet: &str, minconf: u32) -> Vec<(Coin, i64)> {
        let listed = self.both.ok(wallet, "listunspent", json!([minconf]));
        let mut coins: Vec<_> = as_array(&listed)
            .iter()
            .filter(|entry| field(entry, "spendable").is_true())
            .map(|entry| (Coin::read(entry), duffs(field(entry, "amount"))))
            .collect();
        coins.sort();
        let wanted = 1 + self.random.below(3);
        let mut taken = Vec::new();
        while taken.len() < wanted && !coins.is_empty() {
            taken.push(coins.swap_remove(self.random.below(coins.len())));
        }
        taken
    }

    fn outputs(&mut self, total: i64) -> Vec<Value> {
        let mut left = total - 10_000;
        let mut outputs = Vec::new();
        for _ in 0..self.random.below(3) {
            let part = left / (2 + self.random.below(4) as i64);
            if part < 100_000 {
                break;
            }
            let to = self.somebody();
            if outputs.iter().any(|output: &Value| output.get(&to).is_some()) {
                break;
            }
            outputs.push(json!({ to: dash(part) }));
            left -= part;
        }
        let mut last = self.somebody();
        while outputs.iter().any(|output| output.get(&last).is_some()) {
            last = self.address("d");
        }
        outputs.push(json!({ last: dash(left) }));
        outputs
    }

    fn somebody(&mut self) -> String {
        match self.random.below(5) {
            0 => NOBODY.to_owned(),
            1 | 2 => self.some_address("d"),
            _ => self.some_address("l"),
        }
    }

    /// `wallet` pays with coins and change that the call names.
    fn pay(&mut self, wallet: &'static str) {
        let coins = self.some_coins(wallet, 0);
        let total: i64 = coins.iter().map(|(_, amount)| amount).sum();
        if total < 1_000_000 {
            return;
        }
        self.unlock(wallet);
        let names: Vec<_> = coins.iter().map(|(coin, _)| coin.clone()).collect();
        let txid = if self.random.chance(2) {
            let amount = dash(total / (2 + self.random.below(6) as i64));
            let to = self.somebody();
            // With no place for the change named, Core sorts the inputs and the outputs.
            let mut options = json!({"inputs": outpoints(&names), "add_inputs": false});
            if self.random.chance(2) {
                let change = self.address(wallet);
                if to == change {
                    return;
                }
                options["change_address"] = json!(change);
            }
            if self.random.chance(4) {
                options["subtract_fee_from_outputs"] = json!([0]);
            }
            if self.random.chance(6) {
                options["add_to_wallet"] = json!(false);
            }
            let params = json!([{to: amount}, null, "unset", 1 + self.random.below(20), options]);
            match self.both.call(wallet, "send", params) {
                Ok(sent) => as_str(field(&sent, "txid")).to_owned(),
                Err(error) => {
                    self.note(&format!("send: {}", error.message));
                    return;
                }
            }
        } else {
            let outputs = self.outputs(total);
            let tx = self.both.signed(wallet, &names, json!(outputs));
            let Ok(txid) = self.both.call("", "sendrawtransaction", json!([tx, 0])) else {
                return;
            };
            as_str(&txid).to_owned()
        };
        println!("  {wallet} pays {txid}");
        self.note(&format!("payment of {} coins", coins.len()));
        self.payments.push(Payment {
            wallet,
            txid: txid.clone(),
            coins,
        });
        if self.random.chance(3) {
            return;
        }
        // The miner may lack a parent that it was never told of.
        if let Ok(entry) = self.both.call(wallet, "gettransaction", json!([txid])) {
            let params = json!([as_str(field(&entry, "hex")), 0]).to_string();
            let _ = self.both.miner.try_call("sendrawtransaction", &params);
        }
    }

    /// Pays again with a coin that the wallet has spent, named, and with one that it has. Both nodes
    /// give a txid, and keep the payment when the mempool does not take it.
    fn pay_with_a_spent_coin(&mut self, wallet: &'static str) {
        let own = |payment: &&Payment| payment.wallet == wallet;
        let own: Vec<_> = self.payments.iter().filter(own).cloned().collect();
        let Some(spent) = self.random.pick(&own).and_then(|payment| payment.coins.first()).cloned()
        else {
            return;
        };
        let mut coins = self.some_coins(wallet, 0);
        coins.truncate(1);
        coins.retain(|coin| *coin != spent);
        coins.push(spent);
        let total: i64 = coins.iter().map(|(_, amount)| amount).sum();
        if total < 1_000_000 {
            return;
        }
        self.unlock(wallet);
        let names: Vec<_> = coins.iter().map(|(coin, _)| coin.clone()).collect();
        let (change, to) = (self.address(wallet), self.somebody());
        if to == change {
            return;
        }
        let options =
            json!({"inputs": outpoints(&names), "add_inputs": false, "change_address": change});
        let params = json!([{to: dash(total / 2)}, null, "unset", 1, options]);
        match self.both.call(wallet, "send", params) {
            Ok(sent) => {
                let txid = as_str(field(&sent, "txid")).to_owned();
                println!("  {wallet} pays {txid} with a spent coin");
                let taken = self.both.call("", "getmempoolentry", json!([txid])).is_ok();
                self.note(&format!("a coin named again, taken: {taken}"));
                self.payments.push(Payment {
                    wallet,
                    txid,
                    coins,
                });
            }
            Err(error) => self.note(&format!("a coin named again: {}", error.message)),
        }
    }

    fn note(&mut self, kind: &str) {
        self.seen.insert(kind.to_owned());
    }

    /// Both nodes choose the coins for one payment, by rules and not alike. One of the two
    /// transactions is then sent on both.
    fn pay_with_any_coins(&mut self, wallet: &'static str) {
        let before = self.both.ok(wallet, "listunspent", json!([0]));
        let amounts: BTreeMap<Coin, i64> = as_array(&before)
            .iter()
            .filter(|entry| ["safe", "spendable"].iter().all(|name| field(entry, name).is_true()))
            .map(|entry| (Coin::read(entry), duffs(field(entry, "amount"))))
            .collect();
        let total: i64 = amounts.values().sum();
        if total < 1_000_000 {
            return;
        }
        let amount = total / (1 + self.random.below(8) as i64) - 5_000;
        let rate = 1 + self.random.below(20) as i64;
        let (to, subtract) = (self.somebody(), self.random.chance(4));
        let methods = ["fundrawtransaction", "walletcreatefundedpsbt", "send"];
        // A locked wallet can choose coins too, but not sign.
        let funds_alone = self.encrypted.contains(&wallet) && self.random.chance(3);
        let method = if funds_alone {
            self.both.ok(wallet, "walletlock", json!([]));
            methods[self.random.below(2)]
        } else {
            self.unlock(wallet);
            methods[self.random.below(3)]
        };
        let outputs = json!([{to.clone(): dash(amount)}]);
        let subtracted = if subtract {
            json!([0])
        } else {
            json!([])
        };
        let replies: [Result<String, RpcError>; 2] = self.both.nodes.each_ref().map(|node| {
            let ask = |method, params: Value| Both::ask(node, wallet, method, &params);
            let text = |reply: Json, name| as_str(field(&reply, name)).to_owned();
            match method {
                "send" => {
                    let options =
                        json!({"add_to_wallet": false, "subtract_fee_from_outputs": subtracted});
                    let sent = ask(method, json!([outputs, null, "unset", rate, options]))?;
                    Ok(text(sent, "hex"))
                }
                "fundrawtransaction" => {
                    let raw = ask("createrawtransaction", json!([[], outputs]))?;
                    let options = json!({"fee_rate": rate, "subtractFeeFromOutputs": subtracted});
                    let funded = text(ask(method, json!([as_str(&raw), options]))?, "hex");
                    if funds_alone {
                        return Ok(funded);
                    }
                    Ok(text(ask("signrawtransactionwithwallet", json!([funded]))?, "hex"))
                }
                _ => {
                    let options = json!({"fee_rate": rate, "subtractFeeFromOutputs": subtracted});
                    let funded = text(ask(method, json!([[], outputs, 0, options]))?, "psbt");
                    if funds_alone {
                        return Ok(funded);
                    }
                    let signed = text(ask("walletprocesspsbt", json!([funded]))?, "psbt");
                    Ok(text(ask("finalizepsbt", json!([signed]))?, "hex"))
                }
            }
        });
        let [Ok(theirs), Ok(ours)] = replies else {
            let [theirs, ours] = replies;
            assert_eq!(ours, theirs, "{method} {outputs} at {rate}: rdashd, then dashd");
            println!("  {wallet} cannot pay by {method}: {ours:?}");
            self.note(&format!("{method}: {}", ours.unwrap_err().message));
            return;
        };
        if funds_alone {
            self.note(&format!("{method} by a locked wallet"));
            return;
        }
        let mut changes = Vec::new();
        let mut rest = Vec::new();
        let txs = [theirs, ours];
        for (tx, node) in txs.iter().zip(["dashd", "rdashd"]) {
            let decoded = self.both.miner.call("decoderawtransaction", &json!([tx]).to_string());
            let inputs: BTreeSet<_> =
                as_array(field(&decoded, "vin")).iter().map(Coin::read).collect();
            let unknown: Vec<_> =
                inputs.iter().filter(|coin| !amounts.contains_key(coin)).collect();
            assert!(unknown.is_empty(), "{node} spends {unknown:?}, not free coins of the wallet");
            let sequences: BTreeSet<_> = as_array(field(&decoded, "vin"))
                .iter()
                .map(|input| as_i64(field(input, "sequence")))
                .collect();
            let fields = ["version", "type", "locktime"].map(|key| field(&decoded, key).write());
            rest.push((sequences, fields));
            let spent: i64 = inputs.iter().map(|coin| amounts[coin]).sum();
            let outputs: Vec<_> = as_array(field(&decoded, "vout"))
                .iter()
                .map(|out| {
                    let address = field(field(out, "scriptPubKey"), "address");
                    (as_str(address).to_owned(), duffs(field(out, "value")))
                })
                .collect();
            let fee = spent - outputs.iter().map(|(_, amount)| amount).sum::<i64>();
            let paid = outputs.iter().find(|(address, _)| *address == to).expect("the payment").1;
            let change: Vec<_> = outputs.iter().filter(|(address, _)| *address != to).collect();
            // The wallet counts 72 bytes for a signature, and 1 more for its length.
            // Core: wallet/spend.cpp:1045-1068, :921-931
            let size = as_i64(field(&decoded, "size"));
            let longest = size + 3 * inputs.len() as i64;
            // Change is dropped below what spending it costs (1,481) and below dust (1,820), the higher
            // of the two. It goes to the fee, or to the payee when that pays the fee.
            // Core: wallet/spend.cpp:926-930, :999, :1071
            let dropped = if change.is_empty() {
                34 * rate + 1_820 - 1
            } else {
                0
            };
            let (extra_paid, extra_fee) = if subtract {
                (dropped, 0)
            } else {
                (0, dropped)
            };
            let due = amount
                - if subtract {
                    fee
                } else {
                    0
                };
            assert!((due..=due + extra_paid).contains(&paid), "{node} for {amount}: {decoded:?}");
            assert!(
                (size * rate..=longest * rate + extra_fee).contains(&fee),
                "{node}'s fee is {fee} for {size} bytes at {rate}, change {change:?}"
            );
            assert!(change.len() < 2, "{node}: {outputs:?}");
            if let Some((address, _)) = change.first() {
                let info = self.both.ok(wallet, "getaddressinfo", json!([address]));
                assert!(field(&info, "ischange").is_true(), "{node}: {}", info.write());
                assert!(!self.changes.contains(address), "{node} gave {address} out before");
                changes.push(address.clone());
            }
        }
        assert_eq!(rest[1], rest[0], "sequences, version, type, lock time: rdashd, then dashd");
        assert!(changes.windows(2).all(|pair| pair[0] == pair[1]), "{changes:?}");
        self.changes.extend(changes);
        let tx = &txs[self.random.below(2)];
        println!("  {wallet} pays by {method} with coins of its choice");
        self.note(&format!("payment by {method}"));
        self.both.ok("", "sendrawtransaction", json!([tx, 0]));
        let _ = self.both.miner.try_call("sendrawtransaction", &json!([tx, 0]).to_string());
    }

    /// A block has another spend of a payment's coins.
    fn conflict(&mut self) {
        let Some(Payment {
            wallet,
            txid,
            coins,
        }) = self.random.pick(&self.payments).cloned()
        else {
            return;
        };
        self.unlock(wallet);
        let some = 1 + self.random.below(coins.len());
        let (names, amounts): (Vec<_>, Vec<_>) = coins[..some].iter().cloned().unzip();
        let total = amounts.iter().sum();
        if total < 1_000_000 {
            return;
        }
        let outputs = self.outputs(total);
        let raw =
            self.both.text(wallet, "createrawtransaction", json!([outpoints(&names), outputs]));
        let signed = self.both.ok(wallet, "signrawtransactionwithwallet", json!([raw]));
        if !field(&signed, "complete").is_true() {
            return;
        }
        let tx = as_str(field(&signed, "hex"));
        if let Ok(block) =
            self.both.miner.try_call("generateblock", &json!([NOBODY, [tx]]).to_string())
        {
            println!("  a block has another spend of {txid}'s coins");
            self.note("conflict in a block");
            self.both.pass_on(&[as_str(field(&block, "hash")).to_owned()]);
        }
    }

    fn reorganize(&mut self) {
        let depth = 1 + self.random.below(4);
        let height = self.both.miner.block_count() - depth as i64 + 1;
        let lost = self.both.miner.block_hash(height);
        println!("  {depth} blocks are lost");
        self.note(&format!("reorganization of {depth}"));
        self.both.reorganize(&lost, depth + 1);
    }

    fn restart(&mut self) {
        let keep = usize::from(self.random.chance(2) && !self.has_payment_outside_mempool());
        println!("  -persistmempool={keep}");
        self.both.restart(&[&format!("-persistmempool={keep}")]);
        self.after_start();
    }

    fn after_start(&self) {
        self.both.settle(&["d", "l"]);
        for (wallet, ..) in WALLETS {
            self.both.unlock_what_dashd_forgot(wallet);
        }
    }

    fn has_payment_outside_mempool(&self) -> bool {
        let pool = self.both.ok("", "getrawmempool", json!([]));
        let pool: BTreeSet<_> = as_array(&pool).iter().map(as_str).collect();
        WALLETS.iter().any(|(wallet, ..)| {
            let history = self.both.ok(wallet, "listtransactions", json!(["*", 10_000, 0, true]));
            as_array(&history).iter().any(|entry| {
                as_i64(field(entry, "confirmations")) == 0
                    && !pool.contains(as_str(field(entry, "txid")))
            })
        })
    }

    fn encrypt(&mut self, wallet: &'static str) {
        if self.encrypted.contains(&wallet) {
            self.both.ok(wallet, "walletlock", json!([]));
        } else if self.random.chance(3) {
            self.both.ok(wallet, "encryptwallet", json!([PASSPHRASE]));
            self.encrypted.push(wallet);
        }
    }

    /// A backup comes back under another name. A new one has what the wallet has; an older one
    /// finds the later blocks' payments, and the wallet's own later addresses as dashd finds them.
    fn restore_backup(&mut self, wallet: &'static str) {
        let old = self.backups > 0 && self.random.chance(2);
        let (name, wallet) = if old {
            (format!("backup{}", self.random.below(self.backups)), None)
        } else {
            self.backups += 1;
            (format!("backup{}", self.backups - 1), Some(wallet))
        };
        println!("  {name} of {wallet:?} is restored");
        self.note(if old {
            "an older backup"
        } else {
            "a new backup"
        });
        match wallet {
            Some(wallet) => self.both.is_copy_of("copy", &[wallet]),
            None => {
                self.both.is_copy_of("copy", &["d", "l"]);
                self.both.meets_mempool("copy");
            }
        }
        for node in &self.both.nodes {
            let file = node.datadir.join(&name);
            if let Some(wallet) = wallet {
                Both::ask(node, wallet, "backupwallet", &json!([file])).unwrap();
            }
            Both::ask(node, "", "restorewallet", &json!(["copy", file])).unwrap();
        }
        self.both.unlock_what_dashd_forgot("copy");
        if old {
            // It meets the payments since then for the first time (AD-WL2-7).
            self.both.reload("copy");
        }
        self.both.compare_money("copy");
        if let Some(wallet) = wallet {
            // A lock can be in memory alone, and the copy does not have it.
            let [(of_copy, copy_locks), (of_wallet, wallet_locks)] = ["copy", wallet].map(|name| {
                let read = |method, params| {
                    let coins = self.both.ok(name, method, params);
                    as_array(&coins).iter().map(Coin::read).collect::<BTreeSet<_>>()
                };
                (read("listunspent", json!([0])), read("listlockunspent", json!([])))
            });
            assert!(copy_locks.is_subset(&wallet_locks), "{copy_locks:?}, {wallet_locks:?}");
            let free: BTreeSet<_> = of_copy.difference(&wallet_locks).cloned().collect();
            assert_eq!(free, of_wallet, "the coins of the copy, then of the wallet");
            for (method, params) in [
                ("getbalances", json!([])),
                ("listaddressbalances", json!([])),
                ("listtransactions", json!(["*", 10_000, 0, true])),
            ] {
                let [of_copy, of_wallet] =
                    ["copy", wallet].map(|name| self.both.ok(name, method, params.clone()));
                assert_eq!(of_copy.write(), of_wallet.write(), "{method}: the copy, the wallet");
            }
        }
        self.both.ok("", "unloadwallet", json!(["copy"]));
        for node in &self.both.nodes {
            let copy = node.datadir.join("regtest/wallets/copy");
            std::fs::remove_dir_all(&copy).unwrap_or_else(|e| panic!("{}: {e}", copy.display()));
        }
    }

    fn import(&mut self) {
        let (from, to) = if self.random.chance(2) {
            ("d", "l")
        } else {
            ("l", "d")
        };
        let known = &self.addresses[from];
        let address = known[self.random.below(known.len())].clone();
        if to == "l" {
            println!("  l watches {address}");
            self.both.meets_mempool("l");
            let _ = self.both.call("l", "importaddress", json!([address, "watched", true]));
            // A coin of a transaction that the wallet had already counts after the next load
            // (AD-WL2-5).
            self.reload("l");
        } else {
            println!("  d is asked to watch {address}");
            let _ = self.both.call("d", "importaddress", json!([address, "watched", true]));
        }
    }

    /// `d` gets a secret key of `l`, and so the coins of its address.
    fn import_key(&mut self) {
        self.unlock("l");
        self.unlock("d");
        let known = &self.addresses["l"];
        let address = known[self.random.below(known.len())].clone();
        println!("  d gets the key of {address}");
        let key = self.both.text("l", "dumpprivkey", json!([address]));
        let described = self.both.ok("", "getdescriptorinfo", json!([format!("pkh({key})")]));
        let sum = as_str(field(&described, "checksum"));
        let from = if self.random.chance(2) {
            json!(0)
        } else {
            self.late_key = true;
            json!("now")
        };
        let request = json!([[{"desc": format!("pkh({key})#{sum}"), "timestamp": from}]]);
        self.both.meets_mempool("d");
        self.both.ok("d", "importdescriptors", request);
        // As above.
        self.reload("d");
        // A scan that starts late misses an older spend of a coin that the key has. Both wallets
        // then list a coin that the chain no longer has, until they scan it all.
        self.both.compare_money("d");
        let coins = self.both.ok("d", "listunspent", json!([0]));
        let is_gone = |coin: &Json| {
            let Coin {
                txid,
                vout,
            } = Coin::read(coin);
            self.both.ok("", "gettxout", json!([txid, vout])).is_null()
        };
        if as_array(&coins).iter().any(is_gone) {
            self.note("a coin that an import thinks unspent");
            self.scan("d");
        }
    }

    fn scan(&mut self, wallet: &'static str) {
        self.unlock(wallet);
        self.both.ok(wallet, "rescanblockchain", json!([]));
        // The scan can find what a payment of the wallet spends with a key that came late.
        if wallet == "d" && self.late_key {
            self.reload(wallet);
            self.late_key = false;
        }
    }

    fn reload(&mut self, wallet: &'static str) {
        self.both.reload(wallet);
    }

    fn step(&mut self) {
        let wallet = WALLETS[self.random.below(2)].0;
        let choice = self.random.below(46);
        println!("  choice {choice} for {wallet}");
        self.note(&format!("choice {choice} for {wallet}"));
        match choice {
            0..=6 => self.pay(wallet),
            7..=11 => self.pay_with_any_coins(wallet),
            12..=16 => {
                let blocks = 1 + self.random.below(3) as u32;
                let address = self.somebody();
                self.both.mine(blocks, &address);
            }
            17..=20 => self.conflict(),
            21..=23 => self.reorganize(),
            24..=26 => {
                if let Some(Payment {
                    wallet,
                    txid,
                    ..
                }) = self.random.pick(&self.payments).cloned()
                {
                    println!("  {wallet} abandons {txid}");
                    let done = self.both.call(wallet, "abandontransaction", json!([txid]));
                    self.note(if done.is_ok() {
                        "abandoned"
                    } else {
                        "not abandoned"
                    });
                }
            }
            27 | 28 => {
                let coins: Vec<_> =
                    self.some_coins(wallet, 0).into_iter().map(|(coin, _)| coin).collect();
                let keep = self.random.chance(2);
                let _ =
                    self.both.call(wallet, "lockunspent", json!([false, outpoints(&coins), keep]));
            }
            29 => {
                self.both.ok(wallet, "lockunspent", json!([true]));
            }
            30 => self.encrypt(wallet),
            31 if self.random.chance(2) => {
                println!("  killed");
                self.both.kill();
                self.after_start();
            }
            31 => self.restart(),
            32 | 33 => self.reload(wallet),
            34 => self.restore_backup(wallet),
            35 => self.import(),
            36 => {
                self.unlock(wallet);
                let size = 1 + self.random.below(12);
                self.both.ok(wallet, "keypoolrefill", json!([size]));
            }
            37 => {
                let address = self.some_address(wallet);
                self.both.ok(wallet, "setlabel", json!([address, "new"]));
            }
            38 => {
                let coins = self.both.ok(wallet, "listunspent", json!([]));
                let spendable =
                    as_array(&coins).iter().filter(|coin| field(coin, "spendable").is_true());
                if spendable.map(|coin| duffs(field(coin, "amount"))).sum::<i64>() > 100_000 {
                    self.unlock(wallet);
                    self.both.all_coins(wallet);
                }
            }
            39 => {
                let avoid = self.random.chance(2);
                let done = self.both.call(wallet, "setwalletflag", json!(["avoid_reuse", avoid]));
                self.note(&format!("avoid_reuse {avoid}, {}", done.is_ok()));
                if done.is_ok() {
                    self.reload(wallet);
                }
            }
            40 => {
                self.unlock("l");
                self.both.ok("l", "newkeypool", json!([]));
            }
            41 => self.import_key(),
            44 | 45 => self.pay_with_a_spent_coin(wallet),
            _ => self.scan(wallet),
        }
        // A payment's time is that of the clock when the wallet hears of it.
        self.both.ok("", "syncwithvalidationinterfacequeue", json!([]));
        self.both.later(if self.random.chance(4) {
            LATER
        } else {
            60
        });
        // The timer that sends unconfirmed payments again goes by real minutes. Each wallet does it
        // at a random moment one to three hours after the last time.
        // Core: wallet/load.cpp:157, wallet/wallet.cpp:2234-2257
        self.both.ok("", "mockscheduler", json!([60]));
        self.both.settle(&["d", "l"]);
    }

    fn compare(&mut self) {
        for (wallet, ..) in WALLETS {
            let history = self.both.compare_money(wallet);
            self.both.ok(wallet, "listlockunspent", json!([]));
            for entry in &history {
                let depth = as_i64(field(entry, "confirmations")).signum();
                let category = as_str(field(entry, "category"));
                self.note(&format!("{wallet} has {category} at depth {depth}"));
            }
        }
        self.both.ok("", "getrawmempool", json!([]));
    }
}

/// As dashd's, a payment that fails leaves the keypool topped up. Seed 30 found it.
#[test]
fn a_refused_payment_tops_the_keypool_up() {
    let both = Both::start(&["-keypool=5"]);
    for (wallet, kind, phrase) in WALLETS {
        both.restore(wallet, kind, phrase);
        both.text(wallet, "getrawchangeaddress", json!([]));
        both.compare_money(wallet);
        both.refused(wallet, "sendtoaddress", json!([NOBODY, 1]), "Insufficient funds");
        both.compare_money(wallet);
        both.text(wallet, "getrawchangeaddress", json!([]));
        both.compare_money(wallet);
    }
    both.stop();
}

/// dashd's balances and history go by amounts that it keeps for each transaction. A new descriptor,
/// a scan that finds what a transaction of the wallet spends, and a new `avoid_reuse` leave them as
/// they are until the wallet is loaded again (AD-WL2-5). rdashd says at once what both say then.
#[test]
fn a_load_ends_what_dashd_remembers() {
    let both = Both::start(&["-keypool=5"]);
    for (wallet, kind, phrase) in WALLETS {
        both.restore(wallet, kind, phrase);
    }
    let [theirs, own] = ["l", "d"].map(|wallet| both.address(wallet, ""));
    let old = both.address("l", "");
    both.mine(1, &old);
    both.mine(4, &own);
    both.mine(100, NOBODY);
    let pay = |wallet, from: &str, to: &str, amount: f64| {
        let coin = &both.coins(wallet, from)[..1];
        both.send_raw(&both.signed(wallet, coin, json!([{to: amount}])));
        both.mine(1, NOBODY);
    };
    let read = |method, params: Value| {
        both.nodes.each_ref().map(|node| Both::ask(node, "d", method, &params).unwrap().write())
    };
    let differs_until_loaded = |method, params: Value| {
        both.ok("d", "listunspent", json!([]));
        let [dashd, rdashd] = read(method, params.clone());
        assert_ne!(dashd, rdashd, "{method}");
        both.ok("", "unloadwallet", json!(["d"]));
        both.ok("", "loadwallet", json!(["d"]));
        both.compare_money("d");
        assert_eq!(read(method, params), [rdashd.clone(), rdashd], "{method}");
    };

    pay("d", &own, &theirs, 499.999);
    pay("l", &theirs, &own, 499.998);
    both.mine(20, NOBODY);
    both.compare_money("d");
    let import = |address: &str| {
        let key = both.text("l", "dumpprivkey", json!([address]));
        let described = both.ok("", "getdescriptorinfo", json!([format!("pkh({key})")]));
        let descriptor = format!("pkh({key})#{}", as_str(field(&described, "checksum")));
        let request = json!([[{"desc": descriptor, "timestamp": "now"}]]);
        both.ok("d", "importdescriptors", request);
    };
    import(&theirs);
    differs_until_loaded("listtransactions", json!(["*", 1000]));

    let coin = both.coins("l", &old);
    let [lost, rival] = [&own, NOBODY].map(|to| both.signed("l", &coin, json!([{to: 499.997}])));
    both.send_raw(&lost);
    both.mine_only(&[&rival]);
    import(&old);
    both.compare_money("d");
    both.ok("d", "rescanblockchain", json!([]));
    differs_until_loaded("listtransactions", json!(["*", 1000]));

    both.ok("d", "setwalletflag", json!(["avoid_reuse"]));
    pay("d", &own, NOBODY, 499.99);
    both.compare_money("d");
    both.ok("d", "setwalletflag", json!(["avoid_reuse", false]));
    differs_until_loaded("getbalances", json!([]));
    both.stop();
}

/// A wallet that meets a payment to it and the spender of that in the mempool for the first time
/// has no coin of it: not after an import, and not when an older backup is loaded. With
/// `avoid_reuse`, the address counts as used. dashd takes them in any order, and passes over a
/// spender whose coin it does not know yet. It then lists the coin, can pay with it, and does not
/// take the address as used, until it looks again (AD-WL2-7).
#[test]
fn a_coin_spent_in_the_mempool_is_not_a_new_wallets() {
    const PAIRS: usize = 12;
    let both = Both::start(&["-keypool=5"]);
    let (from, kind, phrase) = WALLETS[1];
    assert_eq!(from, "l");
    both.restore(from, kind, phrase);
    let [first, second] =
        [0, 1].map(|_| (0..PAIRS).map(|_| both.address(from, "")).collect::<Vec<_>>());
    let extra = both.address(from, "");
    for address in first.iter().chain([&extra]) {
        both.mine(1, address);
    }
    both.mine(100, NOBODY);
    let keys = first.iter().chain(&second).map(|address| {
        let key = both.text(from, "dumpprivkey", json!([address]));
        let described = both.ok("", "getdescriptorinfo", json!([format!("pkh({key})")]));
        let sum = as_str(field(&described, "checksum")).to_owned();
        json!({"desc": format!("pkh({key})#{sum}"), "timestamp": 0})
    });
    let keys = json!([keys.collect::<Vec<_>>()]);

    both.create("early", Kind::Descriptors);
    both.ok("early", "importdescriptors", keys.clone());
    both.compare_money("early");
    let backup = |node: &Node| node.datadir.join("backup");
    for node in &both.nodes {
        Both::ask(node, "early", "backupwallet", &json!([backup(node)])).unwrap();
    }
    both.ok("", "unloadwallet", json!(["early"]));
    for (first, second) in first.iter().zip(&second) {
        for (from_address, to, amount) in
            [(first.as_str(), second.as_str(), 499.999), (second, NOBODY, 499.998)]
        {
            let coin = both.coins(from, from_address);
            both.send_raw(&both.signed(from, &coin, json!([{to: amount}])));
        }
    }
    both.create("imported", Kind::Descriptors);
    for wallet in ["imported", "restored"] {
        both.meets_mempool(wallet);
    }
    both.ok("imported", "importdescriptors", keys.clone());
    for node in &both.nodes {
        Both::ask(node, "", "restorewallet", &json!(["restored", backup(node)])).unwrap();
    }
    for wallet in ["imported", "restored"] {
        let dashds = Both::ask(&both.nodes[0], wallet, "listunspent", &json!([0])).unwrap();
        println!("{wallet}: dashd lists {} of {PAIRS} spent coins", as_array(&dashds).len());
        let ask = |method, params| Both::ask(&both.nodes[1], wallet, method, &params);
        assert_eq!(ask("listunspent", json!([0])).unwrap().write(), "[]", "{wallet}");
        let refused = ask("sendtoaddress", json!([NOBODY, 1])).unwrap_err();
        assert!(refused.message.contains("Insufficient funds"), "{wallet}: {refused:?}");
        both.ok(wallet, "rescanblockchain", json!([]));
        both.compare_money(wallet);
    }

    let coin = both.coins(from, &extra);
    let outputs: Vec<_> = second.iter().map(|address| json!({address: 1})).collect();
    both.send_raw(&both.signed(from, &coin, json!(outputs)));
    both.create("reusing", Kind::Descriptors);
    both.ok("reusing", "setwalletflag", json!(["avoid_reuse", true]));
    both.meets_mempool("reusing");
    both.ok("reusing", "importdescriptors", keys);
    let [theirs, ours] = both.nodes.each_ref().map(|node| {
        let coins = Both::ask(node, "reusing", "listunspent", &json!([0])).unwrap();
        as_array(&coins).iter().filter(|coin| field(coin, "reused").is_true()).count()
    });
    println!("reusing: dashd marks {theirs} of {PAIRS} addresses as used");
    assert_eq!(ours, PAIRS);
    both.reload("reusing");
    both.compare_money("reusing");
    both.stop();
}

/// A payment that names a spent coin gets a txid and stays in the wallet, and its other coin is
/// tied up. `abandontransaction` frees that, and so does the block that has the other spender. A scan
/// does not.
#[test]
fn a_refused_payment_holds_its_coins_until_it_is_abandoned() {
    let both = Both::start(&["-keypool=5"]);
    for (wallet, kind, phrase) in WALLETS {
        both.restore(wallet, kind, phrase);
        let [spent, good] = [0, 1].map(|_| both.address(wallet, ""));
        both.mine(1, &spent);
        both.mine(1, &good);
        both.mine(100, NOBODY);
        let coins = [&spent, &good].map(|address| both.coins(wallet, address).remove(0));
        both.send_raw(&both.signed(wallet, &coins[..1], json!([{NOBODY: 499.999}])));
        let has_good = || both.coins(wallet, &good) == coins[1..];
        let pay = |amount: u32| {
            let options =
                json!({"inputs": outpoints(&coins), "add_inputs": false, "change_address": good});
            let sent =
                both.ok(wallet, "send", json!([{NOBODY: amount}, null, "unset", 1, options]));
            let txid = as_str(field(&sent, "txid")).to_owned();
            both.refused("", "getmempoolentry", json!([txid]), "not in mempool");
            both.compare_money(wallet);
            both.ok(wallet, "rescanblockchain", json!([]));
            both.compare_money(wallet);
            assert!(!has_good(), "{wallet}: a coin that is tied up is listed");
            txid
        };
        let depth = |txid: &str| {
            let entry = both.ok(wallet, "gettransaction", json!([txid]));
            as_i64(field(&entry, "confirmations"))
        };

        let first = pay(600);
        both.ok(wallet, "abandontransaction", json!([first]));
        both.compare_money(wallet);
        assert!(has_good(), "{wallet}: abandoned");
        let second = pay(700);
        both.mine(1, NOBODY);
        both.compare_money(wallet);
        assert!(has_good(), "{wallet}: the other spender has a block");
        assert_eq!([depth(&first), depth(&second)], [-1, -1], "{wallet}");
    }
    both.stop();
}

/// A stored lock stays until the coin is spent or the user unlocks it. dashd reads a descriptor
/// wallet in the order in which it was written, and a payment that died after the lock was set
/// takes the lock away at a load; its legacy wallets keep it (AD-WL2-8). Seed 1093 found it.
// Core: wallet/wallet.cpp:816-826
#[test]
fn a_dead_payment_does_not_take_a_stored_lock() {
    let both = Both::start(&["-keypool=5", "-walletbroadcast=0"]);
    for (wallet, kind, phrase) in WALLETS {
        both.restore(wallet, kind, phrase);
        let [locked, other] = [0, 1].map(|_| both.address(wallet, ""));
        both.mine(1, &locked);
        both.mine(1, &other);
        both.mine(100, NOBODY);
        let coins = [&locked, &other].map(|address| both.coins(wallet, address).remove(0));
        let load = || {
            both.ok("", "unloadwallet", json!([wallet]));
            both.ok("", "loadwallet", json!([wallet]));
        };
        let locks = || {
            both.nodes.each_ref().map(|node| {
                let locks = Both::ask(node, wallet, "listlockunspent", &json!([])).unwrap();
                as_array(&locks).iter().map(Coin::read).collect::<Vec<_>>()
            })
        };
        let is_locked = || locks().map(|locks| locks == coins[..1]);

        let rival = both.signed(wallet, &coins[1..], json!([{NOBODY: 499.99}]));
        let options = json!({"inputs": outpoints(&coins), "add_inputs": false});
        let sent = both.ok(wallet, "send", json!([{NOBODY: 999}, null, "unset", null, options]));
        both.ok(wallet, "abandontransaction", json!([as_str(field(&sent, "txid"))]));
        both.ok(wallet, "lockunspent", json!([false, outpoints(&coins[..1]), true]));
        load();
        assert_eq!(is_locked(), [true, true], "{wallet}: an abandoned payment");
        both.mine_only(&[&rival]);
        assert_eq!(is_locked(), [true, true], "{wallet}: the payment has lost");
        load();
        assert_eq!(is_locked(), [kind == Kind::Legacy, true], "{wallet}: after a load");
        both.unlock_what_dashd_forgot(wallet);
        both.compare_money(wallet);

        both.ok(wallet, "lockunspent", json!([false, outpoints(&coins[..1]), true]));
        let spender = both.signed(wallet, &coins[..1], json!([{NOBODY: 499.99}]));
        both.mine_only(&[&spender]);
        assert_eq!(locks(), [vec![], vec![]], "{wallet}: the coin is spent");
        load();
        assert_eq!(locks(), [vec![], vec![]], "{wallet}: the coin is spent, after a load");
        both.compare_money(wallet);
    }
    both.stop();
}

/// A walk of the steps `steps` of `seed`. Each step has its own random numbers, so that a failure
/// can be cut down to the steps it needs.
fn walk(seed: u64, steps: &[u64]) {
    println!("WALLET_WALK_SEED={seed} WALLET_WALK_ONLY={steps:?}");
    let mut walk = Walk::new(seed);
    walk.compare();
    for &step in steps {
        println!("step {step}");
        walk.random = Random(Random(seed).next() ^ Random(step).next());
        walk.step();
        walk.compare();
    }
    for kind in &walk.seen {
        println!("seen: {kind}");
    }
    walk.both.stop();
}

/// The walk that `WALLET_WALK_SEED` names, or `seed`'s.
fn walk_of(seed: u64) {
    let var = |name| std::env::var(name).ok();
    let number = |text: String| text.trim().parse::<u64>().expect("a number");
    let seed = var("WALLET_WALK_SEED").map_or(seed, number);
    let steps: Vec<_> = match var("WALLET_WALK_ONLY") {
        Some(only) => only.split(',').map(|step| number(step.to_owned())).collect(),
        None => (0..var("WALLET_WALK_STEPS").map_or(60, number)).collect(),
    };
    walk(seed, &steps);
}

#[test]
fn a_random_walk_leaves_dashds_money() {
    walk_of(101);
}

#[test]
fn a_second_random_walk_leaves_dashds_money() {
    walk_of(103);
}

#[test]
fn a_third_random_walk_leaves_dashds_money() {
    walk_of(107);
}
