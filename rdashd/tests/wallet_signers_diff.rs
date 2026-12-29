//! Do payments that several wallets sign end the same on rdashd as on dashd v24? Two descriptor
//! wallets, two legacy ones and one that only watches share scripts of every kind, each with some
//! of the keys. A seed picks who signs what, in which order, with which kind of signature, as raw
//! transactions or as PSBTs, one after the other or side by side and then combined. Every reply
//! must be the same bytes on both nodes, a refusal too, and so must the wallets' money after the
//! payments that are complete.
//!
//! dashd asks a wallet's descriptors in the order of their places in memory
//! (`GetAllScriptPubKeyMans`), so its answer is random, and left out, where more than one of them can
//! finish an input: when a descriptor wallet has more than one key of a script in descriptors of
//! their own, and when it finalizes a PSBT that has enough signatures already.
//!
//! `WALLET_SIGNERS_SEED` and `WALLET_SIGNERS_ONLY` (payment numbers) choose another run; a failure
//! names its own.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;

use base58ck::Base58CkString;
use common::both::{Both, Coin, Kind, NOBODY, OTHER_PHRASE, PHRASE};
use common::net::{Json, as_array, as_str, field, try_field};
use serde_json::{Value, json};

const SIGNERS: [(&str, Kind); 4] = [
    ("d1", Kind::Descriptors),
    ("d2", Kind::Descriptors),
    ("l1", Kind::Legacy),
    ("l2", Kind::Legacy),
];
const WALLETS: [&str; 5] = ["d1", "d2", "l1", "l2", "watch"];
const SIGHASHES: [&str; 6] =
    ["ALL", "NONE", "SINGLE", "ALL|ANYONECANPAY", "NONE|ANYONECANPAY", "SINGLE|ANYONECANPAY"];
const PAYMENTS: u64 = 25;
const OPTIONS: [&str; 2] = ["-keypool=3", "-permitbaremultisig=1"];
const KEYS_PHRASE: &str = "letter advice cage absurd amount doctor acoustic avoid letter advice \
     cage above";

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

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

/// A script that wallets share.
struct Script {
    /// With public keys alone, and its checksum.
    descriptor: String,
    /// The script, and the one behind its hash.
    hex: String,
    redeem: Option<String>,
    address: Option<String>,
    secrets: Vec<String>,
}

#[derive(Clone)]
struct Owned {
    coin: Coin,
    amount: i64,
    script: usize,
}

struct Run {
    both: Both,
    random: Random,
    scripts: Vec<Script>,
    coins: Vec<Owned>,
    /// How often each kind of end was reached.
    seen: BTreeMap<String, u32>,
}

fn is_descriptor(wallet: &str) -> bool {
    SIGNERS.contains(&(wallet, Kind::Descriptors))
}

fn duffs(amount: &Json) -> i64 {
    let text = amount.write();
    let (whole, part) = text.split_once('.').expect("an amount");
    whole.parse::<i64>().expect("digits") * 100_000_000 + part.parse::<i64>().expect("8 digits")
}

fn dash(duffs: i64) -> String {
    format!("{}.{:08}", duffs / 100_000_000, duffs % 100_000_000)
}

fn checked(both: &Both, descriptor: &str) -> String {
    let info = both.ok("", "getdescriptorinfo", json!([descriptor]));
    format!("{descriptor}#{}", as_str(field(&info, "checksum")))
}

impl Run {
    fn new(seed: u64) -> Run {
        let both = Both::start(&OPTIONS);
        both.restore("d1", Kind::Descriptors, PHRASE);
        both.restore("d2", Kind::Descriptors, OTHER_PHRASE);
        both.restore("l1", Kind::Legacy, PHRASE);
        both.restore("l2", Kind::Legacy, OTHER_PHRASE);
        both.ok("", "createwallet", json!(["watch", true, true, "", false, true, true]));
        both.restore("keys", Kind::Legacy, KEYS_PHRASE);
        let mut run = Run {
            both,
            random: Random(seed),
            scripts: Vec::new(),
            coins: Vec::new(),
            seen: BTreeMap::new(),
        };
        run.make_scripts();
        run.fund();
        run
    }

    /// A new secret key and its public key, some without compression.
    fn key(&mut self) -> (String, String) {
        let address = self.both.address("keys", "");
        let secret = self.both.text("keys", "dumpprivkey", json!([address]));
        let secret = if self.random.chance(12) {
            let bytes = base58ck::decode_check(&secret).expect("a WIF key");
            Base58CkString::encode(&bytes[..33]).expect("a short key").to_string()
        } else {
            secret
        };
        let info = self.both.ok("", "getdescriptorinfo", json!([format!("pk({secret})")]));
        let public = as_str(field(&info, "descriptor"));
        let public = public.trim_start_matches("pk(").split(')').next().expect("a key");
        (secret, public.to_owned())
    }

    fn make_scripts(&mut self) {
        let shapes = [
            ("sh(sortedmulti(", 2, 2),
            ("sh(multi(", 2, 3),
            ("sh(sortedmulti(", 2, 3),
            ("sh(multi(", 3, 3),
            ("sh(multi(", 1, 2),
            ("sh(multi(", 3, 5),
            ("multi(", 2, 3),
            ("pkh(", 0, 1),
            ("pk(", 0, 1),
            ("sh(pk(", 0, 1),
            ("sh(pkh(", 0, 1),
        ];
        for (open, needed, keys) in shapes {
            let keys: Vec<_> = (0..keys).map(|_| self.key()).collect();
            let close = ")".repeat(open.matches('(').count());
            let threshold = if needed == 0 {
                String::new()
            } else {
                format!("{needed},")
            };
            let with = |keys: Vec<&str>| format!("{open}{threshold}{}{close}", keys.join(","));
            let public = with(keys.iter().map(|(_, public)| public.as_str()).collect());
            let descriptor = checked(&self.both, &public);

            // Each key has an owner at least, and more wallets can know it.
            let mut knows = [const { Vec::new() }; 4];
            for n in 0..keys.len() {
                let owner = self.random.below(4);
                for (wallet, known) in knows.iter_mut().enumerate() {
                    if wallet == owner || self.random.chance(5) {
                        known.push(n);
                    }
                }
            }
            for ((wallet, kind), known) in SIGNERS.into_iter().zip(knows) {
                self.teach(wallet, kind, &keys, &known, &with);
            }
            let request = json!([[{"desc": descriptor, "timestamp": 0}]]);
            self.both.ok("watch", "importdescriptors", request);
            self.scripts.push(Script {
                descriptor,
                hex: String::new(),
                redeem: None,
                address: None,
                secrets: keys.into_iter().map(|(secret, _)| secret).collect(),
            });
        }
    }

    /// `wallet` gets the keys `known`, and in some way or not at all the script around them.
    fn teach(
        &mut self,
        wallet: &str,
        kind: Kind,
        keys: &[(String, String)],
        known: &[usize],
        with: &dyn Fn(Vec<&str>) -> String,
    ) {
        if known.is_empty() {
            return;
        }
        if kind == Kind::Descriptors {
            let mine = |(n, (secret, public)): (usize, &(String, String))| {
                if known.contains(&n) {
                    secret.clone()
                } else {
                    public.clone()
                }
            };
            let mixed: Vec<_> = keys.iter().enumerate().map(mine).collect();
            let whole = with(mixed.iter().map(String::as_str).collect());
            let descriptor = match known {
                [n] if self.random.chance(2) => format!("pkh({})", keys[*n].0),
                _ => whole,
            };
            let request = json!([[{"desc": checked(&self.both, &descriptor), "timestamp": 0}]]);
            self.both.ok(wallet, "importdescriptors", request);
            return;
        }
        for &n in known {
            self.both.ok(wallet, "importprivkey", json!([keys[n].0, "", false]));
        }
        if self.random.chance(3) {
            return;
        }
        let public = with(keys.iter().map(|(_, public)| public.as_str()).collect());
        let request = json!([
            [{"desc": checked(&self.both, &public), "timestamp": 0, "watchonly": true}],
            {"rescan": false}
        ]);
        let imported = self.both.call(wallet, "importmulti", request);
        let done = |imported: &Json| field(&as_array(imported)[0], "success").is_true();
        if imported.is_ok_and(|imported| done(&imported)) {
            self.saw("script known to a legacy wallet");
        }
    }

    /// Gives each script two coins.
    fn fund(&mut self) {
        for script in 0..self.scripts.len() {
            let params = json!([2, self.scripts[script].descriptor]);
            let hashes = self.both.miner.call("generatetodescriptor", &params.to_string());
            let hashes: Vec<_> =
                as_array(&hashes).iter().map(|hash| as_str(hash).to_owned()).collect();
            self.both.pass_on(&hashes);
            for hash in hashes {
                let block = self.both.ok("", "getblock", json!([hash, 2]));
                let tx = &as_array(field(&block, "tx"))[0];
                let output = &as_array(field(tx, "vout"))[0];
                let to = field(output, "scriptPubKey");
                self.scripts[script].hex = as_str(field(to, "hex")).to_owned();
                self.scripts[script].address =
                    try_field(to, "address").map(|address| as_str(address).to_owned());
                self.coins.push(Owned {
                    coin: Coin {
                        txid: as_str(field(tx, "txid")).to_owned(),
                        vout: 0,
                    },
                    amount: duffs(field(output, "value")),
                    script,
                });
            }
            // The script behind the hash is in what `utxoupdatepsbt` adds.
            let input = &self.coins[self.coins.len() - 1].coin;
            let input = json!([{"txid": input.txid, "vout": input.vout}]);
            let psbt = self.both.text("", "createpsbt", json!([input, [{NOBODY: 1}]]));
            let descriptors = json!([self.scripts[script].descriptor]);
            let psbt = self.both.text("", "utxoupdatepsbt", json!([psbt, descriptors]));
            let shown = self.both.ok("", "decodepsbt", json!([psbt]));
            self.scripts[script].redeem =
                try_field(&as_array(field(&shown, "inputs"))[0], "redeem_script")
                    .map(|script| as_str(field(script, "hex")).to_owned());
        }
        self.both.mine(100, NOBODY);
        for wallet in ["l1", "l2"] {
            self.both.ok(wallet, "rescanblockchain", json!([]));
        }
        for wallet in WALLETS {
            self.both.compare_money(wallet);
        }
    }

    fn saw(&mut self, what: impl Into<String>) {
        *self.seen.entry(what.into()).or_default() += 1;
    }

    fn outputs(&mut self, total: i64) -> Vec<Value> {
        let mut left = total - 20_000;
        let mut outputs: Vec<Value> = Vec::new();
        let count = 1 + self.random.below(3);
        for n in 0..count {
            let to = match self.random.below(6) {
                0 => NOBODY.to_owned(),
                1 => self.both.address("d1", ""),
                2 => self.both.address("l2", ""),
                _ => {
                    let named: Vec<_> =
                        self.scripts.iter().filter_map(|script| script.address.clone()).collect();
                    self.random.pick(&named).clone()
                }
            };
            if outputs.iter().any(|output| output.get(&to).is_some()) {
                continue;
            }
            let part = if n + 1 == count {
                left
            } else {
                left / 2
            };
            outputs.push(json!({ to: dash(part) }));
            left -= part;
        }
        if self.random.chance(6) {
            outputs.push(json!({"data": "00ff10"}));
        }
        outputs
    }

    /// A transaction without signatures that spends `coins`.
    fn unsigned(&mut self, coins: &[Owned]) -> String {
        let total = coins.iter().map(|owned| owned.amount).sum();
        let outputs = self.outputs(total);
        let inputs: Vec<_> = coins
            .iter()
            .map(|owned| {
                let mut input = json!({"txid": owned.coin.txid, "vout": owned.coin.vout});
                if self.random.chance(4) {
                    input["sequence"] =
                        json!(*self.random.pick(&[0u32, 1, 0xffff_fffd, 0xffff_ffff]));
                }
                input
            })
            .collect();
        let lock = *self.random.pick(&[0, 0, 0, 100]);
        self.both.text("", "createrawtransaction", json!([inputs, outputs, lock]))
    }

    fn sighash(&mut self) -> &'static str {
        if self.random.chance(2) {
            "ALL"
        } else {
            self.random.pick(&SIGHASHES)
        }
    }

    /// The coins as `signrawtransactionwith*` takes them, some without the script behind the hash.
    fn told(&mut self, coins: &[Owned]) -> Value {
        let told = coins.iter().map(|owned| {
            let script = &self.scripts[owned.script];
            let mut coin = json!({
                "txid": owned.coin.txid,
                "vout": owned.coin.vout,
                "scriptPubKey": script.hex,
                "amount": dash(owned.amount),
            });
            if let Some(redeem) = &script.redeem
                && !self.random.chance(6)
            {
                coin["redeemScript"] = json!(redeem);
            }
            coin
        });
        Value::Array(told.collect())
    }

    /// Raw transactions: each signer gets the last one or the bare one.
    fn raw(&mut self, coins: &[Owned]) -> Option<String> {
        let bare = self.unsigned(coins);
        let mut made = vec![bare.clone()];
        let mut signers: Vec<_> = SIGNERS.iter().map(|(name, _)| *name).chain(["", ""]).collect();
        self.random.shuffle(&mut signers);
        let one_by_one = self.random.chance(2);
        let mut complete = false;
        for wallet in signers {
            let from = if one_by_one {
                made[made.len() - 1].clone()
            } else if self.random.chance(6) {
                // Some kinds of signature are good for this one too.
                self.unsigned(coins)
            } else {
                bare.clone()
            };
            let sighash = self.sighash();
            let reply = if wallet.is_empty() {
                let secrets: Vec<_> = coins
                    .iter()
                    .flat_map(|owned| self.scripts[owned.script].secrets.clone())
                    .collect();
                let secrets: Vec<_> =
                    secrets.into_iter().filter(|_| self.random.chance(3)).collect();
                let told = self.told(coins);
                let params = json!([from, secrets, told, sighash]);
                self.both.call("", "signrawtransactionwithkey", params)
            } else if self.random.chance(2) {
                let told = self.told(coins);
                let params = json!([from, told, sighash]);
                self.both.call(wallet, "signrawtransactionwithwallet", params)
            } else {
                let params = json!([from, null, sighash]);
                self.both.call(wallet, "signrawtransactionwithwallet", params)
            };
            match reply {
                Ok(reply) => {
                    complete |= field(&reply, "complete").is_true();
                    made.push(as_str(field(&reply, "hex")).to_owned());
                }
                Err(e) => self.saw(format!("sign: {}", e.message)),
            }
        }
        if one_by_one {
            return complete.then(|| made.pop().expect("one"));
        }
        self.random.shuffle(&mut made);
        self.both
            .call("", "combinerawtransaction", json!([made]))
            .ok()
            .map(|tx| as_str(&tx).to_owned())
    }

    /// Whether an input of the PSBT has all signatures and is not final yet.
    fn has_enough(&self, psbt: &str) -> bool {
        let next = self.both.ok("", "analyzepsbt", json!([psbt]));
        let inputs = try_field(&next, "inputs").map(as_array).unwrap_or_default();
        inputs
            .iter()
            .any(|input| try_field(input, "next").is_some_and(|next| as_str(next) == "finalizer"))
    }

    fn show(&self, psbt: &str) {
        let _ = self.both.call("", "decodepsbt", json!([psbt]));
        let _ = self.both.call("", "analyzepsbt", json!([psbt]));
    }

    /// The PSBT that a call gives back; the one before after a refusal.
    fn step(&mut self, wallet: &str, method: &str, params: Value, before: &str) -> String {
        match self.both.call(wallet, method, params) {
            Ok(reply) => {
                let psbt = match &reply {
                    Json::Obj(_) => as_str(field(&reply, "psbt")).to_owned(),
                    text => as_str(text).to_owned(),
                };
                self.show(&psbt);
                psbt
            }
            Err(e) => {
                self.saw(format!("{method}: {}", e.message));
                before.to_owned()
            }
        }
    }

    fn update(&mut self, psbt: String) -> String {
        if self.random.chance(2) {
            let known: Vec<_> =
                self.scripts.iter().map(|script| script.descriptor.clone()).collect();
            let known: Vec<_> = known.into_iter().filter(|_| !self.random.chance(6)).collect();
            self.step("", "utxoupdatepsbt", json!([psbt, known]), &psbt)
        } else {
            let wallet = *self.random.pick(&WALLETS);
            let derivations = self.random.chance(2);
            self.step(wallet, "walletprocesspsbt", json!([psbt, false, "ALL", derivations]), &psbt)
        }
    }

    fn psbt(&mut self, coins: &[Owned]) -> Option<String> {
        let mut psbt = if self.random.chance(3) {
            let inputs: Vec<_> = coins
                .iter()
                .map(|owned| json!({"txid": owned.coin.txid, "vout": owned.coin.vout}))
                .collect();
            let total: i64 = coins.iter().map(|owned| owned.amount).sum();
            let change = self.scripts[0].address.clone();
            let options = json!({"add_inputs": false, "changeAddress": change, "changePosition": 1,
                       "includeWatching": true});
            let pay = json!([{NOBODY: dash(total / 3)}]);
            let bare = self.both.text("", "createpsbt", json!([inputs, pay]));
            let wallet = *self.random.pick(&WALLETS);
            let params = json!([inputs, pay, 0, options]);
            self.step(wallet, "walletcreatefundedpsbt", params, &bare)
        } else {
            let bare = self.unsigned(coins);
            self.both.text("", "converttopsbt", json!([bare]))
        };
        for _ in 0..1 + self.random.below(3) {
            psbt = self.update(psbt);
        }
        let mut signers: Vec<_> = SIGNERS.iter().map(|(name, _)| *name).collect();
        self.random.shuffle(&mut signers);
        let one_by_one = self.random.chance(2);
        let whole = self.random.chance(2).then(|| self.sighash());
        let mut made = vec![psbt.clone()];
        for wallet in signers {
            let from = if one_by_one {
                made[made.len() - 1].clone()
            } else {
                psbt.clone()
            };
            let sighash = whole.unwrap_or_else(|| self.sighash());
            let (derivations, finalize) = (self.random.chance(2), self.random.chance(2));
            let finalize = finalize && !(is_descriptor(wallet) && self.has_enough(&from));
            let params = json!([from, true, sighash, derivations, finalize]);
            let signed = self.step(wallet, "walletprocesspsbt", params, &from);
            made.push(signed);
        }
        let last = if one_by_one {
            made.pop().expect("one")
        } else {
            self.random.shuffle(&mut made);
            if self.random.chance(3) {
                // In two parts.
                let rest = made.split_off(2);
                let first = self.step("", "combinepsbt", json!([made]), &made[0].clone());
                made = [vec![first], rest].concat();
            }
            self.step("", "combinepsbt", json!([made]), &made[0].clone())
        };
        let kept = self.both.ok("", "finalizepsbt", json!([last, false]));
        if let Some(psbt) = try_field(&kept, "psbt") {
            self.show(as_str(psbt));
        }
        let done = self.both.ok("", "finalizepsbt", json!([last]));
        try_field(&done, "hex").map(|hex| as_str(hex).to_owned())
    }

    fn payment(&mut self) {
        let mut coins = self.coins.clone();
        self.random.shuffle(&mut coins);
        coins.truncate(1 + self.random.below(3));
        let raw = self.random.chance(2);
        let kind = if raw {
            "raw"
        } else {
            "PSBT"
        };
        let made = if raw {
            self.raw(&coins)
        } else {
            self.psbt(&coins)
        };
        let Some(tx) = made else {
            return self.saw(format!("{kind}: not complete"));
        };
        let decoded = self.both.ok("", "decoderawtransaction", json!([tx]));
        let judged = self.both.ok("", "testmempoolaccept", json!([[tx], 0]));
        let judged = &as_array(&judged)[0];
        if !field(judged, "allowed").is_true() {
            let reason = as_str(field(judged, "reject-reason")).to_owned();
            return self.saw(format!("{kind}: {reason}"));
        }
        let inputs = coins.len();
        self.saw(format!("{kind}: paid, {inputs} inputs"));
        for owned in &coins {
            let shape = self.scripts[owned.script].descriptor.split_inclusive('(');
            let shape: String = shape.filter(|part| part.ends_with('(')).collect();
            self.saw(format!("{kind}: spent {shape}"));
        }
        self.both.send_raw(&tx);
        self.both.mine(1, NOBODY);
        self.coins.retain(|owned| !coins.iter().any(|spent| spent.coin == owned.coin));
        let txid = as_str(field(&decoded, "txid")).to_owned();
        for (vout, output) in as_array(field(&decoded, "vout")).iter().enumerate() {
            let hex = as_str(field(field(output, "scriptPubKey"), "hex"));
            let amount = duffs(field(output, "value"));
            let script = self.scripts.iter().position(|script| script.hex == hex);
            if let Some(script) = script.filter(|_| amount > 1_000_000) {
                let coin = Coin {
                    txid: txid.clone(),
                    vout: vout as i64,
                };
                self.coins.push(Owned {
                    coin,
                    amount,
                    script,
                });
            }
        }
        for wallet in WALLETS {
            self.both.compare_money(wallet);
        }
    }
}

/// Each payment has its own random numbers, so that a failure can be cut down to the payments it
/// needs. Seed 2 needs the signature of a legacy wallet that does not know the script.
#[test]
fn payments_that_several_wallets_sign_are_dashds() {
    let var = |name| std::env::var(name).ok();
    let number = |text: &str| text.trim().parse::<u64>().expect("a number");
    let chosen = var("WALLET_SIGNERS_SEED").map(|text| number(&text));
    let only = var("WALLET_SIGNERS_ONLY");
    let seed = chosen.unwrap_or(2);
    let payments: Vec<_> = match &only {
        Some(only) => only.split(',').map(number).collect(),
        None => (0..PAYMENTS).collect(),
    };
    println!("WALLET_SIGNERS_SEED={seed} WALLET_SIGNERS_ONLY={payments:?}");
    let mut run = Run::new(seed);
    for payment in payments {
        println!("payment {payment}");
        run.random = Random(Random(seed).next() ^ Random(payment).next());
        if run.coins.is_empty() {
            break;
        }
        if run.random.chance(20) {
            run.both.restart(&OPTIONS);
            run.saw("restart");
        }
        run.payment();
    }
    for (what, times) in &run.seen {
        println!("seen {times:3} {what}");
    }
    if chosen.is_none() && only.is_none() {
        assert!(run.seen.contains_key("script known to a legacy wallet"));
        for kind in ["raw: paid", "PSBT: paid"] {
            let paid = run.seen.iter().filter(|(what, _)| what.starts_with(kind));
            let paid: u32 = paid.map(|(_, times)| times).sum();
            assert!(paid >= 5, "{kind} {paid} times");
        }
    }
    run.both.stop();
}

/// A legacy wallet has a key and not the script around it. It signs a raw transaction only once
/// another signer's input shows that script. What a wallet knows of a key holds for any script.
// Core: wallet/wallet.cpp:2370, script/sign.cpp:266
#[test]
fn a_legacy_wallet_signs_for_a_script_that_an_input_shows() {
    let both = Both::start(&[]);
    both.restore("keys", Kind::Legacy, KEYS_PHRASE);
    both.restore("first", Kind::Legacy, PHRASE);
    both.restore("second", Kind::Legacy, OTHER_PHRASE);
    let addresses = [both.address("keys", ""), both.address("keys", "")];
    let public = addresses.each_ref().map(|address| {
        let info = both.ok("keys", "getaddressinfo", json!([address]));
        as_str(field(&info, "pubkey")).to_owned()
    });
    let multisig = checked(&both, &format!("sh(multi(2,{},{}))", public[0], public[1]));
    for (wallet, address) in ["first", "second"].into_iter().zip(&addresses) {
        let secret = both.text("keys", "dumpprivkey", json!([address]));
        both.ok(wallet, "importprivkey", json!([secret, "", false]));
    }
    let request =
        json!([[{"desc": multisig, "timestamp": 0, "watchonly": true}], {"rescan": false}]);
    both.ok("first", "importmulti", request);

    let hash = both.miner.call("generatetodescriptor", &json!([1, multisig]).to_string());
    let hash = as_str(&as_array(&hash)[0]).to_owned();
    both.pass_on(std::slice::from_ref(&hash));
    both.mine(100, NOBODY);
    let block = both.ok("", "getblock", json!([hash, 2]));
    let txid = as_str(field(&as_array(field(&block, "tx"))[0], "txid")).to_owned();
    let inputs = json!([{"txid": txid, "vout": 0}]);
    let bare = both.text("", "createrawtransaction", json!([inputs, [{NOBODY: 1}]]));
    let sign = |wallet: &str, tx: &str| {
        let reply = both.ok(wallet, "signrawtransactionwithwallet", json!([tx]));
        let complete = field(&reply, "complete").is_true();
        (complete, as_str(field(&reply, "hex")).to_owned())
    };
    assert_eq!(sign("second", &bare), (false, bare.clone()));
    let (complete, half) = sign("first", &bare);
    assert!(!complete && half != bare);
    let (complete, whole) = sign("second", &half);
    assert!(complete && whole != half);

    // A wallet that has the first key's origin, from another multisig, tells it for this one too.
    // Core: script/sign.cpp:92
    both.create("third", Kind::Legacy);
    let named = checked(&both, &format!("sh(multi(1,[01020304/5]{}))", public[0]));
    let request = json!([[{"desc": named, "timestamp": 0, "watchonly": true}], {"rescan": false}]);
    both.ok("third", "importmulti", request);
    let psbt = both.text("", "converttopsbt", json!([bare]));
    // The script without the origins that the first wallet has.
    let shown = both.ok("first", "walletprocesspsbt", json!([psbt, false, "ALL", false]));
    let psbt = as_str(field(&shown, "psbt"));
    let told = both.ok("third", "walletprocesspsbt", json!([psbt, false, "ALL", true]));
    let told = both.ok("", "decodepsbt", json!([as_str(field(&told, "psbt"))]));
    let input = &as_array(field(&told, "inputs"))[0];
    let of_key = |one: &&Json| as_str(field(one, "pubkey")) == public[0];
    let one = as_array(field(input, "bip32_derivs")).iter().find(of_key).expect("the key");
    assert_eq!(as_str(field(one, "master_fingerprint")), "01020304");
    both.stop();
}

/// A legacy wallet gets the secret key of a multisig that it has watched so far. rdashd has the key
/// from then on. dashd refuses it, since `importmulti` has written what is known about the key and
/// `WriteKey` does not write over that, but it has the key in memory: a second import succeeds, and
/// after a restart the key is gone. So does a key that the wallet's own chain makes after an import
/// has named it (AD-WL2-9).
// Core: wallet/walletdb.cpp:120, :1236, wallet/scriptpubkeyman.cpp:1753, :1385
#[test]
fn a_key_that_comes_after_its_multisig_stays() {
    let mut both = Both::start(&OPTIONS[..1]);
    both.restore("keys", Kind::Legacy, KEYS_PHRASE);
    let [address, other] = [both.address("keys", ""), both.address("keys", "")];
    let public = [&address, &other].map(|address| {
        let info = both.ok("keys", "getaddressinfo", json!([address]));
        as_str(field(&info, "pubkey")).to_owned()
    });
    let multisig = checked(&both, &format!("sh(multi(2,{},{}))", public[0], public[1]));
    let request =
        json!([[{"desc": multisig, "timestamp": 0, "watchonly": true}], {"rescan": false}]);
    let secret = both.text("keys", "dumpprivkey", json!([address]));
    let file = both.miner.datadir.join("electrum.csv");
    std::fs::write(&file, format!("address,private_key\n{address},{secret}\n")).unwrap();
    // Each into a wallet of the same name.
    let imports = [
        ("importprivkey", json!([secret, "", false]), "Error adding key to wallet"),
        ("importelectrumwallet", json!([file]), "Error adding some keys to wallet"),
    ];
    let is_mine = |both: &Both, wallet: &str, address: &str| {
        both.nodes.each_ref().map(|node| {
            let info = Both::ask(node, wallet, "getaddressinfo", &json!([address]));
            field(&info.expect("a reply"), "ismine").is_true()
        })
    };
    for (wallet, params, refusal) in &imports {
        both.create(wallet, Kind::Legacy);
        let imported = both.ok(wallet, "importmulti", request.clone());
        assert!(field(&as_array(&imported)[0], "success").is_true());
        let [theirs, ours] = both.nodes.each_ref().map(|node| {
            let reply = Both::ask(node, wallet, wallet, params);
            reply.map(|_| ()).map_err(|e| (e.code, e.message))
        });
        assert_eq!(theirs, Err((-4, (*refusal).to_owned())));
        assert_eq!(ours, Ok(()));
        assert_eq!(is_mine(&both, wallet, &address), [true, true]);
        both.ok(wallet, wallet, params.clone());
    }

    // The same phrase twice, and a multisig with the fifth key of the one that is ahead.
    both.restore("ahead", Kind::Legacy, PHRASE);
    both.restore("behind", Kind::Legacy, PHRASE);
    let chain = [(); 5].map(|()| both.address("ahead", ""));
    let info = both.ok("ahead", "getaddressinfo", json!([chain[4]]));
    let multisig = checked(&both, &format!("sh(multi(1,{}))", as_str(field(&info, "pubkey"))));
    let request =
        json!([[{"desc": multisig, "timestamp": 0, "watchonly": true}], {"rescan": false}]);
    let imported = both.ok("behind", "importmulti", request);
    assert!(field(&as_array(&imported)[0], "success").is_true());
    let [theirs, ours] = both.nodes.each_ref().map(|node| {
        let new = || Both::ask(node, "behind", "getnewaddress", &json!([]));
        let replies = (0..8).map(|_| new().map(|new| as_str(&new).to_owned()));
        replies.map(|reply| reply.map_err(|e| (e.code, e.message))).collect::<Vec<_>>()
    });
    let failed = "DeriveNewChildKey: AddHDPubKey failed".to_owned();
    assert_eq!(theirs.iter().filter(|reply| **reply == Err((-1, failed.clone()))).count(), 1);
    assert!(!theirs.contains(&Ok(chain[4].clone())));
    assert!(ours.iter().all(Result::is_ok) && ours[4] == Ok(chain[4].clone()));
    assert_eq!(is_mine(&both, "behind", &chain[4]), [true, true]);

    both.restart(&OPTIONS[..1]);
    for (wallet, ..) in &imports {
        assert_eq!(is_mine(&both, wallet, &address), [false, true]);
    }
    assert_eq!(is_mine(&both, "behind", &chain[4]), [false, true]);
    both.stop();
}

/// A descriptor that `importdescriptors` brings into the wallet of a signing device. rdashd has the
/// device show its address at once. dashd takes it for one without a device until the wallet is
/// loaded again (AD-WL2-10). Whatever is to be signed goes to the device on both from the start.
// Core: wallet/wallet.cpp:4627 (AddWalletDescriptor), :2859-2871 (DisplayAddress)
#[test]
fn an_imported_address_is_shown_after_a_load() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let device = dir.path().join("device.sh");
    let address = "yg8pCsowDbY7PbJMthTi4xkkmhNfcNNdHV";
    let xpub = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
    let text = format!(
        r#"case "$*" in
enumerate) echo '[{{"fingerprint":"00000001"}}]' ;;
*getdescriptors*) echo "{{\"receive\":[\"pkh([00000001/44'/1'/7']{xpub}/2/*)\"],\"internal\":[]}}" ;;
*displayaddress*) echo "$*" >> "$0.shown"; echo '{{"address":"{address}"}}' ;;
esac
"#
    );
    std::fs::write(&device, text).expect("writes the device");
    let signer = format!("-signer=sh {}", device.display());
    let both = Both::start(&[OPTIONS[0], &signer]);
    let devices = both.ok("", "enumeratesigners", json!([]));
    assert!(devices.write().contains("00000001"), "{}", devices.write());
    both.ok("", "createwallet", json!(["hww", true, false, "", false, true, false, true]));
    let key = "02c97dc3f4420402e01a113984311bf4a1b8de376cac0bdcfaf1b3ac81f13433c7";
    let descriptor = checked(&both, &format!("pkh([00000001/44'/1'/0'/0/0]{key})"));
    let request = json!([[{"desc": descriptor, "timestamp": "now"}]]);
    let imported = both.ok("hww", "importdescriptors", request);
    assert!(field(&as_array(&imported)[0], "success").is_true());

    let shown = || {
        both.nodes.each_ref().map(|node| {
            let requests = dir.path().join("device.sh.shown");
            std::fs::write(&requests, "").expect("empties the list");
            let reply = Both::ask(node, "hww", "walletdisplayaddress", &json!([address]));
            let requests = std::fs::read_to_string(&requests).expect("the list");
            let asked = requests.lines().map(|request| request.contains(key)).collect::<Vec<_>>();
            assert_eq!(asked, vec![true; usize::from(reply.is_ok())], "{requests}");
            reply.map(|_| ()).map_err(|e| e.code)
        })
    };
    assert_eq!(shown(), [Err(-1), Ok(())]);
    both.ok("", "unloadwallet", json!(["hww"]));
    both.ok("", "loadwallet", json!(["hww"]));
    assert_eq!(shown(), [Ok(()), Ok(())]);
    both.stop();
}
