use dash_consensus::TxRef;
use dash_consensus::primitives::OutPoint;
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::{FakeCoin, FakeWallet};
use dashd_wallet_api::{Coin, Created, DescriptorInfo, WalletKey, flags};

use super::super::psbt::tests::{process, receive, spend};
use super::super::tests::{Rig, payment};
use super::*;
use crate::key_io::{Destination, encode_destination};
use crate::request::{find_value, get_obj};
use crate::testutil::regtest;

const FEE_BOTH: &str =
    "Pass conf_target and estimate_mode either as arguments or in the options object, but not both";

fn to(n: u8) -> String {
    encode_destination(&Destination::PkHash([n; 20]), &regtest())
}

/// A wallet with coins of 100000, 100 and 0 duffs.
struct Funds {
    rig: Rig,
    wallet: Arc<FakeWallet>,
    script: Vec<u8>,
    from: TxRef,
}

impl Funds {
    fn new() -> Funds {
        let (rig, wallet) = Rig::one(true);
        let key = WalletKey::new(Secure::from_slice(&[0x11; 32]), true).unwrap();
        let script = wallet.put_key(&key, None);
        let from = payment(1, &script, &[100_000, 100, 0]);
        receive(&wallet, &from);
        wallet.edit(|data| {
            data.descriptors = vec![DescriptorInfo {
                descriptor: "pkh(x)".into(),
                timestamp: 0,
                active: false,
                internal: None,
                range: None,
                next_index: None,
                coinjoin: false,
            }];
            data.max_signed_size = Some(400);
            data.minimum_fee_rate = (1000, FeeReason::Required);
            let coins = [(0, 100_000), (1, 100), (2, 0)];
            data.coins = coins.map(|(n, value)| coin(&from, n, value)).into();
        });
        Funds {
            rig,
            wallet,
            script,
            from,
        }
    }

    fn call(&self, name: &str, params: &str) -> Result<Vec<(String, UniValue)>, (i32, String)> {
        let reply = self.rig.call(name, params)?;
        Ok(get_obj(&UniValue::read(reply.as_bytes()).unwrap()).unwrap().to_vec())
    }

    /// The transactions the wallet holds besides the one that funded it.
    fn sent(&self) -> Vec<(TxRef, BTreeMap<String, String>)> {
        self.wallet.edit(|data| {
            let sent = data.txs.values().filter(|tx| tx.tx.tx.txid() != self.from.txid());
            sent.map(|tx| (tx.tx.tx.clone(), tx.tx.values.clone())).collect()
        })
    }
}

fn coin(from: &TxRef, index: u32, value: i64) -> FakeCoin {
    FakeCoin {
        coin: Coin {
            outpoint: OutPoint::new(from.txid(), index),
            value,
            script: from.outputs()[index as usize].script_pubkey().as_bytes().to_vec(),
            depth: 3,
            spendable: true,
            solvable: true,
            safe: true,
            from_me: false,
            coinbase: false,
            time: 0,
            reused: false,
            coinjoin_rounds: -2,
            input_bytes: Some(148),
        },
        spent: false,
        types: Vec::new(),
    }
}

fn names(reply: &[(String, UniValue)]) -> Vec<&str> {
    reply.iter().map(|(name, _)| name.as_str()).collect()
}

/// The fee arguments and the old option names, which both commands read alike.
// Core: wallet/rpc/spend.cpp:77-97, :142-162
#[test]
fn fee_arguments_and_old_options_are_refused() {
    let funds = Funds::new();
    for (more, message) in [
        (r#"1,null,null,{"estimate_mode":"economical"}"#, FEE_BOTH),
        (
            r#"null,null,1,{"fee_rate":1}"#,
            "Pass the fee_rate either as an argument, or in the options object, but not both",
        ),
        ("1", "Specify estimate_mode"),
        (r#"1,"unset""#, "Specify estimate_mode"),
        (r#"null,null,null,{"feeRate":1}"#, "Use fee_rate (duff/B) instead of feeRate"),
        (r#"null,null,null,{"changeAddress":1}"#, "Use change_address instead of changeAddress"),
        (
            r#"null,null,null,{"subtractFeeFromOutputs":1}"#,
            "Use subtract_fee_from_outputs instead of subtractFeeFromOutputs",
        ),
    ] {
        for (command, outputs) in [
            ("send", format!(r#"[{{"{}":0.0001}}]"#, to(1))),
            ("sendall", format!(r#"["{}"]"#, to(1))),
        ] {
            funds.rig.err(command, &format!("[{outputs},{more}]"), -8, message);
        }
    }
}

/// What `send` answers when the transaction is committed, only made, or left unsigned.
// Core: wallet/rpc/spend.cpp:99-140, :1052-1073
#[test]
fn send_commits_unless_told_otherwise() {
    let funds = Funds::new();
    let raw = |from: &TxRef| {
        let input = TxIn::new(OutPoint::new(from.txid(), 0), Vec::new().into(), u32::MAX);
        let out = TxOut::from_duffs(90_000, funds.script.clone().into());
        Transaction::new(2, from.raw().tx_type(), vec![input], vec![out], 0, Vec::new())
    };
    let send = |tx: Transaction, options: &str| {
        funds.wallet.push_created(Ok(Created {
            tx: Arc::new(Tx::new(tx)),
            fee: 10_000,
            change_pos: None,
            fee_reason: FeeReason::Required,
        }));
        let params = format!(r#"[[{{"{}":0.0009}}],null,null,1,{options}]"#, to(1));
        funds.call("send", &params).unwrap()
    };
    let made = ["psbt", "txid", "hex", "complete"];
    assert_eq!(names(&send(raw(&funds.from), r#"{"add_to_wallet":false}"#)), made);
    assert_eq!(names(&send(raw(&funds.from), r#"{"psbt":true}"#)), made);
    assert!(funds.sent().is_empty());

    let other = payment(9, &funds.script, &[100_000]);
    let reply = send(raw(&other), "null");
    assert_eq!(names(&reply), ["psbt", "complete"], "an unknown input is not signed");
    assert_eq!(*find_value(&reply, "complete"), UniValue::Bool(false));

    let reply = send(raw(&funds.from), "null");
    assert_eq!(names(&reply), ["txid", "complete"]);
    assert_eq!(*find_value(&reply, "complete"), UniValue::Bool(true));
    let sent = funds.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(find_value(&reply, "txid").get_str().unwrap(), sent[0].0.txid().to_string());
    assert!(sent[0].1.is_empty());

    let coin = OutPoint::new(funds.from.txid(), 0);
    funds.wallet.edit(|data| data.fully_mixed.insert(coin));
    let input = format!(r#"{{"txid":"{}","vout":0,"size":148}}"#, funds.from.txid());
    send(raw(&funds.from), &format!(r#"{{"use_cj":true,"inputs":[{input}]}}"#));
    let sent = funds.sent();
    assert_eq!(sent.len(), 1, "the same transaction again");
    assert_eq!(sent[0].1, BTreeMap::from([("DS".into(), "1".into())]));
    let controls = funds.wallet.edit(|data| std::mem::take(&mut data.controls));
    assert!(controls[0].allow_other_inputs && controls[0].input_weights.is_empty());
    let chosen = &controls[controls.len() - 1];
    assert!(!chosen.allow_other_inputs && !chosen.override_fee_rate);
    assert_eq!((chosen.input_weights.len(), chosen.coin_type), (1, CoinType::OnlyFullyMixed));
}

/// What the device answers decides: a refusal and a failure end the command, a PSBT it finished is
/// sent, also when it is another transaction, and one it left open is given back.
// Core: wallet/rpc/spend.cpp:99-140
#[test]
fn a_device_signs_what_send_and_sendall_make() {
    let funds = Funds::new();
    let input = TxIn::new(OutPoint::new(funds.from.txid(), 0), Vec::new().into(), u32::MAX);
    let out = TxOut::from_duffs(90_000, funds.script.clone().into());
    let made = Transaction::new(2, funds.from.raw().tx_type(), vec![input], vec![out], 0, vec![]);
    let other = spend(&funds.from, 0, &funds.script);
    let (signed, _) = process(&funds.rig, &other, "");
    funds.wallet.edit(|data| data.flags |= flags::EXTERNAL_SIGNER);
    let answer = |answer: &[Option<&Psbt>]| {
        *funds.rig.device.answers.lock().unwrap() =
            answer.iter().map(|psbt| psbt.cloned()).collect();
    };
    let send = |options: &str| {
        funds.wallet.push_created(Ok(Created {
            tx: Arc::new(Tx::new(made.clone())),
            fee: 10_000,
            change_pos: None,
            fee_reason: FeeReason::Required,
        }));
        let params = format!(r#"[[{{"{}":0.0009}}],null,null,1,{options}]"#, to(1));
        funds.call("send", &params)
    };
    let sendall = || funds.call("sendall", &format!(r#"[["{}"]]"#, to(1)));
    for command in [&(|| send("null")) as &dyn Fn() -> _, &sendall] {
        answer(&[None]);
        assert_eq!(command(), Err((-25, "External signer failed to sign".into())));
        assert_eq!(command(), Err((-1, "device error".into())));
    }
    answer(&[Some(&other)]);
    assert_eq!(names(&send("null").unwrap()), ["psbt", "complete"]);
    answer(&[Some(&signed)]);
    assert_eq!(names(&send(r#"{"psbt":true}"#).unwrap()), ["psbt", "txid", "hex", "complete"]);
    assert!(funds.sent().is_empty());

    answer(&[Some(&signed)]);
    let reply = send("null").unwrap();
    assert_eq!(names(&reply), ["txid", "complete"]);
    let sent = funds.sent();
    assert_eq!(sent[0].0.txid().to_string(), find_value(&reply, "txid").get_str().unwrap());
    assert_eq!(sent[0].0.outputs(), other.tx.outputs());
}

/// `sendall` gives the unsigned PSBT when the wallet cannot sign now.
// Core: wallet/wallet.cpp:2406-2412
#[test]
fn a_locked_wallet_gives_an_unsigned_psbt() {
    let funds = Funds::new();
    funds.rig.call("encryptwallet", r#"["pass"]"#).unwrap();
    let all = format!(r#"[["{}"],null,null,null,{{"send_max":true}}]"#, to(1));
    for unlock in ["", r#"["pass",60,true]"#] {
        if !unlock.is_empty() {
            funds.rig.call("walletpassphrase", unlock).unwrap();
        }
        let reply = funds.call("sendall", &all).unwrap();
        assert_eq!(names(&reply), ["psbt", "complete"], "{unlock}");
        assert_eq!(*find_value(&reply, "complete"), UniValue::Bool(false));
    }
    assert!(funds.sent().is_empty());
}

/// `sendall`'s options that make a transaction and do not commit it, and its watched coins.
// Core: wallet/rpc/spend.cpp:99-140, :1190
#[test]
fn sendall_can_only_make_the_transaction() {
    let funds = Funds::new();
    let all = |options: &str| {
        funds.call("sendall", &format!(r#"[["{}"],null,null,null,{{{options}}}]"#, to(1)))
    };
    for options in [r#""psbt":true"#, r#""add_to_wallet":false"#] {
        assert_eq!(names(&all(options).unwrap()), ["psbt", "txid", "hex", "complete"]);
    }
    funds.wallet.edit(|data| {
        data.scripts.get_mut(&funds.script).unwrap().mine = IsMine::WATCH_ONLY;
    });
    let input =
        format!(r#""add_to_wallet":false,"inputs":[{{"txid":"{}","vout":0}}]"#, funds.from.txid());
    let absent = format!("Input not found. UTXO ({}:0) is not part of wallet.", funds.from.txid());
    assert_eq!(all(&input), Err((-8, absent)));
    assert!(all(&format!(r#"{input},"include_watching":true"#)).is_ok());
    assert!(funds.sent().is_empty());
}

/// `sendall` spends every coin and shares what the fee and the fixed amounts leave.
// Core: wallet/rpc/spend.cpp:1250-1328
#[test]
fn sendall_shares_what_is_left() {
    let funds = Funds::new();
    let values = |n: usize| -> Vec<i64> {
        let sent = funds.sent();
        assert_eq!(sent.len(), n);
        let tx = sent.into_iter().map(|(tx, _)| tx).max_by_key(|tx| tx.outputs().len()).unwrap();
        tx.outputs().iter().map(TxOut::value).collect()
    };
    let one = format!(r#"[["{}"]]"#, to(1));
    assert_eq!(names(&funds.call("sendall", &one).unwrap()), ["txid", "complete"]);
    assert_eq!(values(1), [100_000 + 100 - 400]);
    let shared = format!(
        r#"[["{}",{{"{}":0.00020001}},"{}"],null,null,1,{{"send_max":true,"lock_unspents":true}}]"#,
        to(1),
        to(2),
        to(3)
    );
    funds.call("sendall", &shared).unwrap();
    // 100000 - 400 - 20001 over two, without the coin that costs more than it is worth.
    assert_eq!(values(2), [39_800, 20_001, 39_799]);
    assert_eq!(funds.sent().iter().map(|(tx, _)| tx.inputs().len()).sum::<usize>(), 4);
    let locked = funds.rig.call("listlockunspent", "[]").unwrap();
    assert_eq!(locked, format!(r#"[{{"txid":"{}","vout":0}}]"#, funds.from.txid()));
}

// Core: wallet/rpc/spend.cpp:1167-1322
#[test]
fn sendall_refuses_in_cores_words() {
    let funds = Funds::new();
    let txid = funds.from.txid();
    let input = |vout: u32| format!(r#""inputs":[{{"txid":"{txid}","vout":{vout}}}]"#);
    let (a, b) = (to(1), to(2));
    let all = format!(r#""{a}""#);
    let refused = |recipients: &str, options: &str| {
        let params = format!("[[{recipients}],null,null,null,{{{options}}}]");
        funds.call("sendall", &params).unwrap_err()
    };
    let (invalid, wallet_error, poor) = (-8, -4, -6);
    let check = |recipients: &str, options: &str, code: i32, message: &str| {
        assert_eq!(refused(recipients, options), (code, message.to_owned()), "{options}");
    };
    check(
        &format!(r#"{{"{a}":1}}"#),
        "",
        invalid,
        "Must provide at least one address without a specified amount",
    );
    check(&all, r#""minconf":-1"#, invalid, "Invalid minconf (minconf cannot be negative): -1");
    check(
        &all,
        r#""minconf":2,"maxconf":1"#,
        invalid,
        "maxconf can't be lower than minconf: 1 < 2",
    );
    check(
        &all,
        r#""fee_rate":0.5"#,
        invalid,
        "Fee rate (0.500 duff/B) is lower than the minimum fee rate setting (1.000 duff/B)",
    );
    let no_max = "Cannot combine send_max with specific inputs.";
    check(&all, &format!(r#"{},"send_max":true"#, input(0)), invalid, no_max);
    let no_conf = "Cannot combine minconf or maxconf with specific inputs.";
    check(&all, &format!(r#"{},"minconf":1"#, input(0)), invalid, no_conf);
    let absent = format!("Input not found. UTXO ({txid}:3) is not part of wallet.");
    check(&all, &input(3), invalid, &absent);
    let unmixed = format!("Input not available. UTXO ({txid}:0) is not fully mixed.");
    check(&all, &format!(r#"{},"use_cj":true"#, input(0)), invalid, &unmixed);
    check(
        &all,
        &input(1),
        poor,
        "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option.",
    );
    let with = |amount: &str| format!(r#"{all},{{"{b}":{amount}}}"#);
    let more = "Assigned more value to outputs than available funds.";
    check(&with("0.00100101"), "", poor, more);
    let fees = "Insufficient funds for fees after creating specified outputs.";
    check(&with("0.001"), "", poor, fees);
    let left = "Dynamically assigned remainder results in dust output.";
    check(&with("0.00099700"), "", poor, left);
    let dust = format!("Specified output amount to {b} is below dust threshold.");
    check(&with("0.00000001"), "", invalid, &dust);

    funds.wallet.edit(|data| data.coins[1].spent = true);
    let spent = format!("Input not available. UTXO ({txid}:1) was already spent.");
    check(&all, &input(1), invalid, &spent);
    funds.wallet.edit(|data| data.max_signed_size = Some(100_001));
    check(
        &all,
        r#""minconf":0"#,
        poor,
        "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option.",
    );
    let low = "Total value of UTXO pool too low to pay for transaction, try using lower feerate.";
    check(&all, r#""send_max":true"#, poor, low);
    funds.wallet.edit(|data| data.coins[0].coin.value = 1_000_000);
    check(&all, "", wallet_error, "Transaction too large.");
    funds.wallet.edit(|data| data.max_signed_size = None);
    let high = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";
    check(&all, r#""fee_rate":10"#, wallet_error, high);
    funds.wallet.edit(|data| {
        data.minimum_fee_rate.1 = FeeReason::Fallback;
        data.fee_limits.fallback_allowed = false;
    });
    let fallback =
        "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.";
    check(&all, "", wallet_error, fallback);
    assert!(funds.sent().is_empty());
}
