// SPDX-License-Identifier: MIT
use dash_consensus::MAX_MONEY;
use dash_dml::specialtx::covenant::SHARED_COLLATERAL_SCRIPT;
use dash_dml::specialtx::reasons::*;
use dash_dml::specialtx::sig::{payload_sig_hash, pro_dis_sign_hash, verify_hash_canonical};
use dash_dml::testkit::wire_key;
use dash_primitives::{CollateralShare, EcdsaRecSigArray, ProDisTx, ProUpSharedRegTx};
use dash_types::codec::BaseCodec;
use dashd_wallet_api::IsMine;
use dashd_wallet_api::fake::FakeScript;

use super::super::payload::inputs_hash;
use super::super::shared::{Consent, returns_principal};
use super::update::{EXTENDED, accepted, masternode, payload, pro_tx};
use super::*;
use crate::request::find_value;

/// The keys of three shares, and their amounts in a regular masternode. The first share's rewards
/// go to [`REWARD`]. Wallet `a` has the first two owner keys, `b` the third, and `w`, the funder,
/// none.
const OWNERS: [u8; 3] = [21, 22, 23];
const REFUNDS: [u8; 3] = [31, 32, 33];
const REWARD: u8 = 41;
const AMOUNTS: [i64; 3] = [400 * DASH, 350 * DASH, 250 * DASH];
const NEW_VOTING: u8 = 8;
/// An address the wallet has no coins of.
const OTHER: u8 = 7;

const PENALTY: i64 = 10 * DASH;
const FEE_SNIPING: u32 = u32::MAX - 1;
const WARNING: &str = "earlyPenalty is zero: any participant can force an early exit at no cost \
                       beyond the transaction fee";
const NOT_DESERIALIZABLE: &str = "transaction not deserializable";
const NO_PAYLOAD: &str = "transaction payload not deserializable";
const NOT_A_REGISTRATION: &str = "transaction is not a shared masternode registration";
const NOT_SHARED: &str = "transaction is not a shared masternode transaction";
const NOT_FOUND: &str = "shared masternode not found";
const NO_KEYS: &str = "none of the share owner keys were found in this wallet";
const NOT_THE_FUNDER: &str =
    "a shared registrar update must be combined by the wallet that funded it";
const NOT_ONE_ADDRESS: &str =
    "a shared registrar update must spend from and return change to a single address";
const NO_WALLET: &str = "No wallet is loaded. Load a wallet using loadwallet or create a new one \
                         with createwallet. (Note: A default wallet is no longer automatically \
                         created)";
const MANY_WALLETS: &str = "Wallet file not specified (must request wallet RPC through \
                            /wallet/<filename> uri-path).";

fn add_wallets(rig: &Rig) {
    for (name, keys) in [("a", &OWNERS[..2]), ("b", &OWNERS[2..])] {
        rig.loader.create(name, CreateOptions::default()).unwrap();
        let wallet = rig.loader.fake(name).unwrap();
        for n in keys {
            wallet.put_key(&key(*n), None);
        }
    }
}

fn shares() -> Vec<CollateralShare> {
    let share = |i: usize| {
        let reward = if i == 0 {
            dest(REWARD).script()
        } else {
            Vec::new()
        };
        let refund = dest(REFUNDS[i]).script();
        let owner = key(OWNERS[i]).key_id();
        CollateralShare::new(AMOUNTS[i], refund.into(), reward.into(), owner.into())
    };
    (0..3).map(share).collect()
}

/// The registered masternode of [`shares`], still in its early period.
fn shared_masternode(shares: Vec<CollateralShare>) -> Arc<Dmn> {
    shared_masternode_with(shares, 10_000, PENALTY)
}

/// What the next block's height is past the height the masternodes registered at.
const AGE: u32 = 900;

fn shared_masternode_with(shares: Vec<CollateralShare>, blocks: u32, penalty: i64) -> Arc<Dmn> {
    masternode(EXTENDED, MnType::Regular, |cold| {
        assert_eq!(cold.registered_height as u32 + AGE, TIP + 1);
        cold.key_id_owner = [0; 20].into();
        cold.payouts = Vec::new();
        cold.shares = shares;
        cold.early_period_blocks = blocks;
        cold.early_penalty = penalty;
    })
}

/// The three wallets, and a node that has [`shared_masternode`].
fn shared_rig() -> Rig {
    let rig = Rig::new();
    add_wallets(&rig);
    rig.state().masternode = Some(shared_masternode(shares()));
    rig
}

/// The funder's wallet alone, with the owner keys of `owners` too, and [`shared_masternode`].
fn owner_rig(owners: &[u8]) -> Rig {
    let rig = Rig::new();
    for n in owners {
        rig.wallet.put_key(&key(*n), None);
    }
    rig.state().masternode = Some(shared_masternode(shares()));
    rig
}

/// Calls `command` at the endpoint of `wallet`, or at none.
fn call_in(rig: &Rig, wallet: &str, command: &str, args: &str) -> Result<UniValue, (i32, String)> {
    let uri = if wallet.is_empty() {
        String::new()
    } else {
        format!("/wallet/{wallet}")
    };
    rig.call_at(&uri, command, args)
}

#[track_caller]
fn refused(rig: &Rig, wallet: &str, command: &str, args: &str, code: i32, message: &str) {
    let error = call_in(rig, wallet, command, args).map(|v| v.write()).unwrap_err();
    assert_eq!(error, (code, message.to_owned()), "{wallet} {command} {args}");
}

fn members(value: &UniValue) -> &[(String, UniValue)] {
    let UniValue::Obj(members) = value else {
        panic!("an object");
    };
    members
}

fn names(value: &UniValue) -> Vec<&str> {
    members(value).iter().map(|(name, _)| name.as_str()).collect()
}

fn member<'a>(value: &'a UniValue, name: &str) -> &'a UniValue {
    find_value(members(value), name)
}

fn elements(value: &UniValue) -> &[UniValue] {
    let UniValue::Arr(elements) = value else {
        panic!("an array");
    };
    elements
}

fn list(signatures: &[UniValue]) -> String {
    UniValue::Arr(signatures.to_vec()).write()
}

/// The entries `shared_sign` gives in `wallet`.
#[track_caller]
fn signatures(rig: &Rig, wallet: &str, raw: &str) -> Vec<UniValue> {
    let reply = call_in(rig, wallet, "shared_sign", &format!(r#""{raw}""#)).unwrap();
    elements(member(&reply, "signatures")).to_vec()
}

/// Every share's signature, from the wallets that have the keys.
#[track_caller]
fn all_signatures(rig: &Rig, raw: &str) -> Vec<UniValue> {
    [signatures(rig, "b", raw), signatures(rig, "a", raw)].concat()
}

/// Well-formed entries with the given indexes, whose signatures are of nothing.
fn entries(indexes: &[i64]) -> String {
    let signature = encode_base64(&[27; 65]);
    let entry = |i: &i64| format!(r#"{{"shareIndex":{i},"signature":"{signature}"}}"#);
    format!("[{}]", indexes.iter().map(entry).collect::<Vec<_>>().join(","))
}

fn encoded(payload: &impl BaseCodec) -> Vec<u8> {
    let mut bytes = Vec::new();
    payload.encode(&mut bytes);
    bytes
}

fn special(
    tx_type: TxType,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    lock_time: u32,
    payload: Vec<u8>,
) -> Transaction {
    Transaction::new(3, tx_type, inputs, outputs, lock_time, payload)
}

/// The participants' funding transaction: an input and change.
fn funding(sequence: u32, lock_time: u32) -> String {
    let input = TxIn::new(coin(LARGE), Vec::new().into(), sequence);
    let change = output(DASH, dest(FEE).script());
    let tx = Transaction::new(2, TxType::Spend, vec![input], vec![change], lock_time, Vec::new());
    encode_hex_tx(&tx)
}

fn share_json(amount: i64, refund: u8, reward: Option<u8>, owner: u8) -> String {
    let reward = reward.map_or(String::new(), |n| format!(r#""rewardAddress":"{}","#, address(n)));
    format!(
        r#"{{"amount":{amount},"refundAddress":"{}",{reward}"ownerAddress":"{}"}}"#,
        address(refund),
        address(owner)
    )
}

fn shares_json(amounts: [i64; 3]) -> String {
    let share =
        |i: usize| share_json(amounts[i], REFUNDS[i], (i == 0).then_some(REWARD), OWNERS[i]);
    format!("[{},{},{}]", share(0), share(1), share(2))
}

/// The arguments of `shared_register_prepare` as Core's functional test gives them.
// Core: test/functional/feature_masternode_shares.py prepare_shared, run_custody
fn prepare_args(funding: &str, shares: &str, reward: &str, blocks: u32, penalty: i64) -> String {
    let (operator, voting) = (basic_operator(), address(VOTING));
    format!(
        r#""{funding}",{shares},"127.0.0.1:12001","{operator}","{voting}",{reward},{blocks},{penalty}"#
    )
}

const PLATFORM: &str = r#"["127.0.0.1:22200"],["127.0.0.1:22201"]"#;

/// Prepared by one node, signed by the wallets that have the owners' keys, combined: our own check
/// takes the registration with its signatures, which are of the hash that was announced.
#[test]
fn a_registration_is_prepared_signed_and_combined() {
    let cases = [
        (MnType::Regular, 0, "0"),
        (MnType::Regular, PENALTY, r#""12.50""#),
        (MnType::Evo, 0, "0"),
        (MnType::Evo, PENALTY, "0"),
    ];
    for (mn_type, penalty, reward) in cases {
        let rig = Rig::new();
        add_wallets(&rig);
        let blocks = if penalty == 0 {
            0
        } else {
            10_000
        };
        let funding = funding(FEE_SNIPING, 0);
        let evo = mn_type == MnType::Evo;
        rig.state().shared_evo = evo;
        let amounts = if evo {
            AMOUNTS.map(|amount| amount * 4)
        } else {
            AMOUNTS
        };
        let args = prepare_args(&funding, &shares_json(amounts), reward, blocks, penalty);
        let (command, args) = if evo {
            ("shared_register_prepare_evo", format!(r#"{args},"{NODE_ID}",{PLATFORM}"#))
        } else {
            ("shared_register_prepare", args)
        };
        // Three wallets are loaded and none is named: preparing and combining use none.
        let prepared = call_in(&rig, "", command, &args).unwrap();
        let mut expected = vec!["tx", "collateralIndex", "consentHash", "terms"];
        if penalty == 0 {
            expected.push("warning");
            assert_eq!(member(&prepared, "warning").get_str().unwrap(), WARNING);
        }
        assert_eq!(names(&prepared), expected);
        assert_eq!(member(&prepared, "collateralIndex").get_val_str(), "1");
        let terms = member(&prepared, "terms");
        assert_eq!(member(terms, "earlyPenalty").get_val_str(), penalty.to_string());
        assert_eq!(elements(member(terms, "shares")).len(), 3);

        let raw = member(&prepared, "tx").get_str().unwrap();
        let (tx, before) = (decoded(raw), decoded(&funding));
        assert_eq!((tx.version(), tx.tx_type()), (3, TxType::ProviderRegister));
        assert_eq!(tx.inputs().to_vec(), before.inputs().to_vec());
        let collateral = output(collateral_amount(mn_type), SHARED_COLLATERAL_SCRIPT.to_vec());
        assert_eq!(tx.outputs().to_vec(), [before.outputs()[0].clone(), collateral]);
        let p = pro_reg(&tx);
        assert_eq!(
            p.operator_reward(),
            if reward == "0" {
                0
            } else {
                1_250
            }
        );
        assert_eq!((p.early_period_blocks(), p.early_penalty()), (blocks, penalty));
        assert!(p.join_sigs().iter().all(|sig| sig.as_bytes()[..] == [0; 65]));

        let mut hash =
            crate::request::parse_hex(member(&prepared, "consentHash").get_str().unwrap()).unwrap();
        hash.reverse();
        let hash: [u8; 32] = hash.try_into().unwrap();
        let mut collected = Vec::new();
        for (wallet, indexes) in [("b", &["2"][..]), ("a", &["0", "1"][..])] {
            let reply = call_in(&rig, wallet, "shared_sign", &format!(r#""{raw}""#)).unwrap();
            let mut expected = vec!["type", "terms", "signatures"];
            if penalty == 0 {
                expected.insert(2, "warning");
                assert_eq!(member(&reply, "warning").get_str().unwrap(), WARNING);
            }
            assert_eq!(names(&reply), expected);
            assert_eq!(member(&reply, "type").get_str().unwrap(), "registration");
            assert_eq!(member(&reply, "terms").write(), terms.write());
            let signatures = elements(member(&reply, "signatures"));
            let signed: Vec<_> =
                signatures.iter().map(|s| member(s, "shareIndex").get_val_str()).collect();
            assert_eq!(signed, indexes);
            for entry in signatures {
                assert_eq!(names(entry), ["shareIndex", "signature"]);
                let index: usize = member(entry, "shareIndex").get_val_str().parse().unwrap();
                let signature =
                    decode_base64(member(entry, "signature").get_str().unwrap()).unwrap();
                let owner = key(OWNERS[index]).key_id().into();
                assert!(verify_hash_canonical(&hash, &owner, &signature));
            }
            collected.extend(signatures.iter().cloned());
        }
        refused(&rig, "w", "shared_sign", &format!(r#""{raw}""#), -5, NO_KEYS);

        let args = format!(r#""{raw}",{}"#, list(&collected));
        let combined = call_in(&rig, "", "shared_combine", &args).unwrap();
        let tx: TxRef = Arc::new(decoded(combined.get_str().unwrap()));
        rig.node.check_special_tx(&tx).unwrap();
        let args = format!("{args},false");
        assert_eq!(call_in(&rig, "", "shared_combine", &args).unwrap().write(), combined.write());

        // Two of the signatures under each other's index.
        let swapped = |i: usize, other: usize| {
            format!(
                r#"{{"shareIndex":{},"signature":{}}}"#,
                member(&collected[i], "shareIndex").get_val_str(),
                member(&collected[other], "signature").write()
            )
        };
        let args = format!(r#""{raw}",[{},{},{}]"#, swapped(0, 1), swapped(1, 0), swapped(2, 2));
        let combined = call_in(&rig, "", "shared_combine", &args).unwrap();
        let tx: TxRef = Arc::new(decoded(combined.get_str().unwrap()));
        let refusal = rig.node.check_special_tx(&tx).unwrap_err();
        assert_eq!(text(&refusal.into()), BAD_PROTX_SHARES_SIG);
        assert!(rig.state().broadcast.is_empty());
    }
}

fn pro_tx_hash() -> TxHash {
    TxHash::from(*dash_dml::testkit::pro_tx(1).as_bytes())
}

fn dissolution_payload(actor: u16, sigs: usize) -> Vec<u8> {
    let sigs = vec![EcdsaRecSigArray::from_bytes([1; 65]).into(); sigs];
    encoded(&ProDisTx::new(1, pro_tx_hash(), actor, sigs))
}

/// The dissolution that pays each share of [`shares`] back, less `fee` from the actor's.
fn dissolution(actor: usize, fee: i64, sequence: u32, lock_time: u32) -> Transaction {
    let refund = |i: usize, value| output(value, dest(REFUNDS[i]).script());
    let mut outputs: Vec<_> =
        (0..3).filter(|i| *i != actor).map(|i| refund(i, AMOUNTS[i])).collect();
    outputs.push(refund(actor, AMOUNTS[actor] - fee));
    let input = TxIn::new(coin(REGULAR), Vec::new().into(), sequence);
    let payload = dissolution_payload(actor as u16, 0);
    special(TxType::ProviderDissolve, vec![input], outputs, lock_time, payload)
}

/// A dissolution in the early period that every share signs: it needs no penalty, and no wallet to
/// combine or send it.
#[test]
fn a_dissolution_is_signed_and_combined() {
    for (actor, fee) in [(0, 100_000), (2, 1_000_000)] {
        let rig = shared_rig();
        let raw = encode_hex_tx(&dissolution(actor, fee, u32::MAX, 0));
        let reply = call_in(&rig, "a", "shared_sign", &format!(r#""{raw}""#)).unwrap();
        assert_eq!(names(&reply), ["type", "terms", "signatures"]);
        assert_eq!(member(&reply, "type").get_str().unwrap(), "dissolution");
        let terms = member(&reply, "terms");
        assert_eq!(names(terms), ["version", "proTxHash", "actorIndex", "sigCount", "outputs"]);
        assert_eq!(member(terms, "proTxHash").get_str().unwrap(), pro_tx());
        assert_eq!(member(terms, "sigCount").get_val_str(), "0");
        let outputs = elements(member(terms, "outputs"));
        assert_eq!(outputs.len(), 3);
        for output in outputs {
            assert_eq!(names(output), ["address", "amount"]);
        }
        let last = (member(&outputs[2], "address"), member(&outputs[2], "amount"));
        assert_eq!(last.0.get_str().unwrap(), address(REFUNDS[actor]));
        let rest = AMOUNTS[actor] - fee;
        assert_eq!(last.1.get_val_str(), format!("{}.{:08}", rest / DASH, rest % DASH));

        refused(&rig, "w", "shared_sign", &format!(r#""{raw}""#), -5, NO_KEYS);
        let args = format!(r#""{raw}",{}"#, list(&all_signatures(&rig, &raw)));
        let combined = call_in(&rig, "", "shared_combine", &args).unwrap();
        let combined = combined.get_str().unwrap();
        assert!(!rig.state().calls.iter().any(|(name, _)| *name == "check"));
        assert_eq!(payload_signatures(&decoded(combined)), 3);
        let args = format!("{args},true");
        let txid = call_in(&rig, "", "shared_combine", &args).unwrap();
        let sent = rig.state().broadcast.pop().unwrap();
        assert_eq!(sent.txid().to_string(), txid.get_str().unwrap());
        assert_eq!(encode_hex_tx(sent.raw()), combined);
        assert_eq!(rig.state().checked.len(), 1);

        // Signatures of nothing: the check refuses them before the broadcast.
        let args = format!(r#""{raw}",{},true"#, entries(&[0, 1, 2]));
        refused(&rig, "", "shared_combine", &args, -1, BAD_PRODIS_SIG);
        rig.state().broadcast_error = Some(RpcError::new(-26, "min relay fee not met"));
        let args = format!(r#""{raw}",{},true"#, list(&all_signatures(&rig, &raw)));
        refused(&rig, "", "shared_combine", &args, -26, "min relay fee not met");
    }
}

fn payload_signatures(tx: &Tx) -> usize {
    match payload(tx) {
        SpecialPayload::ProviderDissolve(p) => p.sigs().len(),
        SpecialPayload::ProviderUpdateSharedRegistrar(p) => p.sigs().len(),
        _ => panic!("a payload that every share signs"),
    }
}

/// An output without an address is shown by its script.
#[test]
fn an_output_without_an_address_is_shown_in_hex() {
    let rig = shared_rig();
    let mut shares = shares();
    let owner = shares[1].key_id_owner();
    shares[1] = CollateralShare::new(AMOUNTS[1], vec![0x51].into(), Vec::new().into(), owner);
    rig.state().masternode = Some(shared_masternode(shares));
    let tx = dissolution(0, 1, u32::MAX, 0);
    let mut outputs = tx.outputs().to_vec();
    outputs[0] = output(AMOUNTS[1], vec![0x51]);
    let payload = dissolution_payload(0, 0);
    let tx = special(TxType::ProviderDissolve, tx.inputs().to_vec(), outputs, 0, payload);
    let args = format!(r#""{}""#, encode_hex_tx(&tx));
    let reply = call_in(&rig, "a", "shared_sign", &args).unwrap();
    let outputs = elements(member(member(&reply, "terms"), "outputs"));
    assert_eq!(member(&outputs[0], "address").get_str().unwrap(), "51");
}

/// The registrar update that spends `inputs`: another operator key and [`NEW_VOTING`].
fn registrar_update(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    let p = ProUpSharedRegTx::new(
        1,
        pro_tx_hash(),
        wire_key(&operator_key(9, BlsSchemeKind::Basic)),
        key(NEW_VOTING).key_id().into(),
        inputs_hash(&inputs),
        Vec::new(),
    );
    special(TxType::ProviderUpdateSharedRegistrar, inputs, outputs, 0, encoded(&p))
}

/// The update as funding it leaves it: one coin of [`FEE`], and change.
fn funded_update() -> Transaction {
    registrar_update(vec![input(SMALL)], vec![output(10 * DASH - 1_000, dest(FEE).script())])
}

/// The funder's wallet combines, signs the inputs again and sends.
#[test]
fn a_registrar_update_is_signed_and_combined() {
    let rig = shared_rig();
    let raw = encode_hex_tx(&funded_update());
    let reply = call_in(&rig, "b", "shared_sign", &format!(r#""{raw}""#)).unwrap();
    assert_eq!(names(&reply), ["type", "terms", "signatures"]);
    assert_eq!(member(&reply, "type").get_str().unwrap(), "registrarUpdate");
    let terms = member(&reply, "terms");
    let expected =
        ["version", "proTxHash", "votingAddress", "pubKeyOperator", "inputsHash", "sigCount"];
    assert_eq!(names(terms), expected);
    assert_eq!(member(terms, "votingAddress").get_str().unwrap(), address(NEW_VOTING));
    refused(&rig, "w", "shared_sign", &format!(r#""{raw}""#), -5, NO_KEYS);

    let signatures = list(&all_signatures(&rig, &raw));
    let args = format!(r#""{raw}",{signatures}"#);
    let combined = call_in(&rig, "w", "shared_combine", &args).unwrap();
    let combined = combined.get_str().unwrap();
    let tx = decoded(combined);
    assert!(signed(&tx));
    assert_eq!(payload_signatures(&tx), 3);
    assert!(rig.state().broadcast.is_empty());

    // An input signature that is of the payload without the share owners' signatures.
    let mut stale = funded_update();
    let coin = ChainCoin::new(10 * DASH, &dest(FEE).script(), 1, false);
    let coins = [(input(SMALL).prevout(), coin)].into();
    let result =
        locked(&*rig.wallet, |ops| sign_with_wallet(&*rig.wallet, ops, &mut stale, &coins));
    assert_eq!(result.unwrap(), Ok(()));
    let stale = encode_hex_tx(&stale);
    assert_ne!(stale, raw);
    let txid = call_in(&rig, "w", "shared_combine", &format!(r#""{stale}",{signatures},true"#));
    let sent = rig.state().broadcast.pop().unwrap();
    assert_eq!(sent.txid().to_string(), txid.unwrap().get_str().unwrap());
    assert_eq!(encode_hex_tx(sent.raw()), combined);

    let args = format!(r#""{raw}",{},true"#, entries(&[0, 1, 2]));
    refused(&rig, "w", "shared_combine", &args, -1, BAD_PROUPSHAREDREG_SIG);
    assert!(rig.state().broadcast.is_empty());
}

/// `CheckRegistrarUpdateFunding`, over transactions and coins that no funding made. The signatures
/// are of nothing, so what passes is refused by the special-transaction check.
#[test]
fn a_registrar_update_has_the_shape_its_funding_gave_it() {
    type Prepare = fn(&Rig);
    let as_it_is: Prepare = |_| {};
    let change = |value| output(value, dest(FEE).script());
    let marker = || output(0, vec![0x6a]);
    let (small, large) = (10 * DASH, 9_000 * DASH);
    let no_limit: Prepare = |rig| {
        rig.wallet.edit(|data| data.fee_limits.max_tx_fee = 10 * DASH);
    };
    let both = |rig: &Rig| rig.wallet.edit(|data| data.coins.push(wallet_coin(REGULAR)));
    let lock_small = |rig: &Rig| {
        with_ops(&*rig.wallet, |ops| ops.lock_coin(&coin(SMALL), false)).unwrap();
    };
    let unspendable = |rig: &Rig, mine: IsMine, script: Vec<u8>| {
        rig.wallet.edit(|data| {
            let known = FakeScript {
                mine,
                solving: None,
                parent_descriptor: None,
                timestamp: None,
            };
            data.scripts.insert(script.clone(), known);
            data.coins[0].coin.script = script;
        });
    };
    let set_depth = |rig: &Rig, depth| {
        rig.wallet.edit(|data| data.coins[0].coin.depth = depth);
    };
    let fee_error = |fee: &str, max: &str| {
        format!("a shared registrar update fee of {fee} exceeds this wallet's maximum fee ({max})")
    };
    let value_error = |what: &str| format!("transaction {what} value out of range");
    let locked_error = "a shared registrar update must not spend a locked coin".to_owned();
    let passes = BAD_PROUPSHAREDREG_SIG.to_owned();
    let (funder, address) = (NOT_THE_FUNDER.to_owned(), NOT_ONE_ADDRESS.to_owned());

    type Case<'a> = (Box<dyn Fn(&Rig) + 'a>, Vec<u32>, Vec<TxOut>, i32, String);
    let cases: Vec<Case<'_>> = vec![
        (Box::new(as_it_is), vec![SMALL], vec![change(small - 1_000)], -1, passes.clone()),
        (
            Box::new(as_it_is),
            vec![SMALL, LARGE],
            vec![change(large)],
            -4,
            fee_error("10.00", "0.10"),
        ),
        (
            Box::new(as_it_is),
            vec![SMALL, LARGE],
            vec![change(large), change(small)],
            -1,
            passes.clone(),
        ),
        // A coin that is not confirmed yet.
        (
            Box::new(|rig: &Rig| set_depth(rig, 0)),
            vec![SMALL],
            vec![change(small)],
            -1,
            passes.clone(),
        ),
        // Funding without change leaves the marker alone; the fee is the whole coin.
        (Box::new(no_limit), vec![SMALL], vec![marker()], -1, passes.clone()),
        (Box::new(no_limit), vec![SMALL], Vec::new(), -1, passes.clone()),
        (Box::new(as_it_is), vec![SMALL], vec![marker()], -4, fee_error("10.00", "0.10")),
        (Box::new(as_it_is), vec![SMALL], vec![change(small - 10_000_000)], -1, passes),
        (
            Box::new(as_it_is),
            vec![SMALL],
            vec![change(small - 10_000_001)],
            -4,
            fee_error("0.10000001", "0.10"),
        ),
        // Coins that are unknown, conflicted, not spendable, or of no address.
        (Box::new(as_it_is), Vec::new(), vec![change(1)], -4, funder.clone()),
        (Box::new(as_it_is), vec![77], vec![change(1)], -4, funder.clone()),
        (Box::new(as_it_is), vec![SMALL, REGULAR], vec![change(1)], -4, funder.clone()),
        (Box::new(as_it_is), vec![NOT_OURS], vec![change(1)], -4, funder.clone()),
        (
            Box::new(|rig: &Rig| set_depth(rig, -1)),
            vec![SMALL],
            vec![change(1)],
            -4,
            funder.clone(),
        ),
        (
            Box::new(|rig: &Rig| unspendable(rig, IsMine::WATCH_ONLY, dest(OTHER).script())),
            vec![SMALL],
            vec![change(1)],
            -4,
            funder.clone(),
        ),
        (
            Box::new(|rig: &Rig| unspendable(rig, IsMine::SPENDABLE, vec![0x51])),
            vec![SMALL],
            vec![change(1)],
            -4,
            funder,
        ),
        // A locked coin answers before its address is compared, and before the outputs.
        (Box::new(lock_small), vec![SMALL], vec![change(small)], -4, locked_error.clone()),
        (
            Box::new(|rig: &Rig| {
                both(rig);
                lock_small(rig);
            }),
            vec![REGULAR, SMALL],
            vec![change(-1)],
            -4,
            locked_error,
        ),
        (Box::new(both), vec![SMALL, REGULAR], vec![change(-1)], -4, address.clone()),
        (
            Box::new(|rig: &Rig| rig.wallet.edit(|data| data.coins[1].coin.value = MAX_MONEY)),
            vec![SMALL, LARGE],
            vec![change(-1)],
            -8,
            value_error("input"),
        ),
        // The outputs.
        (Box::new(as_it_is), vec![SMALL], vec![change(-1)], -8, value_error("output")),
        (Box::new(as_it_is), vec![SMALL], vec![change(MAX_MONEY + 1)], -8, value_error("output")),
        (
            Box::new(as_it_is),
            vec![SMALL],
            vec![change(MAX_MONEY), output(1, vec![0x6a])],
            -8,
            value_error("output"),
        ),
        (
            Box::new(as_it_is),
            vec![SMALL],
            vec![change(1), output(1, dest(REFUNDS[0]).script())],
            -4,
            address.clone(),
        ),
        (Box::new(as_it_is), vec![SMALL], vec![output(1, vec![0x6a])], -4, address),
    ];
    for (prepare, inputs, outputs, code, message) in cases {
        let rig = shared_rig();
        prepare(&rig);
        let what = format!("{inputs:?} {outputs:?}");
        let tx = registrar_update(inputs.into_iter().map(input).collect(), outputs);
        for submit in ["false", "true"] {
            let args = format!(r#""{}",{},{submit}"#, encode_hex_tx(&tx), entries(&[0, 1, 2]));
            let error = call_in(&rig, "w", "shared_combine", &args).map(|v| v.write()).unwrap_err();
            assert_eq!(error, (code, message.clone()), "{what}");
        }
        assert!(rig.state().broadcast.is_empty());
        // Another wallet with the same coins on the chain did not fund it.
        let args = format!(r#""{}",{}"#, encode_hex_tx(&tx), entries(&[0, 1, 2]));
        refused(&rig, "a", "shared_combine", &args, -4, NOT_THE_FUNDER);
    }
}

/// The shared transactions Core's own nodes made: their signatures are of our hashes by the share
/// owners, and combining Core's signatures gives Core's bytes.
#[test]
fn cores_own_signatures_are_of_our_hashes() {
    let lines = include_str!("../../../../../dash-dml/tests/data/core_signed_protx.txt").lines();
    let (mut registrations, mut dissolutions, mut updates) = (0, 0, 0);
    for line in lines.filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split(' ').collect();
        let (owners, raw) = (fields[2], fields[3]);
        let tx = decoded(raw);
        let rig = Rig::new();
        // Core's entries, and the owner among those named who made each.
        let check = |hash: &[u8; 32], sigs: &[&[u8]]| {
            let ids = owners.split(',').map(|id| {
                let id: [u8; 20] = crate::request::parse_hex(id).unwrap().try_into().unwrap();
                id
            });
            let ids: Vec<_> = ids.collect();
            let mut signers = Vec::new();
            for sig in sigs {
                let made = |id: &&[u8; 20]| verify_hash_canonical(hash, &(**id).into(), sig);
                signers.push(*ids.iter().find(made).expect("a share owner's signature"));
            }
            signers.dedup();
            assert_eq!(signers.len(), ids.len());
        };
        let entries = |sigs: &[&[u8]]| {
            let entry = |(i, sig): (usize, &&[u8])| {
                format!(r#"{{"shareIndex":{i},"signature":"{}"}}"#, encode_base64(sig))
            };
            format!("[{}]", sigs.iter().enumerate().map(entry).collect::<Vec<_>>().join(","))
        };
        let registered = |pro_tx: TxHash, refunds: Vec<Vec<u8>>| {
            let share = |(i, refund): (usize, Vec<u8>)| {
                let owner = [i as u8 + 1; 20].into();
                CollateralShare::new(500 * DASH, refund.into(), Vec::new().into(), owner)
            };
            let shares = refunds.into_iter().enumerate().map(share).collect();
            let mut dmn = (*shared_masternode(shares)).clone();
            dmn.pro_tx_hash = ProTxHash::from(*pro_tx.as_bytes());
            rig.state().masternode = Some(Arc::new(dmn));
        };
        match payload(&tx) {
            SpecialPayload::ProviderRegister(p) if !p.shares().is_empty() => {
                let hash = Consent::new(&rig.ctx, &tx, false).unwrap().hash;
                let sigs: Vec<&[u8]> =
                    p.join_sigs().iter().map(|sig| &sig.as_bytes()[..]).collect();
                assert_eq!(sigs.len(), p.shares().len());
                for (share, sig) in p.shares().iter().zip(&sigs) {
                    assert!(verify_hash_canonical(&hash, &share.key_id_owner(), sig));
                }
                let blank = vec![&[0; 65][..]; sigs.len()];
                let blank = rig.ok("shared_combine", &format!(r#""{raw}",{}"#, entries(&blank)));
                assert_ne!(blank, raw);
                let args = format!(r#""{blank}",{}"#, entries(&sigs));
                assert_eq!(rig.ok("shared_combine", &args), raw);
                registrations += 1;
            }
            // Every share signed: the actor, share 0, is paid last.
            SpecialPayload::ProviderDissolve(p) if p.sigs().len() == 2 => {
                let refund = |i: usize| tx.outputs()[i].script_pubkey().as_bytes().to_vec();
                registered(p.pro_tx_hash(), vec![refund(1), refund(0)]);
                let sigs: Vec<&[u8]> = p.sigs().iter().map(|sig| &sig.as_bytes()[..]).collect();
                let unsigned = ProDisTx::new(1, p.pro_tx_hash(), p.actor_index(), Vec::new());
                let unsigned = Tx::new(with_payload(&tx, encoded(&unsigned)));
                check(&Consent::new(&rig.ctx, &unsigned, false).unwrap().hash, &sigs);
                let raw_unsigned = encode_hex_tx(unsigned.raw());
                let args = format!(r#""{raw_unsigned}",{}"#, entries(&sigs));
                assert_eq!(rig.ok("shared_combine", &args), raw);
                dissolutions += 1;
            }
            SpecialPayload::ProviderDissolve(_) => {
                let message = "transaction already carries dissolution signatures; a unilateral \
                               dissolution is created fully signed by \"protx shared_dissolve\" \
                               and needs no shared_sign step";
                rig.err("shared_sign", &format!(r#""{raw}""#), -8, message);
            }
            SpecialPayload::ProviderUpdateSharedRegistrar(p) => {
                registered(p.pro_tx_hash(), vec![vec![1], vec![2]]);
                let sigs: Vec<&[u8]> = p.sigs().iter().map(|sig| &sig.as_bytes()[..]).collect();
                check(&Consent::new(&rig.ctx, &tx, false).unwrap().hash, &sigs);
                // The input is a coin of the address the change goes to.
                let change = tx.outputs()[0].script_pubkey().as_bytes().to_vec();
                rig.wallet.edit(|data| {
                    let known = FakeScript {
                        mine: IsMine::SPENDABLE,
                        solving: None,
                        parent_descriptor: None,
                        timestamp: None,
                    };
                    data.scripts.insert(change.clone(), known);
                    data.coins[0].coin.outpoint = tx.inputs()[0].prevout();
                    data.coins[0].coin.script = change;
                    data.coins[0].coin.value = DASH;
                });
                let unsigned = ProUpSharedRegTx::new(
                    p.version(),
                    p.pro_tx_hash(),
                    p.pub_key_operator(),
                    p.key_id_voting(),
                    p.inputs_hash(),
                    Vec::new(),
                );
                let unsigned = encode_hex_tx(&with_payload(&tx, encoded(&unsigned)));
                // The check has other owners' keys, and is given the payload with Core's bytes.
                let args = format!(r#""{unsigned}",{}"#, entries(&sigs));
                rig.err("shared_combine", &args, -1, BAD_PROUPSHAREDREG_SIG);
                let checked = rig.state().checked.pop().unwrap();
                assert_eq!(encode_hex_tx(checked.raw()), raw);
                updates += 1;
            }
            _ => {}
        }
    }
    assert_eq!((registrations, dissolutions, updates), (2, 1, 2));
}

/// Preparing and combining need no wallet, but for a registrar update.
#[test]
fn what_works_without_a_wallet() {
    let wallets = shared_rig();
    let setup = Setup {
        v24: true,
        descriptors: false,
        legacy_mn: false,
    };
    let rig = setup.build(false);
    rig.state().masternode = Some(shared_masternode(shares()));

    let args = prepare_args(&funding(FEE_SNIPING, 0), &shares_json(AMOUNTS), "0", 0, 0);
    let prepared = rig.call("shared_register_prepare", &args).unwrap();
    let registration = member(&prepared, "tx").get_str().unwrap();
    let signatures = list(&all_signatures(&wallets, registration));
    rig.ok("shared_combine", &format!(r#""{registration}",{signatures}"#));

    let raw = encode_hex_tx(&dissolution(0, 100_000, u32::MAX, 0));
    let signatures = list(&all_signatures(&wallets, &raw));
    rig.ok("shared_combine", &format!(r#""{raw}",{signatures},true"#));
    assert_eq!(rig.state().broadcast.len(), 1);

    let missing = "Requested wallet does not exist or is not loaded";
    rig.err("shared_sign", r#""zz""#, -18, NO_WALLET);
    refused(&rig, "w", "shared_sign", r#""zz""#, -18, missing);
    refused(&wallets, "", "shared_sign", r#""zz""#, -19, MANY_WALLETS);
    // The signatures are read first, the payload after the wallet is found.
    let bad = special(TxType::ProviderUpdateSharedRegistrar, vec![], vec![], 0, vec![1]);
    let bad = encode_hex_tx(&bad);
    let args = format!(r#""{bad}",{}"#, entries(&[-1]));
    rig.err("shared_combine", &args, -8, "invalid signature entry");
    let args = format!(r#""{bad}",{}"#, entries(&[0]));
    rig.err("shared_combine", &args, -18, NO_WALLET);
    refused(&wallets, "", "shared_combine", &args, -19, MANY_WALLETS);
    refused(&wallets, "w", "shared_combine", &args, -8, NO_PAYLOAD);
}

/// The errors of `shared_register_prepare`, each with the later arguments bad too.
#[test]
fn prepare_errors_are_cores_in_cores_order() {
    let rig = Rig::new();
    let (funding, voting, operator) = (funding(FEE_SNIPING, 0), address(VOTING), basic_operator());
    let quoted = |s: &str| format!(r#""{s}""#);
    let right = [
        quoted(&funding),
        shares_json(AMOUNTS),
        quoted("127.0.0.1:12001"),
        quoted(&operator),
        quoted(&voting),
        "0".to_owned(),
        "0".to_owned(),
        "0".to_owned(),
    ];
    // What is bad in its place, of the type the command takes there.
    let bad = [r#""x""#, "[]", "1", r#""x""#, r#""x""#, r#""x""#, "-1", "1.5"];
    let args_with = |at: usize, value: &str| {
        let mut args = right[..at].to_vec();
        args.push(value.to_owned());
        args.extend(bad[at + 1..].iter().map(|s| (*s).to_owned()));
        args.join(",")
    };
    let check = |at: usize, value: &str, code: i32, message: &str| {
        let args = args_with(at, value);
        rig.err("shared_register_prepare", &args, code, message);
        let args = format!(r#"{args},"xy",true,true"#);
        rig.err("shared_register_prepare_evo", &args, code, message);
    };
    let message = "funding transaction not deserializable";
    check(0, r#""zz""#, -8, message);
    let version = "shared masternode registration requires provider transaction version 3";
    let before = Rig::at(false);
    before.err("shared_register_prepare", &args_with(0, r#""zz""#), -8, message);
    before.err("shared_register_prepare", &args_with(0, &right[0]), -8, version);

    let count = "shares must contain between 2 and 8 entries";
    let share = share_json(1, REFUNDS[0], None, OWNERS[0]);
    check(1, "[]", -8, count);
    check(1, &format!("[{share}]"), -8, count);
    check(1, &format!("[{}]", ["1"; 9].join(",")), -8, count);
    check(1, "[1,1]", -8, "shares entries must be objects");
    let (refund, owner) = (address(REFUNDS[0]), address(OWNERS[0]));
    let fields = "shares entries must include numeric amount, refundAddress and ownerAddress";
    let entry = |amount: &str, refund: &str, reward: &str, owner: &str| {
        format!(
            r#"[{{"amount":{amount},"refundAddress":{refund},"rewardAddress":{reward},"ownerAddress":{owner}}},1]"#
        )
    };
    check(1, &entry(r#""1""#, r#""x""#, r#""x""#, r#""x""#), -8, fields);
    check(1, &entry("1.5", "1", r#""x""#, r#""x""#), -8, fields);
    check(1, &entry("1.5", r#""x""#, r#""x""#, "null"), -8, fields);
    check(1, r#"[{"amount":1},1]"#, -8, fields);
    let entry_of =
        |amount: &str, refund: &str, reward: &str| entry(amount, &quoted(refund), reward, r#""x""#);
    check(1, &entry_of("1.5", "x", r#""x""#), -1, "JSON integer out of range");
    check(1, &entry_of("1", "x", r#""x""#), -5, "invalid refund address: x");
    check(1, &entry_of("1", &refund, r#""x""#), -5, "invalid reward address: x");
    // A reward address that is empty or no string is none.
    for reward in [r#""""#, "null", "5"] {
        check(1, &entry_of("1", &refund, reward), -5, "invalid share owner address: x");
    }
    let p2sh = encode_destination(&Destination::ScriptHash([7; 20]), &regtest());
    let message = format!("invalid share owner address: {p2sh}");
    check(1, &entry("1", &quoted(&p2sh), &quoted(&p2sh), &quoted(&p2sh)), -5, &message);
    check(
        1,
        &entry("1", &quoted(&refund), "null", &quoted(&owner)),
        -8,
        "shares entries must be objects",
    );

    check(2, "1", -8, "Invalid param for coreP2PAddrs, must be string or array");
    let message = "operator BLS address must be a valid BLS public key, not x";
    check(3, r#""x""#, -8, message);
    check(4, r#""x""#, -8, "voting address must be a valid P2PKH address, not x");
    check(4, r#""""#, -8, "voting address must be a valid P2PKH address, not ");
    check(5, r#""x""#, -8, "operatorReward must be a number");
    check(5, "100.01", -8, "operatorReward must be between 0 and 100");
    for blocks in ["-1", "420481", "4294967296"] {
        check(6, blocks, -8, "earlyPeriodBlocks out of range");
    }
    check(7, "1.5", -1, "JSON integer out of range");

    let evo = |rest: &str| format!("{},{rest}", right.join(","));
    let message = "platformNodeID must be hexadecimal string";
    rig.err("shared_register_prepare_evo", &evo(r#""xy",true,true"#), -8, message);
    let message = "Invalid param for platformP2PAddrs, must be array, number or string";
    let args = evo(&format!(r#""{NODE_ID}",true,true"#));
    rig.err("shared_register_prepare_evo", &args, -8, message);
    let message = "Invalid param for platformHTTPSAddrs, must be array, number or string";
    let args = evo(&format!(r#""{NODE_ID}",22200,true"#));
    rig.err("shared_register_prepare_evo", &args, -8, message);
}

/// The errors after the arguments were read, in the service's order.
#[test]
fn preparing_checks_the_terms_as_consensus_does() {
    let funding = funding(FEE_SNIPING, 0);
    let shares = shares_json(AMOUNTS);
    let args = |shares: &str, blocks, penalty| prepare_args(&funding, shares, "0", blocks, penalty);
    let wrong_sum = [400 * DASH, 350 * DASH, 249 * DASH];
    let evo_args = |node_id: &str, core: &str| {
        let args = args(&shares_json(wrong_sum), 0, 1);
        let args = args.replace(r#""127.0.0.1:12001""#, core);
        format!(r#"{args},"{node_id}",{PLATFORM}"#)
    };
    let twice = r#"["127.0.0.1:12001","127.0.0.1:12001"]"#;
    let once = r#"["127.0.0.1:12001"]"#;
    let null_id = "00".repeat(20);

    let rig = Rig::new();
    let command = "shared_register_prepare_evo";
    rig.state().v24_ends_after_first_read = true;
    let inactive = "EvoNode shared registration requires the evo_shares deployment to be active";
    rig.err(command, &evo_args(&null_id, twice), -8, inactive);
    let rig = Rig::new();
    rig.state().v24_ends_after_first_read = true;
    rig.state().shared_evo = true;
    let version = "shared masternode registration requires provider transaction version 3";
    rig.err(command, &evo_args(&null_id, twice), -8, version);
    let rig = Rig::new();
    rig.state().shared_evo = true;
    let message = "Error setting coreP2PAddrs[1] to '127.0.0.1:12001' (duplicate)";
    rig.err(command, &evo_args(&null_id, twice), -8, message);
    rig.err(command, &evo_args(&null_id, once), -1, BAD_PROTX_PLATFORM_NODEID);
    let terms = |reason: &str| format!("invalid shared registration terms: {reason}");
    rig.err(command, &evo_args(NODE_ID, once), -8, &terms(BAD_PROTX_SHARES_AMOUNT_SUM));

    let command = "shared_register_prepare";
    let voting_refund = format!(
        "[{},{}]",
        share_json(500 * DASH, VOTING, None, OWNERS[0]),
        share_json(500 * DASH, REFUNDS[1], None, OWNERS[1])
    );
    let same_owner = format!(
        "[{},{}]",
        share_json(500 * DASH, REFUNDS[0], None, OWNERS[0]),
        share_json(500 * DASH, REFUNDS[1], None, OWNERS[0])
    );
    let cases = [
        (args(&shares_json(wrong_sum), 0, 0), BAD_PROTX_SHARES_AMOUNT_SUM),
        (args(&shares, 10_000, 250 * DASH), BAD_PROTX_SHARES_PENALTY),
        (args(&shares, 10_000, -1), BAD_PROTX_SHARES_PENALTY),
        (args(&shares, 0, PENALTY), BAD_PROTX_SHARES_PENALTY),
        (args(&voting_refund, 0, 0), BAD_PROTX_SHARES_PAYEE_REUSE),
        (args(&same_owner, 0, 0), BAD_PROTX_SHARES_DUP_KEY),
    ];
    for (args, reason) in cases {
        rig.err(command, &args, -8, &terms(reason));
    }
    rig.call(command, &args(&shares, 420_480, 250 * DASH - 1)).unwrap();
}

/// A registration as a wallet's `register_prepare` makes it, without shares.
fn plain_registration() -> String {
    let rig = Rig::new();
    let args = rig.prepare_for_submit();
    args.split('"').nth(1).unwrap().to_owned()
}

/// `shared_sign`'s errors in Core's order, each with what comes later bad too.
#[test]
fn sign_errors_are_cores_in_cores_order() {
    let rig = shared_rig();
    let sign = |tx: &str, code: i32, message: &str| {
        refused(&rig, "a", "shared_sign", &format!(r#""{tx}""#), code, message);
    };
    refused(&rig, "a", "shared_sign", r#""zz",5"#, -8, NOT_DESERIALIZABLE);
    let spend = encode_hex_tx(mined().raw());
    let message = "allowTimeLocks must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to \
                   allow legacy boolean parsing.";
    refused(&rig, "a", "shared_sign", &format!(r#""{spend}",5"#), -8, message);
    sign(&spend, -8, NOT_SHARED);
    let with = |tx_type, payload| encode_hex_tx(&special(tx_type, vec![], vec![], 0, payload));
    sign(&with(TxType::ProviderUpdateShare, vec![1]), -8, NOT_SHARED);
    sign(&with(TxType::ProviderRegister, vec![1]), -8, NOT_A_REGISTRATION);
    sign(&plain_registration(), -8, NOT_A_REGISTRATION);
    sign(&with(TxType::ProviderDissolve, vec![1]), -8, NO_PAYLOAD);
    let extended = [dissolution_payload(0, 0), vec![0]].concat();
    sign(&with(TxType::ProviderDissolve, extended), -8, NO_PAYLOAD);
    sign(&with(TxType::ProviderUpdateSharedRegistrar, vec![1]), -8, NO_PAYLOAD);

    // A dissolution: signatures, then the masternode, the outputs, the lock and the keys.
    let locked = |sigs, outputs| {
        let input = TxIn::new(coin(REGULAR), Vec::new().into(), 10);
        let payload = dissolution_payload(0, sigs);
        let tx = special(TxType::ProviderDissolve, vec![input], outputs, 0, payload);
        encode_hex_tx(&tx)
    };
    let outputs = dissolution(0, 1, 0, 0).outputs().to_vec();
    let has_signatures = "transaction already carries dissolution signatures; a unilateral \
                          dissolution is created fully signed by \"protx shared_dissolve\" and \
                          needs no shared_sign step";
    let principal = "dissolution does not return every share's principal to its refund address, \
                     less a fee of at most 1000000 duffs from the actor's share; only \
                     dissolutions as built by \"protx shared_dissolve_prepare\" are signed";
    let time_lock = "dissolution carries a lock time or relative lock, which delays when it can \
                     confirm; pass allowTimeLocks=true to sign it anyway";
    let update = encode_hex_tx(&funded_update());
    let plain = masternode(EXTENDED, MnType::Regular, |_| {});
    for dmn in [None, Some(plain)] {
        rig.state().masternode = dmn;
        sign(&locked(1, vec![]), -8, has_signatures);
        sign(&locked(0, vec![]), -8, NOT_FOUND);
        sign(&update, -8, NOT_FOUND);
    }
    rig.state().masternode = Some(shared_masternode(shares()));
    sign(&locked(0, vec![]), -8, principal);
    let tx = locked(0, outputs);
    sign(&tx, -8, time_lock);
    refused(&rig, "w", "shared_sign", &format!(r#""{tx}""#), -8, time_lock);
    refused(&rig, "w", "shared_sign", &format!(r#""{tx}",true"#), -5, NO_KEYS);
}

/// Registrations and dissolutions with a lock are signed only on demand, registrar updates always.
#[test]
fn a_time_lock_needs_a_flag() {
    let rig = shared_rig();
    let time = MEDIAN_TIME_PAST as u32;
    let cases = [
        (FEE_SNIPING, 0, false),
        (u32::MAX, 0, false),
        // The next block is at `TIP + 1`, and takes what is locked until the block before it.
        (FEE_SNIPING, TIP, false),
        (FEE_SNIPING, TIP + 1, true),
        (u32::MAX, TIP + 1, false),
        (FEE_SNIPING, time - 1, false),
        (FEE_SNIPING, time, true),
        // A relative lock, whatever it says.
        (10, 0, true),
        (0x7fff_ffff, 0, true),
        (0x8000_0000, 0, false),
    ];
    for (sequence, lock_time, is_locked) in cases {
        let args = prepare_args(&funding(sequence, lock_time), &shares_json(AMOUNTS), "0", 0, 0);
        let prepared = call_in(&rig, "", "shared_register_prepare", &args).unwrap();
        let registration = member(&prepared, "tx").get_str().unwrap().to_owned();
        let dissolution = encode_hex_tx(&dissolution(1, 100_000, sequence, lock_time));
        for (what, raw) in [("registration", registration), ("dissolution", dissolution)] {
            assert_eq!(decoded(&raw).lock_time(), lock_time);
            let message = format!(
                "{what} carries a lock time or relative lock, which delays when it can confirm; \
                 pass allowTimeLocks=true to sign it anyway"
            );
            for flag in ["", ",false"] {
                let args = format!(r#""{raw}"{flag}"#);
                if is_locked {
                    refused(&rig, "a", "shared_sign", &args, -8, &message);
                } else {
                    call_in(&rig, "a", "shared_sign", &args).unwrap();
                }
            }
            let reply = call_in(&rig, "a", "shared_sign", &format!(r#""{raw}",true"#)).unwrap();
            assert_eq!(elements(member(&reply, "signatures")).len(), 2);
        }
        let input = TxIn::new(coin(SMALL), Vec::new().into(), sequence);
        let update = registrar_update(vec![input], Vec::new());
        assert_eq!(signatures(&rig, "a", &encode_hex_tx(&update)).len(), 2);
    }
}

/// `shared_combine`'s errors in Core's order.
#[test]
fn combine_errors_are_cores_in_cores_order() {
    let rig = shared_rig();
    let combine = |tx: &str, rest: &str, code: i32, message: &str| {
        refused(&rig, "w", "shared_combine", &format!(r#""{tx}",{rest}"#), code, message);
    };
    let good = encode_base64(&[27; 65]);
    let entry = |index: &str, signature: &str| {
        format!(r#"[{{"shareIndex":{index},"signature":{signature}}},{{"shareIndex":-1}}],5"#)
    };
    let spend = encode_hex_tx(mined().raw());
    combine("zz", "[1],5", -8, NOT_DESERIALIZABLE);
    let not_a_number = "JSON value of type null is not of expected type number";
    combine(&spend, "[1],5", -3, not_a_number);
    combine(&spend, r#"[{"signature":1}],5"#, -3, not_a_number);
    combine(&spend, &entry("1.5", "1"), -1, "JSON integer out of range");
    let not_a_string = "JSON value of type number is not of expected type string";
    combine(&spend, &entry("-1", "1"), -3, not_a_string);
    let invalid_entry = "invalid signature entry";
    combine(&spend, &entry("-1", &format!(r#""{good}""#)), -8, invalid_entry);
    combine(&spend, &entry("0", r#""!""#), -8, invalid_entry);
    combine(&spend, &entry("0", r#""""#), -8, invalid_entry);
    for size in [64, 66] {
        let signature = format!(r#""{}""#, encode_base64(&vec![27; size]));
        combine(&spend, &entry("0", &signature), -8, invalid_entry);
    }
    combine(&spend, &format!("{},5", entries(&[7, 7, -1])), -8, "duplicate shareIndex");
    let message = "submit must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow \
                   legacy boolean parsing.";
    combine(&spend, "[],5", -8, message);
    combine(&spend, "[]", -8, NOT_SHARED);

    let with = |tx_type, payload| encode_hex_tx(&special(tx_type, vec![], vec![], 0, payload));
    combine(&with(TxType::ProviderRegister, vec![1]), "[],true", -8, NOT_A_REGISTRATION);
    combine(&plain_registration(), "[],true", -8, NOT_A_REGISTRATION);
    let args = prepare_args(&funding(FEE_SNIPING, 0), &shares_json(AMOUNTS), "0", 0, 0);
    let prepared = call_in(&rig, "", "shared_register_prepare", &args).unwrap();
    let registration = member(&prepared, "tx").get_str().unwrap();
    let message = "a combined registration still needs its funding inputs signed; submit it with \
                   sendrawtransaction afterwards";
    combine(registration, "[],true", -8, message);
    let count = "a registration requires a signature from every share";
    for indexes in [&[][..], &[0, 9], &[0, 1, 2, 3]] {
        combine(registration, &entries(indexes), -8, count);
    }
    combine(registration, &entries(&[0, 1, 3]), -8, "shareIndex out of range");

    let dissolution = encode_hex_tx(&dissolution(0, 1, u32::MAX, 0));
    let update = encode_hex_tx(&funded_update());
    let cases = [
        (
            TxType::ProviderDissolve,
            dissolution,
            "a dissolution combined through shared_combine requires a signature from every share; \
             a unilateral dissolution is created fully signed by \"protx shared_dissolve\"",
        ),
        (
            TxType::ProviderUpdateSharedRegistrar,
            update,
            "a shared registrar update requires a signature from every share",
        ),
    ];
    let shared = rig.state().masternode.take();
    for dmn in [None, Some(masternode(EXTENDED, MnType::Regular, |_| {}))] {
        rig.state().masternode = dmn;
        for (tx_type, tx, _) in &cases {
            combine(&with(*tx_type, vec![1]), "[],true", -8, NO_PAYLOAD);
            combine(tx, "[],true", -8, NOT_FOUND);
        }
    }
    rig.state().masternode = shared;
    for (_, tx, count) in &cases {
        for indexes in [&[][..], &[0], &[0, 9], &[0, 1, 2, 3]] {
            combine(tx, &format!("{},true", entries(indexes)), -8, count);
        }
        for (indexes, missing) in [([0, 1, 3], 2), ([1, 2, 3], 0)] {
            let message = format!("missing signature for share {missing}");
            combine(tx, &format!("{},true", entries(&indexes)), -8, &message);
        }
    }
    assert!(rig.state().checked.is_empty());
    assert!(rig.state().broadcast.is_empty());
}

/// A locked wallet signs nothing. Combining minds the lock only for a registrar update.
#[test]
fn a_locked_wallet_does_not_sign() {
    let rig = shared_rig();
    let dissolution = encode_hex_tx(&dissolution(0, 1, u32::MAX, 0));
    let update = encode_hex_tx(&funded_update());
    let signatures = [&dissolution, &update].map(|raw| list(&all_signatures(&rig, raw)));
    let a = rig.loader.fake("a").unwrap();
    a.encrypt(&passphrase()).unwrap();
    rig.encrypt();
    refused(&rig, "a", "shared_sign", r#""zz""#, -13, PREFIXED);
    a.unlock(&passphrase(), 1_000, true).unwrap();
    refused(&rig, "a", "shared_sign", r#""zz""#, -13, PREFIXED);
    a.unlock(&passphrase(), 1_000, false).unwrap();
    call_in(&rig, "a", "shared_sign", &format!(r#""{dissolution}""#)).unwrap();

    let args = format!(r#""{dissolution}",{},true"#, signatures[0]);
    call_in(&rig, "w", "shared_combine", &args).unwrap();
    let args = format!(r#""{update}",{},true"#, signatures[1]);
    refused(&rig, "w", "shared_combine", &args, -13, PREFIXED);
    refused(&rig, "w", "shared_combine", &format!(r#""{update}",[]"#), -13, PREFIXED);

    // Locked while the masternode is read, then while the transaction is checked.
    for lock_at in [0, 1] {
        rig.unlock(false);
        rig.state().calls.clear();
        rig.state().lock_at = Some(lock_at);
        refused(&rig, "w", "shared_combine", &args, -13, UNPREFIXED);
        assert_eq!(rig.state().calls.len(), lock_at + 1);
    }
    rig.state().lock_at = None;
    rig.unlock(false);
    call_in(&rig, "w", "shared_combine", &args).unwrap();
    assert_eq!(rig.state().broadcast.len(), 2);

    // A wallet that has the keys, locked while the masternode is read, finds none of them.
    rig.wallet.put_key(&key(OWNERS[0]), None);
    rig.state().calls.clear();
    rig.state().lock_at = Some(0);
    refused(&rig, "w", "shared_sign", &format!(r#""{update}""#), -5, NO_KEYS);
}

/// `ReturnsPrincipal` over outputs that no command builds.
#[test]
fn only_the_principal_less_a_fee_is_returned() {
    let pays = |shares: &[CollateralShare], actor, outputs: Vec<(i64, u8)>| {
        let outputs = outputs.into_iter().map(|(value, n)| output(value, dest(n).script()));
        let tx = special(TxType::ProviderDissolve, vec![], outputs.collect(), 0, Vec::new());
        returns_principal(shares, actor, &Tx::new(tx))
    };
    let shares = shares();
    let [x, y, z] = REFUNDS;
    let [a, b, c] = AMOUNTS;
    let good = |fee| vec![(b, y), (c, z), (a - fee, x)];
    assert!(pays(&shares, 0, good(1)));
    assert!(pays(&shares, 0, good(1_000_000)));
    assert!(pays(&shares, 1, vec![(a, x), (c, z), (b - 5, y)]));
    let refused = [
        (0, good(0)),
        (0, good(-1)),
        (0, good(1_000_001)),
        (1, good(1)),
        (3, good(1)),
        (0, vec![]),
        // Out of share order, to another address, between shares, and with one output more.
        (0, vec![(c, z), (b, y), (a - 1, x)]),
        (0, vec![(a - 1, x), (b, y), (c, z)]),
        (0, vec![(b, y), (c, REWARD), (a - 1, x)]),
        (0, vec![(b, y), (c, z), (a - 1, STRANGER)]),
        (0, vec![(b + 1, y), (c - 1, z), (a - 1, x)]),
        (0, vec![(b, y), (c, z), (a - 2, x), (1, x)]),
        (0, vec![(b, y), (c, z), (a - 1, x), (0, x)]),
        // Values outside the money range, which would add up.
        (0, vec![(b, y), (c, z), (-1, x), (a, x)]),
        (0, vec![(b, y), (c, z), (MAX_MONEY, x)]),
    ];
    for (actor, outputs) in refused {
        assert!(!pays(&shares, actor, outputs.clone()), "{actor} {outputs:?}");
    }

    // The fee takes the actor's whole share, or would take more.
    let small = |amount| {
        let owner = shares[0].key_id_owner();
        let refund = dest(x).script().into();
        vec![CollateralShare::new(amount, refund, Vec::new().into(), owner), shares[1].clone()]
    };
    assert!(pays(&small(1_000), 0, vec![(b, y)]));
    assert!(!pays(&small(1_000), 0, vec![(b, y), (0, x)]));
    assert!(!pays(&small(1_000), 0, vec![(b - 1, y)]));
}

/// One owner dissolves: with the penalty in the early period and without it afterwards, unless the
/// caller says otherwise. The others share the penalty by their amounts, rounded down, and the last
/// of them gets what rounding left.
#[test]
fn one_owner_dissolves() {
    let bonuses = [
        (0, [583_333_333, 416_666_667]),
        (1, [615_384_615, 384_615_385]),
        (2, [533_333_333, 466_666_667]),
    ];
    let cases = [
        (10_000, PENALTY, "", true),
        (AGE + 1, PENALTY, "", true),
        (AGE, PENALTY, "", false),
        (0, PENALTY, "", false),
        (10_000, PENALTY, ",true", true),
        (AGE, PENALTY, ",true", true),
        (AGE, PENALTY, ",false", false),
        (10_000, 0, "", false),
        (10_000, 0, ",true", false),
    ];
    for (blocks, penalty, pay, pays) in cases {
        for (actor, bonuses) in bonuses {
            let rig = owner_rig(&OWNERS[actor..=actor]);
            rig.state().masternode = Some(shared_masternode_with(shares(), blocks, penalty));
            let start = format!(r#""{}",{actor}"#, pro_tx());
            let raw = rig.ok("shared_dissolve", &format!("{start},100000,false{pay}"));
            assert_eq!(rig.state().calls, [("snapshot", false)]);

            let tx = decoded(&raw);
            let others = (0..3).filter(|i| *i != actor).zip(bonuses);
            let paid = |value, i: usize| output(value, dest(REFUNDS[i]).script());
            let part = |bonus: i64| {
                if pays {
                    bonus
                } else {
                    0
                }
            };
            let mut expected: Vec<_> =
                others.map(|(i, bonus)| paid(AMOUNTS[i] + part(bonus), i)).collect();
            expected.push(paid(AMOUNTS[actor] - part(PENALTY) - 100_000, actor));
            assert_eq!(tx.outputs().to_vec(), expected, "{blocks} {penalty} {pay}");
            assert_eq!(tx.inputs().to_vec(), [input(REGULAR)]);
            assert_eq!((tx.version(), tx.lock_time()), (3, 0));
            assert_eq!(payload_signatures(&tx), 1);

            let args = if pay.is_empty() {
                start
            } else {
                format!("{start},null,true{pay}")
            };
            rig.state().calls.clear();
            let txid = rig.ok("shared_dissolve", &args);
            let sent = rig.state().broadcast.pop().unwrap();
            assert_eq!(sent.txid().to_string(), txid);
            assert_eq!(encode_hex_tx(sent.raw()), raw);
            let calls = [("snapshot", false), ("check", false), ("broadcast", false)];
            assert_eq!(rig.state().calls, calls);
        }
    }
}

/// A dissolution without the penalty that was made in the early period is valid when that ends.
#[test]
fn a_standby_dissolution_becomes_valid() {
    let rig = owner_rig(&OWNERS[..1]);
    let raw = rig.ok("shared_dissolve", &format!(r#""{}",0,100000,false,false"#, pro_tx()));
    let tx: TxRef = Arc::new(decoded(&raw));
    let refusal = rig.node.check_special_tx(&tx).unwrap_err();
    assert_eq!(text(&refusal.into()), BAD_PRODIS_PENALTY_FLOOR);
    rig.state().masternode = Some(shared_masternode_with(shares(), AGE, PENALTY));
    rig.node.check_special_tx(&tx).unwrap();
}

/// The first share has `amount`.
fn first_share_of(amount: i64) -> Vec<CollateralShare> {
    let mut shares = shares();
    let (refund, owner) = (dest(REFUNDS[0]).script(), shares[0].key_id_owner());
    shares[0] = CollateralShare::new(amount, refund.into(), Vec::new().into(), owner);
    shares
}

/// Nothing is left for the actor, who then has no output.
#[test]
fn a_dissolution_can_take_the_whole_share() {
    let rig = owner_rig(&OWNERS[..1]);
    rig.state().masternode = Some(shared_masternode(first_share_of(PENALTY + 7)));
    rig.ok("shared_dissolve", &format!(r#""{}",0,7"#, pro_tx()));
    let sent = rig.state().broadcast.pop().unwrap();
    let values: Vec<_> = sent.outputs().iter().map(|out| out.value()).collect();
    assert_eq!(values, [AMOUNTS[1] + 583_333_333, AMOUNTS[2] + 416_666_667]);
    let message = "penalty and fee exceed the actor's share";
    rig.err("shared_dissolve", &format!(r#""{}",0,8"#, pro_tx()), -8, message);
}

/// Signs what a `_prepare` command replied in the owners' wallets, combines it in `combiner` and
/// sends it: our check takes it, with signatures of the hash that was announced.
#[track_caller]
fn consented(rig: &Rig, combiner: &str, reply: &UniValue) -> TxRef {
    assert_eq!(names(reply), ["tx", "signHash"]);
    let raw = member(reply, "tx").get_str().unwrap();
    let mut hash = crate::request::parse_hex(member(reply, "signHash").get_str().unwrap()).unwrap();
    hash.reverse();
    let hash: [u8; 32] = hash.try_into().unwrap();
    let signatures = all_signatures(rig, raw);
    assert_eq!(signatures.len(), 3);
    for entry in &signatures {
        let index: usize = member(entry, "shareIndex").get_val_str().parse().unwrap();
        let signature = decode_base64(member(entry, "signature").get_str().unwrap()).unwrap();
        let owner = key(OWNERS[index]).key_id().into();
        assert!(verify_hash_canonical(&hash, &owner, &signature));
    }
    let args = format!(r#""{raw}",{},true"#, list(&signatures));
    let txid = call_in(rig, combiner, "shared_combine", &args).unwrap();
    let sent = rig.state().broadcast.pop().unwrap();
    assert_eq!(sent.txid().to_string(), txid.get_str().unwrap());
    sent
}

/// Every owner dissolves in the early period, without a penalty and without a wallet to prepare it.
#[test]
fn a_dissolution_is_prepared_for_every_owner() {
    for (actor, fee, given) in [(0, 100_000, ""), (1, 1, ",1"), (2, 1_000_000, ",1000000")] {
        let rig = shared_rig();
        let args = format!(r#""{}",{actor}{given}"#, pro_tx());
        let reply = call_in(&rig, "", "shared_dissolve_prepare", &args).unwrap();
        assert_eq!(rig.state().calls, [("snapshot", false)]);
        let expected = encode_hex_tx(&dissolution(actor, fee, u32::MAX, 0));
        assert_eq!(member(&reply, "tx").get_str().unwrap(), expected);
        let sent = consented(&rig, "", &reply);
        assert_eq!(sent.outputs().to_vec(), decoded(&expected).outputs().to_vec());
    }
}

/// An empty operator key or voting address keeps the masternode's.
#[test]
fn a_registrar_update_is_prepared_for_every_owner() {
    let (operator, voting) = (basic_operator(), address(NEW_VOTING));
    let registered = shared_masternode(shares());
    let kept = hex(&registered.cold.pub_key_operator.get().to_bytes(BlsSchemeKind::Basic));
    assert_ne!(kept, operator);
    for new_operator in ["", operator.as_str()] {
        for new_voting in ["", voting.as_str()] {
            let rig = shared_rig();
            rig.funds_fee();
            let fee = address(FEE);
            let args = format!(r#""{}","{new_operator}","{new_voting}","{fee}""#, pro_tx());
            let reply = call_in(&rig, "w", "shared_update_registrar_prepare", &args).unwrap();
            assert_eq!(rig.state().calls, [("snapshot", false)]);

            let tx = decoded(member(&reply, "tx").get_str().unwrap());
            assert_eq!(tx.tx_type(), TxType::ProviderUpdateSharedRegistrar);
            assert_eq!(tx.inputs().to_vec(), [input(SMALL)]);
            assert_eq!(tx.outputs().to_vec(), [output(10 * DASH - 1_000, dest(FEE).script())]);
            let SpecialPayload::ProviderUpdateSharedRegistrar(p) = payload(&tx) else {
                panic!("a shared registrar update");
            };
            let wrote = hex(p.pub_key_operator().as_bytes().as_bytes());
            let expected = if new_operator.is_empty() {
                &kept
            } else {
                &operator
            };
            assert_eq!(&wrote, expected);
            let n = if new_voting.is_empty() {
                VOTING
            } else {
                NEW_VOTING
            };
            assert_eq!(*p.key_id_voting().as_bytes(), key(n).key_id());
            assert_eq!(p.sigs().len(), 3);
            assert!(p.sigs().iter().all(|sig| sig.as_bytes()[..] == [0; 65]));

            // The fee was for a payload with every signature.
            let templates = rig.wallet.edit(|data| std::mem::take(&mut data.templates));
            assert_eq!(templates.len(), 1);
            assert_eq!(templates[0].tx_type(), tx.tx_type());
            assert_eq!(templates[0].extra_payload().len(), tx.extra_payload().len());
            assert_eq!(templates[0].inputs()[0].prevout(), coin(LARGE));
            assert!(signed(&consented(&rig, "w", &reply)));
        }
    }

    // Funding without change keeps the marker, as the transaction needs an output.
    let rig = shared_rig();
    rig.wallet.edit(|data| data.fee_limits.max_tx_fee = 10 * DASH);
    let marker = output(0, vec![0x6a]);
    rig.funds(vec![input(SMALL)], vec![marker.clone()]);
    let args = format!(r#""{}","","","{}""#, pro_tx(), address(FEE));
    let reply = call_in(&rig, "w", "shared_update_registrar_prepare", &args).unwrap();
    assert_eq!(consented(&rig, "w", &reply).outputs().to_vec(), [marker]);
}

#[test]
fn an_owner_updates_its_reward() {
    for reward in [dest(OTHER), Destination::ScriptHash([7; 20]), dest(REFUNDS[1])] {
        let rig = owner_rig(&OWNERS[1..2]);
        let address = encode_destination(&reward, &regtest());
        let args = format!(r#""{}",1,"{address}""#, pro_tx());
        let tx = accepted(&rig, "shared_update_share", &args);
        let SpecialPayload::ProviderUpdateShare(p) = payload(&tx) else {
            panic!("a share update");
        };
        assert_eq!((p.version(), p.pro_tx_hash(), p.share_index()), (1, pro_tx_hash(), 1));
        assert_eq!(p.script_reward().as_bytes(), reward.script());
    }
}

/// An input that this wallet cannot sign fails the update only when it is to be sent.
#[test]
fn an_unsent_share_update_can_lack_signatures() {
    let rig = owner_rig(&OWNERS[1..2]);
    let unknown = TxIn::new(OutPoint::new(TxHash::from([5; 32]), 0), Vec::new().into(), u32::MAX);
    let change = output(DASH, dest(FEE).script());
    let tx_type = TxType::ProviderUpdateShare;
    let funded = Tx::new(special(tx_type, vec![unknown], vec![change], 0, Vec::new()));
    let args = format!(r#""{}",1,"{}","{}""#, pro_tx(), address(OTHER), address(FEE));
    rig.funds_as(&funded);
    let message = "transaction inputs could not be fully signed by this wallet; run this command \
                   on the wallet that funded the transaction, or finish signing there with \
                   signrawtransactionwithwallet (Input not found or already spent)";
    rig.err("shared_update_share", &args, -4, message);
    rig.funds_as(&funded);
    let raw = rig.ok("shared_update_share", &format!("{args},false"));
    let tx = decoded(&raw);
    assert_eq!(tx.inputs().to_vec(), funded.inputs().to_vec());
    assert_eq!(rig.state().checked.len(), 2);
    assert!(rig.state().broadcast.is_empty());
}

/// The updates and the dissolution by one owner that Core made, asked for again: ours are Core's
/// byte for byte up to the owners' signatures, and those are of our hashes.
#[test]
fn cores_own_updates_and_dissolution_are_rebuilt() {
    /// The hex digits of a signature.
    const SIGNATURE: usize = 2 * COMPACT_SIGNATURE_SIZE;
    let lines = include_str!("../../../../../dash-dml/tests/data/core_signed_protx.txt").lines();
    let (mut dissolutions, mut rewards, mut registrars) = (0, 0, 0);
    for line in lines.filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split(' ').collect();
        let (owners, raw) = (fields[2], fields[3]);
        let tx = decoded(raw);
        let rig = owner_rig(&OWNERS[..2]);
        let registered = |pro_tx: TxHash, amounts: [i64; 2], refunds: [Vec<u8>; 2]| {
            let share = |i: usize| {
                let (refund, owner) = (refunds[i].clone(), key(OWNERS[i]).key_id());
                CollateralShare::new(amounts[i], refund.into(), Vec::new().into(), owner.into())
            };
            let shares = vec![share(0), share(1)];
            let mut dmn = (*shared_masternode_with(shares, 10_000, 50 * DASH)).clone();
            dmn.pro_tx_hash = ProTxHash::from(*pro_tx.as_bytes());
            dmn.collateral = tx.inputs()[0].prevout();
            rig.state().masternode = Some(Arc::new(dmn));
        };
        let by_an_owner = |hash: &[u8; 32], sig: &[u8]| {
            owners.split(',').any(|id| {
                let id: [u8; 20] = crate::request::parse_hex(id).unwrap().try_into().unwrap();
                verify_hash_canonical(hash, &id.into(), sig)
            })
        };
        let refunds = [0, 1].map(|i| dest(REFUNDS[i]).script());
        let fee = address(FEE);
        match payload(&tx) {
            // Core: test/functional/feature_masternode_shares.py EARLY_PENALTY, DISSOLVE_FEE
            SpecialPayload::ProviderDissolve(p) if p.sigs().len() == 1 => {
                let refunds = [0, 1].map(|i| tx.outputs()[i].script_pubkey().as_bytes().to_vec());
                registered(p.pro_tx_hash(), [600 * DASH, 400 * DASH], refunds);
                assert_eq!(p.actor_index(), 1);
                let args = format!(r#""{}",1,100000,false"#, p.pro_tx_hash());
                let ours = rig.ok("shared_dissolve", &args);
                assert_eq!(ours.len(), raw.len());
                assert_eq!(ours[..raw.len() - SIGNATURE], raw[..raw.len() - SIGNATURE]);
                assert!(by_an_owner(&pro_dis_sign_hash(&p, &tx, 1), p.sigs()[0].as_bytes()));
                dissolutions += 1;
            }
            SpecialPayload::ProviderUpdateShare(p) => {
                registered(p.pro_tx_hash(), [500 * DASH; 2], refunds);
                rig.funds_as(&tx);
                let reward = extract_destination(p.script_reward().as_bytes()).unwrap();
                let args = format!(
                    r#""{}",{},"{}","{fee}",false"#,
                    p.pro_tx_hash(),
                    p.share_index(),
                    encode_destination(&reward, &regtest())
                );
                let ours = rig.ok("shared_update_share", &args);
                assert_eq!(ours.len(), raw.len());
                assert_eq!(ours[..raw.len() - SIGNATURE], raw[..raw.len() - SIGNATURE]);
                assert!(by_an_owner(&payload_sig_hash(&p).unwrap(), p.sig()));
                rewards += 1;
            }
            SpecialPayload::ProviderUpdateSharedRegistrar(p) => {
                registered(p.pro_tx_hash(), [500 * DASH; 2], refunds);
                rig.funds_as(&tx);
                let args = format!(
                    r#""{}","{}","{}","{fee}""#,
                    p.pro_tx_hash(),
                    hex(p.pub_key_operator().as_bytes().as_bytes()),
                    p.key_id_voting().to_base58c(regtest().pubkey_address)
                );
                let reply = rig.call("shared_update_registrar_prepare", &args).unwrap();
                let blank = "0".repeat(2 * SIGNATURE);
                let expected = format!("{}{blank}", &raw[..raw.len() - 2 * SIGNATURE]);
                assert_eq!(member(&reply, "tx").get_str().unwrap(), expected);
                let hash = member(&reply, "signHash").get_str().unwrap();
                let mut hash = crate::request::parse_hex(hash).unwrap();
                hash.reverse();
                let hash: [u8; 32] = hash.try_into().unwrap();
                assert!(p.sigs().iter().all(|sig| by_an_owner(&hash, sig.as_bytes())));
                registrars += 1;
            }
            _ => {}
        }
    }
    assert_eq!((dissolutions, rewards, registrars), (1, 2, 2));
}

/// Each bad argument with the ones after it bad too.
#[test]
fn dissolving_and_updating_read_the_arguments_in_cores_order() {
    let rig = Rig::new();
    let (hash, other, fee) =
        (format!(r#""{}""#, pro_tx()), format!(r#""{}""#, address(OTHER)), address(FEE));
    let fee = format!(r#""{fee}""#);
    let (hash, other, fee) = (hash.as_str(), other.as_str(), fee.as_str());
    let not_bool = |name: &str| {
        format!(
            "{name} must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy \
             boolean parsing."
        )
    };
    let (submit, pay_penalty) = (not_bool("submit"), not_bool("payPenalty"));
    let range = "JSON integer out of range";
    let short_hash = "proTxHash must be of length 64 (not 1, for 'x')";
    let not_hex = format!("proTxHash must be hexadecimal string (not '{}')", "z".repeat(64));
    let bad_hash = format!(r#""{}""#, "z".repeat(64));

    type Case<'a> = (usize, &'a str, i32, &'a str);
    let check = |command: &str, right: &[&str], bad: &[&str], cases: &[Case<'_>]| {
        for (at, value, code, message) in cases {
            let args = [&right[..*at], &[*value], &bad[*at + 1..]].concat().join(",");
            rig.err(command, &args, *code, message);
        }
    };
    let dissolve = [
        (0, r#""x""#, -8, short_hash),
        (0, bad_hash.as_str(), -8, not_hex.as_str()),
        (1, "-1", -8, "actorIndex out of range"),
        (1, "65536", -8, "actorIndex out of range"),
        (1, "2147483648", -1, range),
        (1, "0.5", -1, range),
        (2, "1.5", -1, range),
        (3, "5", -8, submit.as_str()),
        (4, "5", -8, pay_penalty.as_str()),
    ];
    let (right, bad) = ([hash, "0", "1", "true", "true"], [r#""x""#, "-1", "1.5", "5", "5"]);
    check("shared_dissolve", &right, &bad, &dissolve);
    check("shared_dissolve_prepare", &right[..3], &bad[..3], &dissolve[..7]);

    let (right, bad) = ([hash, "0", other, fee, "true"], [r#""x""#, "-1", r#""x""#, r#""y""#, "5"]);
    let cases = [
        (0, r#""x""#, -8, short_hash),
        (1, "-1", -8, "shareIndex out of range"),
        (1, "65536", -8, "shareIndex out of range"),
        (1, "-2147483649", -1, range),
        (2, r#""""#, -5, "invalid reward address: "),
        (2, r#""x""#, -5, "invalid reward address: x"),
        (3, r#""y""#, -5, "Invalid Dash address: y"),
        (3, r#""""#, -5, "Invalid Dash address: "),
        (4, "5", -8, submit.as_str()),
    ];
    check("shared_update_share", &right, &bad, &cases);

    let (right, bad) = ([hash, r#""""#, r#""""#, fee], [r#""x""#; 4]);
    let cases = [
        (0, r#""x""#, -8, short_hash),
        (1, r#""x""#, -8, "operator BLS address must be a valid BLS public key, not x"),
        (2, r#""x""#, -8, "voting address must be a valid P2PKH address, not x"),
        (3, r#""x""#, -5, "Invalid Dash address: x"),
    ];
    check("shared_update_registrar_prepare", &right, &bad, &cases);
    assert!(rig.state().calls.is_empty());
}

/// The errors after the arguments were read, in the service's order.
#[test]
fn dissolution_errors_are_cores_in_cores_order() {
    let rig = shared_rig();
    let hash = pro_tx();
    let dissolve = |rest: &str, code: i32, message: &str| {
        let args = format!(r#""{hash}",{rest}"#);
        refused(&rig, "a", "shared_dissolve", &args, code, message);
    };
    let prepare = |rest: &str, message: &str| {
        let args = format!(r#""{hash}",{rest}"#);
        refused(&rig, "", "shared_dissolve_prepare", &args, -8, message);
    };
    let plain = masternode(EXTENDED, MnType::Regular, |_| {});
    for dmn in [None, Some(plain)] {
        rig.state().masternode = dmn;
        dissolve("9,0,true,false", -8, NOT_FOUND);
        prepare("9,0", NOT_FOUND);
    }
    let penalty = "a unilateral dissolution during the early period must pay the penalty; pass \
                   submit=false to build a standby for later";
    for amount in [0, PENALTY] {
        rig.state().masternode = Some(shared_masternode_with(shares(), 10_000, amount));
        dissolve("9,0,true,false", -8, penalty);
        dissolve("9,0,null,false", -8, penalty);
    }
    let args = format!(r#""{}",0"#, "11".repeat(32));
    refused(&rig, "a", "shared_dissolve", &args, -8, NOT_FOUND);

    let ceiling = "fee exceeds the consensus ceiling of 1000000 duffs";
    let exceeds = "penalty and fee exceed the actor's share";
    dissolve("3,0", -8, "actorIndex out of range");
    prepare("3,0", "actorIndex out of range");
    rig.state().masternode = Some(shared_masternode(first_share_of(1)));
    for (fee, message) in [
        ("0", "fee must be positive"),
        ("-1", "fee must be positive"),
        ("1000001", ceiling),
        ("9223372036854775807", ceiling),
        ("2", exceeds),
    ] {
        dissolve(&format!("0,{fee}"), -8, message);
        prepare(&format!("0,{fee}"), message);
    }
    // The penalty alone takes more than the share.
    dissolve("0,1", -8, exceeds);
    let no_key = "private key for the actor share's owner address not found in this wallet";
    let args = format!(r#""{hash}",0"#);
    refused(&rig, "b", "shared_dissolve", &args, -8, exceeds);
    rig.state().masternode = Some(shared_masternode(shares()));
    refused(&rig, "b", "shared_dissolve", &args, -5, no_key);
    dissolve("2,1000000,false,false", -5, no_key);
    assert!(rig.state().checked.is_empty());

    rig.state().broadcast_error = Some(RpcError::new(-26, "min relay fee not met"));
    dissolve("0", -26, "min relay fee not met");
    rig.state().refusal = Some(SpecialTxRefusal::Dip3NotActive {
        activation_height: 432,
        tip_height: Some(430),
    });
    dissolve("0", -25, NOT_ACTIVE);
    assert!(rig.state().broadcast.is_empty());
}

#[test]
fn update_errors_are_cores_in_cores_order() {
    let hash = pro_tx();
    let (fee, other) = (address(FEE), address(OTHER));
    let share =
        |index: u8, reward: &str, fee: &str| format!(r#""{hash}",{index},"{reward}","{fee}""#);
    let registrar = |fee: &str| format!(r#""{hash}","","","{fee}""#);
    let rig = owner_rig(&OWNERS[1..2]);
    let plain = masternode(EXTENDED, MnType::Regular, |_| {});
    for dmn in [None, Some(plain)] {
        rig.state().masternode = dmn;
        rig.err("shared_update_share", &share(9, &other, &other), -8, NOT_FOUND);
        rig.err("shared_update_registrar_prepare", &registrar(&other), -8, NOT_FOUND);
    }
    rig.state().masternode = Some(shared_masternode(shares()));
    rig.err("shared_update_share", &share(3, &other, &other), -8, "shareIndex out of range");
    let no_funds = format!("No funds at specified address {other}");
    rig.err("shared_update_share", &share(0, &other, &other), -32603, &no_funds);
    rig.err("shared_update_registrar_prepare", &registrar(&other), -32603, &no_funds);
    for (command, args) in [
        ("shared_update_share", share(0, &other, &fee)),
        ("shared_update_registrar_prepare", registrar(&fee)),
    ] {
        let rig = owner_rig(&OWNERS[1..2]);
        rig.funds_unsignable();
        rig.err(command, &args, -32603, "Signing transaction failed");
    }
    // The wallet pays, but has no key of this share.
    rig.funds_fee();
    let no_key = "failed to sign special tx";
    rig.err("shared_update_share", &share(0, &other, &fee), -32603, no_key);
    assert!(rig.state().checked.is_empty());

    // A share's rewards cannot go to the voting key. The check comes with or without `submit`.
    for submit in ["true", "false"] {
        rig.funds_fee();
        let args = format!("{},{submit}", share(1, &address(VOTING), &fee));
        rig.err("shared_update_share", &args, -1, BAD_PROUPSHARE_PAYEE_REUSE);
    }
    rig.state().broadcast_error = Some(RpcError::new(-26, "min relay fee not met"));
    rig.funds_fee();
    rig.err("shared_update_share", &share(1, &other, &fee), -26, "min relay fee not met");
    assert!(rig.state().broadcast.is_empty());

    // The voting key cannot be one that a share pays: every owner signs, and the check refuses.
    let rig = shared_rig();
    rig.funds_fee();
    let args = format!(r#""{hash}","","{}","{fee}""#, address(REWARD));
    let reply = call_in(&rig, "w", "shared_update_registrar_prepare", &args).unwrap();
    let raw = member(&reply, "tx").get_str().unwrap();
    let args = format!(r#""{raw}",{},true"#, list(&all_signatures(&rig, raw)));
    refused(&rig, "w", "shared_combine", &args, -1, BAD_PROUPSHAREDREG_PAYEE_REUSE);
}

/// The commands that use a wallet look for it, and at its lock, before they read an argument.
#[test]
fn dissolving_and_updating_need_an_unlocked_wallet() {
    let commands = ["shared_dissolve", "shared_update_share", "shared_update_registrar_prepare"];
    let bad = [r#""x",-1"#, r#""x",-1,"x","x""#, r#""x","x","x","x""#];
    let setup = Setup {
        v24: true,
        descriptors: false,
        legacy_mn: false,
    };
    let none = setup.build(false);
    let (many, locked) = (shared_rig(), owner_rig(&OWNERS[..1]));
    locked.encrypt();
    for (command, args) in commands.into_iter().zip(bad) {
        none.err(command, args, -18, NO_WALLET);
        many.err(command, args, -19, MANY_WALLETS);
        locked.err(command, args, -13, PREFIXED);
        locked.unlock(true);
        locked.err(command, args, -13, PREFIXED);
        locked.wallet.lock().unwrap();
    }
    none.state().masternode = Some(shared_masternode(shares()));
    none.call("shared_dissolve_prepare", &format!(r#""{}",0"#, pro_tx())).unwrap();

    // Locked while the masternode is read: the wallet has no key to offer any more.
    let lock_at_snapshot = || {
        locked.unlock(false);
        locked.state().calls.clear();
        locked.state().lock_at = Some(0);
    };
    lock_at_snapshot();
    let no_key = "private key for the actor share's owner address not found in this wallet";
    locked.err("shared_dissolve", &format!(r#""{}",0"#, pro_tx()), -5, no_key);
    let (other, fee) = (address(OTHER), address(FEE));
    for (command, args) in [
        ("shared_update_share", format!(r#""{}",0,"{other}","{fee}""#, pro_tx())),
        ("shared_update_registrar_prepare", format!(r#""{}","","","{fee}""#, pro_tx())),
    ] {
        lock_at_snapshot();
        locked.funds_fee();
        locked.funds_fee();
        locked.err(command, &args, -32603, "Signing transaction failed");
    }
    assert!(locked.state().broadcast.is_empty());
}
