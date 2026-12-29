use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxOut, TxType};
use dash_consensus::script::{SIGHASH_NONE, SIGHASH_SINGLE};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::{FakeScript, FakeTx, FakeWallet};
use dashd_wallet_api::{
    Created, DescriptorInfo, FeeReason, SolvingData, TxState, WalletKey, WalletTx,
};

use super::super::tests::{Rig, payment};
use super::*;
use crate::descriptor::multisig_script;
use crate::message::encode_base64;
use crate::request::find_value;

const FINGERPRINT: [u8; 4] = [1, 2, 3, 4];
const PATH: [u32; 2] = [44 | 1 << 31, 7];

fn key(n: u8) -> WalletKey {
    WalletKey::new(Secure::from_slice(&[n; 32]), true).unwrap()
}

fn origin() -> dashd_wallet_api::KeyOrigin {
    dashd_wallet_api::KeyOrigin {
        fingerprint: FINGERPRINT,
        path: PATH.to_vec(),
    }
}

/// A rig whose wallet has a key manager.
fn rig(descriptors: bool) -> (Rig, Arc<FakeWallet>) {
    let (rig, wallet) = Rig::one(descriptors);
    if descriptors {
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
        });
    }
    (rig, wallet)
}

pub(in crate::wallet) fn receive(wallet: &FakeWallet, tx: &TxRef) {
    wallet.put_tx(FakeTx::from(WalletTx {
        tx: tx.clone(),
        state: TxState::InMempool,
        order_pos: 0,
        time_received: 0,
        time_smart: 0,
        from_me: false,
        values: Default::default(),
        order_form: Vec::new(),
    }));
}

/// A PSBT that spends output `index` of `from` to `script`.
pub(in crate::wallet) fn spend(from: &TxRef, index: u32, script: &[u8]) -> Psbt {
    let input = TxIn::new(OutPoint::new(from.txid(), index), Vec::new().into(), u32::MAX);
    let output = TxOut::from_duffs(900, script.to_vec().into());
    Psbt::new(Transaction::new(2, TxType::Spend, vec![input], vec![output], 0, Vec::new()))
}

/// `walletprocesspsbt`'s reply: the PSBT, and the transaction when it is complete.
pub(in crate::wallet) fn process(rig: &Rig, psbt: &Psbt, more: &str) -> (Psbt, Option<String>) {
    let params = format!(r#"["{}"{more}]"#, encode_base64(&psbt.to_bytes()));
    let reply = rig.call("walletprocesspsbt", &params).unwrap();
    let reply = UniValue::read(reply.as_bytes()).unwrap();
    let reply = get_obj(&reply).unwrap();
    let hex = find_value(reply, "hex");
    let hex = (!hex.is_null()).then(|| hex.get_str().unwrap().to_owned());
    assert_eq!(*find_value(reply, "complete"), UniValue::Bool(hex.is_some()));
    (Psbt::from_base64(find_value(reply, "psbt").get_str().unwrap()).unwrap(), hex)
}

/// Each argument of `walletprocesspsbt` on a P2PKH input of the wallet's.
// Core: wallet/rpc/spend.cpp:1364-1417
#[test]
fn a_psbt_is_filled_in_signed_and_finalized() {
    let (rig, wallet) = rig(true);
    let key = key(0x11);
    let script = wallet.put_key(&key, Some(origin()));
    let from = payment(1, &script, &[1000]);
    let blank = spend(&from, 0, &script);

    let paths = KeyPathsOf(key.pubkey());
    let mut named = blank.clone();
    named.outputs[0].hd_keypaths = paths.with(&FINGERPRINT, &PATH);
    let (unknown, hex) = process(&rig, &blank, "");
    assert_eq!((to_base64(&unknown), hex), (to_base64(&named), None), "no UTXO");
    receive(&wallet, &from);

    let (updated, hex) = process(&rig, &blank, ",false");
    assert_eq!(hex, None);
    let input = &updated.inputs[0];
    assert_eq!(input.non_witness_utxo.as_ref().unwrap().txid(), from.txid());
    assert_eq!(input.hd_keypaths, paths.with(&FINGERPRINT, &PATH));
    assert_eq!(updated.outputs[0].hd_keypaths, input.hd_keypaths);
    assert!(input.partial_sigs.is_empty());

    let (plain, _) = process(&rig, &blank, r#",false,"ALL",false"#);
    assert!(plain.inputs[0].hd_keypaths.is_empty() && plain.outputs[0].hd_keypaths.is_empty());

    let (anyone, _) = process(&rig, &blank, r#",true,"ALL|ANYONECANPAY",true,false"#);
    let (_, signature) = anyone.inputs[0].partial_sigs.values().next().unwrap();
    assert_eq!(signature.last(), Some(&0x81));

    let (partial, hex) = process(&rig, &blank, r#",true,"NONE",true,false"#);
    assert_eq!((partial.inputs[0].partial_sigs.len(), hex), (1, None));
    let (_, signature) = partial.inputs[0].partial_sigs.values().next().unwrap();
    assert_eq!(signature.last(), Some(&(SIGHASH_NONE as u8)));

    for start in [&blank, &updated, &partial] {
        let (signed, hex) = process(&rig, start, "");
        assert!(signed.inputs[0].is_signed() && signed.input_verifies(0));
        let mut signed = signed;
        let tx = signed.finalize_and_extract().unwrap();
        assert_eq!(hex.unwrap(), super::hex(&tx.core_serialize()));
    }
}

struct KeyPathsOf<'a>(&'a [u8]);

impl KeyPathsOf<'_> {
    fn with(&self, fingerprint: &[u8; 4], path: &[u32]) -> crate::psbt::KeyPaths {
        let origin = KeyOrigin {
            fingerprint: *fingerprint,
            path: path.to_vec(),
        };
        [(self.0.to_vec(), origin)].into()
    }
}

// Core: wallet/rpc/spend.cpp:1376-1400; wallet/scriptpubkeyman.cpp:2821-2838
#[test]
fn a_psbt_is_refused_in_cores_words() {
    let (rig, wallet) = rig(true);
    let script = wallet.put_key(&key(0x11), None);
    let from = payment(1, &script, &[1000]);
    receive(&wallet, &from);
    let refused = |psbt: &Psbt, more: &str| {
        let params = format!(r#"["{}"{more}]"#, encode_base64(&psbt.to_bytes()));
        rig.call("walletprocesspsbt", &params).unwrap_err()
    };

    rig.err("walletprocesspsbt", r#"["!"]"#, -22, "TX decode failed invalid base64");
    let blank = spend(&from, 0, &script);
    assert_eq!(refused(&blank, r#",true,"X""#), (-8, "X is not a valid sighash parameter.".into()));
    let beyond = (-25, "Inputs missing or spent".into());
    assert_eq!(refused(&spend(&from, 1, &script), ""), beyond);

    let mut single = blank.clone();
    single.inputs[0].sighash_type = Some(SIGHASH_SINGLE);
    let mismatch = "Specified sighash value does not match value stored in PSBT";
    assert_eq!(refused(&single, ""), (-22, mismatch.into()));
    assert!(process(&rig, &single, r#",true,"SINGLE""#).1.is_some());
    assert!(process(&rig, &single, ",false").1.is_none(), "only a signer compares the type");

    // Core: wallet/rpc/spend.cpp:1405-1409, where an input is final without its UTXO.
    let mut last = blank.clone();
    last.inputs[0].final_script_sig = vec![0x51];
    let (code, message) = refused(&last, ",false");
    let bug = "Internal bug detected: FinalizeAndExtractPSBT(psbtx, mtx)\n";
    assert!(code == -1 && message.starts_with(bug), "{code} {message}");

    rig.call("encryptwallet", r#"["pass"]"#).unwrap();
    let locked = "Error: Please enter the wallet passphrase with walletpassphrase first.";
    assert_eq!(refused(&blank, ""), (-13, locked.into()));
    let (updated, _) = process(&rig, &blank, ",false");
    assert!(updated.inputs[0].non_witness_utxo.is_some());

    let (rig, wallet) = Rig::one(true);
    receive(&wallet, &from);
    let beyond = format!(r#"["{}"]"#, encode_base64(&spend(&from, 1, &script).to_bytes()));
    let reply = rig.call("walletprocesspsbt", &beyond).unwrap();
    assert!(reply.contains(r#""complete":false"#), "no key manager asks: {reply}");
}

/// The cosigners of a 2-of-2 sign in turn. A descriptor wallet signs with the keys the PSBT lists,
/// a legacy one with any it has.
// Core: wallet/scriptpubkeyman.cpp:773-823, :2840-2857
#[test]
fn cosigners_sign_in_turn() {
    let keys = [key(0x21), key(0x22)];
    let redeem = multisig_script(2, &keys.each_ref().map(|key| key.pubkey().to_vec()));
    let script = Destination::ScriptHash(hash160(&redeem)).script();
    let from = payment(1, &script, &[1000]);
    let mut blank = spend(&from, 0, &script);
    blank.inputs[0].non_witness_utxo = Some(from.clone());
    blank.inputs[0].redeem_script = redeem;
    let mut listed = blank.clone();
    for key in &keys {
        listed.inputs[0].hd_keypaths.extend(KeyPathsOf(key.pubkey()).with(&FINGERPRINT, &PATH));
    }
    for (descriptors, start) in [(true, &listed), (false, &blank)] {
        let [first, second] = keys.each_ref().map(|key| {
            let (rig, wallet) = rig(descriptors);
            wallet.put_key(key, None);
            rig
        });
        let (half, hex) = process(&first, start, "");
        assert_eq!((half.inputs[0].partial_sigs.len(), hex), (1, None), "{descriptors}");
        let (whole, hex) = process(&second, &half, "");
        assert!(hex.is_some() && whole.input_verifies(0), "{descriptors}");
        if descriptors {
            let (unlisted, _) = process(&first, &blank, "");
            assert!(unlisted.inputs[0].partial_sigs.is_empty());
        }
    }
}

/// A wallet signs its own input and leaves the other's alone.
#[test]
fn a_foreign_input_stays_unsigned() {
    let (rig, wallet) = rig(true);
    let script = wallet.put_key(&key(0x11), None);
    let foreign = Destination::PkHash([7; 20]).script();
    let (from, other) = (payment(1, &script, &[1000]), payment(2, &foreign, &[1000]));
    receive(&wallet, &from);
    let input = |tx: &TxRef| TxIn::new(OutPoint::new(tx.txid(), 0), Vec::new().into(), u32::MAX);
    let output = TxOut::from_duffs(1900, script.into());
    let inputs = vec![input(&from), input(&other)];
    let tx = Transaction::new(2, TxType::Spend, inputs, vec![output], 0, Vec::new());
    let mut psbt = Psbt::new(tx);
    psbt.inputs[1].non_witness_utxo = Some(other);
    let (half, hex) = process(&rig, &psbt, "");
    assert!(hex.is_none() && half.input_verifies(0) && !half.inputs[1].is_signed());
    assert!(half.inputs[1].partial_sigs.is_empty());
}

/// A legacy wallet finds a key by its id, in a script it does not own as well as in a redeem script
/// that only the wallet has.
// Core: wallet/scriptpubkeyman.cpp:773-823
#[test]
fn a_legacy_wallet_finds_its_keys_by_id() {
    let mine = key(0x21);
    let multisig = multisig_script(1, &[mine.pubkey().to_vec(), key(0x22).pubkey().to_vec()]);
    let hashed = Destination::ScriptHash(hash160(&multisig)).script();
    for script in [&multisig, &hashed] {
        let (rig, wallet) = rig(false);
        wallet.put_key(&mine, None);
        if *script == hashed {
            wallet.edit(|data| {
                let solving = SolvingData {
                    redeem_scripts: vec![multisig.clone()],
                    pubkeys: Vec::new(),
                };
                let known = FakeScript {
                    mine: IsMine::empty(),
                    solving: Some(solving),
                    parent_descriptor: None,
                    timestamp: None,
                };
                data.scripts.insert(script.clone(), known);
            });
        }
        let from = payment(1, script, &[1000]);
        receive(&wallet, &from);
        let (whole, hex) = process(&rig, &spend(&from, 0, script), "");
        assert!(hex.is_some() && whole.input_verifies(0));
    }
}

/// A legacy wallet tells the origin of a key that it only meets in a multisig. It does not find the
/// key by its id, though the PSBT shows a script with it.
// Core: script/sign.cpp:80-90, :129-143
#[test]
fn a_legacy_wallet_meets_a_key_in_a_multisig() {
    let theirs = key(0x22);
    let multisig = multisig_script(1, &[theirs.pubkey().to_vec()]);
    let hashed = Destination::ScriptHash(hash160(&multisig)).script();
    let (rig, wallet) = rig(false);
    wallet.edit(|data| _ = data.origins.insert(theirs.key_id(), origin()));
    let from = payment(1, &hashed, &[1000]);
    receive(&wallet, &from);
    for (script, paths) in [
        (hashed.clone(), KeyPathsOf(theirs.pubkey()).with(&FINGERPRINT, &PATH)),
        (Destination::PkHash(theirs.key_id()).script(), Default::default()),
    ] {
        let mut blank = spend(&from, 0, &script);
        blank.outputs[0].redeem_script = multisig.clone();
        let (known, _) = process(&rig, &blank, ",false");
        assert_eq!(known.outputs[0].hd_keypaths, paths);
        let (plain, _) = process(&rig, &blank, r#",false,"ALL",false"#);
        assert!(plain.outputs[0].hd_keypaths.is_empty());
    }
}

/// A legacy wallet's own key without an origin is its own master; a watched one has no origin, as
/// in Core after a restart.
// Core: wallet/scriptpubkeyman.cpp:1235-1252
#[test]
fn a_legacy_key_is_its_own_master() {
    let (rig, wallet) = rig(false);
    let key = key(0x11);
    let script = wallet.put_key(&key, None);
    let from = payment(1, &script, &[1000]);
    receive(&wallet, &from);
    let blank = spend(&from, 0, &script);
    let own = key.key_id()[..4].try_into().unwrap();
    let expected = KeyPathsOf(key.pubkey()).with(&own, &[]);
    assert_eq!(process(&rig, &blank, ",false").0.inputs[0].hd_keypaths, expected);
    wallet.edit(|data| {
        let known: &mut FakeScript = data.scripts.get_mut(&script).unwrap();
        known.mine = IsMine::WATCH_ONLY;
    });
    assert!(process(&rig, &blank, ",false").0.inputs[0].hd_keypaths.is_empty());
}

// Core: wallet/rpc/spend.cpp:736-751, :1491-1543
#[test]
fn a_funded_psbt_names_the_wallets_keys() {
    let (rig, wallet) = rig(true);
    let key = key(0x11);
    let script = wallet.put_key(&key, Some(origin()));
    let from = payment(1, &script, &[1000]);
    receive(&wallet, &from);
    let to = crate::key_io::encode_destination(
        &Destination::PkHash([7; 20]),
        &crate::testutil::regtest(),
    );
    let funded = spend(&from, 0, &script);
    let create = |inputs: &str, more: &str| {
        let params = format!(r#"[{inputs},[{{"{to}":0.000009}}],0{more}]"#);
        rig.call("walletcreatefundedpsbt", &params)
    };
    let chosen = format!(r#"[{{"txid":"{}","vout":0,"size":148}}]"#, from.txid());
    for (inputs, more, derivs, change_pos) in
        [("[]", "", true, None), (&*chosen, r#",{"fee_rate":1},false"#, false, Some(1))]
    {
        wallet.push_created(Ok(Created {
            tx: funded.tx.clone(),
            fee: 100,
            change_pos,
            fee_reason: FeeReason::Required,
        }));
        let reply = UniValue::read(create(inputs, more).unwrap().as_bytes()).unwrap();
        let reply = get_obj(&reply).unwrap();
        assert_eq!(find_value(reply, "fee").write(), "0.00000100");
        assert_eq!(find_value(reply, "changepos").write(), change_pos.map_or("-1", |_| "1"));
        let psbt = Psbt::from_base64(find_value(reply, "psbt").get_str().unwrap()).unwrap();
        assert!(psbt.inputs[0].partial_sigs.is_empty() && !psbt.inputs[0].is_signed());
        assert_eq!(psbt.inputs[0].hd_keypaths.is_empty(), !derivs);
    }
    let controls = wallet.edit(|data| std::mem::take(&mut data.controls));
    assert!(controls[0].allow_other_inputs && !controls[1].allow_other_inputs);
    assert!(controls[1].override_fee_rate, "a rate under the minimum is taken");
    assert_eq!(controls[1].input_weights.len(), 1, "the size given with the input");

    let refused = |inputs: &str, more: &str| create(inputs, more).unwrap_err();
    let sized = "Input sizes should be specified in inputs rather than in options.";
    assert_eq!(refused("[]", r#",{"input_sizes":[]}"#), (-8, sized.into()));
    let input = format!(r#"[{{"txid":"{}","vout":0,"size":40}}]"#, from.txid());
    let small = "Invalid parameter, size cannot be less than 41 bytes (size of outpoint + sequence + empty scriptSig)";
    assert_eq!(refused(&input, ""), (-8, small.into()), "an input's size becomes an option");
}

/// An external signer's wallet adds what it knows, and the device signs: asked by each of the two
/// key managers until every input is final.
// Core: wallet/external_signer_scriptpubkeyman.cpp:65-88
#[test]
fn the_device_signs_for_an_external_signers_wallet() {
    let (rig, wallet) = rig(true);
    let key = key(0x11);
    let script = wallet.put_key(&key, Some(origin()));
    let from = payment(1, &script, &[1000]);
    receive(&wallet, &from);
    let blank = spend(&from, 0, &script);
    let (partial, _) = process(&rig, &blank, r#",true,"ALL",true,false"#);
    let (signed, expected) = process(&rig, &blank, "");
    let (updated, _) = process(&rig, &blank, ",false");
    wallet.edit(|data| {
        data.flags |= flags::EXTERNAL_SIGNER;
        let one = data.descriptors[0].clone();
        data.descriptors.push(one);
    });
    let answer = |psbts: &[Option<&Psbt>]| {
        rig.device.asked.lock().unwrap().clear();
        *rig.device.answers.lock().unwrap() = psbts.iter().map(|psbt| psbt.cloned()).collect();
    };
    let asked = || rig.device.asked.lock().unwrap().clone();
    let base64 = |psbt: &Psbt| encode_base64(&psbt.to_bytes());

    assert_eq!(base64(&process(&rig, &blank, ",false").0), base64(&updated));
    assert!(asked().is_empty());

    answer(&[Some(&partial)]);
    let (done, hex) = process(&rig, &updated, "");
    assert_eq!((base64(&done), &hex), (base64(&signed), &expected), "finalized here");
    assert_eq!(asked(), [base64(&updated)]);
    assert_eq!(process(&rig, &signed, "").1, expected);
    assert_eq!(asked().len(), 1, "nothing left to sign");

    answer(&[Some(&updated), Some(&signed)]);
    assert_eq!(process(&rig, &updated, "").1, expected);
    assert_eq!(asked().len(), 2);

    // Not finalized, so each of the two managers asks.
    answer(&[Some(&partial), Some(&partial)]);
    let (open, hex) = process(&rig, &updated, r#",true,"ALL",true,false"#);
    assert_eq!((base64(&open), hex), (base64(&partial), None));
    assert_eq!(asked(), [base64(&updated), base64(&partial)]);

    let params = format!(r#"["{}"]"#, base64(&updated));
    answer(&[None]);
    rig.err("walletprocesspsbt", &params, -25, "External signer failed to sign");
    rig.err("walletprocesspsbt", &params, -1, "device error");
}
