//! Core's `rpc_psbt.json`, every decoder error, and the merge, signing and analysis rules. The
//! DIFF against dashd is in rdashd/tests/rpc_diff.rs.

use dash_args::univalue::SettingsValue as UniValue;
use dash_consensus::primitives::{OutPoint, TxHash, TxType};
use dash_consensus::script::{SIGHASH_NONE, SIGHASH_SINGLE, is_pay_to_script_hash, push_data};
use secp256k1::{PublicKey, SecretKey};

use super::*;
use crate::descriptor::multisig_script;
use crate::key_io::{Destination, Key, SecretBytes, decode_secret};
use crate::message::encode_base64;
use crate::secret::SecretMemory;
use crate::sign::FillableSigningProvider;
use crate::testutil::regtest;

fn core_vectors(name: &str) -> Vec<UniValue> {
    let all = UniValue::read(include_bytes!("../../tests/data/rpc_psbt.json")).unwrap();
    items(member(&all, name)).to_vec()
}

fn strings(v: &UniValue) -> Vec<String> {
    items(v).iter().map(|s| s.get_str().unwrap().to_owned()).collect()
}

fn text<'a>(v: &'a UniValue, key: &str) -> &'a str {
    member(v, key).get_str().unwrap()
}

fn items(v: &UniValue) -> &[UniValue] {
    let UniValue::Arr(items) = v else {
        panic!("{}", v.write())
    };
    items
}

fn member<'a>(v: &'a UniValue, key: &str) -> &'a UniValue {
    let UniValue::Obj(fields) = v else {
        panic!("{}", v.write())
    };
    &fields.iter().find(|(k, _)| k == key).unwrap().1
}

fn base64(psbt: &Psbt) -> String {
    encode_base64(&psbt.to_bytes())
}

fn error(bytes: &[u8]) -> String {
    Psbt::from_bytes(bytes).err().expect("refused")
}

// Core: test/functional/rpc_psbt.py; test/functional/data/rpc_psbt.json
#[test]
fn core_vectors_decode_and_round_trip() {
    for invalid in core_vectors("invalid") {
        assert!(Psbt::from_base64(invalid.get_str().unwrap()).is_err(), "{}", invalid.write());
    }
    for case in core_vectors("invalid_with_msg") {
        let case = strings(&case);
        let error = Psbt::from_base64(&case[0]).err().unwrap();
        assert_eq!(error, format!("{}: iostream error", case[1]));
    }
    let valid = core_vectors("valid");
    assert_eq!(valid.len(), 15);
    for case in valid {
        let psbt = Psbt::from_base64(case.get_str().unwrap())
            .unwrap_or_else(|e| panic!("{e}: {}", case.write()));
        let bytes = psbt.to_bytes();
        assert_eq!(Psbt::from_bytes(&bytes).ok().unwrap().to_bytes(), bytes);
    }
    let unknown = "cHNidP8BAD8CAAAAAf//////////////////////////////////////////AAAAAAD/////AQAAAAAAAAAAA2oBAAAAAAAACg8BAgMEBQYHCAkPAQIDBAUGBwgJCgsMDQ4PAAA=";
    assert_eq!(base64(&Psbt::from_base64(unknown).ok().unwrap()), unknown);
}

/// The wallet signs with its keys and scripts; the vectors carry every script and origin, so the
/// keys alone give its answers.
#[test]
fn core_vectors_sign_combine_and_finalize() {
    for case in core_vectors("signer") {
        let mut provider = FillableSigningProvider::default();
        for key in strings(member(&case, "privkeys")) {
            provider.add_key(decode_secret(&key, &regtest()).unwrap());
        }
        let mut psbt = Psbt::from_base64(text(&case, "psbt")).ok().unwrap();
        for i in 0..psbt.inputs.len() {
            let sighash = psbt.inputs[i].sighash_type.unwrap_or(SIGHASH_ALL);
            psbt.sign_input(&provider, i, Some(sighash), true);
        }
        assert_eq!(base64(&psbt), text(&case, "result"));
    }
    for case in core_vectors("combiner") {
        let mut psbts = strings(member(&case, "combine"))
            .into_iter()
            .map(|s| Psbt::from_base64(&s).ok().unwrap());
        let mut merged = psbts.next().unwrap();
        for psbt in psbts {
            assert!(merged.merge(&psbt));
        }
        assert_eq!(base64(&merged), text(&case, "result"));
    }
    for case in core_vectors("finalizer") {
        let mut psbt = Psbt::from_base64(text(&case, "finalize")).ok().unwrap();
        psbt.finalize();
        assert_eq!(base64(&psbt), text(&case, "result"));
    }
}

fn key(n: u8) -> Key {
    Key {
        secret: SecretBytes::new(&[n; 32], &SecretMemory::HEAP).unwrap(),
        compressed: true,
    }
}

fn provider(keys: &[u8]) -> FillableSigningProvider {
    let mut provider = FillableSigningProvider::default();
    for &n in keys {
        provider.add_key(key(n));
    }
    provider
}

fn tx(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    Transaction::new(2, TxType::Spend, inputs, outputs, 0, Vec::new())
}

/// A previous transaction paying each script one coin.
fn funding(scripts: &[Vec<u8>]) -> TxRef {
    let input = TxIn::new(OutPoint::new(TxHash::from([9; 32]), 0), vec![0x51].into(), u32::MAX);
    let outputs = scripts.iter().map(|s| TxOut::from_duffs(100_000_000, s.clone().into()));
    Arc::new(Tx::new(tx(vec![input], outputs.collect())))
}

/// A PSBT spending every output of `funding` to one output of `value`.
fn spending(funding: &TxRef, value: i64, known: bool) -> Psbt {
    let inputs = (0..funding.outputs().len() as u32)
        .map(|n| TxIn::new(OutPoint::new(funding.txid(), n), Vec::new().into(), u32::MAX));
    let mut psbt =
        Psbt::new(tx(inputs.collect(), vec![TxOut::from_duffs(value, vec![0x51].into())]));
    if known {
        for input in &mut psbt.inputs {
            input.non_witness_utxo = Some(Arc::clone(funding));
        }
    }
    psbt
}

fn p2pkh(n: u8) -> Vec<u8> {
    Destination::PkHash(hash160(&key(n).pubkey())).script()
}

fn redeem_2_of_3() -> Vec<u8> {
    multisig_script(2, &[1, 2, 3].map(|n| key(n).pubkey()))
}

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    let script = Destination::ScriptHash(hash160(redeem)).script();
    assert!(is_pay_to_script_hash(&script));
    script
}

/// An entry of a map: its key and its value, each behind its size.
fn entry(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_bytes(key, &mut out);
    write_bytes(value, &mut out);
    out
}

/// The global map of a transaction with one input and one output, `extra` after its
/// transaction.
fn global(extra: &[u8]) -> Vec<u8> {
    let psbt = spending(&funding(&[p2pkh(1)]), 1000, false);
    let mut out = MAGIC.to_vec();
    out.extend(entry(&[0], &psbt.tx.core_serialize()));
    out.extend_from_slice(extra);
    out
}

fn input_error(entries: &[u8]) -> String {
    let mut bytes = global(&[0]);
    bytes.extend_from_slice(entries);
    error(&bytes)
}

fn output_error(entries: &[u8]) -> String {
    let mut bytes = global(&[0, 0]);
    bytes.extend_from_slice(entries);
    error(&bytes)
}

fn key_of(ty: u8, data: &[u8]) -> Vec<u8> {
    [&[ty], data].concat()
}

const EOF: &str = "DataStream::read(): end of data";

// Core: psbt.h:83-136, 262-466, 516-587, 684-852
#[test]
fn every_decoder_error_has_cores_text() {
    let check = |got: String, want: &str| assert_eq!(got, format!("{want}: iostream error"));
    let pubkey = key(1).pubkey();
    let utxo = funding(&[p2pkh(1)]).core_serialize();
    let origin = [1, 2, 3, 4, 5, 0, 0, 0x80];

    assert_eq!(Psbt::from_base64("not base64").err().unwrap(), "invalid base64");
    check(error(b""), EOF);
    check(error(b"psbt"), EOF);
    check(error(b"psbt\xfe"), "Invalid PSBT magic bytes");
    check(error(&MAGIC), "Separator is missing at the end of the global map");
    check(error(&[&MAGIC[..], &[0]].concat()), "No unsigned transaction was provided");
    check(error(&[&MAGIC[..], &[0xfd, 1, 0]].concat()), "non-canonical ReadCompactSize()");
    check(error(&[&MAGIC[..], &[0xfe, 1, 0, 0, 2]].concat()), "ReadCompactSize(): size too large");
    check(error(&[&MAGIC[..], &[5, 0]].concat()), EOF);
    // The key's own type is read from the key alone.
    check(error(&[&MAGIC[..], &[1, 0xfd]].concat()), "SpanReader::read(): end of data");
    check(error(&global(&[])), "Separator is missing at the end of the global map");
    let global_tx = spending(&funding(&[p2pkh(1)]), 1000, false).tx.core_serialize();
    check(error(&global(&entry(&[0], &global_tx))), "Duplicate Key, unsigned tx already provided");
    check(
        error(&global(&entry(&[0, 1], &global_tx))),
        "Global unsigned tx key is more than one byte type",
    );
    let sized = |size: usize, tail: &[u8]| {
        let mut out = MAGIC.to_vec();
        out.extend([1, 0]);
        write_compact_size(size as u64, &mut out);
        out.extend_from_slice(&global_tx);
        out.extend_from_slice(tail);
        error(&out)
    };
    check(sized(global_tx.len() + 1, &[0]), "Size of value was not the stated size");
    check(sized(global_tx.len() - 1, &[0]), "Size of value was not the stated size");
    let signed =
        with_script_sigs(spending(&funding(&[p2pkh(1)]), 1000, false).tx.raw(), |_| vec![0x51]);
    check(
        error(&[&MAGIC[..], &entry(&[0], &signed.core_serialize())].concat()),
        "Unsigned tx does not have empty scriptSigs.",
    );
    check(error(&global(&[1, 0xfb, 4, 1, 0, 0, 0])), "Unsupported version number");
    check(
        error(&global(&[1, 0xfb, 4, 0, 0, 0, 0, 1, 0xfb, 4, 0, 0, 0, 0])),
        "Duplicate Key, version already provided",
    );
    check(
        error(&global(&[1, 0xfb, 4, 0, 0, 0, 0, 2, 0xfb, 0, 4, 0, 0, 0, 0])),
        "Duplicate Key, version already provided",
    );
    check(
        error(&global(&[2, 0xfb, 0, 4, 0, 0, 0, 0])),
        "Global version key is more than one byte type",
    );
    check(
        error(&global(&entry(&key_of(1, &[0; 77]), &origin))),
        "Size of key was not the expected size for the type global xpub",
    );
    check(error(&global(&entry(&key_of(1, &[0; 78]), &origin))), "Invalid pubkey");
    // A master key has no parent: no fingerprint and no child number.
    let mut master = xpub(7, 1);
    master[4] = 0;
    check(error(&global(&entry(&key_of(1, &master), &origin))), "Invalid pubkey");
    let xpub = xpub(7, 0);
    let twice = [entry(&key_of(1, &xpub), &origin), entry(&key_of(1, &xpub), &origin)].concat();
    check(error(&global(&twice)), "Duplicate key, global xpub already provided");
    check(
        error(&global(&entry(&key_of(1, &xpub), &origin[..7]))),
        "Invalid length for HD key path",
    );
    check(error(&global(&entry(&key_of(1, &xpub), &[]))), "Invalid length for HD key path");

    let unknown = entry(&[0x77, 1], &[2]);
    let unknown = [unknown.clone(), unknown].concat();
    let duplicate_unknown = "Duplicate Key, key for unknown value already provided";
    check(error(&global(&unknown)), duplicate_unknown);
    check(input_error(&unknown), duplicate_unknown);
    check(output_error(&unknown), duplicate_unknown);
    let prop = entry(&[0xfc, 2, 0xaa, 0xbb, 5, 1], &[2]);
    let prop = [prop.clone(), prop].concat();
    let duplicate_prop = "Duplicate Key, proprietary key already found";
    check(error(&global(&prop)), duplicate_prop);
    check(input_error(&prop), duplicate_prop);
    check(output_error(&prop), duplicate_prop);
    check(input_error(&entry(&[0xfc, 2, 0xaa], &[2])), "SpanReader::read(): end of data");

    check(
        error(&global(&[0])),
        "Inputs provided does not match the number of inputs in transaction.",
    );
    check(
        error(&global(&[0, 0])),
        "Outputs provided does not match the number of outputs in transaction.",
    );
    assert_eq!(error(&global(&[0, 0, 0, 0])), "extra data after PSBT");
    check(input_error(&entry(&[9], &[])), "Separator is missing at the end of an input map");
    check(output_error(&entry(&[9], &[])), "Separator is missing at the end of an output map");

    // A single-byte type twice, and with more bytes.
    for (ty, value, duplicate, long) in [
        (0, &utxo[..], "input non-witness utxo", "Non-witness utxo"),
        (3, &[1, 0, 0, 0], "input sighash type", "Sighash type"),
        (4, &[], "input redeemScript", "Input redeemScript"),
        (7, &[], "input final scriptSig", "Final scriptSig"),
    ] {
        let one = entry(&[ty], value);
        check(
            input_error(&[one.clone(), one].concat()),
            &format!("Duplicate Key, {duplicate} already provided"),
        );
        check(
            input_error(&entry(&[ty, 0], value)),
            &format!("{long} key is more than one byte type"),
        );
    }
    let one = entry(&[0], &[]);
    check(
        output_error(&[one.clone(), one].concat()),
        "Duplicate Key, output redeemScript already provided",
    );
    check(output_error(&entry(&[0, 0], &[])), "Output redeemScript key is more than one byte type");
    check(input_error(&entry(&[3], &[1, 0, 0, 0, 0])), "Size of value was not the stated size");

    let sig = entry(&key_of(2, &pubkey), &[0x30]);
    check(
        input_error(&[sig.clone(), sig].concat()),
        "Duplicate Key, input partial signature for pubkey already provided",
    );
    check(
        input_error(&entry(&key_of(2, &pubkey[..32]), &[0x30])),
        "Size of key was not the expected size for the type partial signature pubkey",
    );
    check(input_error(&entry(&key_of(2, &[5; 33]), &[0x30])), "Invalid pubkey");
    let path = entry(&key_of(6, &pubkey), &origin);
    check(
        input_error(&[path.clone(), path].concat()),
        "Duplicate Key, pubkey derivation path already provided",
    );
    check(
        output_error(&entry(&key_of(2, &pubkey[..32]), &origin)),
        "Size of key was not the expected size for the type BIP32 keypath",
    );
    for (ty, name, size) in PREIMAGES {
        let one = entry(&key_of(ty, &vec![1; size]), &[2]);
        check(
            input_error(&[one.clone(), one].concat()),
            &format!("Duplicate Key, input {name} preimage already provided"),
        );
        check(
            input_error(&entry(&key_of(ty, &vec![1; size + 1]), &[2])),
            &format!("Size of key was not the expected size for the type {name} preimage"),
        );
    }

    let other = funding(&[p2pkh(2)]).core_serialize();
    check(
        input_error(&[entry(&[0], &other), vec![0]].concat()),
        "Non-witness UTXO does not match outpoint hash",
    );
}

/// A global extended public key's 78 bytes, at depth 3, under any version.
fn xpub(n: u8, version: u8) -> [u8; VERSIONED_XPUB_SIZE] {
    let mut out = [version; VERSIONED_XPUB_SIZE];
    out[4] = 3;
    out[13..45].copy_from_slice(&[n; 32]);
    out[45..].copy_from_slice(&key(n).pubkey());
    out
}

fn origin(fingerprint: u8, path: &[u32]) -> KeyOrigin {
    KeyOrigin {
        fingerprint: [fingerprint; 4],
        path: path.to_vec(),
    }
}

/// A public key's first byte gives its size; a hybrid key is one of 65 bytes.
// Core: pubkey.h:59-68, 194-201
#[test]
fn a_public_key_has_the_size_its_first_byte_gives() {
    let full = PublicKey::from_secret_key(&SecretKey::from_secret_bytes([1; 32]).unwrap())
        .serialize_uncompressed();
    let hybrid = |odd: u8| {
        let mut key = full;
        key[0] = 6 + odd;
        key
    };
    let odd = full[64] & 1;
    let origin = [1, 2, 3, 4];
    for ty in [2, 6] {
        let read = |key: &[u8]| {
            let mut bytes = global(&[0]);
            bytes.extend(entry(&key_of(ty, key), &origin));
            bytes.extend([0, 0]);
            Psbt::from_bytes(&bytes).map(|psbt| psbt.to_bytes() == bytes)
        };
        assert_eq!(read(&full).ok(), Some(true));
        assert_eq!(read(&hybrid(odd)).ok(), Some(true));
        let mut short = key(1).pubkey();
        short[0] = 4;
        for bad in [&hybrid(odd ^ 1)[..], &short] {
            assert_eq!(read(bad).err().unwrap(), "Invalid pubkey: iostream error", "{ty}");
        }
    }
}

/// Every field comes back as written, in Core's order whatever order it was read in.
#[test]
fn every_field_round_trips_in_cores_order() {
    let funding = funding(&[p2pkh(1), p2pkh(2)]);
    let mut psbt = spending(&funding, 1000, true);
    psbt.version = Some(0);
    for (o, n) in [(origin(2, &[]), 1), (origin(1, &[7, 8]), 2), (origin(1, &[9]), 3)] {
        let xpub = GlobalXpub(xpub(n, n));
        psbt.xpubs.entry(o).or_default().insert(xpub.order(), xpub);
    }
    psbt.unknown.insert(vec![0x70, 1], vec![1]);
    psbt.proprietary.insert(
        vec![0xfc, 1, 0xaa, 9, 5],
        Proprietary {
            identifier: vec![0xaa],
            subtype: 9,
            value: vec![6],
        },
    );
    let input = &mut psbt.inputs[0];
    input.redeem_script = vec![0x51];
    input.sighash_type = Some(SIGHASH_NONE);
    input.unknown.insert(vec![0x71], vec![]);
    for n in [1, 2] {
        let pubkey = key(n).pubkey();
        input.partial_sigs.insert(hash160(&pubkey), (pubkey.clone(), vec![n]));
        input.hd_keypaths.insert(pubkey, origin(n, &[1, 0x8000_0002]));
    }
    for ((_, _, size), preimages) in PREIMAGES.iter().zip(&mut input.preimages) {
        preimages.insert(vec![3; *size], vec![4]);
        preimages.insert(vec![2; *size], vec![]);
    }
    psbt.inputs[1].final_script_sig = vec![0x51, 0x52];
    let output = &mut psbt.outputs[0];
    output.redeem_script = vec![0x52];
    output.hd_keypaths.insert(key(1).pubkey(), origin(4, &[]));
    output.unknown.insert(vec![0x72], vec![7]);

    let bytes = psbt.to_bytes();
    let read = Psbt::from_bytes(&bytes).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read.to_bytes(), bytes);
    let origins: Vec<_> = read.xpubs().map(|(o, x)| (o.clone(), x.0[0])).collect();
    assert_eq!(
        origins,
        [(origin(1, &[9]), 3), (origin(1, &[7, 8]), 2), (origin(2, &[]), 1)],
        "fingerprint, then path length"
    );
    assert_eq!(read.inputs[0].preimages, psbt.inputs[0].preimages);
    assert_eq!(read.inputs[0].partial_sigs, psbt.inputs[0].partial_sigs);
    assert_eq!(read.inputs[0].hd_keypaths, psbt.inputs[0].hd_keypaths);
    assert_eq!(read.outputs[0].hd_keypaths, psbt.outputs[0].hd_keypaths);
    assert_eq!(read.proprietary, psbt.proprietary);

    // A final scriptSig drops what led to it.
    psbt.inputs[0].final_script_sig = vec![0x51];
    let read = Psbt::from_bytes(&psbt.to_bytes()).ok().unwrap();
    assert!(read.inputs[0].partial_sigs.is_empty() && read.inputs[0].redeem_script.is_empty());
    assert!(read.inputs[0].sighash_type.is_none());
    assert_eq!(read.inputs[0].unknown, psbt.inputs[0].unknown);
}

/// The values already there win, and the version, sighash type and proprietary entries of the
/// other are left out.
// Core: psbt.cpp:27-50, 135-149, 176-182
#[test]
fn a_merge_keeps_what_is_there() {
    let funding = funding(&[p2pkh(1)]);
    let mut a = spending(&funding, 1000, false);
    let mut b = spending(&funding, 1000, true);
    a.unknown.insert(vec![0x70], vec![1]);
    b.unknown.insert(vec![0x70], vec![2]);
    b.unknown.insert(vec![0x71], vec![3]);
    let prop = Proprietary {
        identifier: vec![],
        subtype: 0,
        value: vec![],
    };
    b.proprietary.insert(vec![0xfc, 0, 0], prop.clone());
    b.inputs[0].proprietary.insert(vec![0xfc, 0, 0], prop);
    b.inputs[0].sighash_type = Some(SIGHASH_ALL);
    a.inputs[0].redeem_script = vec![0x51];
    b.inputs[0].redeem_script = vec![0x52];
    b.outputs[0].redeem_script = vec![0x53];
    for (psbt, version) in [(&mut a, 1), (&mut b, 2)] {
        let xpub = GlobalXpub(xpub(1, version));
        psbt.xpubs.entry(origin(1, &[])).or_default().insert(xpub.order(), xpub);
    }
    assert!(a.merge(&b));
    assert_eq!(a.unknown, Unknown::from([(vec![0x70], vec![1]), (vec![0x71], vec![3])]));
    assert!(a.proprietary.is_empty() && a.inputs[0].proprietary.is_empty());
    assert_eq!(a.inputs[0].sighash_type, None);
    assert!(a.inputs[0].non_witness_utxo.is_some());
    assert_eq!(
        (&a.inputs[0].redeem_script[..], &a.outputs[0].redeem_script[..]),
        (&[0x51][..], &[0x53][..])
    );
    // `CExtPubKey` compares neither the version nor the path.
    assert_eq!(a.xpubs().map(|(_, x)| x.0[0]).collect::<Vec<_>>(), [1]);

    let before = a.to_bytes();
    assert!(!a.merge(&spending(&funding, 1001, false)));
    assert_eq!(a.to_bytes(), before);
}

/// 2-of-3 P2SH: two signers apart, combined, finalized and extracted; the result verifies.
#[test]
fn a_multisig_input_goes_from_creator_to_extractor() {
    let redeem = redeem_2_of_3();
    let funding = funding(&[p2sh(&redeem)]);
    let blank = spending(&funding, 99_000_000, false);
    let role = |psbt: &Psbt| analyze(psbt.clone(), 20);
    assert_eq!(role(&blank).next, Role::Updater);
    assert_eq!(role(&blank).fee, None);

    let mut psbt = spending(&funding, 99_000_000, true);
    let missing = role(&psbt);
    assert_eq!(missing.next, Role::Updater);
    assert_eq!(missing.inputs[0].missing_redeem_script, hash160(&redeem));
    assert_eq!((missing.fee, missing.estimated_vsize), (Some(1_000_000), None));
    psbt.inputs[0].redeem_script = redeem.clone();
    let unsigned = role(&psbt);
    assert_eq!(unsigned.next, Role::Signer);
    assert_eq!(unsigned.inputs[0].missing_sigs.len(), 3);

    let sign = |keys: &[u8]| {
        let mut psbt = psbt.clone();
        let (complete, _) = psbt.sign_input(&provider(keys), 0, Some(SIGHASH_ALL), true);
        assert!(!complete);
        assert!(!psbt.inputs[0].is_signed());
        psbt
    };
    let mut combined = sign(&[1]);
    assert_eq!(role(&combined).next, Role::Signer);
    assert!(combined.merge(&sign(&[3])));
    assert_eq!(combined.inputs[0].partial_sigs.len(), 2);
    let ready = role(&combined);
    assert_eq!(ready.next, Role::Finalizer);
    assert!(!ready.inputs[0].is_final);

    let tx = combined.finalize_and_extract().expect("two of three signatures");
    assert!(combined.inputs[0].is_signed() && combined.input_verifies(0));
    assert!(combined.inputs[0].partial_sigs.is_empty());
    let done = role(&combined);
    assert_eq!((done.next, done.inputs[0].is_final), (Role::Extractor, true));
    assert_eq!(done.estimated_vsize, Some(tx.core_serialize().len() as i64));
    assert_eq!(done.estimated_feerate, Some(1_000_000 * 1000 / done.estimated_vsize.unwrap()));
    // Three sigops of the redeem script against the size.
    assert_eq!(analyze(combined.clone(), 1000).estimated_vsize, Some(3000));

    // Tampering with the output invalidates the final scriptSig, which is still final to Core.
    let mut other = spending(&funding, 98_000_000, true);
    other.inputs[0].final_script_sig = combined.inputs[0].final_script_sig.clone();
    assert!(!other.input_verifies(0));
    assert_eq!(role(&other).next, Role::Finalizer);
    assert!(other.finalize());
    assert!(other.finalize_and_extract().is_some() && !other.input_verifies(0));

    // An output the previous transaction does not have, which only a PSBT made here can name.
    let input = TxIn::new(OutPoint::new(funding.txid(), 9), Vec::new().into(), u32::MAX);
    let tx = Transaction::new(2, TxType::Spend, vec![input], Vec::new(), 0, Vec::new());
    let mut beyond = Psbt::new(tx);
    assert_eq!(role(&beyond).next, Role::Updater);
    beyond.inputs[0].non_witness_utxo = Some(funding.clone());
    let invalid = role(&beyond);
    assert_eq!(invalid.error, "PSBT is not valid. Input 0 specifies invalid prevout");
    assert!(invalid.next == Role::Creator && invalid.inputs.is_empty());
}

/// Signing without finalizing keeps the partial signature, and a `SIGHASH_SINGLE` signature is
/// not made without its output.
#[test]
fn signing_without_finalizing_keeps_partial_signatures() {
    let funding = funding(&[p2pkh(1), p2pkh(1)]);
    let mut psbt = spending(&funding, 1000, true);
    let (complete, _) = psbt.sign_input(&provider(&[1]), 0, Some(SIGHASH_SINGLE), false);
    assert!(complete);
    assert!(!psbt.inputs[0].is_signed());
    assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
    let (complete, data) = psbt.sign_input(&provider(&[1]), 1, Some(SIGHASH_SINGLE), true);
    assert!(!complete);
    assert_eq!(data.missing_sigs, [hash160(&key(1).pubkey())]);
    assert!(psbt.inputs[1].partial_sigs.is_empty());

    // With no UTXO nothing is signed or missing.
    let mut psbt = spending(&funding, 1000, false);
    let (complete, data) = psbt.sign_input(&provider(&[1]), 0, Some(SIGHASH_ALL), true);
    assert_eq!((complete, data), (false, SignatureData::default()));
}

/// The dummy signatures size what a key holder would sign: a DER signature with 32-byte R and S.
// Core: script/sign.cpp:361-386
#[test]
fn the_size_is_estimated_before_signing() {
    let sig = DummyCreator.create_sig(&DummySigningProvider, &[0; 20], &[]).unwrap();
    assert_eq!(sig.len(), 71);
    assert_eq!(
        (&sig[..5], sig[36..39].to_vec(), sig[70]),
        (&[0x30, 68, 2, 32, 1][..], vec![2, 32, 1], 1)
    );

    let funding = funding(&[p2pkh(1)]);
    let mut psbt = spending(&funding, 1000, true);
    let pubkey = key(1).pubkey();
    let lost = analyze(psbt.clone(), 20);
    assert_eq!(lost.inputs[0].missing_pubkeys, [hash160(&pubkey)]);
    assert_eq!((lost.next, lost.estimated_vsize), (Role::Updater, None));
    psbt.inputs[0].hd_keypaths.insert(pubkey, origin(1, &[]));
    let known = analyze(psbt.clone(), 20);
    assert_eq!(known.next, Role::Signer);
    let unsigned = psbt.tx.size() as i64;
    assert_eq!(known.estimated_vsize, Some(unsigned + 1 + 71 + 1 + 33));
}

// Core: node/psbt.cpp:32-121
#[test]
fn analysis_refuses_bad_amounts_and_scripts() {
    let invalid = |psbt: Psbt, want: &str| {
        let got = analyze(psbt, 20);
        assert_eq!((got.error.as_str(), got.next), (want, Role::Creator));
        assert!(got.inputs.is_empty() && got.fee.is_none());
    };
    let max = 21_000_000 * 100_000_000;
    let paying = |value: i64, script: Vec<u8>| {
        let funded = funding(&[p2pkh(1), script.clone()]);
        let outputs = vec![funded.outputs()[0].clone(), TxOut::from_duffs(value, script.into())];
        Arc::new(Tx::new(tx(funded.inputs().to_vec(), outputs)))
    };
    let range = "PSBT is not valid. Input 1 has invalid value";
    invalid(spending(&paying(-2, p2pkh(1)), 0, true), range);
    invalid(spending(&paying(max, p2pkh(1)), 0, true), range);
    invalid(
        spending(&paying(1, vec![0x6a]), 0, true),
        "PSBT is not valid. Input 1 spends unspendable output",
    );
    let mut long = Vec::new();
    push_data(&mut long, &[0; 10_000]);
    invalid(
        spending(&paying(1, long), 0, true),
        "PSBT is not valid. Input 1 spends unspendable output",
    );
    invalid(
        spending(&funding(&[p2pkh(1)]), max + 1, true),
        "PSBT is not valid. Output amount invalid",
    );
    // Without every UTXO the outputs are not looked at.
    assert_eq!(analyze(spending(&funding(&[p2pkh(1)]), -1, false), 20).error, "");
    // No inputs: nothing left to do, and the fee is negative.
    let empty = analyze(Psbt::new(tx(vec![], vec![TxOut::from_duffs(5, vec![].into())])), 20);
    assert_eq!((empty.next, empty.fee), (Role::Extractor, Some(-5)));
    assert_eq!(empty.estimated_feerate, Some(-5000 / empty.estimated_vsize.unwrap()));
}

/// No truncation and no changed byte of a full PSBT panics, and what decodes writes back to
/// something that reads the same. Whether it should decode is the DIFF's to say.
#[test]
fn damaged_input_is_refused_or_round_trips() {
    for case in core_vectors("valid") {
        let bytes = decode_base64(case.get_str().unwrap()).unwrap();
        for n in 0..bytes.len() {
            assert!(Psbt::from_bytes(&bytes[..n]).is_err(), "{n}");
        }
        for i in 0..bytes.len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut bytes = bytes.clone();
                bytes[i] ^= flip;
                if let Ok(psbt) = Psbt::from_bytes(&bytes) {
                    let written = psbt.to_bytes();
                    let again = Psbt::from_bytes(&written).expect("its own bytes");
                    assert_eq!(again.to_bytes(), written);
                }
            }
        }
    }
}
