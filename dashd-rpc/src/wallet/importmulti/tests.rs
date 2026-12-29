use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeWallet;
use dashd_wallet_api::{Wallet as _, WalletChain as _};

use super::super::backup::{TIMESTAMP_WINDOW, signing_key};
use super::super::tests::Rig;
use super::*;
use crate::descriptor::descriptor_checksum;
use crate::key_io::{Destination, encode_destination, encode_secret};
use crate::testutil::regtest;

const TPRV: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const TPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
const MISSING: &str = "Some private keys are missing, outputs will be considered watchonly. If this is intentional, specify the watchonly flag.";
const ALL_GIVEN: &str = "All private keys are provided, outputs will be considered spendable. If this is intentional, do not specify the watchonly flag.";

fn key(byte: u8) -> WalletKey {
    WalletKey::new(Secure::from_slice(&[byte; 32]), true).unwrap()
}

fn wif(byte: u8) -> String {
    String::clone(&encode_secret(&signing_key(&key(byte)), &regtest()))
}

fn pubkey(byte: u8) -> String {
    hex(key(byte).pubkey())
}

fn p2pkh(byte: u8) -> Vec<u8> {
    Destination::PkHash(key(byte).key_id()).script()
}

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    Destination::ScriptHash(hash160(redeem)).script()
}

/// A 1-of-2 multisig of the keys `a` and `b`.
fn multisig(a: u8, b: u8) -> Vec<u8> {
    [&[0x51, 33], key(a).pubkey(), &[33], key(b).pubkey(), &[0x52, 0xae]].concat()
}

/// `importmulti` of one entry: its members, `timestamp` added.
fn import(rig: &Rig, entry: &str) -> String {
    let reply = rig.call("importmulti", &format!(r#"[[{{{entry},"timestamp":"now"}}]]"#)).unwrap();
    reply.strip_prefix('[').unwrap().strip_suffix(']').unwrap().to_owned()
}

fn warned(warnings: &[&str]) -> String {
    let warnings = warnings.iter().map(|w| UniValue::from(*w)).collect();
    format!(r#"{{"success":true,"warnings":{}}}"#, UniValue::Arr(warnings).write())
}

fn failed(code: i32, message: &str) -> String {
    let message = UniValue::from(message).write();
    format!(r#"{{"success":false,"error":{{"code":{code},"message":{message}}}}}"#)
}

fn mine(wallet: &FakeWallet, script: &[u8]) -> IsMine {
    dashd_wallet_api::with_ops(wallet, |ops| Ok(ops.is_mine(script))).unwrap()
}

/// What the functional test `wallet_importmulti.py` tries of scripts and addresses, with each
/// warning.
#[test]
fn a_script_is_imported_with_what_solves_it() {
    let (rig, wallet) = Rig::one(false);
    let address =
        |byte: u8| encode_destination(&Destination::PkHash(key(byte).key_id()), &regtest());
    let success = r#"{"success":true}"#;

    assert_eq!(
        import(&rig, &format!(r#""scriptPubKey":{{"address":"{}"}},"label":"x""#, address(1))),
        success
    );
    assert_eq!(mine(&wallet, &p2pkh(1)), IsMine::WATCH_ONLY);
    let one = |byte: u8| format!(r#""scriptPubKey":"{}""#, hex(&p2pkh(byte)));
    assert_eq!(import(&rig, &format!(r#"{},"keys":["{}"]"#, one(2), wif(2))), success);
    assert_eq!(mine(&wallet, &p2pkh(2)), IsMine::SPENDABLE);
    assert_eq!(
        import(&rig, &format!(r#"{},"keys":["{}"]"#, one(2), wif(2))),
        failed(
            -4,
            &format!(
                "The wallet already contains the private key for this address or script (\"{}\")",
                hex(&p2pkh(2))
            )
        )
    );
    assert_eq!(
        import(&rig, &format!(r#"{},"pubkeys":["{}"]"#, one(3), pubkey(3))),
        warned(&[MISSING])
    );
    assert_eq!(
        import(&rig, &format!(r#"{},"keys":["{}"],"watchonly":true"#, one(4), wif(4))),
        warned(&[ALL_GIVEN])
    );
    let unsolved = |why: &str| {
        format!(
            "Importing as non-solvable: {why}. If this is intentional, don't provide any keys, pubkeys, or redeemscript."
        )
    };
    assert_eq!(
        import(&rig, &format!(r#"{},"keys":["{}"]"#, one(5), wif(6))),
        warned(&[MISSING, &unsolved("some required keys are missing")])
    );
    assert_eq!(
        import(
            &rig,
            &format!(
                r#"{},"keys":["{}","{}"],"pubkeys":["{}"],"redeemscript":"51""#,
                one(7),
                wif(7),
                wif(8),
                pubkey(9)
            )
        ),
        warned(&[
            "Ignoring redeemscript as this is not a P2SH script.",
            "Ignoring irrelevant private key.",
            &format!(
                "Ignoring public key \"{}\" as it doesn't appear inside P2PKH.",
                hex(&key(9).key_id())
            ),
        ])
    );

    let redeem = multisig(10, 11);
    let multi =
        format!(r#""scriptPubKey":"{}","redeemscript":"{}""#, hex(&p2sh(&redeem)), hex(&redeem));
    assert_eq!(import(&rig, &format!(r#"{multi},"watchonly":true"#)), success);
    wallet.edit(|data| {
        let solving = data.scripts[&p2sh(&redeem)].solving.clone().unwrap();
        assert_eq!(solving.redeem_scripts, std::slice::from_ref(&redeem));
    });
    let keys = format!(r#""keys":["{}","{}"]"#, wif(10), wif(11));
    assert_eq!(import(&rig, &format!("{multi},{keys}")), success);
    let target = |redeem: &[u8], given: &str| {
        format!(r#""scriptPubKey":"{}","watchonly":true{given}"#, hex(&p2sh(redeem)))
    };
    assert_eq!(
        import(&rig, &target(&[0x51], &format!(r#","pubkeys":["{}"]"#, pubkey(1)))),
        warned(&[ALL_GIVEN, &unsolved("missing redeemscript")])
    );
    assert_eq!(
        import(&rig, &target(&[0x51], r#","redeemscript":"52""#)),
        warned(&[ALL_GIVEN, &unsolved("redeemScript does not match the scriptPubKey")])
    );
    let nested = p2sh(&[0x51]);
    assert_eq!(
        import(&rig, &target(&nested, &format!(r#","redeemscript":"{}""#, hex(&nested)))),
        failed(-5, "Trying to nest P2SH inside another P2SH")
    );
}

/// Each refusal of an entry, whose result has it, and of the whole command.
#[test]
fn an_entry_is_refused_as_in_core() {
    let (rig, wallet) = Rig::one(false);
    let script = hex(&p2pkh(1));
    for (entry, code, message) in [
        (r#""x":1"#.to_owned(), -8, "Either a descriptor or scriptPubKey must be provided."),
        (
            r#""scriptPubKey":"","desc":"""#.into(),
            -8,
            "Both a descriptor and a scriptPubKey should not be provided.",
        ),
        (
            r#""scriptPubKey":{}"#.into(),
            -8,
            "scriptPubKey must be string with script or JSON with address string",
        ),
        (r#""scriptPubKey":{"address":"x"}"#.into(), -5, "Invalid address \"x\""),
        (r#""scriptPubKey":"x""#.into(), -5, "Invalid scriptPubKey \"x\""),
        (
            r#""scriptPubKey":"51""#.into(),
            -8,
            "Internal must be set to true for nonstandard scriptPubKey imports.",
        ),
        (
            format!(r#""scriptPubKey":"{script}","range":1"#),
            -8,
            "Range should not be specified for a non-descriptor import",
        ),
        (
            format!(r#""scriptPubKey":"{script}","redeemscript":"x""#),
            -5,
            "Invalid redeem script \"x\": must be hex string",
        ),
        (format!(r#""scriptPubKey":"{script}","keys":["x"]"#), -5, "Invalid private key encoding"),
        (
            format!(r#""scriptPubKey":"{script}","internal":true,"label":"x""#),
            -8,
            "Internal addresses should not have a label",
        ),
        (format!(r#""scriptPubKey":"{script}","label":"*""#), -11, "Invalid label name"),
        (
            format!(r#""scriptPubKey":"{script}","keypool":true"#),
            -8,
            "Keys can only be imported to the keypool when private keys are disabled",
        ),
        (
            r#""scriptPubKey":1"#.into(),
            -8,
            "scriptPubKey must be string with script or JSON with address string",
        ),
        (r#""scriptPubKey":{"address":1}"#.into(), -1, "Missing required fields"),
    ] {
        assert_eq!(import(&rig, &entry), failed(code, message), "{entry}");
    }
    let missing = "Missing required timestamp field for key";
    rig.err("importmulti", r#"[[{"timestamp":1},{}]]"#, -3, missing);
    wallet.edit(|data| data.flags |= flags::DISABLE_PRIVATE_KEYS);
    assert_eq!(
        import(&rig, &format!(r#""scriptPubKey":"{script}","keys":["{}"]"#, wif(1))),
        failed(-4, "Cannot import private keys to a wallet with private keys disabled")
    );
    let watched =
        format!(r#""scriptPubKey":"{script}","pubkeys":["{}"],"keypool":true"#, pubkey(1));
    assert_eq!(import(&rig, &watched), warned(&[MISSING]));
    assert_eq!(mine(&wallet, &p2pkh(1)), IsMine::WATCH_ONLY);
    let scan = wallet.reserve_rescan(false).unwrap();
    let busy = "Wallet is currently rescanning. Abort existing rescan or wait.";
    rig.err("importmulti", "[[]]", -4, busy);
    rig.ok("importmulti", r#"[[],{"rescan":false}]"#, "[]");
    drop(scan);
}

/// The chain of a light client starts at block 10. Entries with older keys are taken too.
#[test]
fn a_light_client_takes_older_keys() {
    let (rig, wallet) = Rig::one(false);
    for hour in 1..=20 {
        rig.chain.set_time(1_700_000_000 + hour * 3600);
        rig.chain.mine(Vec::new());
    }
    rig.chain.set_scans_for_wallets(true);
    let time = |height: i32| {
        let hash = rig.chain.block_hash(height).unwrap();
        rig.chain.find_block(&hash).unwrap().max_time + TIMESTAMP_WINDOW
    };
    let (old, young) = (time(3), time(11));
    let entry = |byte: u8, time: i64| {
        format!(r#"{{"scriptPubKey":"{}","watchonly":true,"timestamp":{time}}}"#, hex(&p2pkh(byte)))
    };
    let taken = warned(&[BACKGROUND_SCAN]);
    let asked = |from: &[i32]| {
        let requests = rig.chain.take_scan_requests();
        assert_eq!(requests.iter().map(|(_, from)| *from).collect::<Vec<_>>(), from);
    };
    rig.ok("importmulti", &format!("[[{}]]", entry(1, old)), &format!("[{taken}]"));
    asked(&[3]);

    rig.chain.start_at(10);
    let both = format!("[[{},{}]]", entry(2, old), entry(3, young));
    rig.ok("importmulti", &both, &format!("[{taken},{taken}]"));
    asked(&[10]);
    assert_eq!(mine(&wallet, &p2pkh(2)), IsMine::WATCH_ONLY);
    assert_eq!(mine(&wallet, &p2pkh(3)), IsMine::WATCH_ONLY);
    let without = format!(r#"[[{}],{{"rescan":false}}]"#, entry(2, old));
    rig.ok("importmulti", &without, r#"[{"success":true}]"#);
    asked(&[]);

    let pruned = "Rescan is disabled when blocks are pruned";
    rig.err("importpubkey", &format!(r#"["{}"]"#, pubkey(4)), -4, pruned);
    assert_eq!(mine(&wallet, &p2pkh(4)), IsMine::empty());
}

/// A locked wallet takes entries that are all watch-only.
#[test]
fn watch_only_entries_need_no_passphrase() {
    let (rig, wallet) = Rig::one(false);
    let entry = |byte: u8| format!(r#""scriptPubKey":"{}","watchonly":true"#, hex(&p2pkh(byte)));
    wallet.encrypt(&dashd_wallet_api::SecretBytes::new(b"x".to_vec())).unwrap();
    assert_eq!(import(&rig, &entry(1)), r#"{"success":true}"#);
    rig.err(
        "importmulti",
        &format!(r#"[[{{{},"timestamp":1}},{{"timestamp":1}}]]"#, entry(2)),
        -13,
        "Error: Please enter the wallet passphrase with walletpassphrase first.",
    );
}

#[test]
fn a_descriptor_is_imported_over_its_range() {
    let (rig, wallet) = Rig::one(false);
    let entry = |desc: &str, rest: &str| {
        format!(r#""desc":"{desc}#{}"{rest}"#, descriptor_checksum(desc).unwrap())
    };
    let ranged = format!("pkh({TPRV}/*)");
    assert_eq!(
        import(&rig, &entry(&ranged, "")),
        failed(-8, "Descriptor is ranged, please specify the range")
    );
    assert_eq!(
        import(&rig, &entry(&format!("pkh({TPRV})"), r#","range":1"#)),
        failed(-8, "Range should not be specified for an un-ranged descriptor")
    );
    assert_eq!(import(&rig, r#""desc":"pkh(x)""#), failed(-5, "Missing checksum"));
    assert_eq!(import(&rig, &entry(&ranged, r#","range":[1,2]"#)), r#"{"success":true}"#);
    let parsed = ParsedDescriptor::parse(&ranged, &regtest(), false).unwrap();
    let spendable =
        |pos: u32| mine(&wallet, &parsed.expand(pos).unwrap()[0]).contains(IsMine::SPENDABLE);
    assert_eq!([0, 1, 2, 3].map(spendable), [false, true, true, false]);
    let id = |pos: u32| wallet_key(parsed.signing_keys(pos).remove(0)).key_id();
    let origin = dashd_wallet_api::with_ops(&*wallet, |ops| Ok(ops.pubkey(&id(2)))).unwrap();
    assert_eq!(origin.unwrap().origin.unwrap().path, [2]);

    assert_eq!(
        import(&rig, &entry(&format!("pkh({TPUB}/7)"), &format!(r#","keys":["{}"]"#, wif(1)))),
        warned(&["Ignoring irrelevant private key.", MISSING])
    );
    // The keys of a multisig have no public key of their own in Core's import.
    let multi = format!("sh(multi(1,{},{}))", pubkey(1), pubkey(2));
    assert_eq!(import(&rig, &entry(&multi, "")), warned(&[MISSING]));
    assert_eq!(import(&rig, &entry(&multi, r#","watchonly":true"#)), r#"{"success":true}"#);
}
