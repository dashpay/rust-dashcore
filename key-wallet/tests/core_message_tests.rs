//! Message signing against what Dash Core produced: the dashwallet-desktop message corpus
//! (regtest dashd's `signmessagewithprivkey`, `signmessage` and `verifymessage`, plus the
//! literals of Core's `util_tests.cpp` and `rpc_signmessagewithprivkey.py`; provenance in
//! `tests/data/PROVENANCE.md`), and properties over random keys, messages and signatures.

use dashcore::ecdsa::EcdsaSecretKey;
use dashcore::{PrivateKey, PublicKey};
use dashcore_hashes::{sha256, sha256d};
use key_wallet::message::{
    decode_base64_core, message_hash, recover_compact, sign_message, sign_message_compact,
    verify_message, MessageVerificationResult as Verdict, MESSAGE_MAGIC,
};
use key_wallet::{Address, Network};
use proptest::prelude::*;
use serde_json::Value;

const CASES_SHA256: &str = "231049628f5f40cb6c5fe5deb054e957bc504b1e47102361afc767c9094579b8";

const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `util_tests.cpp` `message_verify`: signed by `ADDRESS` over `MESSAGE`.
const ADDRESS: &str = "XetGnWHsPXV9VSkWzB6Wn2KhZLD24gqa5j";
const MESSAGE: &[u8] = b"Trust no one";
const SIGNATURE: &str =
    "IIOzMDkvw3GtLWXkeEYRRRH53MOLHM44sJ428Nu4NNacTPJTGcKesMJ+3s3OadYK34tpSQIhu922EviNNWTsiQg=";

fn cases() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/core_message_cases.json");
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(sha256::Hash::hash(&bytes).to_string(), CASES_SHA256, "core_message_cases.json");
    serde_json::from_slice(&bytes).unwrap()
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().unwrap_or_else(|| panic!("{key} in {v}"))
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("{key} in {v}"))
}

fn network(case: &Value) -> Network {
    match str_of(case, "network") {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        "regtest" => Network::Regtest,
        n => panic!("network {n}"),
    }
}

/// The case's key and compression, from its WIF, its scalar or both.
fn key(case: &Value) -> (EcdsaSecretKey, bool) {
    let hex = case["secret_hex"].as_str().map(|s| {
        let bytes: Vec<u8> =
            (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        let key = EcdsaSecretKey::from_bytes(bytes.as_slice().try_into().unwrap()).unwrap();
        (key, case["compressed"].as_bool().unwrap())
    });
    let wif = case["wif"].as_str().map(|s| {
        let key = PrivateKey::from_wif(s).unwrap();
        (key.inner.clone(), key.compressed)
    });
    match (hex, wif) {
        (Some(hex), Some(wif)) => {
            assert!(hex == wif, "{}", str_of(case, "address"));
            hex
        }
        (hex, wif) => hex.or(wif).expect("a key"),
    }
}

fn verdict(case: &Value) -> Verdict {
    let message = str_of(case, "message").as_bytes();
    verify_message(str_of(case, "address"), str_of(case, "signature"), message, network(case))
}

/// Core signs these byte for byte the same, from a WIF and from a wallet, and verifies them.
#[test]
fn dashd_signatures_are_reproduced() {
    let doc = cases();
    let core = list(&doc["core_tests"], "sign");
    assert_eq!((list(&doc, "sign").len(), core.len()), (41, 2));
    let mut uncompressed = 0;
    for case in list(&doc, "sign").iter().chain(core) {
        let (key, compressed) = key(case);
        uncompressed += usize::from(!compressed);
        let message = str_of(case, "message").as_bytes();
        let want = str_of(case, "signature");
        assert_eq!(sign_message(&key, compressed, message), want);
        if let Some(from_wallet) = case["signmessage"].as_str() {
            assert_eq!(from_wallet, want);
        }
        assert_eq!(verdict(case), Verdict::Ok);

        let pubkey = PublicKey {
            compressed,
            inner: key.public_key(),
        };
        assert_eq!(Address::p2pkh(&pubkey, network(case)).to_string(), str_of(case, "address"));
        let signature = sign_message_compact(&key, compressed, message);
        assert_eq!(recover_compact(&signature, &message_hash(message)), Some(pubkey));
    }
    assert!(uncompressed > 0);
}

/// dashd's `verifymessage` answer, or the error it raises.
#[test]
fn dashd_verdicts_match() {
    let doc = cases();
    assert_eq!(list(&doc, "verify").len(), 11);
    for case in list(&doc, "verify") {
        let answer = match verdict(case) {
            Verdict::Ok => Ok(true),
            Verdict::NotSigned | Verdict::PubkeyNotRecovered => Ok(false),
            Verdict::InvalidAddress => Err("Invalid address"),
            Verdict::AddressNoKey => Err("Address does not refer to key"),
            Verdict::MalformedSignature => Err("Malformed base64 encoding"),
        };
        let want = case["result"].as_bool().ok_or_else(|| str_of(case, "error"));
        assert_eq!(answer, want, "{}", case["case"]);
    }
}

/// `util_tests.cpp` `message_verify`: the exact `MessageVerificationResult`.
#[test]
fn core_unit_test_verdicts_match() {
    let doc = cases();
    let core = list(&doc["core_tests"], "verify");
    assert_eq!(core.len(), 7);
    for case in core {
        let name = match verdict(case) {
            Verdict::Ok => "OK",
            Verdict::NotSigned => "ERR_NOT_SIGNED",
            Verdict::PubkeyNotRecovered => "ERR_PUBKEY_NOT_RECOVERED",
            Verdict::MalformedSignature => "ERR_MALFORMED_SIGNATURE",
            Verdict::AddressNoKey => "ERR_ADDRESS_NO_KEY",
            Verdict::InvalidAddress => "ERR_INVALID_ADDRESS",
        };
        assert_eq!(name, str_of(case, "result"));
    }
}

/// `util_tests.cpp` `message_hash`, and CompactSize's longer forms.
#[test]
fn hash_covers_the_magic_and_the_length() {
    for len in [0usize, 3, 252, 253, 65_535, 65_536] {
        let message = vec![b'.'; len];
        let mut data = vec![MESSAGE_MAGIC.len() as u8];
        data.extend_from_slice(MESSAGE_MAGIC);
        match len {
            0..=252 => data.push(len as u8),
            253..=65_535 => {
                data.push(0xfd);
                data.extend_from_slice(&(len as u16).to_le_bytes());
            }
            _ => {
                data.push(0xfe);
                data.extend_from_slice(&(len as u32).to_le_bytes());
            }
        }
        data.extend_from_slice(&message);
        assert_eq!(message_hash(&message), sha256d::Hash::hash(&data), "{len} bytes");
    }
}

/// All 256 header bytes, as `RecoverCompact` reads them: only the three low bits of
/// `header - 27` count, so 32 headers verify and none is refused for its value.
#[test]
fn every_header_byte_is_read_as_core_reads_it() {
    let hash = message_hash(MESSAGE);
    let mut signature = decode_base64_core(SIGNATURE).unwrap();
    let good = signature[0];
    let signer = recover_compact(&signature, &hash).unwrap();
    assert!(signer.compressed);
    let mut accepted = 0;
    for header in 0..=255u8 {
        signature[0] = header;
        let flags = (i32::from(header) - 27) & 7;
        let recovered = recover_compact(&signature, &hash);
        // r + n is no field element for this r, so ids 2 and 3 recover nothing.
        assert_eq!(recovered.is_some(), flags & 2 == 0, "header {header}");
        if let Some(key) = recovered {
            assert_eq!(key.compressed, flags & 4 != 0, "header {header}");
            assert_eq!(key.inner == signer.inner, flags & 1 == i32::from(good - 27) & 1);
            accepted += usize::from(key == signer);
        }
    }
    assert_eq!(accepted, 32);

    // With r = 2, r + n is a field element, so ids 2 and 3 recover a key too.
    signature[1..33].fill(0);
    signature[32] = 2;
    for header in [29, 30, 33, 34] {
        signature[0] = header;
        let key = recover_compact(&signature, &hash).unwrap();
        assert_eq!(key.compressed, header > 30, "header {header}");
    }
}

#[test]
fn only_65_byte_signatures_are_read() {
    let hash = message_hash(MESSAGE);
    let signature = decode_base64_core(SIGNATURE).unwrap();
    for len in (0..65).chain(66..70) {
        let mut wrong = signature.clone();
        wrong.resize(len, 0);
        assert_eq!(recover_compact(&wrong, &hash), None, "{len} bytes");
    }
}

/// Core accepts the high-S twin of a signature (with the other recovery id).
#[test]
fn high_s_signatures_verify() {
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let hash = message_hash(MESSAGE);
    let mut signature = decode_base64_core(SIGNATURE).unwrap();
    let signer = recover_compact(&signature, &hash).unwrap();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(ORDER[i]) - i16::from(signature[33 + i]) - borrow;
        borrow = i16::from(d < 0);
        signature[33 + i] = d.rem_euclid(256) as u8;
    }
    assert_ne!(recover_compact(&signature, &hash), Some(signer));
    signature[0] = 27 + ((signature[0] - 27) ^ 1);
    assert_eq!(recover_compact(&signature, &hash), Some(signer));
}

/// Core skips C-locale whitespace around an address, and nothing else.
#[test]
fn addresses_are_decoded_as_core_decodes_them() {
    let check = |address: &str, net| verify_message(address, SIGNATURE, MESSAGE, net);
    assert_eq!(check(&format!(" \t\n\u{b}\u{c}\r{ADDRESS} \r\n"), Network::Mainnet), Verdict::Ok);
    for bad in [
        String::new(),
        " ".to_owned(),
        format!("{ADDRESS}\0"),
        format!("\0{ADDRESS}"),
        format!("{ADDRESS} {ADDRESS}"),
        format!("\u{a0}{ADDRESS}"),
        format!("\u{85}{ADDRESS}"),
        format!("1{ADDRESS}"),
        ADDRESS[1..].to_owned(),
        "1".repeat(60),
    ] {
        assert_eq!(check(&bad, Network::Mainnet), Verdict::InvalidAddress, "{bad:?}");
    }
    assert_eq!(check(ADDRESS, Network::Testnet), Verdict::InvalidAddress);
}

/// The test chains share their address versions, as in Core.
#[test]
fn test_chain_addresses_verify_on_every_test_chain() {
    let key = EcdsaSecretKey::from_bytes(&[7; 32]).unwrap();
    let address = Address::p2pkh(&PublicKey::new(key.public_key()), Network::Testnet).to_string();
    let signature = sign_message(&key, true, MESSAGE);
    for net in [Network::Testnet, Network::Devnet, Network::Regtest] {
        assert_eq!(verify_message(&address, &signature, MESSAGE, net), Verdict::Ok, "{net}");
    }
    let mainnet = verify_message(&address, &signature, MESSAGE, Network::Mainnet);
    assert_eq!(mainnet, Verdict::InvalidAddress);
}

/// `DecodeBase64` by its definition: strip up to two `=`, read six bits per character, keep the
/// whole bytes and require fewer than six leftover bits, all zero.
fn decode_base64_model(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let body = s.strip_suffix('=').unwrap_or(s);
    let body = body.strip_suffix('=').unwrap_or(body);
    let mut bits = Vec::new();
    for c in body.chars() {
        let value = BASE64.find(c)?;
        bits.extend((0..6).rev().map(|i| value >> i & 1 == 1));
    }
    let (whole, rest) = bits.split_at(bits.len() / 8 * 8);
    if rest.len() >= 6 || rest.contains(&true) {
        return None;
    }
    Some(whole.chunks(8).map(|b| b.iter().fold(0, |acc, &bit| acc << 1 | u8::from(bit))).collect())
}

#[test]
fn base64_edge_cases() {
    for (text, want) in [
        ("", Some(&b""[..])),
        ("AA==", Some(b"\0")),
        ("Zg==", Some(b"f")),
        ("Zh==", None),
        ("Zm9=", None),
        ("Zm8=", Some(b"fo")),
        ("====", None),
        ("A===", None),
        ("Zg=", None),
        ("Zg", None),
        ("=Zg=", None),
        ("Zm9v\n", None),
        (" Zm9", None),
        ("Zm9-", None),
        ("Zm9_", None),
        ("\0\0\0\0", None),
        ("é==", None),
    ] {
        assert_eq!(decode_base64_core(text).as_deref(), want, "{text:?}");
        assert_eq!(decode_base64_model(text).as_deref(), want, "{text:?} (model)");
    }
}

fn secret_key() -> impl Strategy<Value = EcdsaSecretKey> {
    any::<[u8; 32]>().prop_filter_map("a scalar", |b| EcdsaSecretKey::from_bytes(&b).ok())
}

proptest! {
    #[test]
    fn signed_messages_verify(
        key in secret_key(),
        compressed: bool,
        message in proptest::collection::vec(any::<u8>(), 0..600),
        flip in 1..65usize,
    ) {
        let pubkey = PublicKey { compressed, inner: key.public_key() };
        let address = Address::p2pkh(&pubkey, Network::Mainnet).to_string();
        let signature = sign_message(&key, compressed, &message);
        prop_assert_eq!(signature.len(), 88);
        let check = |signature: &str, message: &[u8]| {
            verify_message(&address, signature, message, Network::Mainnet)
        };
        prop_assert_eq!(check(&signature, &message), Verdict::Ok);

        let mut other = message.clone();
        other.push(0);
        prop_assert_eq!(check(&signature, &other), Verdict::NotSigned);

        let hash = message_hash(&message);
        let mut bytes = sign_message_compact(&key, compressed, &message);
        bytes[flip] ^= 1;
        prop_assert_ne!(recover_compact(&bytes, &hash), Some(pubkey));
    }

    #[test]
    fn base64_matches_the_model(s in "[A-Za-z0-9+/]{0,12}[A-Za-z0-9+/=]{0,4}|.{0,12}") {
        prop_assert_eq!(decode_base64_core(&s), decode_base64_model(&s));
    }

    #[test]
    fn verify_is_total(address in ".{0,60}", signature in ".{0,100}", raw: [u8; 65]) {
        let _ = verify_message(&address, &signature, MESSAGE, Network::Mainnet);
        let _ = recover_compact(&raw, &message_hash(MESSAGE));
    }
}
