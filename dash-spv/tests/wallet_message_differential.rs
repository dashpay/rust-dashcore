//! WL1 regtest differential 2 (design §6.2): key-wallet's message signing against a live
//! regtest dashd, in both directions.
//!
//! - For random keys in both compressions and a range of messages, `sign_message` equals
//!   `signmessagewithprivkey` byte for byte, and dashd's `verifymessage` accepts it.
//! - A wallet restored from one phrase on both sides signs the same: dashd's `signmessage`
//!   equals `WalletManager::sign_message` for receive and change addresses, on a descriptor
//!   and on a legacy wallet.
//! - `verify_message` gives `verifymessage`'s answer, or stands for its error, over malformed
//!   and altered signatures (every header byte, every length up to 70, base64 forms) and
//!   address strings.
//!
//! Ignored by default. Run after `eval $(DASHVERSION=24.0.7 python3 contrib/setup-dashd.py)`:
//!
//! ```text
//! cargo test -p dash-spv --test wallet_message_differential -- --ignored --nocapture
//! ```
//!
//! `WL1_DIFF_KEYS` sets the number of random keys (default 25), `WL1_DIFF_SEED` the RNG seed
//! (printed by every run).

use dash_spv::test_utils::{DashdTestContext, TestChain};
use dashcore::ecdsa::EcdsaSecretKey;
use dashcore::{Address, PrivateKey, PublicKey};
use dashcore_rpc::{Auth, Client, RpcApi};
use key_wallet::bip32::ChildIndex;
use key_wallet::message::{sign_message, verify_message, MessageVerificationResult as Verdict};
use key_wallet::mnemonic::MnemonicCompat;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::{Network, Passphrase};
use key_wallet_manager::{WalletId, WalletManager};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};

const NETWORK: Network = Network::Regtest;

/// `wallet_upgradetohd.py`'s phrase.
const PHRASE: &str = "similar behave slot swim scissors throw planet view ghost laugh drift calm";

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (0..3).fold(0u32, |n, i| n << 8 | u32::from(*chunk.get(i).unwrap_or(&0)));
        out.extend(
            (0..=chunk.len()).map(|i| char::from(BASE64[(n >> (18 - 6 * i)) as usize & 63])),
        );
    }
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// JSON carries text only, so every message is UTF-8.
fn messages() -> Vec<String> {
    vec![
        String::new(),
        "Trust no one".to_owned(),
        "héllo € \u{1f600}".to_owned(),
        "a\nb\r\nc\0d\u{7f}".to_owned(),
        "x".repeat(252),
        "y".repeat(253),
        "z".repeat(10 * 1024),
        "w".repeat(65_536),
    ]
}

/// dashd's `verifymessage`: its answer, or its error text.
fn dashd_verify(node: &Client, address: &str, signature: &str, message: &str) -> String {
    let args = [json!(address), json!(signature), json!(message)];
    match node.call::<bool>("verifymessage", &args) {
        Ok(answer) => answer.to_string(),
        Err(e) => {
            let e = e.to_string();
            ["Invalid address", "Address does not refer to key", "Malformed base64 encoding"]
                .into_iter()
                .find(|text| e.contains(text))
                .unwrap_or_else(|| panic!("verifymessage: {e}"))
                .to_owned()
        }
    }
}

fn our_verify(address: &str, signature: &str, message: &str) -> &'static str {
    match verify_message(address, signature, message.as_bytes(), NETWORK) {
        Verdict::Ok => "true",
        Verdict::NotSigned | Verdict::PubkeyNotRecovered => "false",
        Verdict::InvalidAddress => "Invalid address",
        Verdict::AddressNoKey => "Address does not refer to key",
        Verdict::MalformedSignature => "Malformed base64 encoding",
    }
}

fn random_keys_sign_alike(node: &Client, rng: &mut StdRng, keys: usize) -> usize {
    let mut signed = 0;
    for n in 0..keys {
        let key = EcdsaSecretKey::generate_with(rng);
        for compressed in [true, false] {
            let pubkey = PublicKey {
                compressed,
                inner: key.public_key(),
            };
            let address = Address::p2pkh(&pubkey, NETWORK).to_string();
            let wif = PrivateKey {
                compressed,
                network: NETWORK,
                inner: key.clone(),
            }
            .to_wif();
            for message in messages() {
                let ours = sign_message(&key, compressed, message.as_bytes());
                let theirs: String =
                    node.call("signmessagewithprivkey", &[json!(wif), json!(message)]).unwrap();
                assert_eq!(ours, theirs, "key {n}, compressed {compressed}, {message:.20?}");
                assert_eq!(dashd_verify(node, &address, &ours, &message), "true");
                assert_eq!(our_verify(&address, &theirs, &message), "true");
                signed += 1;
            }
        }
    }
    signed
}

fn our_wallet() -> (WalletManager<ManagedWalletInfo>, WalletId) {
    let mut manager = WalletManager::new(NETWORK);
    let id = manager
        .create_wallet_from_mnemonic_with_passphrase(
            PHRASE,
            Passphrase::new(Vec::new()),
            MnemonicCompat::DashCore,
            0,
            WalletAccountCreationOptions::Default,
        )
        .unwrap();
    (manager, id)
}

fn wallets_sign_alike(node: &Client, wallet_client: impl Fn(&str) -> Client) -> usize {
    let mut signed = 0;
    for (name, descriptors) in [("wl1msg-descriptor", true), ("wl1msg-legacy", false)] {
        let args = [
            json!(name),
            json!(false), // disable_private_keys
            json!(true),  // blank
            json!(""),    // passphrase
            json!(false), // avoid_reuse
            json!(descriptors),
            json!(false), // load_on_startup
        ];
        let _: Value = node.call("createwallet", &args).unwrap();
        let theirs = wallet_client(name);
        let _: Value = theirs
            .call("upgradetohd", &[json!(PHRASE), json!(""), json!(""), json!(false)])
            .unwrap();
        let (mut ours, id) = our_wallet();
        for change in [false, true] {
            for n in 0..5 {
                let method = if change {
                    "getrawchangeaddress"
                } else {
                    "getnewaddress"
                };
                let address: String = theirs.call(method, &[]).unwrap();
                let pref = AccountTypePreference::BIP44;
                let own = if change {
                    ours.next_change_address(&id, ChildIndex::ZERO, pref, true)
                } else {
                    ours.next_receive_address(&id, ChildIndex::ZERO, pref, true)
                }
                .unwrap();
                assert_eq!(own.to_string(), address, "{name} {method} {n}");
                for message in messages() {
                    let signature: String =
                        theirs.call("signmessage", &[json!(address), json!(message)]).unwrap();
                    assert_eq!(
                        ours.sign_message(&id, &own, message.as_bytes()).unwrap(),
                        signature,
                        "{name} {method} {n}, {message:.20?}"
                    );
                    assert_eq!(our_verify(&address, &signature, &message), "true");
                    signed += 1;
                }
            }
        }
    }
    signed
}

fn verdicts_agree(node: &Client, rng: &mut StdRng) -> usize {
    let message = "Trust no one";
    let key = EcdsaSecretKey::generate_with(rng);
    let pubkey = PublicKey::new(key.public_key());
    let address = Address::p2pkh(&pubkey, NETWORK);
    let raw = key_wallet::message::sign_message_compact(&key, true, message.as_bytes());
    let signature = base64(&raw);
    let p2sh = Address::p2sh(&address.script_pubkey(), NETWORK).unwrap().to_string();
    let mainnet = Address::p2pkh(&pubkey, Network::Mainnet).to_string();
    let address = address.to_string();

    let mut signatures: Vec<String> = Vec::new();
    for header in 0..=255 {
        let mut raw = raw;
        raw[0] = header;
        signatures.push(base64(&raw));
    }
    for len in 0..=70 {
        let mut raw = raw.to_vec();
        raw.resize(len, 0);
        signatures.push(base64(&raw));
    }
    for (at, scalar) in [(1, [0u8; 32]), (33, [0; 32]), (1, [0xff; 32]), (33, [0xff; 32])] {
        let mut raw = raw;
        raw[at..at + 32].copy_from_slice(&scalar);
        signatures.push(base64(&raw));
    }
    for _ in 0..500 {
        let mut raw = raw;
        for _ in 0..rng.random_range(1..4) {
            raw[rng.random_range(0..65)] ^= 1 << rng.random_range(0..8);
        }
        signatures.push(base64(&raw));
        let mut text = signature.clone().into_bytes();
        let at = rng.random_range(0..text.len());
        text[at] = rng.random_range(0..128);
        signatures.push(String::from_utf8(text).unwrap());
    }
    // `recid 2` signatures that do recover: r below p - n.
    for low in 1..=20u8 {
        for header in 27..=34 {
            let mut raw = raw;
            raw[0] = header;
            raw[1..33].fill(0);
            raw[32] = low;
            signatures.push(base64(&raw));
        }
    }
    let bare = signature.trim_end_matches('=');
    signatures.extend([
        bare.to_owned(),
        format!("{bare}=="),
        format!("{signature}===="),
        format!("{signature} "),
        format!(" {signature}"),
        format!("{signature}\n"),
        format!("{bare}A="),
        signature.replace('+', "-").replace('/', "_"),
        "====".to_owned(),
        "=".to_owned(),
        "é=".to_owned(),
        "not base64!".to_owned(),
    ]);

    let addresses = [
        address.clone(),
        p2sh.clone(),
        mainnet,
        format!(" \t{address}\r\n\u{b}\u{c}"),
        format!("  {p2sh}  "),
        format!("{address}\0"),
        format!("{address} x"),
        format!("\u{a0}{address}"),
        format!("1{address}"),
        address[1..].to_owned(),
        String::new(),
        " ".to_owned(),
        "invalid_addr".to_owned(),
        "tdash1qqqq".to_owned(),
        "1".repeat(60),
    ];
    let mut cases: Vec<(&str, &str)> =
        signatures.iter().map(|s| (address.as_str(), s.as_str())).collect();
    for a in &addresses {
        cases.extend([(a.as_str(), signature.as_str()), (a, "not base64!"), (a, "")]);
    }
    for (address, signature) in &cases {
        assert_eq!(
            our_verify(address, signature, message),
            dashd_verify(node, address, signature, message),
            "address {address:?}, signature {signature:?}"
        );
    }
    cases.len()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "regtest differential (WL1): needs dashd from contrib/setup-dashd.py; run with --ignored"]
async fn message_signatures_match_dashd() {
    let number = |name: &str| {
        std::env::var(name).ok().map(|v| v.parse::<u64>().unwrap_or_else(|_| panic!("{name}={v}")))
    };
    let keys = number("WL1_DIFF_KEYS").unwrap_or(25) as usize;
    let seed = number("WL1_DIFF_SEED").unwrap_or_else(|| rand::rng().random());
    let mut rng = StdRng::seed_from_u64(seed);

    let args = vec!["-debug=0".to_owned(), "-keypool=1".to_owned()];
    // Opt-in test: a skip would be a silent pass.
    let ctx = DashdTestContext::new_with_args(TestChain::Minimal, args)
        .await
        .expect("SKIP_DASHD_TESTS is set, but the WL1 differential was requested");
    let cookie = ctx.node.datadir().join("regtest/.cookie");
    let port = ctx.node.rpc_port();
    let client = |path: &str| {
        Client::new(&format!("http://127.0.0.1:{port}{path}"), Auth::CookieFile(cookie.clone()))
            .unwrap()
    };
    let node = client("");
    let version: Value = node.call("getnetworkinfo", &[]).unwrap();
    eprintln!("dashd {}, WL1_DIFF_SEED={seed}", version["subversion"]);

    let random = random_keys_sign_alike(&node, &mut rng, keys);
    let wallet = wallets_sign_alike(&node, |name| client(&format!("/wallet/{name}")));
    let verdicts = verdicts_agree(&node, &mut rng);
    eprintln!("{random} signatures by key, {wallet} by wallet address, {verdicts} verdicts");
}
