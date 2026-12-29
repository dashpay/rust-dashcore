//! New wallets of a signing device, which is a shell script here.

use std::path::Path;
use std::sync::Arc;

use dash_signing::descriptor::hex;
use dash_signing::key_io::{Key, encode_destination, encode_secret, extract_destination};
use dash_signing::secret::{SecretBytes as KeyBytes, SecretMemory};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::ops::flags;
use dashd_wallet_api::{CreateOptions, Wallet, WalletError, WalletLoader as _, with_ops};

use super::{KEYPOOL, config, service_at};
use crate::spk::SpkParams;
use crate::{Result, ServiceConfig, WalletService};

/// Of the mock device in Core's functional tests (`mocks/signer.py`).
const XPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstx\
                    YSnhyswJ76uZPStJRJCTKvosUCJZL5B";

const NOW: i64 = 1_700_000_000;

/// A device that lists `devices` and answers with `receive` and `internal`.
fn device(dir: &Path, devices: usize, receive: &[String], internal: &[String]) -> ServiceConfig {
    let listed: Vec<_> =
        (1..=devices).map(|n| serde_json::json!({ "fingerprint": format!("{n:08}") })).collect();
    let descriptors = serde_json::json!({ "receive": receive, "internal": internal });
    let script = format!(
        "case \"$*\" in\nenumerate) cat <<'E'\n{}\nE\n;;\n'--fingerprint 00000001 --chain regtest \
         getdescriptors --account 0') cat <<'E'\n{descriptors}\nE\n;;\n*) exit 1;;\nesac\n",
        serde_json::Value::from(listed),
    );
    let path = dir.join("device.sh");
    std::fs::write(&path, script).expect("written");
    ServiceConfig {
        signer: format!("sh {}", path.display()),
        ..config(dir)
    }
}

fn descriptor(path: &str) -> String {
    format!("pkh([00000001/{path}]{XPUB}/*)")
}

fn create(config: ServiceConfig, name: &str) -> Result<Arc<dyn Wallet>> {
    let options = CreateOptions {
        disable_private_keys: true,
        blank: true,
        external_signer: true,
        ..CreateOptions::default()
    };
    let chain = FakeChain::new();
    chain.set_time(NOW);
    WalletService::new(config, chain).create(name, options).map(|made| made.wallet)
}

fn next_address(wallet: &dyn Wallet) -> String {
    let script = with_ops(wallet, |ops| ops.new_destination("", None)).expect("an address");
    let params = SpkParams::new(&super::params(), KEYPOOL, &super::hd());
    encode_destination(&extract_destination(&script).expect("of an address"), &params.io)
}

/// The wallet has the device's descriptors, each with a full pool, and gives out the addresses that
/// Core gives out (`wallet_signer.py:104`). It loads without the device.
#[test]
fn a_new_wallet_has_the_devices_descriptors() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let receive = |path: &str| format!("pkh([00000001/{path}]{XPUB}/0/*)");
    let change = format!("pkh([00000001/44'/1'/0']{XPUB}/1/*)");
    // Core's last one of the BIP44 purpose gives out the addresses.
    let received = [receive("44'/1'/7'"), receive("44'/1'/0'"), receive("9'/1'/0'")];
    let config = device(dir.path(), 1, &received, &[change]);
    let wallet = create(config, "hww").expect("creates");
    with_ops(&*wallet, |ops| {
        let info = ops.info();
        assert!(info.external_signer && !info.private_keys_enabled && info.descriptors);
        assert_eq!((info.key_pool_size, info.key_pool_size_internal), (KEYPOOL, KEYPOOL));
        assert_eq!(ops.flags() & flags::BLANK_WALLET, 0);
        Ok(())
    })
    .expect("reads");
    assert_eq!(next_address(&*wallet), "yg8pCsowDbY7PbJMthTi4xkkmhNfcNNdHV");
    with_ops(&*wallet, |ops| ops.new_change_destination().map(drop)).expect("change");
    drop(wallet);

    let service = service_at(dir.path());
    let wallet = service.load("hww", None).expect("loads").wallet;
    let mut active = Vec::new();
    with_ops(&*wallet, |ops| {
        ops.descriptors(false, &mut |found, _| {
            active.push((found.descriptor.clone(), found.internal))
        })
    })
    .expect("lists");
    let active_in = |path: &str| {
        let found: Vec<_> = active.iter().filter(|(text, _)| text.contains(path)).collect();
        found.iter().map(|(text, internal)| (text.contains("/0/*"), *internal)).collect::<Vec<_>>()
    };
    let mut both = active_in("/44h/1h/0h");
    both.sort_unstable();
    assert_eq!(both, [(false, Some(true)), (true, Some(false))]);
    assert_eq!(active_in("/44h/1h/7h"), [(true, None)]);
    assert_eq!(active_in("/9h/1h/0h"), [(true, None)]);
}

/// A plan of the wallet makes it again: it is still one of a device, and gives out the next address.
#[test]
fn an_import_keeps_a_wallet_of_a_device() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let received = [format!("pkh([00000001/44'/1'/0']{XPUB}/0/*)")];
    let change = [format!("pkh([00000001/44'/1'/0']{XPUB}/1/*)")];
    let wallet = create(device(dir.path(), 1, &received, &change), "hww").expect("creates");
    next_address(&*wallet);
    drop(wallet);

    let service = service_at(dir.path());
    let wallet = service.load("hww", None).expect("loads");
    let plan = service.export("hww").expect("exports");
    service.import("again", plan).expect("imports");
    let again = service.load("again", None).expect("loads");
    let flags = |wallet: &dyn Wallet| with_ops(wallet, |ops| Ok(ops.flags())).expect("reads");
    assert_ne!(flags(&*again.wallet) & flags::EXTERNAL_SIGNER, 0);
    assert_eq!(flags(&*again.wallet), flags(&*wallet.wallet));
    let next = next_address(&*wallet.wallet);
    assert_eq!(next_address(&*again.wallet), next);
    assert_ne!(next, "yg8pCsowDbY7PbJMthTi4xkkmhNfcNNdHV");
}

/// The rows of a new wallet: a descriptor that the device names twice is one, and one without a range
/// has its one script.
// Core: wallet/wallet.cpp:4499-4516
#[test]
fn a_new_wallet_keeps_what_core_keeps_of_each_descriptor() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let fixed = format!("pkh([00000001/9'/1'/0']{XPUB}/0/5)");
    let received = [descriptor("44'/1'/0'"), descriptor("9'/1'/0'"), descriptor("9'/1'/0'"), fixed];
    let wallet = create(device(dir.path(), 1, &received, &[]), "hww").expect("creates");
    let mut rows = Vec::new();
    with_ops(&*wallet, |ops| {
        ops.descriptors(false, &mut |found, _| {
            let path =
                found.descriptor[..found.descriptor.find(']').expect("an origin")].to_owned();
            rows.push((path, found.internal, found.range, found.next_index, found.timestamp))
        })
    })
    .expect("lists");
    rows.sort();
    let (other, full) = ("pkh([00000001/9h/1h/0h".to_owned(), Some((0, KEYPOOL as i32)));
    let expected = [
        ("pkh([00000001/44h/1h/0h".to_owned(), Some(false), full, Some(0), NOW),
        (other.clone(), None, None, None, NOW),
        (other, None, full, Some(0), NOW),
    ];
    assert_eq!(rows, expected);
    // The two with a range have the same keys.
    assert_eq!(wallet.monitor_set().scripts.len(), KEYPOOL as usize + 1);
}

/// What Core takes from a device and is not the usual: the keys of a secret descriptor stay out, one
/// in both lists is for change, one of no address type is left out, and one that needs a secret key
/// gives no addresses.
// Core: wallet/wallet.cpp:4499-4516, wallet/external_signer_scriptpubkeyman.cpp:19-40
#[test]
fn a_new_wallet_takes_odd_descriptors() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let params = SpkParams::new(&super::params(), KEYPOOL, &super::hd());
    let key = Key {
        secret: KeyBytes::new(&[0x11; 32], &SecretMemory::HEAP).expect("a valid key"),
        compressed: true,
    };
    let public = format!("pkh({})", hex(&key.pubkey()));
    let secret = format!("pkh({})", encode_secret(&key, &params.io).as_str());
    let bare = format!("multi(1,[00000001/44'/1'/0']{XPUB}/*)");
    let hardened = format!("pkh([00000001/44'/1'/0']{XPUB}/0'/*)");
    let both = descriptor("44'/1'/1'");
    let received = [both.clone(), secret, bare.clone()];
    drop(create(device(dir.path(), 1, &received, &[both]), "hww").expect("creates"));

    let wallet = service_at(dir.path()).load("hww", None).expect("loads").wallet;
    let mut found = Vec::new();
    with_ops(&*wallet, |ops| {
        assert_eq!(ops.flags() & flags::BLANK_WALLET, 0);
        ops.descriptors(false, &mut |listed, _| {
            let is_key = listed.descriptor.contains(&public);
            assert!(is_key || listed.descriptor.contains("/1h]"), "{}", listed.descriptor);
            found.push((is_key, listed.internal))
        })
    })
    .expect("lists");
    found.sort();
    assert_eq!(found, [(false, Some(true)), (true, None)]);

    let wallet = create(device(dir.path(), 1, &[hardened], &[]), "none").expect("creates");
    let none = with_ops(&*wallet, |ops| ops.new_destination("", None)).expect_err("no address");
    assert_eq!(none.to_string(), "No addresses available");
    let listed = with_ops(&*wallet, |ops| ops.descriptors(false, &mut |_, _| {}));
    assert_eq!(listed.expect_err("no text").to_string(), "Can't get descriptor string.");

    // With nothing it can use, a blank wallet stays blank.
    let wallet = create(device(dir.path(), 1, &[bare], &[]), "blank").expect("creates");
    let blank = with_ops(&*wallet, |ops| Ok(ops.flags() & flags::BLANK_WALLET != 0));
    assert!(blank.expect("reads"));
}

/// Whatever is wrong with the device, no wallet is left behind. It is not asked for a name that is
/// taken.
// Core: wallet_signer.py:206, :213
#[test]
fn a_device_that_is_not_usable_makes_no_wallet() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let good = [descriptor("44'/1'/0'")];
    let refused = |config: ServiceConfig| match create(config, "hww") {
        Err(WalletError::Misc(text)) => text,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("creates"),
    };
    let none = refused(config(dir.path()));
    assert_eq!(none, "GetExternalSigner: restart dashd with -signer=<cmd>");
    let several = refused(device(dir.path(), 2, &good, &good));
    assert!(several.starts_with("GetExternalSigner: More than one external signer found"));
    let wrong = refused(device(dir.path(), 1, &["pkh(xpub)".to_owned()], &good));
    let start = "SetupDescriptorScriptPubKeyMans: Invalid descriptor \"pkh(xpub)\" (";
    assert!(wrong.starts_with(start), "{wrong}");
    assert!(!dir.path().join("hww").exists());

    drop(create(device(dir.path(), 1, &good, &[]), "hww").expect("creates"));
    let taken = create(config(dir.path()), "hww").map(drop).expect_err("is there").to_string();
    assert!(taken.ends_with("Database already exists."), "{taken}");
}
