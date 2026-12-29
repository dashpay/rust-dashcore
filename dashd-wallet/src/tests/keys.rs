//! The keystore and the addresses of a wallet with a seed, against what dashd does with it.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use dash_signing::key_io::{
    Destination, Key, KeyIoParams, decode_destination, decode_secret, encode_destination,
    extract_destination, hash160,
};
use dash_signing::message::message_sign;
use dash_signing::secret::{SecretBytes as KeyBytes, SecretMemory};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressPurpose, Birth, CreateOptions, DescriptorImport, IsMine, KeyUse, Pool, Reserved, Script,
    SecretBytes, Wallet, WalletError, WalletKey, WalletLoader as _, WalletOps, flags, with_ops,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use tracing::subscriber::NoSubscriber;
use tracing::{Dispatch, Level};

use super::encrypt::{FIRST, SECOND, WIF, import_some, secret};
use super::imports;
use super::ledger::{info as info_of_block, pay};
use super::{
    KEYPOOL, MNEMONIC, PASSPHRASE, ahead, blank, code_and_text, config, create, create_keyed,
    create_legacy, hd, load, open, params, service,
};
use crate::inbox::Event;
use crate::keys::Keystore;
use crate::spk::SpkParams;
use crate::{HdDefaults, ServiceConfig, WalletService, lock};

/// What dashd v24.0.7 did, by `contrib/node/wl2a-keystore/capture.py`.
fn dashd() -> Value {
    let text = include_str!("../../../contrib/node/wl2a-keystore/dashd.json");
    serde_json::from_str(text).expect("JSON")
}

pub(super) fn list(json: &Value) -> &[Value] {
    json.as_array().expect("a list")
}

pub(super) fn text(json: &Value) -> &str {
    json.as_str().expect("a string")
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn key_io() -> KeyIoParams {
    SpkParams::new(&params(), KEYPOOL, &hd()).io.clone()
}

pub(super) fn script(address: &Value) -> Script {
    decode_destination(text(address), &key_io()).expect("an address").script()
}

fn address(script: &[u8]) -> String {
    encode_destination(&extract_destination(script).expect("an address"), &key_io())
}

/// `getaddressinfo`, without `desc`, which the command makes from the solving data.
fn info(ops: &dyn WalletOps, script: &[u8]) -> Value {
    let info = ops.address_info(script);
    let origin = info.origin.expect("a known origin");
    let path: String = origin.path.iter().fold("m".into(), |path, step| match step >> 31 {
        0 => format!("{path}/{step}"),
        _ => format!("{path}/{}h", step & 0x7fff_ffff),
    });
    let public = ops.solving_data(script).expect("solvable");
    let [key] = &public.pubkeys[..] else {
        panic!("{public:?}");
    };
    assert_eq!(ops.pubkey(&hash160(&key.pubkey)).as_ref(), Some(key));
    json!({
        "address": address(script),
        "scriptPubKey": hex(script),
        "ismine": info.is_mine.contains(IsMine::SPENDABLE),
        "solvable": info.solvable,
        "parent_desc": info.parent_descriptor,
        "iswatchonly": info.is_mine.contains(IsMine::WATCH_ONLY),
        "isscript": false,
        "pubkey": hex(&key.pubkey),
        "iscompressed": key.pubkey.len() == 33,
        "ischange": info.is_change,
        "timestamp": info.timestamp,
        "hdkeypath": path,
        "hdmasterfingerprint": hex(&origin.fingerprint),
        "labels": Vec::from_iter(info.label),
    })
}

fn infos(wallet: &dyn Wallet, like: &Value) -> (Vec<Value>, Vec<Value>) {
    let mut expected = list(like).to_vec();
    let found = with_ops(wallet, |ops| {
        Ok(expected.iter().map(|info_| info(ops, &script(&info_["address"]))).collect())
    });
    for info in &mut expected {
        info.as_object_mut().expect("an object").remove("desc");
    }
    (found.expect("reads"), expected)
}

/// `listdescriptors`' array.
pub(super) fn descriptors(wallet: &dyn Wallet, with_secrets: bool) -> Value {
    let mut all = Vec::new();
    with_ops(wallet, |ops| {
        ops.descriptors(with_secrets, &mut |info, mnemonic| {
            let mut one = json!({
                "desc": info.descriptor,
                "timestamp": info.timestamp,
                "active": info.active,
                "range": info.range.map(|(start, end)| [start, end - 1]),
                "next": info.next_index,
                "next_index": info.next_index,
            });
            if let Some(internal) = info.internal {
                one["internal"] = internal.into();
            }
            if info.coinjoin {
                one["coinjoin"] = true.into();
            }
            if let Some((words, passphrase)) = mnemonic {
                let text = |bytes: &SecretBytes| {
                    String::from_utf8(bytes.as_bytes().to_vec()).expect("text")
                };
                one["mnemonic"] = text(words).into();
                one["mnemonicpassphrase"] = text(passphrase).into();
            }
            one.as_object_mut().expect("an object").retain(|_, value| !value.is_null());
            all.push(one);
        })
    })
    .expect("lists");
    all.sort_by_key(|one| text(&one["desc"]).to_owned());
    all.into()
}

/// `getwalletinfo`'s `keypoolsize` and `keypoolsize_hd_internal`.
fn sizes(wallet: &dyn Wallet) -> (u32, u32) {
    let info = with_ops(wallet, |ops| Ok(ops.info())).expect("reads");
    (info.key_pool_size, info.key_pool_size_internal)
}

fn new_address(wallet: &dyn Wallet, label: &str) -> Result<Script, WalletError> {
    with_ops(wallet, |ops| ops.new_destination(label, None))
}

#[test]
fn a_wallet_with_a_seed_is_like_dashds() {
    let dashd = &dashd()["keyed"];
    assert_eq!([&dashd["mnemonic"], &dashd["passphrase"]], [MNEMONIC, PASSPHRASE]);
    let created = dashd["created"].as_i64().expect("a time");
    let mut expected_sizes = list(&dashd["sizes"]).iter().map(|size| {
        let number = |key: &str| u32::try_from(size[key].as_u64().expect("a number")).expect("u32");
        (number("keypoolsize"), number("keypoolsize_hd_internal"))
    });
    let mut expect_sizes = |wallet: &dyn Wallet| {
        assert_eq!(Some(sizes(wallet)), expected_sizes.next());
    };

    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    chain.set_time(created);
    let config = ServiceConfig {
        keypool: 1000,
        ..config(dir.path())
    };
    let service = WalletService::new(config, chain);
    let wallet = create_keyed(&service, "w");
    expect_sizes(&*wallet);
    assert_eq!(descriptors(&*wallet, false), dashd["start"]);
    let (flags, birth_time, hd_enabled, hd) = with_ops(&*wallet, |ops| {
        Ok((ops.flags(), ops.birth_time(), ops.hd_enabled(), ops.hd_info()))
    })
    .expect("reads");
    assert_eq!(
        (flags, birth_time, hd_enabled, hd),
        (flags::DESCRIPTORS, Some(created), true, None)
    );

    for (expected, label) in list(&dashd["external"]).iter().zip(["", "a", "b"]) {
        assert_eq!(address(&new_address(&*wallet, label).expect("an address")), text(expected));
    }
    expect_sizes(&*wallet);
    for expected in list(&dashd["internal"]) {
        let change = with_ops(&*wallet, |ops| ops.new_change_destination()).expect("an address");
        assert_eq!(address(&change), text(expected));
    }
    expect_sizes(&*wallet);
    let (found, expected) = infos(&*wallet, &dashd["info"]);
    assert_eq!(found, expected);

    // signmessage
    let signature = &dashd["signature"];
    let signer = script(&dashd["external"][1]);
    let Some(Destination::PkHash(id)) = extract_destination(&signer) else {
        panic!("not P2PKH");
    };
    let sign = |key: &WalletKey| {
        let key = Key {
            secret: KeyBytes::new(key.secret(), &SecretMemory::HEAP).expect("a valid key"),
            compressed: key.compressed(),
        };
        message_sign(&key, text(&signature["message"]))
    };
    let mut signed = Vec::new();
    with_ops(&*wallet, |ops| {
        let found = ops.with_key(&id, KeyUse::MessageSign, &mut |key| signed.push(sign(key)))?;
        assert!(found);
        ops.with_signing_data(&[&signer], KeyUse::General, &mut |data| {
            signed.push(sign(data.key(&id).expect("the key")));
        })
    })
    .expect("signs");
    assert_eq!(signed, [text(&signature["signature"]); 2]);

    with_ops(&*wallet, |ops| ops.top_up(Some(1005))).expect("tops up");
    expect_sizes(&*wallet);
    service.unload(wallet, None).expect("unloads");

    // A block pays an address that was not given out.
    let wallet = open(dir.path(), "w", 1000);
    let paid = script(&dashd["used"][1]["address"]);
    let chain = FakeChain::new();
    let block = info_of_block(&chain, &chain.mine(vec![pay(1, &[(&paid, 1)])]).hash);
    wallet.scope(|ops| ops.apply(Event::Connected(block))).expect("writes");
    expect_sizes(&*wallet);
    let (found, expected) = infos(&*wallet, &dashd["used"]);
    assert_eq!(found, expected);
    let (labels, parents) = with_ops(&*wallet, |ops| {
        let mut labels = serde_json::Map::new();
        ops.address_book(&mut |entry| {
            if entry.label.as_deref() == Some("") {
                assert_eq!(entry.purpose, Some(AddressPurpose::Receive));
                labels.insert(address(&entry.script), json!({"purpose": "receive"}));
            }
        });
        Ok((labels, ops.parent_descriptors(&paid)))
    })
    .expect("reads");
    assert_eq!(Value::from(labels), dashd["labels"]);
    assert_eq!(Value::from(parents), dashd["parent_descs"]);
    drop(wallet);

    let wallet = load(&service, "w");
    expect_sizes(&*wallet);
    assert_eq!(address(&new_address(&*wallet, "").expect("an address")), text(&dashd["next"]));
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    assert_eq!(descriptors(&*wallet, false), dashd["descriptors"]);
    assert_eq!(descriptors(&*wallet, true), dashd["with_secrets"]);
}

#[test]
fn a_wallet_without_a_seed_has_no_addresses() {
    let (_dir, service) = service();
    let watch_only = CreateOptions {
        disable_private_keys: true,
        ..CreateOptions::default()
    };
    for (name, options) in [("blank", blank()), ("watch-only", watch_only)] {
        let wallet = service.create(name, options).expect("creates").wallet;
        let look = |wallet: &dyn Wallet| {
            assert_eq!(sizes(wallet), (0, 0));
            assert_eq!(descriptors(wallet, true), json!([]));
            with_ops(wallet, |ops| {
                assert!(!ops.can_get_addresses(false) && !ops.can_get_addresses(true));
                assert!(!ops.hd_enabled());
                assert_eq!(ops.birth_time(), None);
                ops.top_up(None)?;
                let error = ops.new_destination("", None).map_err(code_and_text);
                assert_eq!(error, Err((-12, "Error: No addresses available.".into())));
                Ok(ops.flags())
            })
            .expect("reads")
        };
        let flags = look(&*wallet);
        service.unload(wallet, None).expect("unloads");
        assert_eq!(look(&*load(&service, name)), flags);
    }
}

#[test]
fn options_that_dashd_refuses() {
    let refused = &dashd()["refused"];
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let error = |hd: HdDefaults| {
        let service = WalletService::new(
            ServiceConfig {
                hd,
                ..config(dir.path())
            },
            FakeChain::new(),
        );
        let error = service.create("w", CreateOptions::default()).expect_err("is refused");
        assert!(!dir.path().join("w").exists(), "nothing is left");
        let (code, message) = code_and_text(error);
        json!({"code": code, "message": message})
    };
    let bytes = |len| SecretBytes::new(vec![b'x'; len]);
    let checksum = HdDefaults {
        mnemonic: SecretBytes::new(MNEMONIC.replace("yellow", "winner").into()),
        ..hd()
    };
    assert_eq!(error(checksum), refused["checksum"]["error"]);
    let long = HdDefaults {
        passphrase: bytes(249),
        ..hd()
    };
    assert_eq!(error(long), refused["passphrase of 249"]["error"]);
    let too_long = HdDefaults {
        passphrase: bytes(257),
        allow_long_passphrase: true,
        ..hd()
    };
    assert_eq!(error(too_long), refused["passphrase of 257, long allowed"]["error"]);
    // Core: wallet/bip39.cpp:33
    for mnemonic_bits in [0, 96, 129, 288] {
        let bits = HdDefaults {
            mnemonic_bits,
            ..HdDefaults::default()
        };
        assert_eq!(error(bits), refused["checksum"]["error"]);
    }
}

/// Core: wallet/wallet.cpp:3310-3371. What the config file's network section has goes with
/// the first wallet that has keys and no passphrase.
#[test]
fn a_new_wallet_takes_the_given_seed() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let words = |service: &WalletService, name: &str| {
        service.loaded(name).scope(|ops| {
            let words = ops.state.keys().mnemonic(KeyUse::Export).map(|(words, _)| words);
            Ok(words.map(|words| String::from_utf8(words.as_bytes().to_vec()).expect("is text")))
        })
    };
    let words = |service: &WalletService, name: &str| words(service, name).expect("reads");
    let service_of = |given| {
        let config = ServiceConfig {
            hd: given,
            hd_later: Some(HdDefaults::default()),
            ..config(dir.path())
        };
        WalletService::new(config, FakeChain::new())
    };
    let service = service_of(hd());
    create(&service, "blank");
    let watch_only = CreateOptions {
        disable_private_keys: true,
        ..CreateOptions::default()
    };
    service.create("watch", watch_only).expect("creates");
    let encrypted = CreateOptions {
        passphrase: Some(secret(FIRST)),
        ..CreateOptions::default()
    };
    service.create("encrypted", encrypted).expect("creates");
    let error = service.create("blank", CreateOptions::default()).map(drop);
    assert!(error.expect_err("is refused").to_string().ends_with("Database already exists."));
    create_keyed(&service, "first");
    create_keyed(&service, "second");
    create_legacy(&service, "third");
    assert_eq!(words(&service, "blank"), None);
    assert_eq!(words(&service, "first").as_deref(), Some(MNEMONIC));
    let (second, third) = (words(&service, "second"), words(&service, "third"));
    assert!(second.is_some() && third.is_some() && second != third);
    assert!([&second, &third].iter().all(|words| words.as_deref() != Some(MNEMONIC)));

    let service = service_of(hd());
    create_legacy(&service, "fourth");
    create_legacy(&service, "fifth");
    assert_eq!(words(&service, "fourth").as_deref(), Some(MNEMONIC));
    assert_ne!(words(&service, "fifth").as_deref(), Some(MNEMONIC));

    let service = service_of(HdDefaults {
        use_hd: Some(false),
        ..hd()
    });
    create_legacy(&service, "sixth");
    create_keyed(&service, "seventh");
    assert_eq!(words(&service, "sixth"), None);
    assert_eq!(words(&service, "seventh").as_deref(), Some(MNEMONIC));

    // What no wallet can be made with stays.
    let wrong = || HdDefaults {
        mnemonic: SecretBytes::new(MNEMONIC.replace("yellow", "winner").into()),
        ..hd()
    };
    let legacy = || CreateOptions {
        descriptors: false,
        ..CreateOptions::default()
    };
    let service = service_of(wrong());
    for name in ["a", "b"] {
        service.create(name, legacy()).map(drop).expect_err("is refused");
    }
    for name in ["c", "d"] {
        service.create(name, CreateOptions::default()).map(drop).expect_err("is refused");
    }

    let seed = |hex: &str| HdDefaults {
        seed: Some(SecretBytes::new(hex.into())),
        ..HdDefaults::default()
    };
    let service = service_of(seed("no hex"));
    for name in ["e", "f"] {
        service.create(name, CreateOptions::default()).map(drop).expect_err("is refused");
    }
    let service = service_of(seed("0011"));
    create_legacy(&service, "g");
    create_legacy(&service, "h");
    assert_eq!(words(&service, "g").unwrap_or_default(), "");
    assert_ne!(words(&service, "h").unwrap_or_default(), "");
}

#[test]
fn a_new_mnemonic_is_random() {
    let mut seen = Vec::new();
    for (mnemonic_bits, words) in [(128, 12), (128, 12), (256, 24)] {
        let keys = Keystore::empty(false, &params());
        let keys = keys.with_mnemonic(&[], &[], mnemonic_bits).expect("a seed");
        let (mnemonic, passphrase) = keys.mnemonic(KeyUse::Export).expect("a mnemonic");
        assert_eq!(mnemonic.as_bytes().split(|b| *b == b' ').count(), words);
        assert!(passphrase.as_bytes().is_empty());
        assert!(!seen.contains(&mnemonic.as_bytes().to_vec()));
        seen.push(mnemonic.as_bytes().to_vec());
    }
}

/// `with_signing_data` for several scripts, some of them not the wallet's.
#[test]
fn signing_data_of_several_scripts() {
    let (_dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let (one, two) = with_ops(&*wallet, |ops| {
        Ok((ops.new_destination("", None)?, ops.new_change_destination()?))
    })
    .expect("two addresses");
    with_ops(&*wallet, |ops| {
        let scripts: [&[u8]; 4] = [&one, b"not ours", &two, &one];
        ops.with_signing_data(&scripts, KeyUse::General, &mut |data| {
            assert_eq!(data.public.pubkeys.len(), 2);
            for script in [&one, &two] {
                let public = &ops.solving_data(script).expect("solvable").pubkeys[0];
                assert!(data.public.pubkeys.contains(public));
                let key = data.key(&hash160(&public.pubkey)).expect("the key");
                assert_eq!(key.pubkey(), public.pubkey);
            }
        })?;
        let none = ops.with_key(&[7; 20], KeyUse::General, &mut |_| panic!("no key"))?;
        assert!(!none);
        assert_eq!(ops.solving_data(b"not ours"), None);
        assert_eq!(ops.pubkey(&[7; 20]), None);
        Ok(())
    })
    .expect("reads");
}

#[test]
fn reserved_addresses() {
    let (_dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let reserve = |pool| with_ops(&*wallet, |ops| ops.reserve_destination(pool)).expect("one");
    let kept_twice = Err(WalletError::Misc("the key is not reserved".into()));

    let one = reserve(Pool::External);
    let key = with_ops(&*wallet, |ops| Ok(ops.solving_data(&one.script))).expect("reads");
    assert_eq!(key.expect("solvable").pubkeys[0].pubkey, one.pubkey);
    // Only the last one comes back.
    let (first, second) = (one.script.clone(), reserve(Pool::External));
    let last = second.script.clone();
    with_ops(&*wallet, |ops| {
        ops.return_destination(one);
        ops.return_destination(second);
        Ok(())
    })
    .expect("writes");
    let again = reserve(Pool::External);
    assert_eq!(again.script, last);
    assert_ne!(again.script, first);

    // A reservation of a write that was undone frees nothing.
    let mut stale = None;
    let failed = with_ops(&*wallet, |ops| {
        stale = Some(ops.reserve_destination(Pool::External)?);
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert!(failed.is_err());
    let stale = stale.expect("reserved");
    let given = new_address(&*wallet, "").expect("an address");
    assert_eq!(given, stale.script);
    with_ops(&*wallet, |ops| {
        ops.return_destination(stale);
        Ok(())
    })
    .expect("writes");
    assert_ne!(new_address(&*wallet, "").expect("an address"), given);

    // A keep that was undone can be made again, and only once.
    let token = again.token();
    let copy = |r: &Reserved| Reserved::new(r.script.clone(), r.pubkey.clone(), token);
    let (second_try, third_try) = (copy(&again), copy(&again));
    let failed = with_ops(&*wallet, |ops| {
        ops.keep_destination(again)?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert!(failed.is_err());
    with_ops(&*wallet, |ops| ops.keep_destination(second_try)).expect("keeps");
    assert_eq!(with_ops(&*wallet, |ops| ops.keep_destination(third_try)), kept_twice);
}

/// As in Core, a payment that fails leaves the pool topped up.
// Core: wallet/spend.cpp:872, wallet/wallet.cpp:2822-2857
#[test]
fn a_failed_call_that_reserved_leaves_the_pool_topped_up() {
    let (_dir, service) = service();
    for (name, options) in [("d", CreateOptions::default()), ("l", super::legacy::legacy())] {
        let wallet = service.create(name, options).expect("creates").wallet;
        with_ops(&*wallet, |ops| ops.new_change_destination()).expect("an address");
        let size = || with_ops(&*wallet, |ops| Ok(ops.key_pool_size())).expect("reads");
        let before = size();
        let mut address = None;
        let reserve = |fails: bool, address: &mut Option<_>| {
            with_ops(&*wallet, |ops| {
                let reserved = ops.reserve_destination(Pool::Internal)?;
                *address = Some(reserved.script.clone());
                ops.return_destination(reserved);
                if fails {
                    return Err(WalletError::Misc("no".into()));
                }
                Ok(())
            })
        };
        reserve(true, &mut address).expect_err("is undone");
        assert_eq!(size(), before + 1, "{name}");
        let first = address.take();
        reserve(false, &mut address).expect("writes");
        assert_eq!((address, size()), (first, before + 1), "{name}");
        with_ops(&*wallet, |_| Err::<(), _>(WalletError::Misc("no".into()))).expect_err("fails");
        assert_eq!(size(), before + 1, "{name}");
    }
}

/// `foreign` is of another load, also when it has the same addresses.
fn a_foreign_reservation_does_nothing(wallet: &dyn Wallet, foreign: [Reserved; 2]) {
    let reserve = || with_ops(wallet, |ops| ops.reserve_destination(Pool::External)).expect("one");
    let [returned, kept] = foreign;
    let one = reserve();
    with_ops(wallet, |ops| {
        ops.return_destination(returned);
        Ok(())
    })
    .expect("writes nothing");
    let two = reserve();
    assert_ne!(two.script, one.script, "it is not free");
    let not_reserved = Err(WalletError::Misc("the key is not reserved".into()));
    assert_eq!(with_ops(wallet, |ops| ops.keep_destination(kept)), not_reserved);
    let next = new_address(wallet, "").expect("an address");
    assert!(next != one.script && next != two.script);
    for reserved in [one, two] {
        with_ops(wallet, |ops| ops.keep_destination(reserved)).expect("is still reserved");
    }
}

#[test]
fn a_reservation_ends_with_the_load() {
    let (_dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let old = [(); 2].map(|()| {
        with_ops(&*wallet, |ops| ops.reserve_destination(Pool::External)).expect("reserves")
    });
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    a_foreign_reservation_does_nothing(&*wallet, old);

    // The next load gives the same addresses again.
    let mut undone = Vec::new();
    with_ops(&*wallet, |ops| {
        for _ in 0..2 {
            undone.push(ops.reserve_destination(Pool::External)?);
        }
        Err::<(), _>(WalletError::Misc("no".into()))
    })
    .expect_err("is undone");
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    let first = with_ops(&*wallet, |ops| {
        let first = ops.reserve_destination(Pool::External)?;
        let script = first.script.clone();
        ops.return_destination(first);
        Ok(script)
    });
    assert_eq!(first, Ok(undone[0].script.clone()));
    a_foreign_reservation_does_nothing(&*wallet, undone.try_into().expect("two"));
}

#[test]
fn a_reservation_is_of_one_wallet() {
    let (_dir, service) = service();
    let other_dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let other = WalletService::new(other_config(other_dir.path()), FakeChain::new());
    let theirs = create_keyed(&other, "w");
    let foreign = [(); 2].map(|()| {
        with_ops(&*theirs, |ops| ops.reserve_destination(Pool::External)).expect("reserves")
    });
    a_foreign_reservation_does_nothing(&*create_keyed(&service, "w"), foreign);
}

/// Another seed, also from Core's `test/data/bip39_vectors.json`, and another `-keypool`.
fn other_config(wallet_dir: &Path) -> ServiceConfig {
    let mnemonic =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    ServiceConfig {
        keypool: KEYPOOL - 1,
        hd: HdDefaults {
            mnemonic: SecretBytes::new(mnemonic.into()),
            ..HdDefaults::default()
        },
        ..config(wallet_dir)
    }
}

#[test]
fn an_own_address_stays_in_the_address_book() {
    let (_dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let own = new_address(&*wallet, "mine").expect("an address");
    with_ops(&*wallet, |ops| {
        assert!(!ops.del_address_book(&own)?);
        assert_eq!(ops.address_info(&own).label.as_deref(), Some("mine"));
        assert_eq!(ops.is_mine(b"not ours"), IsMine::empty());
        ops.set_address_book(b"not ours", "", None)?;
        assert!(ops.del_address_book(b"not ours")?);
        assert_eq!(ops.address_book_entry(b"not ours"), None);
        Ok(())
    })
    .expect("writes");
}

/// Fails to compile when the type implements one of the traits: then there are two impls to
/// choose from.
macro_rules! assert_not_impl {
    ($type:ty: $($trait:path),+) => {{
        trait Ambiguous<A> {
            fn some() {}
        }
        impl<T: ?Sized> Ambiguous<()> for T {}
        $({
            struct Has;
            impl<T: ?Sized + $trait> Ambiguous<Has> for T {}
        })+
        <$type as Ambiguous<_>>::some
    }};
}

#[test]
fn secret_types_are_not_copied_or_printed() {
    let _ = assert_not_impl!(Keystore: Clone, std::fmt::Debug, std::fmt::Display);
    let _ = assert_not_impl!(HdDefaults: Clone, std::fmt::Debug, std::fmt::Display);
}

/// Only `keys.rs` names the types of key-wallet and dashcore, which can be cloned and sent.
#[test]
fn only_the_keystore_names_key_wallet() {
    fn files(dir: &Path, all: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("lists") {
            let path = entry.expect("an entry").path();
            match path.is_dir() {
                true => files(&path, all),
                false => all.push(path),
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = Vec::new();
    files(&src, &mut all);
    all.retain(|path| {
        let text = fs::read_to_string(path).expect("reads");
        ["key_wallet", "dashcore"].iter().any(|name| text.contains(&format!("{name}::")))
    });
    assert_eq!(all, [src.join("keys.rs")]);
}

#[derive(Clone, Default)]
pub(super) struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    /// What `f` logs.
    pub fn of(f: impl FnOnce()) -> String {
        // With a single dispatcher alive, tracing-core asks only the default of the thread that
        // reaches a log line first, and another test's thread would turn that line off here.
        let _second = Dispatch::new(NoSubscriber::default());
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        // With one subscriber alone, a line that a thread without it reaches first stays off for all.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::subscriber::with_default(subscriber, f);
        let bytes = lock(&log.0).clone();
        String::from_utf8(bytes).expect("text")
    }
}

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        lock(&self.0).extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Which of the wallet's secrets `text` shows.
pub(super) fn shown(secrets: &[(String, String)], text: &str) -> Vec<String> {
    let text = text.to_lowercase();
    let shown = secrets.iter().filter(|(_, secret)| text.contains(&secret.to_lowercase()));
    shown.map(|(name, _)| name.clone()).collect()
}

#[test]
fn no_secret_in_a_log_or_an_error() {
    let (dir, service) = service();
    let mut secrets = vec![("mnemonic".to_owned(), "winner thank".to_owned())];
    secrets.push(("passphrase".into(), PASSPHRASE.into()));
    secrets.push(("first".into(), FIRST.into()));
    secrets.push(("second".into(), SECOND.into()));
    let imported = decode_secret(WIF, &key_io()).expect("a key");
    secrets.push(("imported key".into(), hex(imported.secret.bytes())));
    secrets.push(("imported key as WIF".into(), WIF.into()));
    // Both from the entry of `bip39_vectors.json` that has the mnemonic.
    secrets.push(("entropy".into(), "7f".repeat(16)));
    let seed = "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6\
                fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607";
    secrets.push(("seed".into(), seed.into()));
    let mut errors = String::new();
    let log = Log::of(|| {
        let wallet = create_keyed(&service, "w");
        let given = new_address(&*wallet, "a").expect("an address");
        with_ops(&*wallet, |ops| {
            ops.descriptors(true, &mut |info, _| {
                let (_, key) = info.descriptor.split_once("tprv").expect("an extended key");
                let key = key.split('/').next().expect("a part");
                secrets.push(("extended key".into(), format!("tprv{key}")));
            })?;
            ops.with_signing_data(&[&given], KeyUse::General, &mut |data| {
                errors += &format!("{data:?}");
                let id = hash160(&data.public.pubkeys[0].pubkey);
                secrets.push(("key".into(), hex(&data.key(&id).expect("the key").secret()[..])));
            })?;
            errors += &format!("{:?}", ops.reserve_destination(Pool::Internal)?);
            Ok(())
        })
        .expect("runs");
        let keys = open_keys(dir.path(), &service, wallet);
        secrets.extend(keys);

        // Files and options that are refused.
        let file = dir.path().join("w/wallet.dat");
        let edit = |sql: &str| {
            Connection::open(&file).and_then(|conn| conn.execute_batch(sql)).expect("edits");
            service.load("w", None).expect_err("does not load").to_string()
        };
        errors += &edit("UPDATE scripts SET idx = idx + 1");
        errors += &edit("UPDATE keystore SET core = substr(core, 1, length(core) - 1)");
        let words = HdDefaults {
            mnemonic: SecretBytes::new(format!("{MNEMONIC} winner").into()),
            ..hd()
        };
        let other = tempfile::tempdir().expect("a directory under TMPDIR");
        let config = ServiceConfig {
            hd: words,
            ..config(other.path())
        };
        let refused = WalletService::new(config, FakeChain::new());
        errors += &refused.create("w", CreateOptions::default()).expect_err("no").to_string();
        let wallet = create_keyed(&service, "encrypted");
        import_some(&*wallet);
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        for result in [
            with_ops(&*wallet, |ops| ops.require(KeyUse::Export)),
            wallet.encrypt(&secret(SECOND)),
            wallet.unlock(&secret(SECOND), 100, false),
            wallet.change_passphrase(&secret(SECOND), &secret(FIRST)),
        ] {
            errors += &result.expect_err("is refused").to_string();
        }
        wallet.unlock(&secret(FIRST), 100, false).expect("unlocks");
        wallet.change_passphrase(&secret(FIRST), &secret(SECOND)).expect("changes");
        errors += &format!("{:?}", new_address(&*wallet, "a").expect("an address"));
        wallet.lock().expect("locks");

        let blank = create(&service, "blank");
        // Core's texts have the request in them.
        let extended = |wallet: &str, n: usize| {
            let request = imports::requests(&imports::dashd(), wallet)[n].clone();
            let key = text(&request["desc"]).split(['(', '/']).nth(1);
            key.expect("an extended key").to_owned()
        };
        let (secret, public) = (extended("keys", 2), extended("watch", 4));
        let request = format!("sh(multi(1,{secret}/0/*,{public}/1/*h))");
        let import = |descriptor| DescriptorImport {
            descriptor,
            active: false,
            internal: false,
            range: Some((0, 1)),
            next_index: None,
            timestamp: Birth::Genesis,
            label: None,
        };
        for (descriptor, expected) in [
            (request, "Could not add descriptor"),
            (format!("pkh({secret}z)"), "The descriptor cannot be parsed"),
        ] {
            let refused = with_ops(&*blank, |ops| ops.import_descriptor(&import(descriptor)));
            let refused = refused.expect_err("is refused");
            assert_eq!(refused.to_string(), expected);
            errors += &format!("{refused:?}");
        }
        secrets.push(("imported".into(), secret));
        tracing::error!("the end");
    });
    assert_eq!(secrets.len(), 15, "{:?}", secrets.iter().map(|(name, _)| name).collect::<Vec<_>>());
    assert!(log.contains("the end") && errors.contains("Script registry"));
    assert_eq!(shown(&secrets, &log), [""; 0]);
    assert_eq!(shown(&secrets, &errors), [""; 0]);
    // The search finds each of them.
    for (name, secret) in &secrets {
        assert!(shown(&secrets, &format!("x{secret}x")).contains(name));
    }
}

/// The same for the loose keys and the seed of a legacy wallet.
#[test]
fn no_secret_of_a_legacy_wallet_in_a_log_or_an_error() {
    let (dir, service) = service();
    let (seed, words) = ([0xc5; 32], || SecretBytes::new(format!("{MNEMONIC} winner").into()));
    let mut secrets = vec![("seed".to_owned(), hex(&seed)), ("mnemonic".into(), "winner".into())];
    let mut errors = String::new();
    let log = Log::of(|| {
        let options = CreateOptions {
            descriptors: false,
            blank: true,
            ..CreateOptions::default()
        };
        let wallet = service.create("w", options).expect("creates").wallet;
        let secret = Secure::from_slice(&[0xb7; 32]);
        let key = WalletKey::new(secret, true).expect("a key");
        let id = key.key_id();
        let mut refuse = |f: &dyn Fn(&mut dyn WalletOps) -> Result<(), WalletError>| {
            errors += &with_ops(&*wallet, |ops| f(ops)).expect_err("is refused").to_string();
        };
        refuse(&|ops| ops.upgrade_to_hd(Some(&words()), None));
        refuse(&|ops| {
            ops.import_key(&key, Birth::Genesis)?;
            ops.set_hd_seed(Some(&SecretBytes::new(vec![0xb7; 32])), true)
        });
        with_ops(&*wallet, |ops| {
            errors += &format!("{:?}", ops.import_key(&key, Birth::Genesis)?);
            let scripts = [&Destination::PkHash(id).script()[..]];
            ops.with_signing_data(&scripts, KeyUse::General, &mut |data| {
                errors += &format!("{data:?}");
                let found = data.key(&id).expect("the key");
                secrets.push(("loose key".into(), hex(&found.secret()[..])));
            })?;
            ops.dump(&mut |entry| errors += &format!("{entry:?}"))?;
            ops.set_hd_seed(Some(&SecretBytes::new(seed.into())), true)?;
            ops.with_hd_secrets(&mut |hd| errors += &format!("{hd:?}")).map(drop)
        })
        .expect("runs");
        secrets.extend(open_keys(dir.path(), &service, wallet));

        let file = dir.path().join("w/wallet.dat");
        let edit = |sql: &str| {
            Connection::open(&file).and_then(|conn| conn.execute_batch(sql)).expect("edits");
            service.load("w", None).expect_err("does not load").to_string()
        };
        errors += &edit("UPDATE hd_accounts SET external_next = external_next + 1");
        errors += &edit("UPDATE imported SET secret = x'b7b7b7b7'");
        tracing::error!("the end");
    });
    assert!(log.contains("the end") && errors.contains("Wallet corrupted"));
    assert_eq!(secrets.len(), 5);
    assert_eq!(shown(&secrets, &log), [""; 0]);
    assert_eq!(shown(&secrets, &errors), [""; 0]);
}

/// Unloads the wallet, and reads its master key and its form in base58 from the file.
fn open_keys(
    dir: &Path,
    service: &WalletService,
    wallet: Arc<dyn Wallet>,
) -> Vec<(String, String)> {
    service.unload(wallet, None).expect("unloads");
    let wallet = open(dir, "w", KEYPOOL);
    let found = wallet.scope(|ops| {
        let keys = ops.state.keys();
        let id = hash160(&keys.master().expect("a seed").pubkey.serialize());
        let key = keys.master_key(&id, KeyUse::Export).expect("the master key");
        let wif = dash_signing::key_io::encode_secret(&key, &ops.state.params.io);
        Ok(vec![
            ("master key".to_owned(), hex(key.secret.bytes())),
            ("master key as WIF".to_owned(), wif.to_string()),
        ])
    });
    found.expect("reads")
}

#[test]
fn the_seed_survives_a_new_service() {
    let (dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let before = descriptors(&*wallet, true);
    service.unload(wallet, None).expect("unloads");
    let other = WalletService::new(other_config(dir.path()), FakeChain::new());
    assert_eq!(descriptors(&*load(&other, "w"), true), before);
}

/// dashd clears the option after the first new wallet, but not what the command line gave.
// Core: wallet/wallet.cpp:3366, util/system.cpp:740
#[test]
fn a_given_mnemonic_is_for_every_new_wallet() {
    let (_dir, service) = service();
    let first = |name| ahead(&*create_keyed(&service, name), Pool::External, 1);
    let same = first("a") == first("b");
    assert_eq!(dashd()["mnemonic_used_twice"], same);
}

/// The load refuses a seed in a blank wallet.
#[test]
fn a_wallet_does_not_become_blank() {
    let (_dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let set = |on| with_ops(&*wallet, |ops| ops.set_flag(flags::BLANK_WALLET, on));
    let text = "the wallet flag 0x200000000 does not change";
    assert_eq!(set(true), Err(WalletError::Misc(text.into())));
    set(false).expect("is not blank");
}
