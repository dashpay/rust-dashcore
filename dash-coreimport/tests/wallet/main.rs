//! WL3: the wallets real Dash Core nodes wrote (`tests/data/wallet/PROVENANCE.md`), against what
//! Core itself said of each: every record as `dash-wallet dump` prints it, and its RPC answers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base58ck::Base58CkString;
use bitcoin_hashes::{sha256, sha256d};
use dash_coreimport::wallet::dump::{self, DumpNetwork, KeyRole, WalletDump};
use dash_coreimport::wallet::record::{TxState, decode, type_name};
use dash_coreimport::wallet::{
    CoreWallet, KeyBytes, RawWallet, Reason, SecretBytes, Source, StoredKey, UnlockError,
    WalletError, flags, read, read_file,
};
use dash_coreimport::{Hash256, hash_from_hex, hash_to_hex};
use serde_json::Value;

mod core_records;
mod migrate;
mod plan;

const DESCRIPTOR_WALLETS: [&str; 7] = [
    "desc-mnemonic",
    "desc-encrypted",
    "desc-weak",
    "desc-nomnemonic",
    "desc-watch",
    "desc-migrated",
    "desc-mixed",
];
const LEGACY_WALLETS: [&str; 9] = [
    "bdb-hd",
    "bdb-encrypted",
    "bdb-hdseed",
    "bdb-weak",
    "bdb-nonhd",
    "bdb-nonhd-encrypted",
    "bdb-watch",
    "bdb-mixed",
    "bdb-undone",
];
/// Of the releases from v0.16 to v22.
const OLDER_WALLETS: [&str; 18] = [
    "bdb-v16-hd",
    "bdb-v16-loose",
    "bdb-v17-hd",
    "bdb-v17-loose",
    "bdb-v18-hd",
    "bdb-v18-loose",
    "bdb-v19-hd",
    "bdb-v19-loose",
    "bdb-v20-hd",
    "bdb-v20-loose",
    "bdb-v21-hd",
    "bdb-v21-loose",
    "bdb-v22-hd",
    "bdb-v22-loose",
    "desc-v21-encrypted",
    "desc-v21-open",
    "desc-v22-encrypted",
    "desc-v22-open",
];
/// Legacy wallets that have no `.dump` here.
const NOT_DUMPED: [&str; 3] = ["bdb-watch", "bdb-mixed", "bdb-undone"];
const REGTEST_MAGIC: [u8; 4] = [0xfc, 0xc1, 0xb7, 0xdc];

fn path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/wallet").join(file)
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The text of `dash-wallet dump`, read as it stands.
fn records(name: &str) -> RawWallet {
    match read(&path(&format!("{name}.records"))).unwrap() {
        Source::Records(raw) => raw,
        Source::Dump(_) => panic!("{name}"),
    }
}

/// `dash-wallet dump`'s records, with the network its text leaves out.
fn dumped_records(name: &str) -> RawWallet {
    let mut raw = records(name);
    assert_eq!(raw.network_magic, None);
    raw.network_magic = name.starts_with("desc-").then_some(REGTEST_MAGIC);
    raw
}

fn truth(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path(&format!("{name}.json"))).unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// The wallet, unlocked.
fn load(name: &str) -> (CoreWallet, Value) {
    let truth = truth(name);
    let mut wallet = CoreWallet::load(&dumped_records(name)).unwrap();
    let passphrase = text(&truth["wallet_passphrase"]);
    assert_eq!(wallet.is_encrypted(), !passphrase.is_empty(), "{name}");
    assert_eq!(wallet.is_unlocked(), passphrase.is_empty(), "{name}");
    wallet.unlock(passphrase.as_bytes()).unwrap();
    assert!(wallet.is_unlocked(), "{name}");
    (wallet, truth)
}

fn all_wallets() -> impl Iterator<Item = &'static str> {
    DESCRIPTOR_WALLETS.into_iter().chain(LEGACY_WALLETS).chain(OLDER_WALLETS)
}

fn load_dump(name: &str) -> WalletDump {
    dump::parse(&std::fs::read(path(&format!("{name}.dump"))).unwrap()).unwrap()
}

#[test]
fn wallet_files_read_record_for_record_as_core_reads_them() {
    for name in all_wallets() {
        let raw = read_file(&path(&format!("{name}.dat"))).unwrap();
        assert_eq!(raw, dumped_records(name), "{name}");
    }
}

#[test]
fn a_dump_of_a_wallet_file_is_what_core_writes() {
    for name in all_wallets() {
        let raw = read_file(&path(&format!("{name}.dat"))).unwrap();
        let mut text = Vec::new();
        raw.write_dump(&mut text).unwrap();
        assert!(text == std::fs::read(path(&format!("{name}.records"))).unwrap(), "{name}");
    }
}

#[test]
fn every_record_has_a_place() {
    for name in all_wallets() {
        let raw = dumped_records(name);
        let (wallet, _) = load(name);
        // Core reads the records of accounts no more.
        let unmapped: Vec<_> = wallet.report.unmapped.iter().map(|one| &one.kind[..]).collect();
        let accounts: &[&str] = if name == "bdb-v16-loose" {
            &["acentry"; 2]
        } else {
            &[]
        };
        assert_eq!(unmapped, accounts, "{name}");
        assert_eq!(wallet.report.read.values().sum::<usize>(), raw.records.len(), "{name}");
        assert!(wallet.coinjoin.salt.is_some(), "{name}");
    }
}

/// The block of the transaction that `listed` conflicts with.
fn conflicting_block(truth: &Value, listed: &Value) -> Option<Hash256> {
    let conflicts = list(&listed["walletconflicts"]);
    let all = list(&truth["rpc"]["listtransactions"]);
    let other = all.iter().find(|tx| conflicts.contains(&tx["txid"]))?;
    hash_from_hex(text(&other["blockhash"]))
}

#[test]
fn transactions_locks_and_labels_match_core() {
    for name in DESCRIPTOR_WALLETS.into_iter().chain(LEGACY_WALLETS) {
        let (wallet, truth) = load(name);
        let (rpc, info) = (&truth["rpc"], &truth["rpc"]["getwalletinfo"]);
        assert_eq!(wallet.txs.len() as u64, info["txcount"].as_u64().unwrap(), "{name}");
        assert_eq!(wallet.min_version, info["walletversion"].as_i64().map(|v| v as i32), "{name}");
        // v23.1 leaves the last blocks out: it only writes this when the chain state is flushed.
        if text(&truth["core"]).contains(":24.") {
            let last = text(&info["lastprocessedblock"]["hash"]);
            assert_eq!(hash_to_hex(&wallet.best_block[0]), last, "{name}");
        }

        for listed in list(&rpc["listtransactions"]) {
            let tx = &wallet.txs[&hash_from_hex(text(&listed["txid"])).unwrap()];
            let at = format!("{name} {}", listed["txid"]);
            let state = match listed.get("blockhash") {
                Some(block) => TxState::Confirmed {
                    block: hash_from_hex(text(block)).unwrap(),
                    index: listed["blockindex"].as_i64().unwrap() as i32,
                },
                None => match conflicting_block(&truth, listed) {
                    Some(block) => TxState::Conflicted {
                        block,
                    },
                    None => TxState::Inactive {
                        abandoned: listed["abandoned"] == true,
                    },
                },
            };
            assert_eq!(tx.state, state, "{at}");
            assert_eq!(
                u64::from(tx.time_received),
                listed["timereceived"].as_u64().unwrap(),
                "{at}"
            );
            assert_eq!(u64::from(tx.time_smart), listed["time"].as_u64().unwrap(), "{at}");
            for field in ["comment", "to"] {
                let value = tx.values.get(field.as_bytes()).map(Vec::as_slice);
                assert_eq!(value, listed.get(field).map(|v| text(v).as_bytes()), "{at} {field}");
            }
            assert!(tx.order.unwrap() < wallet.next_order.unwrap(), "{at}");
        }

        let locked: BTreeSet<_> = wallet
            .locked_coins
            .iter()
            .map(|coin| (hash_to_hex(&coin.txid), u64::from(coin.vout)))
            .collect();
        let listed: BTreeSet<_> = list(&rpc["listlockunspent"])
            .iter()
            .map(|coin| (text(&coin["txid"]).to_owned(), coin["vout"].as_u64().unwrap()))
            .collect();
        assert_eq!(locked, listed, "{name}");

        for info in list(&rpc["getaddressinfo"]) {
            let entry = wallet.address_book.get(text(&info["address"]).as_bytes());
            let label = entry.and_then(|entry| entry.label.as_deref());
            let listed = list(&info["labels"]).first().map(|label| text(label).as_bytes());
            assert_eq!(label, listed, "{name} {}", info["address"]);
        }
    }
}

#[test]
fn an_avoid_reuse_wallet_keeps_its_spent_from_addresses() {
    let (wallet, _) = load("desc-mnemonic");
    assert_ne!(wallet.flags & flags::AVOID_REUSE, 0);
    assert_eq!(wallet.address_book.values().filter(|entry| entry.used).count(), 2);
}

/// A descriptor of `listdescriptors true` as Core stores it, without its checksum, and its key: the
/// secret key in the text becomes the public one it makes.
fn stored_descriptor(listed: &str) -> (String, KeyBytes) {
    let (text, _) = listed.split_once('#').unwrap();
    let start = text.rfind(['(', ']']).unwrap() + 1;
    let end = start + text[start..].find(['/', ')']).unwrap();
    let mut payload = base58ck::decode_check(&text[start..end]).unwrap();
    let (key, public) = if payload.len() == 78 {
        let key = KeyBytes::new(&payload[46..]).unwrap();
        payload[..4].copy_from_slice(&[0x04, 0x35, 0x87, 0xcf]);
        payload[45..].copy_from_slice(&key.public_key(true));
        (key, Base58CkString::encode(&payload).unwrap().as_str().to_owned())
    } else {
        let key = KeyBytes::new(&payload[1..33]).unwrap();
        let public = key.public_key(payload.len() == 34);
        (key, public.iter().map(|byte| format!("{byte:02x}")).collect())
    };
    (format!("{}{public}{}", &text[..start], &text[end..]), key)
}

#[test]
fn descriptors_match_listdescriptors() {
    for name in DESCRIPTOR_WALLETS {
        let (wallet, truth) = load(name);
        assert!(wallet.is_descriptor_wallet(), "{name}");
        assert_eq!(wallet.network_magic, Some(REGTEST_MAGIC), "{name}");
        let watch_only = truth["watch_only"].as_bool().unwrap();
        assert_eq!(wallet.flags & flags::DISABLE_PRIVATE_KEYS != 0, watch_only, "{name}");
        let listing = if watch_only {
            "listdescriptors"
        } else {
            "listdescriptors_secret"
        };
        let listed = list(&truth["rpc"][listing]["descriptors"]);
        assert_eq!(wallet.descriptors.len(), listed.len(), "{name}");
        let by_text: BTreeMap<_, _> = wallet
            .descriptors
            .values()
            .map(|d| (d.record.text.split_once('#').unwrap().0, d))
            .collect();
        for want in listed {
            let (stored, key) = if watch_only {
                let (stored, _) = text(&want["desc"]).split_once('#').unwrap();
                (stored.to_owned(), None)
            } else {
                let (stored, key) = stored_descriptor(text(&want["desc"]));
                (stored, Some(key))
            };
            let descriptor = by_text[stored.as_str()];
            let keys: Vec<_> = descriptor.keys.iter().filter_map(|key| key.key.plain()).collect();
            assert_eq!(keys, Vec::from_iter(&key), "{name} {stored}");
            let record = &descriptor.record;
            assert_eq!(record.created, want["timestamp"].as_u64().unwrap(), "{name}");
            if let [start, end] = list(&want["range"]) {
                let range = (i64::from(record.range.0), i64::from(record.range.1) - 1);
                assert_eq!(range, (start.as_i64().unwrap(), end.as_i64().unwrap()), "{name}");
                assert_eq!(i64::from(record.next_index), want["next"].as_i64().unwrap(), "{name}");
            }
            let active = [wallet.active_external, wallet.active_internal]
                [usize::from(want["internal"] == true)]
                == Some(record.id);
            assert_eq!(active, want["active"].as_bool().unwrap(), "{name}");
        }
    }
}

#[test]
fn phrases_come_back_and_make_their_keys() {
    for name in ["desc-mnemonic", "desc-encrypted", "desc-weak"] {
        let (wallet, truth) = load(name);
        for key in wallet.descriptors.values().flat_map(|descriptor| &descriptor.keys) {
            assert_eq!(key.mnemonic.expose(), text(&truth["mnemonic"]).as_bytes(), "{name}");
            let passphrase = text(&truth["mnemonic_passphrase"]).as_bytes();
            assert_eq!(key.mnemonic_passphrase.expose(), passphrase, "{name}");
            assert_eq!(key.phrase_matches(), Some(true), "{name}");
        }
    }
    let (wallet, _) = load("desc-nomnemonic");
    for key in wallet.descriptors.values().flat_map(|descriptor| &descriptor.keys) {
        assert_eq!(key.phrase_matches(), None);
    }
}

#[test]
fn hd_chains_match_dumphdinfo() {
    for name in ["bdb-hd", "bdb-encrypted", "bdb-weak", "bdb-hdseed"] {
        let (wallet, truth) = load(name);
        let chain = wallet.legacy.hd_chain.as_ref().unwrap();
        let info = &truth["rpc"]["getwalletinfo"];
        assert_eq!(hash_to_hex(&chain.id), text(&info["hdchainid"]), "{name}");
        assert_eq!(chain.seed.expose(), unhex(text(&truth["hdinfo"]["hdseed"])), "{name}");
        assert_eq!(chain.mnemonic.expose(), text(&truth["mnemonic"]).as_bytes(), "{name}");
        let passphrase = text(&truth["mnemonic_passphrase"]).as_bytes();
        assert_eq!(chain.mnemonic_passphrase.expose(), passphrase, "{name}");
        assert_eq!(chain.phrase_matches(), (name != "bdb-hdseed").then_some(true), "{name}");
        let accounts: Vec<_> = list(&info["hdaccounts"])
            .iter()
            .map(|account| {
                let number = |field: &str| account[field].as_u64().unwrap() as u32;
                (
                    number("hdaccountindex"),
                    number("hdexternalkeyindex"),
                    number("hdinternalkeyindex"),
                )
            })
            .collect();
        let found: Vec<_> =
            chain.accounts.iter().map(|(n, c)| (*n, c.external, c.internal)).collect();
        assert_eq!(found, accounts, "{name}");
        for key in &wallet.legacy.hd_pubkeys {
            assert_eq!(key.chain_id, chain.id, "{name}");
            let counters = &chain.accounts[&key.account];
            let count = [counters.external, counters.internal][key.change as usize];
            assert!(key.index() < count, "{name}");
        }
    }
}

/// Which coins need no more mixing depends on the wallet's salt, so Core's answer checks it.
// Core: wallet/coinjoin.cpp CWallet::IsFullyMixed
#[test]
fn the_salt_tells_the_coins_that_core_calls_mixed() {
    // -coinjoinrounds when they were captured.
    const ROUNDS: i64 = 2;
    let mut mixed = 0;
    for name in ["desc-mixed", "bdb-mixed"] {
        let (wallet, truth) = load(name);
        let salt = wallet.coinjoin.salt.as_ref().unwrap().expose();
        let mut ready = 0;
        for coin in list(&truth["rpc"]["listunspent"]) {
            if coin["coinjoin_rounds"].as_i64().unwrap() < ROUNDS {
                continue;
            }
            mixed += 1;
            let mut hashed = hash_from_hex(text(&coin["txid"])).unwrap().to_vec();
            hashed.extend((coin["vout"].as_u64().unwrap() as u32).to_le_bytes());
            hashed.extend(salt);
            if sha256::Hash::hash(&hashed).to_byte_array()[0] & 1 == 1 {
                ready += text(&coin["amount"]).replace('.', "").parse::<u64>().unwrap();
            }
        }
        let balance = text(&truth["rpc"]["getbalances"]["mine"]["coinjoin"]).replace('.', "");
        assert_eq!(ready, balance.parse::<u64>().unwrap(), "{name}");
    }
    assert_eq!(mixed, 3);
}

/// The two ways out of a legacy wallet, its file and `dumpwallet`, agree on every key.
#[test]
fn dumps_agree_with_the_records() {
    for name in LEGACY_WALLETS.into_iter().filter(|name| !NOT_DUMPED.contains(name)) {
        let (wallet, truth) = load(name);
        let dump = load_dump(name);
        assert_eq!(dump.network, Some(DumpNetwork::Test), "{name}");
        assert_eq!(dump.skipped, [], "{name}");
        let last = &truth["rpc"]["getwalletinfo"]["lastprocessedblock"];
        let (height, hash) = dump.best_block.unwrap();
        assert_eq!(i64::from(height), last["height"].as_i64().unwrap(), "{name}");
        assert_eq!(hash_to_hex(&hash), text(&last["hash"]), "{name}");

        match (&dump.hd, &wallet.legacy.hd_chain) {
            (Some(hd), Some(chain)) => {
                assert_eq!(hd.seed, chain.seed, "{name}");
                assert_eq!(hd.mnemonic, chain.mnemonic, "{name}");
                assert_eq!(hd.mnemonic_passphrase, chain.mnemonic_passphrase, "{name}");
                assert_eq!(hd.phrase_matches(), chain.phrase_matches(), "{name}");
                let accounts: Vec<_> = chain.accounts.values().copied().map(Some).collect();
                assert_eq!(hd.accounts, accounts, "{name}");
            }
            (None, None) => {}
            _ => panic!("{name}: only one has an HD chain"),
        }

        let legacy = &wallet.legacy;
        let dumped: BTreeMap<_, _> =
            dump.keys.iter().map(|entry| (entry.key.public_key(entry.compressed), entry)).collect();
        let hd = legacy.hd_pubkeys.iter().map(|key| &key.pubkey);
        let known: BTreeSet<_> =
            legacy.keys.keys().chain(hd).map(|key| key.as_bytes().to_vec()).collect();
        assert_eq!(dumped.keys().cloned().collect::<BTreeSet<_>>(), known, "{name}");
        for (pubkey, key) in &legacy.keys {
            assert_eq!(key.plain(), Some(&dumped[pubkey.as_bytes()].key), "{name}");
        }
        for key in &legacy.hd_pubkeys {
            let path = format!("m/44'/1'/{}'/{}/{}", key.account, key.change, key.index());
            assert_eq!(dumped[key.pubkey.as_bytes()].path.as_ref(), Some(&path), "{name}");
        }
        for (pubkey, meta) in &legacy.key_meta {
            // Core dumps 1 for a key without a time.
            assert_eq!(dumped[pubkey.as_bytes()].created, meta.created.max(1), "{name}");
        }
        let pool: BTreeSet<_> =
            legacy.pool.iter().map(|entry| entry.pubkey.as_bytes().to_vec()).collect();
        for (pubkey, entry) in &dumped {
            assert!(entry.role != KeyRole::Reserve || pool.contains(pubkey), "{name}");
        }
        let labels = |labels: &mut dyn Iterator<Item = &Vec<u8>>| {
            labels.cloned().collect::<BTreeSet<Vec<u8>>>()
        };
        let from_dump = labels(&mut dump.keys.iter().filter_map(|entry| match &entry.role {
            KeyRole::Labelled(label) => Some(label),
            _ => None,
        }));
        let from_book =
            labels(&mut wallet.address_book.values().filter_map(|entry| entry.label.as_ref()));
        assert!(from_dump.is_subset(&from_book), "{name}");
        assert!(from_dump.contains("tab\there and % and \u{e9}".as_bytes()), "{name}");

        let scripts: BTreeSet<_> = dump.scripts.iter().map(|entry| &entry.script).collect();
        assert!(legacy.scripts.iter().all(|script| scripts.contains(script)), "{name}");
    }
}

#[test]
fn watched_scripts_and_keys_are_kept() {
    let (wallet, truth) = load("bdb-watch");
    assert!(wallet.legacy.keys.is_empty());
    for info in list(&truth["rpc"]["getaddressinfo"]) {
        let script = unhex(text(&info["scriptPubKey"]));
        assert!(wallet.legacy.watch_scripts.contains(&script));
        assert!(wallet.legacy.script_meta.contains_key(&script));
    }
    let (wallet, _) = load("bdb-hd");
    assert_eq!((wallet.legacy.watch_scripts.len(), wallet.legacy.scripts.len()), (1, 2));
}

#[test]
fn a_wrong_passphrase_changes_nothing() {
    for name in ["desc-encrypted", "bdb-encrypted", "bdb-nonhd-encrypted"] {
        let mut wallet = CoreWallet::load(&dumped_records(name)).unwrap();
        let locked = wallet.clone();
        assert_eq!(wallet.unlock(b"wrong"), Err(UnlockError::WrongPassphrase), "{name}");
        assert_eq!(wallet, locked, "{name}");
        assert!(!wallet.is_unlocked(), "{name}");
    }
}

/// `raw` with the value of its first record of type `kind` changed.
fn change(raw: &RawWallet, kind: &[u8], edit: impl Fn(&mut Vec<u8>)) -> RawWallet {
    let mut raw = raw.clone();
    let at = raw.records.iter().position(|(key, _)| type_name(key.expose()).unwrap() == kind);
    let value = &mut raw.records[at.expect("a record of the kind")].1;
    let mut bytes = value.expose().to_vec();
    edit(&mut bytes);
    *value = SecretBytes::new(bytes);
    raw
}

fn with_record(raw: &RawWallet, kind: &str, value: &[u8]) -> RawWallet {
    with_keyed_record(raw, kind, &[], value)
}

/// `raw` with one record more, `rest` after the type name in its key.
fn with_keyed_record(raw: &RawWallet, kind: &str, rest: &[u8], value: &[u8]) -> RawWallet {
    let mut raw = raw.clone();
    let key = [&[kind.len() as u8], kind.as_bytes(), rest].concat();
    raw.records.push((SecretBytes::new(key), SecretBytes::new(value.to_vec())));
    raw
}

fn without_record(raw: &RawWallet, kind: &[u8]) -> RawWallet {
    let mut raw = raw.clone();
    let at = raw.records.iter().position(|(key, _)| type_name(key.expose()).unwrap() == kind);
    raw.records.remove(at.expect("a record of the kind"));
    raw
}

/// Bytes with their length before them.
fn sized(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).unwrap();
    match len {
        0..253 => [&[len as u8], bytes].concat(),
        _ => [&[0xfd][..], &len.to_le_bytes(), bytes].concat(),
    }
}

fn unmapped(wallet: &CoreWallet) -> Vec<(&str, &Reason)> {
    wallet.report.unmapped.iter().map(|r| (r.kind.as_str(), &r.reason)).collect()
}

/// `raw` with its first record of type `kind` again, under a key with one byte more: Core reads
/// over what follows a key.
fn again_with_a_longer_key(raw: &RawWallet, kind: &[u8]) -> RawWallet {
    let mut raw = raw.clone();
    let at = raw.records.iter().position(|(key, _)| type_name(key.expose()).unwrap() == kind);
    let (key, value) = raw.records[at.expect("a record of the kind")].clone();
    raw.records.push((SecretBytes::new([key.expose(), &[0]].concat()), value));
    raw
}

#[test]
fn damaged_ciphertext_is_told_from_a_wrong_passphrase() {
    let raw = dumped_records("desc-encrypted");
    let passphrase = truth("desc-encrypted")["wallet_passphrase"].as_str().unwrap().to_owned();
    // Byte 1 is in the first block of the encrypted key.
    let damaged = change(&raw, b"walletdescriptorckey", |bytes| bytes[1] ^= 1);
    let mut wallet = CoreWallet::load(&damaged).unwrap();
    assert_eq!(wallet.unlock(passphrase.as_bytes()), Err(UnlockError::DamagedKey));
    assert!(!wallet.is_unlocked());

    // A legacy key's ciphertext has a checksum, so the damage shows before the passphrase.
    let raw = change(&dumped_records("bdb-nonhd-encrypted"), b"ckey", |bytes| bytes[1] ^= 1);
    assert!(matches!(CoreWallet::load(&raw), Err(WalletError::Corrupt { .. })));

    // 1 (version 4, id 32, flag 1, size 1): in the seed's first block.
    let raw = change(&dumped_records("bdb-encrypted"), b"chdchain", |bytes| bytes[38] ^= 1);
    let passphrase = truth("bdb-encrypted")["wallet_passphrase"].as_str().unwrap().to_owned();
    let mut wallet = CoreWallet::load(&raw).unwrap();
    assert_eq!(wallet.unlock(passphrase.as_bytes()), Err(UnlockError::DamagedSeed));

    let rounds = |bytes: &mut Vec<u8>| {
        // crypted key (1 + 48), salt (1 + 8), method 4.
        bytes[62..66].copy_from_slice(&u32::MAX.to_le_bytes());
    };
    let raw = change(&dumped_records("bdb-encrypted"), b"mkey", rounds);
    let mut wallet = CoreWallet::load(&raw).unwrap();
    assert_eq!(
        wallet.unlock(passphrase.as_bytes()),
        Err(UnlockError::TooManyRounds(u32::MAX.into()))
    );
}

/// Core reads these by their bare name, so a longer key is another record: it must not set
/// anything, least of all the flags that decide which records may follow.
#[test]
fn a_longer_key_does_not_replace_what_core_reads_by_name() {
    let raw = dumped_records("bdb-hd");
    let mut want = CoreWallet::load(&raw).unwrap();
    want.report = Default::default();
    for kind in [
        "flags",
        "minversion",
        "version",
        "bestblock",
        "bestblock_nomerkle",
        "cj_salt",
        "ps_salt",
        "cj_pending_obs",
    ] {
        let raw = with_keyed_record(&raw, kind, &[0], &[0x7f; 32]);
        let mut wallet = CoreWallet::load(&raw).unwrap();
        assert!(matches!(unmapped(&wallet)[..], [(k, Reason::LongKey)] if k == kind));
        wallet.report = Default::default();
        assert_eq!(wallet, want, "{kind}");
    }
    let raw = with_keyed_record(&dumped_records("desc-mnemonic"), "flags", &[0], &[0; 8]);
    let raw = with_record(&raw, "defaultkey", &[0]);
    assert!(matches!(CoreWallet::load(&raw), Err(WalletError::LegacyRecord(_))));
}

#[test]
fn of_two_names_for_one_thing_core_reads_the_right_one() {
    let raw = dumped_records("bdb-hd");
    let first = CoreWallet::load(&raw).unwrap();
    // A locator: the writer's version, then the hashes. Core leaves `bestblock` empty.
    let raw = change(&raw, b"bestblock", |bytes| {
        *bytes = [&[0; 4][..], &[1], &[9; 32]].concat();
    });
    assert_eq!(CoreWallet::load(&raw).unwrap().best_block, [[9; 32]]);
    assert_ne!(first.best_block[0], [9; 32]);

    let raw = with_record(&raw, "ps_salt", &[8; 32]);
    assert_eq!(CoreWallet::load(&raw).unwrap().coinjoin.salt, first.coinjoin.salt);
    let raw = without_record(&raw, b"cj_salt");
    let salt = CoreWallet::load(&raw).unwrap().coinjoin.salt;
    assert_eq!(salt, Some(SecretBytes::new(vec![8; 32])));
}

#[test]
fn a_phrase_of_another_wallet_is_told() {
    let words = || SecretBytes::new(b"not the words of this wallet".to_vec());
    let (wallet, _) = load("desc-encrypted");
    let mut key = wallet.descriptors.values().find_map(|d| d.keys.first()).unwrap().clone();
    key.mnemonic = words();
    assert_eq!(key.phrase_matches(), Some(false));
    let (wallet, _) = load("bdb-encrypted");
    let mut chain = wallet.legacy.hd_chain.unwrap();
    chain.mnemonic = words();
    assert_eq!(chain.phrase_matches(), Some(false));
    let mut hd = load_dump("bdb-hd").hd.unwrap();
    hd.mnemonic = words();
    assert_eq!(hd.phrase_matches(), Some(false));
}

/// Changes the padding of a ciphertext that has its length before it, at `at`.
fn damage_padding(bytes: &mut [u8], at: usize) {
    let len = usize::from(bytes[at]);
    assert!((32..253).contains(&len));
    bytes[at + len - 16] ^= 1;
}

#[test]
fn a_damaged_phrase_does_not_unlock() {
    // After the encrypted key; after the version, the id, the flag and the encrypted seed.
    let descriptor = change(&dumped_records("desc-encrypted"), b"walletdescriptorckey", |bytes| {
        let phrase = 1 + usize::from(bytes[0]);
        damage_padding(bytes, phrase);
    });
    let chain = change(&dumped_records("bdb-encrypted"), b"chdchain", |bytes| {
        let phrase = 38 + usize::from(bytes[37]);
        damage_padding(bytes, phrase);
    });
    for (name, raw) in [("desc-encrypted", descriptor), ("bdb-encrypted", chain)] {
        let truth = truth(name);
        let mut wallet = CoreWallet::load(&raw).unwrap();
        let result = wallet.unlock(text(&truth["wallet_passphrase"]).as_bytes());
        assert_eq!(result, Err(UnlockError::DamagedSeed), "{name}");
    }
}

#[test]
fn any_master_key_the_passphrase_opens_will_do() {
    let raw = dumped_records("bdb-encrypted");
    let mkey = raw.records.iter().find(|(key, _)| type_name(key.expose()).unwrap() == b"mkey");
    let mut other = mkey.unwrap().1.expose().to_vec();
    // In the salt: crypted key (1 + 48), then its size.
    other[50] ^= 1;
    for id in [0u32, 99] {
        let raw = with_keyed_record(&raw, "mkey", &id.to_le_bytes(), &other);
        let mut wallet = CoreWallet::load(&raw).unwrap();
        assert_eq!(wallet.master_keys.len(), 2);
        let truth = truth("bdb-encrypted");
        wallet.unlock(text(&truth["wallet_passphrase"]).as_bytes()).unwrap();
        assert!(wallet.is_unlocked());
    }
}

#[test]
fn wallets_core_refuses_are_refused() {
    let descriptors = dumped_records("desc-mnemonic");
    let legacy = dumped_records("bdb-hd");
    let load = |raw: &RawWallet| CoreWallet::load(raw).unwrap_err();
    // The flags are read first, wherever they are, so a legacy record cannot come before them.
    let mut tampered = with_record(&descriptors, "defaultkey", &[0]);
    tampered.records.rotate_right(1);
    assert!(matches!(load(&tampered), WalletError::LegacyRecord(kind) if kind == "defaultkey"));
    let flags = change(&legacy, b"flags", |bytes| bytes[7] = 1);
    assert!(matches!(load(&flags), WalletError::UnknownFlags(_)));
    let version = change(&legacy, b"minversion", |bytes| bytes[3] = 1);
    assert!(matches!(load(&version), WalletError::TooNew(_)));
    for kind in [&b"key"[..], b"hdchain"] {
        let damaged = change(&legacy, kind, |bytes| bytes[40] ^= 1);
        assert!(matches!(load(&damaged), WalletError::Corrupt { .. }));
    }
    let unread = change(&descriptors, b"walletdescriptor", |bytes| bytes.truncate(9));
    assert!(matches!(load(&unread), WalletError::UnknownDescriptor));
    // Encrypted wallets without their `mkey`.
    let mut lost = dumped_records("bdb-encrypted");
    lost.records.retain(|(key, _)| type_name(key.expose()).unwrap() != b"mkey");
    assert!(matches!(load(&lost), WalletError::HdChainEncryption));
    let mut lost = dumped_records("bdb-nonhd-encrypted");
    lost.records.retain(|(key, _)| type_name(key.expose()).unwrap() != b"mkey");
    assert!(matches!(load(&lost), WalletError::MixedEncryption));
    // A plain key in an encrypted wallet.
    let mut mixed = dumped_records("bdb-nonhd-encrypted");
    let plain = dumped_records("bdb-nonhd").records;
    mixed
        .records
        .extend(plain.into_iter().find(|(key, _)| type_name(key.expose()).unwrap() == b"key"));
    assert!(matches!(load(&mixed), WalletError::MixedEncryption));
    // Two records of one key, and one master key's number twice.
    let mut twice = legacy.clone();
    twice.records.push(twice.records[3].clone());
    let last = legacy.records.len();
    assert!(matches!(load(&twice), WalletError::DuplicateRecord(at) if at == last));
    let twice = again_with_a_longer_key(&dumped_records("bdb-encrypted"), b"mkey");
    assert!(matches!(load(&twice), WalletError::Corrupt { kind, .. } if kind == "mkey"));
    let twice = again_with_a_longer_key(&legacy, b"hdchain");
    assert!(matches!(load(&twice), WalletError::Corrupt { kind, .. } if kind == "hdchain"));
    let twice = again_with_a_longer_key(&legacy, b"tx");
    assert!(matches!(load(&twice), WalletError::Corrupt { kind, .. } if kind == "tx"));
    let lost = without_record(&dumped_records("desc-nomnemonic"), b"walletdescriptor");
    assert!(matches!(load(&lost), WalletError::KeyWithoutDescriptor));
    let lost = change(&descriptors, b"activeinternalspk", |bytes| bytes.fill(9));
    assert!(matches!(load(&lost), WalletError::MissingActiveDescriptor));
    // Optional flags Core does not know are fine.
    let flags = change(&legacy, b"flags", |bytes| bytes[3] = 0x80);
    assert_eq!(CoreWallet::load(&flags).unwrap().flags, 1 << 31);
}

#[test]
fn records_without_a_place_are_listed() {
    let raw = dumped_records("bdb-hd");
    let first_new = raw.records.len();
    let raw = with_record(&raw, "nonesuch", &[1]);
    let raw = with_record(&raw, "acentry", &[1]);
    let raw = with_record(&raw, "wkey", &[1]);
    let raw = with_record(&raw, "purpose", &[]);
    let raw = with_record(&raw, "bad\x07name", &[]);
    let raw = change(&raw, b"orderposnext", |bytes| bytes.extend([0, 0]));
    let report = CoreWallet::load(&raw).unwrap().report;
    let kinds: Vec<_> = report.unmapped.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(kinds.len(), 6);
    assert!(kinds.contains(&"unnamed"));
    for unmapped in &report.unmapped {
        let want = match unmapped.kind.as_str() {
            "acentry" => Reason::Obsolete,
            "wkey" => Reason::OldKey,
            "orderposnext" => Reason::TrailingBytes(2),
            "purpose" => {
                assert!(matches!(unmapped.reason, Reason::Malformed(_)));
                continue;
            }
            _ => Reason::UnknownType,
        };
        assert_eq!(unmapped.reason, want);
        assert_eq!(unmapped.position >= first_new, unmapped.kind != "orderposnext");
    }
    // Of two active descriptors Core keeps the first.
    let raw = dumped_records("desc-mnemonic");
    let first = CoreWallet::load(&raw).unwrap();
    let mut raw = again_with_a_longer_key(&raw, b"activeexternalspk");
    raw.records.last_mut().unwrap().1 = first.active_internal.unwrap()[..].into();
    let wallet = CoreWallet::load(&raw).unwrap();
    assert_eq!(wallet.active_external, first.active_external);
    assert!(matches!(wallet.report.unmapped[1].reason, Reason::Contradicts(_)));
    // A transaction that is not the one its key names is dropped, and said to be.
    let raw = change(&dumped_records("bdb-hd"), b"tx", |bytes| bytes[0] ^= 4);
    let wallet = CoreWallet::load(&raw).unwrap();
    assert_eq!((wallet.txs.len(), wallet.report.unmapped.len()), (10, 1));
    // Cached keys of no descriptor, under the names they came with.
    let raw = dumped_records("desc-watch");
    let owner = [&[9; 32][..], &[0; 4]].concat();
    let raw = with_keyed_record(&raw, "walletdescriptorcache", &owner, &sized(&[2; 74]));
    let raw = with_keyed_record(&raw, "walletdescriptorlhcache", &owner, &sized(&[2; 74]));
    let wallet = CoreWallet::load(&raw).unwrap();
    let kinds: Vec<_> = unmapped(&wallet).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(kinds, ["walletdescriptorcache", "walletdescriptorlhcache"]);
}

#[test]
fn rare_records_go_where_core_puts_them() {
    let raw = dumped_records("bdb-nonhd");
    let first = CoreWallet::load(&raw).unwrap();
    let raw = with_keyed_record(&raw, "cscript", &[1; 20], &sized(&[0x51; 521]));
    let raw = with_keyed_record(&raw, "cscript", &[2; 20], &sized(&[0x51]));
    let raw = with_keyed_record(&raw, "watchs", &sized(&[0x52]), b"0");
    let destination = [sized(b"Xaddress"), sized(b"colour")].concat();
    let raw = with_keyed_record(&raw, "destdata", &destination, &sized(b"red"));
    let request = [sized(b"Xaddress"), sized(b"rr7")].concat();
    let raw = with_keyed_record(&raw, "destdata", &request, &sized(b"request"));
    let raw = with_keyed_record(&raw, "g_object", &[3; 32], b"object");
    let raw = with_keyed_record(&raw, "platform_data", &sized(b"name"), &sized(b"value"));
    // Core reads no value of a locked coin, and the first time of a coin listed twice.
    let coin = [[4; 32].as_slice(), &5u32.to_le_bytes()].concat();
    let raw = with_keyed_record(&raw, "lockedutxo", &coin, &[]);
    let since = |n: i64| [&coin[..], &n.to_le_bytes()].concat();
    let raw = with_record(&raw, "cj_pending_obs", &[vec![2], since(6), since(7)].concat());

    let wallet = CoreWallet::load(&raw).unwrap();
    let scripts = &wallet.legacy.scripts;
    assert_eq!(scripts.len(), first.legacy.scripts.len() + 1, "the short one only");
    assert!(scripts.contains(&vec![0x51]));
    assert_eq!(wallet.legacy.watch_scripts, first.legacy.watch_scripts);
    let entry = &wallet.address_book[&b"Xaddress"[..]];
    assert_eq!(entry.receive_requests[&b"7"[..]], b"request");
    assert_eq!(wallet.governance_objects[&[3; 32]], b"object");
    assert_eq!(wallet.platform_data[&b"name"[..]], b"value");
    let locked = wallet.locked_coins.last().unwrap();
    assert_eq!((locked.txid, locked.vout), ([4; 32], 5));
    assert_eq!(wallet.coinjoin.pending, BTreeMap::from([(([4; 32], 5), 6)]));
    let kinds: Vec<_> = unmapped(&wallet)
        .into_iter()
        .map(|(kind, reason)| {
            assert!(matches!(reason, Reason::Contradicts(_)), "{kind}");
            kind
        })
        .collect();
    assert_eq!(kinds, ["cscript", "cscript", "watchs", "destdata"]);
}

/// What a damaged length makes a reader ask for is not told: it can be a secret's bytes.
#[test]
fn no_error_has_bytes_of_a_secret() {
    let raw = dumped_records("bdb-hdseed");
    let seed = CoreWallet::load(&raw).unwrap().legacy.hd_chain.unwrap().seed;
    for length in [253, 254, 255] {
        let damaged = change(&raw, b"hdchain", |value| {
            let at = value.windows(seed.len()).position(|bytes| bytes == seed.expose()).unwrap();
            value[at - 1] = length;
        });
        let error = CoreWallet::load(&damaged).unwrap_err().to_string();
        for size in [2, 4, 8] {
            let mut number = [0; 8];
            number[..size].copy_from_slice(&seed.expose()[..size]);
            assert!(!error.contains(&u64::from_le_bytes(number).to_string()), "{length}");
        }
    }
}

#[test]
fn a_transaction_with_endless_texts_is_not_read() {
    let raw = dumped_records("bdb-nonhd");
    let count = CoreWallet::load(&raw).unwrap().txs.len();
    let with_texts = |raw: &RawWallet, pairs: u32| {
        let mut raw = raw.clone();
        // The first one that has not been given any.
        let is_tx = |key: &SecretBytes| type_name(key.expose()).unwrap() == b"tx";
        let mut txs = raw.records.iter_mut().filter(|(key, _)| is_tx(key)).map(|(_, value)| value);
        let value = txs.find(|value| value.expose().len() < 100_000).unwrap();
        let mut bytes = value.expose().to_vec();
        let at = bytes.windows(12).position(|bytes| bytes == b"\x0bfromaccount").unwrap();
        // From the count before its texts.
        bytes.truncate(at - 1);
        bytes.extend([0, 254]);
        bytes.extend(pairs.to_le_bytes());
        bytes.resize(bytes.len() + 2 * pairs as usize + 10, 0);
        *value = SecretBytes::new(bytes);
        raw
    };
    let wallet = CoreWallet::load(&with_texts(&raw, 4_000_001)).unwrap();
    assert_eq!(wallet.txs.len(), count - 1);
    let (_, reason) = unmapped(&wallet)[0];
    assert!(reason.to_string().contains("too many texts"), "{reason}");
    // Nor many that have too many together.
    let one = with_texts(&raw, 2_100_000);
    assert_eq!(CoreWallet::load(&one).unwrap().txs.len(), count);
    let error = CoreWallet::load(&with_texts(&one, 2_100_000)).unwrap_err().to_string();
    assert!(error.contains("its transactions have too many texts"), "{error}");
}

/// The value of a record that a damaged file has for a key.
#[test]
fn a_type_name_that_is_none_is_not_shown() {
    let raw = dumped_records("bdb-nonhd");
    let is_key = |key: &SecretBytes| type_name(key.expose()).unwrap() == b"key";
    let (_, secret) = raw.records.iter().find(|(key, _)| is_key(key)).unwrap();
    let mut odd = raw.clone();
    odd.records.push((secret.clone(), SecretBytes::new(vec![0])));
    let wallet = CoreWallet::load(&odd).unwrap();
    assert_eq!(wallet.report.unmapped[0].kind, "unnamed");
}

/// No cut of any record of any wallet panics, and a cut one never passes for the whole, unless
/// what is missing is what its absence means (an external pool key, an empty phrase) or is not
/// read at all (the value of a locked coin).
#[test]
fn cut_records_never_pass_for_the_whole() {
    for name in DESCRIPTOR_WALLETS.into_iter().chain(LEGACY_WALLETS) {
        for (key, value) in dumped_records(name).records {
            let (key, value) = (key.expose(), value.expose());
            let whole = decode(key, value).unwrap();
            assert_eq!(whole.trailing, 0, "{name}");
            let read = if type_name(key).unwrap() == b"lockedutxo" {
                0
            } else {
                value.len()
            };
            for end in 0..read {
                if let Ok(cut) = decode(key, &value[..end])
                    && value[end..].iter().any(|&b| b != 0)
                {
                    assert_ne!(cut.record, whole.record, "{name} at {end}");
                }
            }
            for end in 0..key.len() {
                if let Ok(cut) = decode(&key[..end], value) {
                    assert_ne!(cut.record, whole.record, "{name} at {end}");
                }
            }
        }
    }
}

#[test]
fn debug_output_has_no_secrets() {
    for name in ["desc-mnemonic", "desc-encrypted", "bdb-hd", "bdb-nonhd-encrypted"] {
        let (wallet, truth) = load(name);
        let mut printed = format!("{wallet:?}{:?}", dumped_records(name));
        if !wallet.is_descriptor_wallet() {
            printed += &format!("{:?}", load_dump(name));
        }
        if let Some(phrase) = truth["mnemonic"].as_str() {
            assert!(!printed.contains(phrase.split(' ').next().unwrap()), "{name}");
        }
        let descriptor_keys = wallet.descriptors.values().flat_map(|d| &d.keys).map(|k| &k.key);
        let mut keys = 0;
        for key in wallet.legacy.keys.values().chain(descriptor_keys).filter_map(StoredKey::plain) {
            let list = format!("{:?}", key.expose());
            assert!(!printed.contains(list.trim_matches(['[', ']'])), "{name}");
            keys += 1;
        }
        assert!(keys > 0, "{name}");
    }
    let locked = CoreWallet::load(&dumped_records("bdb-nonhd-encrypted")).unwrap();
    let printed = format!("{locked:?}");
    let master = locked.master_keys.values().map(|key| &key.crypted_key);
    let encrypted = locked.legacy.keys.values().filter_map(|key| match key {
        StoredKey::Encrypted(bytes) => Some(bytes),
        StoredKey::Plain(_) => None,
    });
    let ciphertexts: Vec<_> = master.chain(encrypted).collect();
    assert!(ciphertexts.len() > 1);
    for bytes in ciphertexts {
        let list = format!("{:?}", bytes.expose());
        assert!(!printed.contains(list.trim_matches(['[', ']'])));
    }
}

// ---- the SQLite file -----------------------------------------------------------------------

fn copy_of(name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let to = dir.path().join("wallet.dat");
    std::fs::copy(path(&format!("{name}.dat")), &to).unwrap();
    (dir, to)
}

#[test]
fn a_wallet_directory_is_read_by_its_wallet_dat() {
    let (dir, _) = copy_of("desc-watch");
    let before = std::fs::read(dir.path().join("wallet.dat")).unwrap();
    assert_eq!(read_file(dir.path()).unwrap(), dumped_records("desc-watch"));
    assert_eq!(std::fs::read(dir.path().join("wallet.dat")).unwrap(), before);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "nothing beside it");
}

/// A process does not see its own locks, so another one, which runs this same test, plays Core.
#[test]
fn a_wallet_core_has_open_is_refused() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    const WALLET: &str = "TEST_OPEN_WALLET";
    if let Some(path) = std::env::var_os(WALLET) {
        let core = rusqlite::Connection::open(path).unwrap();
        core.execute_batch("PRAGMA locking_mode = exclusive; BEGIN EXCLUSIVE; COMMIT").unwrap();
        eprintln!("open");
        let _ = std::io::stdin().read_line(&mut String::new());
        return;
    }
    let (_dir, file) = copy_of("desc-watch");
    let mut core = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", "a_wallet_core_has_open_is_refused"])
        .env(WALLET, &file)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(core.stderr.take().unwrap()).lines();
    assert!(lines.any(|line| line.unwrap() == "open"));
    let refused = read_file(&file);
    drop(core.stdin.take());
    assert!(core.wait().unwrap().success());
    assert!(matches!(refused, Err(WalletError::InUse)), "{refused:?}");
    assert!(read_file(&file).is_ok());
}

#[test]
fn a_file_that_grows_while_it_is_read_is_refused() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dump");
    std::fs::write(&path, format!("51 0\n#{}\n", "-".repeat(16 << 20))).unwrap();
    assert!(read(&path).is_ok());
    let stop = std::sync::atomic::AtomicBool::new(false);
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut file = std::fs::File::options().append(true).open(&path).unwrap();
            while !stop.load(relaxed) {
                file.write_all(b"#\n").unwrap();
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
        });
        let refused = (0..100).any(|_| matches!(read(&path), Err(WalletError::Changed)));
        stop.store(true, relaxed);
        assert!(refused);
    });
    assert!(read(&path).is_ok());
}

/// Core has its lock on the directory of a Berkeley DB wallet. A process does not see its own, so
/// another one, which runs this same test, plays Core.
#[cfg(unix)]
#[test]
fn a_wallet_in_a_directory_core_has_open_is_refused() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    use rustix::fs::{FlockOperation, fcntl_lock};

    const LOCK: &str = "TEST_LOCK_FILE";
    if let Some(path) = std::env::var_os(LOCK) {
        let lock = std::fs::File::options().write(true).open(path).unwrap();
        fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
        eprintln!("locked");
        let _ = std::io::stdin().read_line(&mut String::new());
        return;
    }
    let (dir, file) = copy_of("bdb-watch");
    let lock = dir.path().join(".walletlock");
    std::fs::write(&lock, "").unwrap();
    // As in a backup of hard links.
    let second = dir.path().join("second");
    std::fs::hard_link(&lock, &second).unwrap();
    assert!(read_file(&file).is_ok());
    let mut core = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", "a_wallet_in_a_directory_core_has_open_is_refused"])
        .env(LOCK, &lock)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(core.stderr.take().unwrap()).lines();
    assert!(lines.any(|line| line.unwrap() == "locked"));
    let two_names = read_file(&file);
    assert!(matches!(two_names, Err(WalletError::DirectoryInUse(_))), "{two_names:?}");
    std::fs::remove_file(second).unwrap();
    let refused = read_file(&file);
    let elsewhere = tempfile::tempdir().unwrap();
    let link = elsewhere.path().join("wallet.dat");
    std::fs::rename(&file, elsewhere.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("moved"), &file).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let through_link = read_file(&link);
    drop(core.stdin.take());
    assert!(core.wait().unwrap().success());
    assert!(matches!(refused, Err(WalletError::DirectoryInUse(of)) if of == dir.path()));
    let through_link = through_link.unwrap_err();
    assert!(matches!(through_link, WalletError::DirectoryInUse(_)), "{through_link}");
    assert!(read_file(&file).is_ok());

    // One that cannot be asked for its lock.
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    assert!(matches!(read_file(&file), Err(WalletError::DirectoryLock { .. })));
}

/// Each program has a lock of this kind on a file until it closes the file, by whatever name.
#[cfg(unix)]
#[test]
fn a_file_that_is_another_one_too_keeps_the_lock_of_this_process() {
    use std::process::Command;

    use rustix::fs::{FlockOperation, fcntl_lock};

    const PROBE: &str = "DASH_COREIMPORT_PROBE";
    let is_free = |path: &std::path::Path| {
        let file = std::fs::File::options().read(true).write(true).open(path).unwrap();
        fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive).is_ok()
    };
    if let Some(path) = std::env::var_os(PROBE) {
        assert!(!is_free(path.as_ref()));
        return;
    }
    let (dir, file) = copy_of("bdb-watch");
    let ours = dir.path().join("ours");
    // An empty journal would be passed over.
    std::fs::write(&ours, "x").unwrap();
    let ours_locked = std::fs::File::options().read(true).write(true).open(&ours).unwrap();
    fcntl_lock(&ours_locked, FlockOperation::NonBlockingLockExclusive).unwrap();
    let lock = dir.path().join(".walletlock");
    let link = |name: &std::path::Path, hard: bool| match hard {
        true => std::fs::hard_link(&ours, name).unwrap(),
        false => std::os::unix::fs::symlink(&ours, name).unwrap(),
    };
    let still_locked = || {
        let probe = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_file_that_is_another_one_too_keeps_the_lock_of_this_process"])
            .env(PROBE, &ours)
            .output()
            .unwrap();
        let said = String::from_utf8(probe.stdout).unwrap();
        assert!(probe.status.success() && said.contains("1 passed"), "{said}");
    };
    link(&lock, false);
    let refused = read_file(&file);
    assert!(matches!(refused, Err(WalletError::DirectoryLock { .. })), "{refused:?}");
    still_locked();
    std::fs::remove_file(&lock).unwrap();
    link(&lock, true);
    assert!(read_file(&file).is_ok());
    still_locked();
    std::fs::remove_file(&lock).unwrap();
    assert!(read_file(&file).is_ok());

    // The files that SQLite would look for, beside the wallet that a link leads to.
    let (wallet_dir, file) = copy_of("desc-watch");
    let linked = dir.path().join("linked.dat");
    std::os::unix::fs::symlink(&file, &linked).unwrap();
    let linked_dir = dir.path().join("linked");
    std::os::unix::fs::symlink(wallet_dir.path(), &linked_dir).unwrap();
    let files = [file, linked, linked_dir];
    for name in ["wallet.dat-journal", "wallet.dat-wal"] {
        for hard in [false, true] {
            let beside = wallet_dir.path().join(name);
            link(&beside, hard);
            for file in &files {
                let refused = read_file(file);
                assert!(matches!(refused, Err(WalletError::Container(_))), "{refused:?}");
                still_locked();
            }
            std::fs::remove_file(&beside).unwrap();
        }
    }
    for file in &files {
        assert!(read_file(file).is_ok());
    }
}

/// A log can have a part of the wallet.
#[test]
fn a_log_beside_a_wallet_is_refused_and_nothing_is_made() {
    let (dir, file) = copy_of("desc-watch");
    let other = dir.path().join("other");
    std::fs::write(&other, "x").unwrap();
    std::fs::write(dir.path().join("wallet.dat-wal"), "x").unwrap();
    let names = || {
        let names = std::fs::read_dir(dir.path()).unwrap().map(|entry| entry.unwrap().file_name());
        names.collect::<std::collections::BTreeSet<_>>()
    };
    let before = names();
    let refused = read_file(&file);
    assert_eq!(names(), before);
    assert!(matches!(refused, Err(WalletError::Container(_))), "{refused:?}");
    std::fs::hard_link(&other, dir.path().join("wallet.dat-shm")).unwrap();
    let refused = read_file(&file);
    assert_eq!(std::fs::read(&other).unwrap(), b"x");
    assert!(matches!(refused, Err(WalletError::Container(_))), "{refused:?}");
}

/// As on Unix, but Windows also refuses a lock to the process that has it on another handle.
#[cfg(windows)]
#[test]
fn a_wallet_in_a_directory_core_has_open_is_refused() {
    use std::os::windows::fs::symlink_file;

    let (dir, file) = copy_of("bdb-watch");
    let lock = dir.path().join(".walletlock");
    std::fs::write(&lock, "").unwrap();
    assert!(read_file(&file).is_ok());
    let core = std::fs::File::options().read(true).write(true).open(&lock).unwrap();
    core.try_lock().unwrap();
    let refused = read_file(&file);
    assert!(matches!(refused, Err(WalletError::DirectoryInUse(of)) if of == dir.path()));

    // `link` leads to the locked directory, which leads on to one without a lock.
    let elsewhere = tempfile::tempdir().unwrap();
    let link = elsewhere.path().join("wallet.dat");
    std::fs::rename(&file, elsewhere.path().join("moved")).unwrap();
    symlink_file(elsewhere.path().join("moved"), &file).unwrap();
    symlink_file(&file, &link).unwrap();
    let through_link = read_file(&link).unwrap_err();
    assert!(
        matches!(&through_link, WalletError::DirectoryInUse(of) if of == dir.path()),
        "{through_link}"
    );
    drop(core);
    assert!(read_file(&link).is_ok());

    // One link after the other, without an end.
    let circle = elsewhere.path().join("circle");
    symlink_file(&circle, &circle).unwrap();
    assert!(matches!(read_file(&circle), Err(e) if !matches!(e, WalletError::DirectoryInUse(_))));
}

#[test]
fn a_hot_journal_is_refused_not_ignored() {
    let (dir, file) = copy_of("desc-watch");
    let core = rusqlite::Connection::open(&file).unwrap();
    // A one-page cache spills the changed pages into the file before the commit.
    core.execute_batch("PRAGMA cache_size = 1; BEGIN; UPDATE main SET value = zeroblob(3000)")
        .unwrap();
    // What a crash leaves: the file and its journal as they are now.
    let crashed = tempfile::tempdir().unwrap();
    for name in ["wallet.dat", "wallet.dat-journal"] {
        std::fs::copy(dir.path().join(name), crashed.path().join(name)).unwrap();
    }
    drop(core);
    let result = read_file(crashed.path());
    assert!(matches!(result, Err(WalletError::UncleanShutdown)), "{result:?}");
    assert!(crashed.path().join("wallet.dat-journal").exists(), "not rolled back");

    // SQLite passes over an empty one, and does not open it.
    let (dir, file) = copy_of("desc-watch");
    let journal = dir.path().join("wallet.dat-journal");
    std::fs::write(&journal, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    assert_eq!(read_file(&file).unwrap(), dumped_records("desc-watch"));
}

/// What Core leaves if it is killed between two changes: it has its wallets open in SQLite's
/// exclusive mode, which clears the start of the journal and removes the journal at the close.
#[test]
fn a_journal_that_is_done_with_is_passed_over() {
    let (dir, file) = copy_of("desc-watch");
    let core = rusqlite::Connection::open(&file).unwrap();
    core.execute_batch(
        "PRAGMA locking_mode = exclusive; UPDATE main SET value = value || zeroblob(1)",
    )
    .unwrap();
    let killed = tempfile::tempdir().unwrap();
    for name in ["wallet.dat", "wallet.dat-journal"] {
        std::fs::copy(dir.path().join(name), killed.path().join(name)).unwrap();
    }
    drop(core);
    let journal = killed.path().join("wallet.dat-journal");
    let before = std::fs::read(&journal).unwrap();
    assert!(before.len() > 512 && before[..28] == [0; 28], "{}", before.len());
    let records = read_file(killed.path()).unwrap();
    assert_eq!(records, read_file(&file).unwrap());
    assert_ne!(records, dumped_records("desc-watch"));
    assert_eq!(std::fs::read(&journal).unwrap(), before);
}

/// A wallet of Core's and a file in write-ahead mode take turns at one name. SQLite would make files
/// beside the second.
#[test]
fn a_file_put_in_the_wallets_place_leaves_nothing_beside_it() {
    let (dir, file) = copy_of("desc-watch");
    let cores = std::fs::read(&file).unwrap();
    let mut log = cores.clone();
    log[18..20].fill(2);
    let next = tempfile::tempdir_in(dir.path().parent().unwrap()).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    let (mut read, mut refused) = (0, 0);
    let mut beside = std::collections::BTreeSet::new();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for bytes in [&log, &cores].into_iter().cycle() {
                if stop.load(relaxed) {
                    break;
                }
                let new = next.path().join("wallet.dat");
                std::fs::write(&new, bytes).unwrap();
                // Windows may refuse this while the file is open.
                let _ = std::fs::rename(&new, &file);
            }
        });
        let start = std::time::Instant::now();
        while (read < 100 || refused < 100) && start.elapsed().as_secs() < 60 {
            match read_file(&file) {
                Ok(_) => read += 1,
                Err(WalletError::Container(why)) if why.contains("write-ahead") => refused += 1,
                Err(_) => {}
            }
            let names = std::fs::read_dir(dir.path()).unwrap();
            beside.extend(names.map(|entry| entry.unwrap().file_name()));
        }
        stop.store(true, relaxed);
    });
    beside.remove(std::ffi::OsStr::new("wallet.dat"));
    assert!(beside.is_empty(), "{beside:?}");
    assert!(read >= 100 && refused >= 100, "{read} {refused}");
}

#[test]
fn a_table_that_is_not_cores_is_refused() {
    const CORES: &str = "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)";
    let dir = tempfile::tempdir().unwrap();
    let read = |name: &str, sql: &str| {
        let file = dir.path().join(name);
        rusqlite::Connection::open(&file).unwrap().execute_batch(sql).unwrap();
        read_file(&file)
    };
    assert_eq!(read("cores", CORES).unwrap().records, []);
    let after = |sql: &str| format!("{CORES}; {sql}");
    for (name, sql, want) in [
        (
            "view",
            "CREATE TABLE t(key, value); CREATE VIEW main AS SELECT key, value FROM t".to_owned(),
            "tables",
        ),
        ("generated", CORES.replace("value BLOB", "value AS (zeroblob(1 << 30))"), "tables"),
        ("check", CORES.replace("value BLOB", "value BLOB CHECK(length(value))"), "tables"),
        ("columns", CORES.replace("NULL)", "NULL, more BLOB)"), "tables"),
        ("none", CORES.replace("main", "other"), "tables"),
        ("index", after("CREATE INDEX i ON main(hex(value))"), "tables"),
        ("partial", after("CREATE INDEX a ON main(value) WHERE length(hex(value))"), "tables"),
        (
            "trigger",
            after("CREATE TRIGGER t AFTER INSERT ON main BEGIN DELETE FROM main; END"),
            "tables",
        ),
        ("another", after("CREATE TABLE other(key)"), "tables"),
        ("version", after("PRAGMA user_version = 1"), "schema version 1"),
        ("types", after("INSERT INTO main VALUES(1, 2)"), "not made of bytes"),
        ("log", format!("PRAGMA journal_mode = wal; {CORES}"), "write-ahead"),
    ] {
        match read(name, &sql) {
            Err(WalletError::Container(why)) => assert!(why.contains(want), "{name}: {why}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn files_that_are_no_wallet_are_refused() {
    let (_dir, file) = copy_of("desc-watch");
    let good = std::fs::read(&file).unwrap();
    for bytes in [&b""[..], b"SQLite format 3\0", &[0; 4096]] {
        std::fs::write(&file, bytes).unwrap();
        assert!(matches!(read_file(&file), Err(WalletError::NotAWallet)));
    }
    std::fs::write(&file, &good[..good.len() - 4096]).unwrap();
    assert!(matches!(read_file(&file), Err(WalletError::Container(_))));
    // The first page is a b-tree of the schema from byte 100.
    let mut damaged = good.clone();
    damaged[100..200].fill(0xff);
    std::fs::write(&file, damaged).unwrap();
    assert!(matches!(read_file(&file), Err(WalletError::Container(_))));
    assert!(matches!(read_file(Path::new("/nonexistent/wallet.dat")), Err(WalletError::File(_))));
}

#[test]
fn a_file_too_large_is_refused_unread() {
    for name in ["desc-watch", "bdb-watch"] {
        let (_dir, path) = copy_of(name);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len((1 << 30) + 1)
            .unwrap();
        assert!(matches!(read_file(&path), Err(WalletError::TooLarge(_))), "{name}");
        let hash = dash_coreimport::wallet::sha256_of(&path);
        assert!(matches!(hash, Err(WalletError::TooLarge(_))), "{name}");
    }
}

#[test]
fn a_record_dump_is_read_whole_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("records");
    let good = std::fs::read_to_string(path("bdb-watch.records")).unwrap();
    let read = |text: &str| {
        std::fs::write(&file, text).unwrap();
        assert!(matches!(read_file(&file), Err(WalletError::NotAWallet)));
        match dash_coreimport::wallet::read(&file) {
            Ok(Source::Records(raw)) => Ok(raw.records.len()),
            Err(WalletError::RecordDump(reason)) => Err(reason.to_string()),
            other => panic!("{other:?}"),
        }
    };
    let count = good.lines().count() - 3;
    assert_eq!(read(&good), Ok(count));
    let (body, checksum) = good.split_at(good.find("checksum,").unwrap());
    let last = body[..body.len() - 1].rfind('\n').unwrap() + 1;
    let resum = |body: &str| {
        let sum = sha256d::Hash::hash(body.as_bytes()).to_byte_array();
        let hex: String = sum.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{body}checksum,{hex}\n")
    };
    assert_eq!(resum(body), good);
    for (text, reason) in [
        (body.to_owned(), "Missing checksum"),
        (good.replace("checksum,", "checksum"), "Missing checksum"),
        ("BITCOIN_CORE_WALLET_DUMP,1\nformat".to_owned(), "Missing checksum"),
        (format!("{}{checksum}", &body[..last]), "Dumpfile checksum does not match. Computed "),
        (format!("{body}checksum,00\n"), "Checksum is not the correct size"),
        (format!("{body}checksum,no\n"), "Checksum is not the correct size"),
        (resum(&format!("{body}abc,00\n")), "Got a line that is not a record in hex"),
        (resum(&format!("{body}00,0g\n")), "Got a line that is not a record in hex"),
        (good.replacen("DUMP,1", "DUMP,,1", 1), "Unable to parse version ,1 as a uint32_t"),
        (good.replacen("DUMP,1", "DUMP,2", 1), "Dumpfile version is not supported."),
        (good.replacen("DUMP,", "DUMPS,", 1), "Dumpfile identifier record is incorrect. Got"),
        (good.replacen("format,", "form,", 1), "Dumpfile format record is incorrect. Got \"form\""),
    ] {
        let error = read(&text).unwrap_err();
        assert!(error.strip_prefix("Error: ").unwrap().starts_with(reason), "{error}");
    }
    // `createfromdump` makes a wallet of these kinds only.
    let error = read(&resum(&body.replacen("format,bdb", "format,other", 1))).unwrap_err();
    assert!(error.starts_with("Unknown wallet file format \"other\" provided."), "{error}");
    assert_eq!(read(&resum(&body.replacen("format,bdb", "format,sqlite", 1))), Ok(count));
    assert_eq!(read(good.trim_end()), Ok(count));
    assert_eq!(read(&resum(&format!("{body}00,\n,00\n00,00\n"))), Ok(count + 1));

    // Of the records with one key the last counts, as with Core.
    let twice = "BITCOIN_CORE_WALLET_DUMP,1\nformat,bdb\n01,0a\n02,0b\n01,0c\n03,0d\n01,0e\n02,\n";
    assert_eq!(read(&resum(twice)), Ok(3));
    let Source::Records(raw) = dash_coreimport::wallet::read(&file).unwrap() else {
        panic!("no records")
    };
    let kept = raw.records.iter().map(|(key, value)| [key.expose(), value.expose()].concat());
    assert!(kept.eq([[2, 0x0b], [3, 0x0d], [1, 0x0e]]));
}

#[test]
fn any_form_of_a_wallet_reads() {
    let records = |file: &str| match read(&path(file)).unwrap() {
        Source::Records(raw) => raw.records.len(),
        Source::Dump(_) => panic!("{file}"),
    };
    assert_eq!(records("bdb-hd.dat"), records("bdb-hd.records"));
    assert_eq!(read(&path("bdb-hd.dump")).unwrap(), Source::Dump(load_dump("bdb-hd")));
    for text in ["", "a word", "# a comment\n"] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wallet.dat");
        std::fs::write(&file, text).unwrap();
        assert!(matches!(read(&file), Err(WalletError::NotAWallet)));
        assert!(matches!(read(dir.path()), Err(WalletError::NotAWallet)));
    }
}

// ---- dumpwallet's text ---------------------------------------------------------------------

#[test]
fn a_dump_with_windows_line_ends_reads_the_same() {
    let text = std::fs::read_to_string(path("bdb-hd.dump")).unwrap();
    let windows = text.replace('\n', "\r\n");
    assert_eq!(dump::parse(windows.as_bytes()).unwrap(), load_dump("bdb-hd"));
}

#[test]
fn dump_lines_follow_importwallet() {
    use dash_coreimport::wallet::dump::DumpError;

    let dump = std::fs::read_to_string(path("bdb-nonhd.dump")).unwrap();
    let line = dump.lines().find(|line| line.contains("label=savings")).unwrap();
    let wif = line.split(' ').next().unwrap();
    let role = |rest: &str| {
        let dump = dump::parse(format!("{wif} 0 {rest}").as_bytes()).unwrap();
        dump.keys[0].role.clone()
    };
    let labelled = |label: &str| KeyRole::Labelled(label.as_bytes().to_vec());
    assert_eq!(role(""), labelled(""), "a key without a role gets an empty label");
    assert_eq!(role("label=a%20b reserve=1"), KeyRole::Reserve);
    assert_eq!(role("change=1 label=a"), labelled("a"));
    assert_eq!(role("label=a # label=b"), labelled("a"));
    // Core's escapes: arithmetic for what is not hex, and one that ends the label too soon.
    assert_eq!(role("label=%4G"), labelled("P"));
    assert_eq!(role("label=a%4"), labelled("a%4"));

    let parse = |text: String| dump::parse(text.as_bytes());
    let skipped = parse(format!("{wif} 0\nnonsense here\nword\n")).unwrap().skipped;
    assert_eq!(skipped.iter().map(|skip| skip.line).collect::<Vec<_>>(), [2, 3]);
    let many = parse(format!("{wif} 0\n{}", "word\n".repeat(10_003))).unwrap();
    assert_eq!((many.skipped.len(), many.more_skipped), (10_000, 3));
    assert_eq!(parse("# Wallet dump created by hand\n".into()), Err(DumpError::NotADump));
    let other = dump.lines().find(|line| line.contains("label=imported")).unwrap();
    let address = other.split(' ').find(|token| token.starts_with("addr=")).unwrap();
    assert_eq!(parse(format!("{wif} 0 # {address}")), Err(DumpError::WrongAddress(1)));

    let hd = std::fs::read_to_string(path("bdb-hd.dump")).unwrap();
    let seed = hd.lines().find(|line| line.starts_with("# HD seed: ")).unwrap();
    let damaged = hd.replace(seed, "# HD seed: 00");
    assert!(matches!(parse(damaged), Err(DumpError::HdSection(_))));
    assert!(matches!(parse(hd.replace(seed, "")), Err(DumpError::HdSection(_))));

    let key = dump::parse(format!("{wif} 0").as_bytes()).unwrap().keys.remove(0).key;
    let main = Base58CkString::encode(&[&[204], &key.expose()[..], &[1]].concat()).unwrap();
    let two = parse(format!("{wif} 0\n{} 0", main.as_str()));
    assert_eq!(two, Err(DumpError::MixedNetworks(2)));
}

#[test]
fn an_hd_section_says_all_or_nothing() {
    use dash_coreimport::wallet::dump::DumpError;

    let hd = std::fs::read_to_string(path("bdb-hd.dump")).unwrap();
    let parse = |text: &str| dump::parse(text.as_bytes());
    let whole = parse(&hd).unwrap().hd.unwrap();
    let missing = hd.replace("# End of dump", "# WARNING: ACCOUNT 1 IS MISSING!\n# End of dump");
    let accounts = parse(&missing).unwrap().hd.unwrap().accounts;
    assert_eq!(accounts.len(), whole.accounts.len() + 1);
    assert_eq!(accounts.last(), Some(&None));

    let external = hd.lines().find(|line| line.starts_with("# external chain")).unwrap();
    let internal = hd.lines().find(|line| line.starts_with("# internal chain")).unwrap();
    for damaged in [
        hd.replace(external, ""),
        hd.replace(internal, ""),
        hd.replace(external, &format!("{external}\n{external}")),
        hd.replace(external, "# external chain counter: +1"),
        hd.replace(internal, "# internal chain counter: many"),
    ] {
        assert!(matches!(parse(&damaged), Err(DumpError::HdSection(_))));
    }
    // What is left of a section whose seed is gone.
    let keys = std::fs::read_to_string(path("bdb-nonhd.dump")).unwrap();
    for left in [&format!("{external}\n{internal}"), "# mnemonic passphrase: x", "# mnemonic: x"] {
        let result = parse(&format!("{keys}{left}\n"));
        assert!(matches!(result, Err(DumpError::HdSection(_))), "{left}");
    }
}

#[test]
fn a_dump_time_in_doubt_is_unknown() {
    for (time, want) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2000-01-01T00:00:01Z", 946_684_801),
        ("2000-02-29T23:59:59Z", 951_868_799),
        ("1960-01-01T00:00:00Z", 0),
        ("1900-02-29T00:00:00Z", 0),
        ("2021-02-29T00:00:00Z", 0),
        ("2021-02-31T00:00:00Z", 0),
        ("2021-04-31T00:00:00Z", 0),
        ("2021-13-01T00:00:00Z", 0),
        ("2021-01-00T00:00:00Z", 0),
        ("2021-01-01T24:00:00Z", 0),
        ("2021-01-01T00:60:00Z", 0),
        ("2021-01-01T00:00:60Z", 0),
        ("+021-01-01T00:00:00Z", 0),
        ("2021-01-01 00:00:00Z", 0),
        ("0", 0),
    ] {
        let dump = dump::parse(format!("51 {time} script=1").as_bytes()).unwrap();
        assert_eq!(dump.scripts[0].created, want, "{time}");
    }
}
