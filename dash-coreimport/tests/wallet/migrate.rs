//! `migratewallet` against what Core made of the same wallets.

use dash_coreimport::wallet::migrate::{MigrateError, convert};
use dash_coreimport::wallet::plan::from_wallet;
use dash_params::{ChainParamsBuilder, ChainSetup, Network, Release};
use dash_signing::key_io::{Destination, ExtKey, KeyIoParams, hash160};
use dash_signing::secret::SecretMemory;
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    AddressPurpose, Birth, Converted, HdCounter, KeyImport, KeyOrigin, PhraseImport, RootImport,
    WalletImport, WatchImport, flags,
};
use secp256k1::PublicKey;

use super::*;

pub(super) fn chain() -> ChainSetup {
    ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap()
}

pub(super) fn key_io(chain: &ChainSetup) -> KeyIoParams {
    let addr = &chain.addr_params;
    KeyIoParams {
        pubkey_address: addr.pubkey_addr,
        script_address: addr.script_addr,
        secret_key: addr.secret_key,
        ext_public_key: addr.ext_pubkey,
        ext_secret_key: addr.ext_secret,
        platform_hrp: None,
        secret_memory: &SecretMemory::HEAP,
    }
}

fn import(name: &str) -> WalletImport {
    let wallet = CoreWallet::load(&records(name)).unwrap();
    from_wallet(wallet, &chain(), None).unwrap().import
}

fn migrate(
    name: &str,
    legacy: WalletImport,
    phrase: Option<PhraseImport>,
) -> Result<Converted, MigrateError> {
    let chain = chain();
    let mut phrase = phrase;
    let mut phrase = || phrase.take().unwrap();
    convert(legacy, name, &chain, &key_io(&chain), KEYPOOL, NOW, &mut phrase)
}

const KEYPOOL: u32 = 40;

const NOW: i64 = 1_417_735_000;

/// What two wallets must have in common, in one order. Left out is what the wallet itself adds when
/// it is made or loaded: the CoinJoin salt of a new wallet, the flag for its cache of extended keys,
/// the birth of its new descriptors, the next index after the addresses it saw used, and the ranges,
/// which follow the size of the key pool.
fn content(import: &WalletImport) -> Vec<String> {
    let mut content = vec![
        format!("flags {:x}", import.flags & !flags::LAST_HARDENED_XPUB_CACHED),
        format!("version {}", import.version),
        format!("order {}", import.order_pos_next),
        format!("best block {:?}", import.best_block),
        format!("coins {:?}", import.locked_coins),
    ];
    content.extend(import.descriptors.iter().map(|(d, own)| {
        let birth = match d.timestamp {
            _ if *own => None,
            Birth::Genesis => Some(0),
            Birth::Time(time) => Some(time),
            Birth::Height(_) => unreachable!(),
        };
        let next = d.next_index.filter(|_| *own);
        format!("{} {} {} {birth:?} {next:?}", d.descriptor, d.active, d.internal)
    }));
    // Texts with secrets never show elsewhere; these are of throwaway wallets.
    content.extend(import.seed.iter().map(|seed| {
        let RootImport::MasterKey {
            secret,
            chain_code,
        } = &seed.root
        else {
            panic!("a master key")
        };
        let phrase = seed.phrase.as_ref();
        let phrase = phrase.map(|p| (p.mnemonic.as_bytes(), p.passphrase.as_bytes()));
        format!("seed {:?} {:?} {phrase:?}", &secret[..], &chain_code[..])
    }));
    content.extend(import.txs.iter().map(|tx| format!("{tx:?}")));
    content.extend(import.address_book.iter().map(|entry| format!("{entry:?}")));
    content.extend(import.dest_data.iter().map(|data| format!("{data:?}")));
    content.extend(
        import
            .ext
            .iter()
            .filter(|(table, ..)| !["imp_report", "cj_salt"].contains(&table.0))
            .map(|(table, key, value)| format!("{} {key:?} {value:?}", table.0)),
    );
    content.sort();
    content
}

#[test]
fn it_makes_the_wallets_core_makes() {
    for (name, extra) in [
        ("migrate-hd", &["migrate-hd_watchonly", "migrate-hd_solvables"][..]),
        ("migrate-loose", &[]),
        ("migrate-seed", &[]),
        ("migrate-watch", &["migrate-watch_solvables"]),
    ] {
        let phrase = import(name).seed.and_then(|seed| seed.phrase);
        let made = migrate(name, import(&format!("{name}.legacy")), phrase).unwrap();
        let names: Vec<_> = made.extra.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, extra);
        let made = made.extra.into_iter().chain([(name.to_owned(), made.wallet)]);
        for (name, made) in made {
            let core = import(&name);
            // The wallet itself keeps the birth it had, where Core reads one from its descriptors.
            if extra.contains(&name.as_str()) {
                assert_eq!(made.birth_time, core.birth_time, "{name}");
            }
            let (made, core) = (content(&made), content(&core));
            for (made, core) in made.iter().zip(&core) {
                assert_eq!(made, core, "{name}");
            }
            assert_eq!(made.len(), core.len(), "{name}");
        }
    }
}

/// [`content`] takes both for 0, but the import of a plan makes a 1 of [`Birth::Genesis`].
// Core: wallet/scriptpubkeyman.cpp:1954, :2081
#[test]
fn a_time_that_is_not_known_is_0() {
    for (name, extra) in [("migrate-hd", 2), ("migrate-loose", 0), ("migrate-watch", 1)] {
        let phrase = import(name).seed.and_then(|seed| seed.phrase);
        let mut legacy = import(&format!("{name}.legacy"));
        legacy.keys.iter_mut().for_each(|key| key.birth = Birth::Genesis);
        for watch in &mut legacy.watch {
            if let WatchImport::Script {
                birth,
                ..
            } = watch
            {
                *birth = Birth::Genesis;
            }
        }
        let made = migrate(name, legacy, phrase).unwrap();
        assert_eq!(made.extra.len(), extra, "{name}");
        for wallet in made.extra.iter().map(|(_, wallet)| wallet).chain([&made.wallet]) {
            let mut added = wallet.descriptors.iter().filter(|(_, own)| !own).peekable();
            assert!(added.peek().is_some(), "{name}");
            assert!(added.all(|(added, _)| added.timestamp == Birth::Time(0)), "{name}");
        }
    }
}

/// Imports a multisig of the key alone and says whether the migrated wallet has its origin.
fn a_multisig_has_the_origin(mut legacy: WalletImport, pubkey: &[u8]) -> bool {
    let script = [&[0x51, 33][..], pubkey, &[0x51, 0xae]].concat();
    let hashed = Destination::ScriptHash(hash160(&script)).script();
    let birth = Birth::Genesis;
    legacy.watch.push(WatchImport::RedeemScript {
        script,
        birth,
    });
    legacy.watch.push(WatchImport::Script {
        script: hashed,
        birth,
    });
    let made = migrate("w", legacy, None).unwrap();
    let wallets = made.extra.iter().map(|(_, wallet)| wallet).chain([&made.wallet]);
    let mut descriptors = wallets.flat_map(|wallet| &wallet.descriptors);
    descriptors.any(|(one, _)| one.descriptor.starts_with("sh(multi(1,[01020304/5]"))
}

/// Core infers a descriptor with the origins that the wallet has, also of others' keys.
#[test]
fn a_multisig_keeps_the_origins_of_its_keys() {
    let origin = KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![5],
    };
    let mut legacy = import("migrate-hd.legacy");
    let Some(RootImport::Seed(seed)) = legacy.seed.as_ref().map(|seed| &seed.root) else {
        panic!("no seed");
    };
    let master = ExtKey::from_seed(seed.as_bytes(), &SecretMemory::HEAP).unwrap();
    let pubkey = |key: &ExtKey| key.secret.with(PublicKey::from_secret_key).unwrap().serialize();
    let theirs = pubkey(&master);
    legacy.watch.push(WatchImport::Origin {
        pubkey: theirs.to_vec(),
        origin: origin.clone(),
    });
    assert!(a_multisig_has_the_origin(legacy, &theirs));

    // The key came to the wallet as a loose one before its chain made it.
    let mut legacy = import("migrate-hd.legacy");
    let hardened = [44, 1, 0].map(|step| step | 1 << 31);
    let path = hardened.into_iter().chain([0, 0]);
    let key = path.fold(master, |key, step| key.derive(step).unwrap());
    legacy.keys.push(KeyImport {
        secret: Secure::from_slice(key.secret.bytes()),
        compressed: true,
        origin: Some(origin),
        birth: Birth::Genesis,
    });
    assert!(a_multisig_has_the_origin(legacy, &pubkey(&key)));
}

#[test]
fn the_wallet_keeps_its_own_salt_and_the_new_ones_have_none() {
    let legacy = import("migrate-hd.legacy");
    let salt = |import: &WalletImport| {
        let row = import.ext.iter().find(|(table, ..)| table.0 == "cj_salt");
        row.map(|(.., value)| value.clone())
    };
    let before = salt(&legacy);
    let made = migrate("", legacy, None).unwrap();
    assert!(before.is_some() && salt(&made.wallet) == before);
    let names: Vec<_> = made.extra.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["default_wallet_watchonly", "default_wallet_solvables"]);
    assert!(made.extra.iter().all(|(_, wallet)| salt(wallet).is_none() && wallet.seed.is_none()));
}

/// The key pool is part of the counters, so new addresses come after everything handed out.
#[test]
fn new_addresses_come_after_the_old_ones() {
    let mut legacy = import("migrate-hd.legacy");
    legacy.hd_counters = vec![
        HdCounter {
            account: 0,
            internal: false,
            next_index: 1500,
        },
        HdCounter {
            account: 0,
            internal: true,
            next_index: 30,
        },
    ];
    let made = migrate("w", legacy, None).unwrap().wallet;
    assert!(made.hd_counters.is_empty() && made.key_pool.is_empty() && made.keys.is_empty());
    let ranged = made.descriptors.iter().filter_map(|(d, own)| Some((d, *own, d.range?)));
    let ranged: Vec<_> = ranged
        .map(|(d, own, range)| {
            (d.descriptor.starts_with("combo("), own, d.active, d.internal, range, d.next_index)
        })
        .collect();
    assert_eq!(
        ranged,
        [
            (true, false, false, false, (0, 1500), Some(0)),
            (true, false, false, false, (0, 40), Some(0)),
            (false, true, true, false, (0, 1500), Some(1500)),
            (false, true, true, true, (0, 40), Some(30)),
            (false, true, false, false, (0, 40), Some(0)),
        ]
    );
}

#[test]
fn what_core_refuses_is_refused() {
    let refusal = |legacy| migrate("w", legacy, None).err().unwrap();
    assert_eq!(refusal(import("migrate-hd")), MigrateError::NotLegacy);

    let mut legacy = import("migrate-hd.legacy");
    let mut second = legacy.hd_counters[0];
    second.account = 1;
    legacy.hd_counters.push(second);
    assert_eq!(refusal(legacy), MigrateError::Accounts(2));

    // A transaction and an address that no new wallet has.
    let mut legacy = import("migrate-hd.legacy");
    let foreign = import("migrate-watch.legacy").txs.remove(0);
    legacy.txs.push(foreign);
    assert!(matches!(refusal(legacy), MigrateError::Transaction(_)));

    let mut legacy = import("migrate-hd.legacy");
    let mut entries = legacy.address_book.iter_mut();
    let payee = entries.find(|entry| entry.label.as_deref() == Some("a payee")).unwrap();
    payee.purpose = Some(AddressPurpose::Receive);
    assert_eq!(refusal(legacy), MigrateError::AddressBook);
}

/// What the address book has beside a label goes with its address, which Core drops too.
#[test]
fn data_of_an_address_that_leaves_is_dropped() {
    let mut legacy = import("migrate-hd.legacy");
    let made = migrate("w", import("migrate-hd.legacy"), None).unwrap();
    let watched = &made.extra[0].1.address_book;
    let label = Some("by address".to_owned());
    let left = watched.iter().find(|entry| entry.label == label).unwrap().script.clone();
    let stays = made.wallet.address_book[0].script.clone();
    for script in [&left, &stays] {
        legacy.dest_data.push((script.clone(), "rr7".to_owned(), b"request".to_vec()));
    }
    let made = migrate("w", legacy, None).unwrap().wallet;
    let requests: Vec<_> = made.dest_data.iter().filter(|(_, key, _)| key == "rr7").collect();
    assert!(matches!(requests[..], [(script, ..)] if *script == stays));
    assert!(made.address_book.iter().all(|entry| entry.script != left));
}

#[test]
fn a_wallet_that_makes_a_seed_is_born_by_then() {
    let phrase = || import("migrate-loose").seed.unwrap().phrase;
    let mut legacy = import("migrate-loose.legacy");
    (legacy.keys, legacy.txs, legacy.address_book) = Default::default();
    legacy.birth_time = None;
    let made = migrate("w", legacy, phrase()).unwrap().wallet;
    assert_eq!((made.birth_time, made.descriptors.len()), (Some(NOW), 3));

    let legacy = import("migrate-loose.legacy");
    let before = legacy.birth_time;
    assert!(before.is_some_and(|time| time < NOW));
    assert_eq!(migrate("w", legacy, phrase()).unwrap().wallet.birth_time, before);
}

/// Neither can come from a wallet file.
#[test]
fn what_no_wallet_has_is_refused() {
    let refusal = |legacy| migrate("w", legacy, None).err().unwrap();
    let mut legacy = import("migrate-hd.legacy");
    legacy.flags |= flags::DISABLE_PRIVATE_KEYS;
    assert_eq!(refusal(legacy), MigrateError::NoSecrets);

    let mut legacy = import("migrate-hd.legacy");
    legacy.hd_counters[0].next_index = 1 << 30;
    assert!(matches!(refusal(legacy), MigrateError::TooManyKeys(count) if count >= 1 << 30));
}
