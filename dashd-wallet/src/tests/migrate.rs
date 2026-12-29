//! A legacy wallet becomes descriptor wallets. The errors are those of Core's `wallet_migration.py`
//! and of `wallet/wallet.cpp`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use dash_signing::descriptor::{ParsedDescriptor, hex, multisig_script};
use dash_signing::key_io::{Key, encode_secret, hash160};
use dash_signing::secret::SecretBytes as KeyBytes;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    Birth, Converted, CreateOptions, DescriptorImport, KeyImport, LockState, Migrated, Pool,
    PubKeyInfo, Script, Wallet, WalletChain as _, WalletError, WalletImport, WalletKind,
    WalletLoader as _, WatchImport, flags, with_ops,
};

use super::encrypt::{FIRST, has, lock_state, names, opened, secret, unlock};
use super::export::START;
use super::import_plan::{assert_same, empty, live, needles};
use super::keys::{Log, key_io, shown};
use super::ledger::pay;
use super::legacy::{key, legacy};
use super::{
    KEYPOOL, State, code_and_text, config, create, create_keyed, load, service, service_with, text,
};
use crate::coins::mixing::SALT;
use crate::spk::legacy::p2pkh;
use crate::{Options, Result, ServiceConfig, WalletService, lock};

pub(super) const WATCHED: &str = "_watchonly";
pub(super) const SOLVABLE: &str = "_solvables";

fn multisig() -> Vec<u8> {
    multisig_script(1, &[5, 6].map(|byte| key(byte).pubkey().to_vec()))
}

fn p2sh(script: &[u8]) -> Script {
    [&[0xa9, 0x14][..], &hash160(script), &[0x87]].concat()
}

/// What Core puts before the names of the new wallets.
// Core: wallet/wallet.cpp:5009
fn prefix(name: &str) -> &str {
    match name {
        "" => "default_wallet",
        name => name,
    }
}

/// A legacy wallet with HD keys and a loose one, keys that it only watches, a multisig script of two
/// of these, which it does not watch, and payments.
pub(super) fn make_old(
    service: &WalletService,
    chain: &FakeChain,
    name: &str,
    passphrase: Option<&str>,
) -> Arc<dyn Wallet> {
    let options = CreateOptions {
        passphrase: passphrase.map(secret),
        ..legacy()
    };
    let wallet = service.create(name, options).expect("creates").wallet;
    if let Some(passphrase) = passphrase {
        unlock(&*wallet, passphrase).expect("unlocks");
    }
    let [loose, watched] = [1, 3].map(|byte| p2pkh(&key(byte).key_id()));
    with_ops(&*wallet, |ops| {
        ops.import_keys(&mut [(key(1), Birth::Time(500))].into_iter())?;
        let pubkeys = [3, 5, 6].map(|byte| PubKeyInfo {
            pubkey: key(byte).pubkey().to_vec(),
            origin: None,
        });
        ops.import_pubkeys(&pubkeys, false, false, 700)?;
        ops.import_script_pubkeys(Some("watched"), &[&watched], true, 700)?;
        ops.add_redeem_script(&multisig())?;
        ops.set_address_book(&p2sh(&multisig()), "known", None)
    })
    .expect("imports");
    chain.mine(vec![pay(31, &[(&loose, 70)]), pay(32, &[(&watched, 80)])]);
    wallet
}

/// [`make_old`] with some of all that a wallet can have, loaded from its file.
fn old_wallet(
    service: &WalletService,
    chain: &FakeChain,
    name: &str,
    passphrase: Option<&str>,
) -> Arc<dyn Wallet> {
    let wallet = make_old(service, chain, name, passphrase);
    live(chain, &*wallet);
    service.unload(wallet, None).expect("unloads");
    chain.set_time(START);
    load(service, name)
}

/// The descriptors that a wallet with the seed of [`hd`](super::hd) makes, and which of them are for
/// change.
fn own_descriptors() -> &'static [(String, bool, bool)] {
    static OWN: OnceLock<Vec<(String, bool, bool)>> = OnceLock::new();
    OWN.get_or_init(|| {
        let (_dir, service) = service();
        create_keyed(&service, "own");
        let plan = service.export("own").expect("exports");
        let of = |one: &DescriptorImport| (one.descriptor.clone(), one.active, one.internal);
        plan.descriptors.iter().map(|(one, _)| of(one)).collect()
    })
}

fn descriptor(text: &str, birth: Birth) -> (DescriptorImport, bool) {
    let io = key_io();
    let parsed = ParsedDescriptor::parse(text, &io, false).expect("a descriptor");
    let import = DescriptorImport {
        descriptor: parsed.to_known_secret_string(&io).to_string(),
        active: false,
        internal: false,
        range: None,
        next_index: None,
        timestamp: birth,
        label: None,
    };
    (import, false)
}

/// The wallets that a wallet of [`make_old`] becomes: what it only watches, and the script that it
/// does not even watch, go to wallets of their own.
pub(super) fn convert(name: &str, mut plan: WalletImport) -> Converted {
    assert!(plan.kind == WalletKind::Legacy && plan.encrypt_with.is_none());
    let births = plan.hd_key_times.drain(..).map(|(_, created)| created);
    let birth = Birth::Time(births.min().expect("HD keys"));
    for (text, active, internal) in own_descriptors() {
        let (mut import, _) = descriptor(text, birth);
        let counter = plan.hd_counters.iter().find(|counter| counter.internal == *internal);
        let made = counter.expect("a counter").next_index;
        let in_pool = plan.key_pool.iter().filter(|key| key.internal == *internal).count();
        let place = match active {
            true => (made, made - u32::try_from(in_pool).expect("a small pool")),
            false => (1, 0),
        };
        let int = |index: u32| i32::try_from(index).expect("a small index");
        import.range = Some((0, int(place.0)));
        import.next_index = Some(int(place.1));
        (import.active, import.internal) = (*active, *internal);
        plan.descriptors.push((import, true));
    }
    plan.hd_counters.clear();
    plan.key_pool.clear();
    for key in std::mem::take(&mut plan.keys) {
        let io = key_io();
        let secret = KeyBytes::new(&key.secret, io.secret_memory).expect("a key");
        let compressed = key.compressed;
        let wif = encode_secret(
            &Key {
                secret,
                compressed,
            },
            &io,
        );
        plan.descriptors.push(descriptor(&format!("pkh({})", *wif), key.birth));
    }
    let watched = std::mem::take(&mut plan.watch);
    let is_script = |watch: &WatchImport| matches!(watch, WatchImport::Script { .. });
    assert_eq!((watched.len(), watched.iter().filter(|one| is_script(one)).count()), (8, 4));
    let [third, fifth, sixth] = [3, 5, 6].map(|byte| hex(key(byte).pubkey()));
    // Without one, each new wallet has a random one.
    let salt: Vec<_> = plan.ext.iter().filter(|row| row.1 == SALT.as_bytes()).cloned().collect();
    assert_eq!(salt.len(), 1);
    let mut beside = |texts: &[String], script: &[u8]| {
        let is_its = |bytes: &[u8]| has(bytes, script);
        let (txs, others) = plan.txs.drain(..).partition(|tx| is_its(&tx.bytes));
        plan.txs = others;
        let entries = plan.address_book.drain(..).partition(|entry| entry.script == script);
        let address_book;
        (address_book, plan.address_book) = entries;
        WalletImport {
            flags: flags::DESCRIPTORS | flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET,
            descriptors: texts.iter().map(|text| descriptor(text, Birth::Time(700))).collect(),
            txs,
            address_book,
            ext: salt.clone(),
            order_pos_next: plan.order_pos_next,
            best_block: plan.best_block.clone(),
            birth_time: plan.birth_time,
            ..empty(WalletKind::Descriptor)
        }
    };
    let extra = vec![
        (
            format!("{}{WATCHED}", prefix(name)),
            beside(
                &[
                    format!("pkh({third})"),
                    format!("pk({third})"),
                    format!("pk({fifth})"),
                    format!("pk({sixth})"),
                ],
                &p2pkh(&key(3).key_id()),
            ),
        ),
        (
            format!("{}{SOLVABLE}", prefix(name)),
            beside(&[format!("sh(multi(1,{fifth},{sixth}))")], &p2sh(&multisig())),
        ),
    ];
    plan.kind = WalletKind::Descriptor;
    plan.flags |= flags::DESCRIPTORS;
    Converted {
        wallet: plan,
        extra,
    }
}

pub(super) fn migrate(
    service: &WalletService,
    name: &str,
    passphrase: Option<&str>,
) -> Result<Migrated> {
    let passphrase = passphrase.map(secret);
    service.migrate(name, passphrase.as_ref(), &mut |plan| Ok(convert(name, plan)))
}

/// What some wallets say together of addresses, coins and history.
pub(super) fn seen(wallets: &[&dyn Wallet]) -> State {
    let mut seen = State::new();
    for wallet in wallets {
        with_ops(*wallet, |ops| {
            let mut put = |what: String, text: String| {
                let before = seen.insert(what.clone(), text.clone());
                assert!(before.is_none_or(|before| before == text), "{what} differs");
            };
            put("last block".into(), format!("{:?}", ops.last_block()));
            ops.address_book(&mut |entry| {
                put(format!("address {:?}", entry.script), format!("{entry:?}"));
            });
            ops.txs_ordered(&mut |tx| {
                put(format!("tx {}", tx.tx.txid()), text(tx));
                true
            });
            ops.unspent_outpoints(&mut |tx, n| put(format!("coin {} {n}", tx.txid()), "".into()));
            for coin in ops.locked_coins() {
                put(format!("lock {coin:?}"), String::new());
            }
            Ok(())
        })
        .expect("reads");
    }
    seen
}

/// The addresses that come next, which stay so.
fn next_addresses(wallet: &dyn Wallet) -> Vec<Script> {
    let mut next = Vec::new();
    let undone = with_ops(wallet, |ops| {
        for pool in [Pool::External, Pool::Internal, Pool::External] {
            next.push(ops.reserve_destination(pool)?.script);
        }
        Err::<(), _>(WalletError::Misc("undone".into()))
    });
    assert_eq!(undone.map_err(code_and_text), Err((-1, "undone".into())));
    next
}

fn startup(chain: &FakeChain) -> Option<String> {
    chain.rw_setting("wallet").map(|list| list.replace(' ', ""))
}

fn backup_of(name: &str) -> String {
    format!("{name}_{START}.legacy.bak")
}

/// A chain whose clock stands, and a service over it whose loads can be made to fail.
struct Rig {
    dir: tempfile::TempDir,
    chain: Arc<FakeChain>,
    service: Arc<WalletService>,
    /// Called at each load, with the number of loads before it since it was set.
    at_load: Arc<Mutex<Option<AtLoad>>>,
    loads: Arc<AtomicUsize>,
}

type AtLoad = Arc<dyn Fn(usize) -> std::result::Result<(), String> + Send + Sync>;

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let chain = FakeChain::new();
        let (at_load, loads) = (Arc::new(Mutex::new(None::<AtLoad>)), Arc::default());
        let hook = (Arc::clone(&at_load), Arc::<AtomicUsize>::clone(&loads));
        let config = ServiceConfig {
            options: Arc::new(move |_| {
                let at_load = lock(&hook.0).clone();
                let before = hook.1.fetch_add(1, Ordering::SeqCst);
                at_load.map_or(Ok(()), |at_load| at_load(before))?;
                Ok(Options::default())
            }),
            ..config(dir.path())
        };
        Rig {
            service: WalletService::new(config, chain.clone()),
            dir,
            chain,
            at_load,
            loads,
        }
    }

    fn at_load(
        &self,
        f: impl Fn(usize) -> std::result::Result<(), String> + Send + Sync + 'static,
    ) {
        self.loads.store(0, Ordering::SeqCst);
        *lock(&self.at_load) = Some(Arc::new(f));
    }

    fn old_wallet(&self, passphrase: Option<&str>) -> State {
        let wallet = old_wallet(&self.service, &self.chain, "w", passphrase);
        opened(&*wallet).expect("opens")
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn unload(&self, name: &str) {
        let wallet = self.service.get(name).expect("is loaded");
        self.service.unload(wallet, None).expect("unloads");
    }

    /// The legacy wallet `w` is all that there is, with `files`, and is loaded or not.
    fn check(&self, what: &str, old: &State, is_loaded: bool, files: &[&str]) {
        assert_eq!(names(&self.path("w")), files, "{what}");
        assert_eq!(names(self.dir.path()), ["w"], "{what}");
        assert_eq!(startup(&self.chain).unwrap_or("[]".into()), "[]", "{what}");
        let loaded = self.service.wallets();
        assert_eq!(loaded.len(), usize::from(is_loaded), "{what}");
        drop(loaded);
        let wallet = match is_loaded {
            true => self.service.get("w").expect("is loaded"),
            false => load(&self.service, "w"),
        };
        assert_same(what, old, &opened(&*wallet).expect("opens"));
        drop(wallet);
        if !is_loaded {
            self.unload("w");
        }
    }
}

#[test]
fn a_legacy_wallet_becomes_descriptor_wallets() {
    for name in ["w", "", "in/side"] {
        for (passphrase, is_loaded) in [(None, true), (Some(FIRST), false), (Some(FIRST), true)] {
            becomes(name, passphrase, is_loaded);
        }
    }
}

fn becomes(name: &str, passphrase: Option<&str>, is_loaded: bool) {
    let Rig {
        dir,
        chain,
        service,
        ..
    } = Rig::new();
    let old = old_wallet(&service, &chain, name, passphrase);
    let (before, legacy) = (seen(&[&*old]), opened(&*old).expect("opens"));
    let next = next_addresses(&*old);
    let old_needles = {
        if let Some(passphrase) = passphrase {
            unlock(&*old, passphrase).expect("unlocks");
        }
        needles(&service.export(name).expect("exports"))
    };
    match is_loaded {
        true => drop(old),
        false => drop(service.unload(old, None).expect("unloads")),
    }

    let Migrated {
        wallet,
        extra,
        backup,
    } = migrate(&service, name, passphrase).expect("migrates");
    let wallets: Vec<_> = [&wallet].into_iter().chain(&extra).map(|one| &*one.wallet).collect();
    assert!(extra.iter().chain([&wallet]).all(|one| one.warnings.is_empty()));
    let extras = [WATCHED, SOLVABLE].map(|end| format!("{}{end}", prefix(name)));
    let found: Vec<_> = wallets.iter().map(|wallet| wallet.name()).collect();
    assert_eq!(found, [name, &extras[0], &extras[1]]);
    assert_eq!(service.wallets().len(), 3);
    assert_eq!(startup(&chain), Some(format!("[\"{}\",\"{}\"]", extras[0], extras[1])));
    assert!(wallets.iter().all(|wallet| wallet.kind() == WalletKind::Descriptor));
    assert_same(name, &before, &seen(&wallets));
    assert_eq!(next_addresses(wallets[0]), next);

    let its = dir.path().join(name);
    let base = its.file_name().filter(|_| !name.is_empty());
    let expected = backup_of(&base.map_or("default_wallet".into(), |base| base.to_string_lossy()));
    assert_eq!(backup, its.join(&expected));
    let files = names(&its);
    assert!(files.contains(&expected) && files.iter().all(|file| !file.contains("rdashd")));
    let has_secret = |file: &Path| {
        let bytes = fs::read(file).expect("reads");
        old_needles.iter().any(|needle| has(&bytes, needle))
    };
    let main = its.join("wallet.dat");
    assert_eq!(
        (has_secret(&main), has_secret(&backup)),
        (passphrase.is_none(), passphrase.is_none())
    );

    let locked = match passphrase {
        Some(_) => LockState::Locked,
        None => LockState::Unencrypted,
    };
    assert_eq!(lock_state(wallets[0]), locked);
    assert!(extra.iter().all(|one| lock_state(&*one.wallet) == LockState::Unencrypted));
    if let Some(passphrase) = passphrase {
        unlock(wallets[0], passphrase).expect("the same passphrase");
        assert!(unlock(wallets[0], "another").is_err());
    }
    // The backup is the legacy wallet, and all of the new ones load again.
    let again = service.restore(&backup, "again", None).expect("restores").wallet;
    assert_same(name, &legacy, &opened(&*again).expect("opens"));
    drop((wallet, extra));
    for name in [name, &extras[0], &extras[1]] {
        let wallet = service.get(name).expect("is loaded");
        service.unload(wallet, None).expect("unloads");
        load(&service, name);
    }
    let wallets = [name, &extras[0], &extras[1]].map(|name| service.get(name).expect("is loaded"));
    assert_same(name, &before, &seen(&wallets.each_ref().map(|wallet| &**wallet)));
}

/// The conversion sees the key pools full, as after Core's load. It gives none for the new wallet:
/// its load finds no key since the last backup, and fills them.
// Core: wallet/wallet.cpp:3543, wallet/walletdb.cpp:1041
#[test]
fn the_key_pools_are_full_before_and_after() {
    for passphrase in [None, Some(FIRST)] {
        let rig = Rig::new();
        let wallet = old_wallet(&rig.service, &rig.chain, "w", passphrase);
        if let Some(passphrase) = passphrase {
            unlock(&*wallet, passphrase).expect("unlocks");
        }
        with_ops(&*wallet, |ops| {
            let taken = ops.reserve_destination(Pool::Internal)?;
            ops.keep_destination(taken)
        })
        .expect("takes a key for change");
        let counter = |plan: &WalletImport| {
            let mut counters = plan.hd_counters.iter();
            counters.find(|counter| counter.internal).expect("a counter").next_index
        };
        let made = counter(&rig.service.export("w").expect("exports"));
        drop(wallet);
        let mut next = 0;
        let given = passphrase.map(secret);
        let migrated = rig.service.migrate("w", given.as_ref(), &mut |plan| {
            let in_pool = plan.key_pool.iter().filter(|key| key.internal).count();
            // The load of a locked wallet cannot fill them.
            let expected = KEYPOOL as usize - usize::from(passphrase.is_some());
            assert_eq!(in_pool, expected);
            assert_eq!(counter(&plan), made + u32::from(passphrase.is_none()));
            let mut converted = convert("w", plan);
            for (descriptor, _) in &mut converted.wallet.descriptors {
                if descriptor.active {
                    let end = descriptor.range.expect("a range").1;
                    descriptor.next_index = Some(end);
                    next = next.max(end);
                } else {
                    descriptor.timestamp = Birth::Time(0);
                }
            }
            Ok(converted)
        });
        let wallet = migrated.expect("migrates").wallet.wallet;
        let mut found = Vec::new();
        with_ops(&*wallet, |ops| {
            assert_eq!(ops.keys_left_since_backup(), 0);
            assert_eq!(ops.info().key_pool_size, KEYPOOL);
            ops.descriptors(false, &mut |descriptor, _| {
                assert_eq!(descriptor.timestamp == 0, !descriptor.active);
                found.extend(descriptor.next_index.filter(|_| descriptor.active));
            })
        })
        .expect("reads");
        assert!(found.len() == 2 && found.contains(&next));
        drop(wallet);
        rig.unload("w");
        let again = load(&rig.service, "w");
        let left = with_ops(&*again, |ops| Ok(ops.keys_left_since_backup())).expect("reads");
        assert_eq!(left, i64::from(KEYPOOL));
    }
}

/// Without an HD chain the new keys of the pool are random. The plan has their secrets, and the old
/// wallet does not keep them: it makes another one when it loads again.
#[test]
fn a_wallet_without_an_hd_chain_has_a_full_pool_too() {
    let rig = Rig::new();
    rig.service.import("w", legacy_plan()).expect("imports");
    let wallet = load(&rig.service, "w");
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    drop(wallet);
    let keys = |plan: &WalletImport| -> BTreeSet<Vec<u8>> {
        assert!(plan.hd_counters.is_empty());
        let io = key_io();
        let pubkey = |key: &KeyImport| {
            let secret = KeyBytes::new(&key.secret, io.secret_memory).expect("a key");
            let compressed = key.compressed;
            let key = Key {
                secret,
                compressed,
            };
            key.pubkey().to_vec()
        };
        let keys: BTreeSet<_> = plan.keys.iter().map(pubkey).collect();
        assert!(plan.key_pool.iter().all(|key| keys.contains(&key.pubkey)));
        keys
    };
    let before = rig.service.export("w").expect("exports");
    let mut given = BTreeSet::new();
    let failed = rig.service.migrate("w", None, &mut |plan| {
        assert_eq!(plan.key_pool.len(), before.key_pool.len() + 1);
        given = keys(&plan);
        Err(WalletError::Misc("on purpose".into()))
    });
    assert_eq!(failed.map(drop), Err(WalletError::Misc("on purpose".into())));
    let after = keys(&rig.service.export("w").expect("exports"));
    let before = keys(&before);
    assert_eq!((given.len(), after.len()), (before.len() + 1, before.len() + 1));
    assert_eq!(given.intersection(&after).cloned().collect::<BTreeSet<_>>(), before);
}

/// Each error of Core's comes in its order, and leaves the legacy wallet as it was.
#[test]
fn a_migration_that_is_refused_changes_nothing() {
    let refused = |service: &WalletService, name: &str, passphrase: Option<&str>| {
        migrate(service, name, passphrase).map(drop).map_err(code_and_text)
    };
    let rig = Rig::new();
    let none = rig.path("none").display().to_string();
    let missing = format!(
        "Wallet file verification failed. Failed to load database path '{none}'. Path does not \
         exist."
    );
    assert_eq!(refused(&rig.service, "none", None), Err((-4, missing)));

    let already = Err((-4, "Error: This wallet is already a descriptor wallet".to_owned()));
    let before = opened(&*create(&rig.service, "w")).expect("opens");
    assert_eq!(refused(&rig.service, "w", None), already);
    rig.check("a loaded one", &before, true, &["wallet.dat"]);
    rig.unload("w");
    assert_eq!(refused(&rig.service, "w", None), already);
    rig.check("one that is not", &before, false, &["wallet.dat"]);

    let decryption = "Error: Wallet decryption failed, the wallet passphrase ";
    let wrong = format!("{decryption}was not provided or was incorrect.");
    let with_null = format!(
        "{decryption}entered was incorrect. The passphrase contains a null character (ie - a zero \
         byte). If this passphrase was set with a version of this software prior to 25.0, please \
         try again with only the characters up to — but not including — the first null character."
    );
    for is_loaded in [true, false] {
        let rig = Rig::new();
        let old = rig.old_wallet(Some(FIRST));
        if !is_loaded {
            rig.unload("w");
        }
        let backup = backup_of("w");
        fs::create_dir(rig.path("w").join(&backup)).expect("creates");
        let error = Err((-4, "Error: Unable to make a backup of your wallet".to_owned()));
        assert_eq!(refused(&rig.service, "w", None), error, "before the passphrase");
        rig.check("no backup", &old, is_loaded, &[&backup, "wallet.dat"]);
        fs::remove_dir(rig.path("w").join(&backup)).expect("removes");
        for (passphrase, text) in [
            (None, &wrong),
            (Some(""), &wrong),
            (Some("wrong"), &wrong),
            (Some("wrong\0"), &with_null),
        ] {
            assert_eq!(refused(&rig.service, "w", passphrase), Err((-4, text.clone())));
            rig.check("a passphrase", &old, is_loaded, &[&backup, "wallet.dat"]);
        }
    }
}

/// What the caller makes of the wallet is not taken as it comes.
#[test]
fn a_conversion_that_is_refused_changes_nothing() {
    type Spoil = fn(&mut Converted);
    let watch_only = "Error: Failed to create new watchonly wallet";
    let cases: [(Spoil, &str); 8] = [
        (|to| to.wallet = legacy_plan(), "Wallet migration failed. The new wallet is a legacy one"),
        (|to| to.extra[1].1 = legacy_plan(), watch_only),
        (|to| to.extra[0].1.flags &= !flags::DISABLE_PRIVATE_KEYS, watch_only),
        (|to| to.extra[0].1.encrypt_with = Some(secret(FIRST)), watch_only),
        (
            |to| {
                let own = to.wallet.descriptors.pop().expect("the loose key");
                to.extra[1].1.descriptors.push(own);
            },
            watch_only,
        ),
        (|to| to.extra[1].0 = to.extra[0].0.clone(), "Wallet file creation failed: Wallet already"),
        (|to| to.extra[0].0 = "w".into(), "Wallet file creation failed: Failed to create database"),
        // Found by a load of the written file, the last of the three.
        (|to| to.wallet.flags |= 1 << 62, "Wallet migration failed. "),
    ];
    for (n, (spoil, text)) in cases.into_iter().enumerate() {
        let is_loaded = n % 2 == 0;
        let rig = Rig::new();
        let old = rig.old_wallet(None);
        if !is_loaded {
            rig.unload("w");
        }
        let migrated = rig.service.migrate("w", None, &mut |plan| {
            let mut converted = convert("w", plan);
            spoil(&mut converted);
            Ok(converted)
        });
        let (code, found) = code_and_text(migrated.map(drop).expect_err("is refused"));
        assert!(code == -4 && found.starts_with(text), "{n}: {found}");
        // The old wallet is loaded then, also when it was not before.
        rig.check(&found, &old, true, &[&backup_of("w"), "wallet.dat"]);
    }
}

fn legacy_plan() -> WalletImport {
    let mut plan = empty(WalletKind::Legacy);
    plan.keys.push(KeyImport {
        secret: key(9).secret().clone(),
        compressed: true,
        origin: None,
        birth: Birth::Genesis,
    });
    plan
}

/// The error of the conversion itself is the caller's, and a panic of it is one too.
#[test]
fn a_conversion_that_fails_changes_nothing() {
    let rig = Rig::new();
    let old = rig.old_wallet(None);
    let files = [&*backup_of("w"), "wallet.dat"];
    let fails = |convert: &mut dyn FnMut(WalletImport) -> Result<Converted>| {
        let failed = rig.service.migrate("w", None, convert).map(drop);
        code_and_text(failed.expect_err("fails"))
    };
    let own = WalletError::KeypoolRanOut("the caller's own".into());
    assert_eq!(fails(&mut |_| Err(own.clone())), (-12, "the caller's own".into()));
    rig.check("an error", &old, true, &files);
    assert_eq!(fails(&mut |_| panic!("on purpose")).0, -1);
    rig.check("a panic", &old, true, &files);

    // A wallet that is there keeps its name, whether it is loaded or not.
    for is_loaded in [true, false] {
        let extra = create(&rig.service, "w_solvables");
        let path = rig.path("w_solvables").display().to_string();
        match is_loaded {
            true => drop(extra),
            false => drop(rig.service.unload(extra, None).expect("unloads")),
        }
        let text = format!(
            "Wallet file creation failed: Failed to create database path '{path}'. Database \
             already exists."
        );
        assert_eq!(fails(&mut |plan| Ok(convert("w", plan))), (-4, text));
        assert_eq!(names(rig.dir.path()), ["w", "w_solvables"]);
        if is_loaded {
            rig.unload("w_solvables");
        }
        load(&rig.service, "w_solvables");
        rig.unload("w_solvables");
        fs::remove_dir_all(rig.path("w_solvables")).expect("removes");
        rig.check("a name that is taken", &old, true, &files);
    }
    migrate(&rig.service, "w", None).expect("migrates in the end");
}

/// The new wallets have the names by then. The legacy one comes back from its backup.
#[test]
fn a_load_that_fails_brings_the_legacy_wallet_back() {
    for which in 0..3 {
        for is_loaded in [true, false] {
            for passphrase in [None, Some(FIRST)] {
                let rig = Rig::new();
                let old = rig.old_wallet(passphrase);
                if !is_loaded {
                    rig.unload("w");
                }
                let main = rig.path("w/wallet.dat");
                let before = fs::read(&main).expect("reads");
                rig.at_load(move |n| {
                    if n != which {
                        return Ok(());
                    }
                    assert!(fs::read(&main).expect("reads") != before, "it is another file");
                    Err("on purpose".into())
                });
                let failed = migrate(&rig.service, "w", passphrase).map(drop);
                let text = "Wallet loading failed. on purpose".to_owned();
                assert_eq!(failed.map_err(code_and_text), Err((-4, text)));
                let what = format!("load {which}, {is_loaded}");
                rig.check(&what, &old, true, &[&backup_of("w"), "wallet.dat"]);
                migrate(&rig.service, "w", passphrase).expect("migrates in the end");
            }
        }
    }
}

/// The legacy wallet that does not load again is there, and the error says it.
#[test]
fn a_legacy_wallet_that_does_not_load_again() {
    let rig = Rig::new();
    let old = rig.old_wallet(None);
    rig.at_load(|n| match n {
        2 | 3 => Err(format!("load {n}")),
        _ => Ok(()),
    });
    let failed = migrate(&rig.service, "w", None).map(drop).map_err(code_and_text);
    let text = "Wallet loading failed. load 2\nWallet loading failed. load 3\nUnable to restore \
                backup of wallet.";
    assert_eq!(failed, Err((-4, text.to_owned())));
    rig.check("not loaded", &old, false, &[&backup_of("w"), "wallet.dat"]);

    // It was not loaded this time, and nothing was written yet.
    rig.at_load(|_| Err("load".into()));
    let mut refuse = |_| Err(WalletError::Wallet("the caller's own".into()));
    let failed = rig.service.migrate("w", None, &mut refuse).map(drop).map_err(code_and_text);
    let text = "the caller's own\nWallet loading failed. load\nUnable to restore backup of wallet.";
    assert_eq!(failed, Err((-4, text.to_owned())));
    rig.at_load(|_| Ok(()));
    rig.check("not loaded either", &old, false, &[&backup_of("w"), "wallet.dat"]);
}

/// Neither those of the legacy wallet nor those of the new one.
#[test]
fn no_secret_of_a_migration_in_a_log_or_an_error() {
    let rig = Rig::new();
    rig.old_wallet(Some(FIRST));
    let mut found = needles(&rig.service.export("w").expect("exports"));
    found.push(FIRST.into());
    let mut errors = String::new();
    let log = Log::of(|| {
        let given = secret(FIRST);
        let mut refuse = |convert: &mut dyn FnMut(WalletImport) -> Result<Converted>| {
            let refused = rig.service.migrate("w", Some(&given), convert).map(drop);
            errors += &format!("{:?}", refused.expect_err("is refused"));
        };
        refuse(&mut |_| Err(WalletError::Wallet("the caller's own".into())));
        refuse(&mut |plan| {
            let mut made = convert("w", plan);
            made.wallet.descriptors[0].0.descriptor.push('z');
            Ok(made)
        });
        refuse(&mut |plan| {
            let loose = &plan.keys[0];
            let loose = KeyImport {
                secret: loose.secret.clone(),
                compressed: loose.compressed,
                origin: None,
                birth: loose.birth,
            };
            let mut made = convert("w", plan);
            made.extra[0].1.keys.push(loose);
            Ok(made)
        });
        rig.at_load(|n| match n {
            2 => Err("on purpose".into()),
            _ => Ok(()),
        });
        refuse(&mut |plan| Ok(convert("w", plan)));
        rig.at_load(|_| Ok(()));
        let migrated = migrate(&rig.service, "w", Some(FIRST)).expect("migrates");
        errors += &format!("{migrated:?}");
        unlock(&*migrated.wallet.wallet, FIRST).expect("unlocks");
        found.extend(needles(&rig.service.export("w").expect("exports")));
        tracing::error!("the end");
    });
    let mut secrets = Vec::new();
    for needle in found {
        secrets.push((hex(&needle), hex(&needle)));
        if let Ok(text) = String::from_utf8(needle) {
            secrets.push((text.clone(), text));
        }
    }
    assert!(secrets.iter().any(|(_, text)| text.starts_with("tprv")));
    assert!(log.contains("the end") && log.contains("it is not migrated"));
    assert!(errors.contains("the caller's own") && errors.contains("on purpose"));
    assert_eq!(shown(&secrets, &log), [""; 0]);
    assert_eq!(shown(&secrets, &errors), [""; 0]);
}

/// Without a backup the new wallets are all that there is, so they stay.
#[test]
fn a_backup_that_is_gone_leaves_the_new_wallets() {
    let rig = Rig::new();
    rig.old_wallet(None);
    let backup = rig.path("w").join(backup_of("w"));
    rig.at_load(move |n| match n {
        2 => {
            fs::remove_file(&backup).expect("removes");
            Err("on purpose".into())
        }
        _ => Ok(()),
    });
    let failed = migrate(&rig.service, "w", None).map(drop).map_err(code_and_text);
    let (code, text) = failed.expect_err("fails");
    assert_eq!(code, -4);
    assert!(text.starts_with("Wallet loading failed. on purpose"), "{text}");
    assert!(text.ends_with("\nUnable to restore backup of wallet."), "{text}");
    assert!(rig.service.wallets().is_empty());
    for name in ["w", "w_watchonly", "w_solvables"] {
        assert_eq!(load(&rig.service, name).kind(), WalletKind::Descriptor);
    }
}

/// From start to end nobody else gets a wallet of the names, whatever of them is there.
#[test]
fn the_names_are_reserved() {
    let rig = Rig::new();
    rig.old_wallet(None);
    let elsewhere = rig.path("elsewhere");
    rig.service.get("w").expect("is loaded").backup(&elsewhere).expect("backs up");
    let refusals = Arc::new(Mutex::new(Vec::new()));
    let probe = {
        let (service, refusals) = (Arc::downgrade(&rig.service), Arc::clone(&refusals));
        move |when: String, name: &str| {
            let service = service.upgrade().expect("the service");
            let answers = [
                service.load(name, None).map(drop),
                service.create(name, legacy()).map(drop),
                service.import(name, empty(WalletKind::Descriptor)).map(drop),
                service.restore(&elsewhere, name, None).map(drop),
                migrate(&service, name, None).map(drop),
                service.export(name).map(drop),
            ];
            for (n, answer) in answers.into_iter().enumerate() {
                let answer = answer.map_err(code_and_text);
                lock(&refusals).push((format!("{when} {n}"), answer));
            }
        }
    };
    let at_load = probe.clone();
    rig.at_load(move |n| {
        // On a thread of its own, as others are.
        thread::scope(|scope| {
            scope.spawn(|| {
                at_load(format!("w {n}"), "w");
                // The wallets before this one are loaded and can be exported.
                if n == 0 {
                    at_load("solvables".into(), "w_solvables");
                }
            });
        });
        Ok(())
    });
    let migrated = rig.service.migrate("w", None, &mut |plan| {
        thread::scope(|scope| {
            scope.spawn(|| probe("conversion".into(), "w"));
        });
        Ok(convert("w", plan))
    });
    drop(migrated.expect("migrates"));
    let refusals = std::mem::take(&mut *lock(&refusals));
    assert_eq!(refusals.len(), 5 * 6);
    for (when, answer) in refusals {
        let (code, text) = answer.expect_err(&when);
        let expected: &[_] = match when.as_bytes()[when.len() - 1] {
            b'0' | b'1' | b'4' => &[(-4, "Wallet already loading.")],
            b'2' => &[
                (-36, "Wallet \"w\" already exists."),
                (-36, "Wallet \"w_solvables\" already exists."),
            ],
            // Core looks for the file first.
            b'3' => &[(-36, "Failed to restore wallet. Database file exists in ")],
            _ => &[(-18, "Requested wallet does not exist or is not loaded")],
        };
        let is_expected = expected.iter().any(|one| code == one.0 && text.starts_with(one.1));
        assert!(is_expected, "{when}: {code} {text}");
    }
    // They are free again.
    rig.unload("w");
    load(&rig.service, "w");
}

/// The wallets' directories stay locked for another node, though their files are closed in between.
#[test]
fn another_node_does_not_get_in_between() {
    let rig = Rig::new();
    let old = rig.old_wallet(None);
    let other = service_with(rig.dir.path(), FakeChain::new());
    let locked_out = Arc::new(move |name: &str| {
        let (code, text) = code_and_text(other.load(name, None).map(drop).expect_err(name));
        assert!(code == -4 && text.contains("Unable to obtain an exclusive lock"), "{text}");
    });
    let at_load = Arc::clone(&locked_out);
    rig.at_load(move |n| {
        if n > 2 {
            // The legacy wallet comes back.
            at_load("w");
            return Ok(());
        }
        ["w", "w_solvables", "w_watchonly"].iter().for_each(|name| at_load(name));
        match n {
            2 => Err("on purpose".into()),
            _ => Ok(()),
        }
    });
    let migrated = rig.service.migrate("w", None, &mut |plan| {
        locked_out("w");
        Ok(convert("w", plan))
    });
    assert!(migrated.is_err());
    lock(&rig.at_load).take();
    rig.check("it came back", &old, true, &[&backup_of("w"), "wallet.dat"]);
}

/// While a migration runs, a shutdown waits for its end, and leaves no migration half done.
#[test]
fn a_shutdown_waits_for_a_migration() {
    // The step at which the shutdown comes: at the conversion, or at the load of a new wallet.
    for step in [None, Some(0), Some(1), Some(2)] {
        let rig = Rig::new();
        let old = rig.old_wallet(None);
        let (ended, has_ended) = channel();
        let shut_down = {
            let (service, ended) = (Arc::downgrade(&rig.service), Mutex::new(Some(ended)));
            move || {
                let service = service.upgrade().expect("the service");
                let ended = lock(&ended).take().expect("once");
                let other = Arc::clone(&service);
                thread::spawn(move || {
                    other.shutdown().expect("shuts down");
                    drop(other);
                    ended.send(()).expect("somebody waits");
                });
                while service.load("none", None).map(drop).map_err(code_and_text)
                    != Err(code_and_text(dashd_wallet_api::ChainError::Stopped.into()))
                {
                    thread::yield_now();
                }
            }
        };
        let shut_down = Arc::new(shut_down);
        let at_load = Arc::clone(&shut_down);
        rig.at_load(move |n| {
            if Some(n) == step {
                at_load();
            }
            Ok(())
        });
        let migrated = rig.service.migrate("w", None, &mut |plan| {
            if step.is_none() {
                shut_down();
            }
            assert!(has_ended.try_recv().is_err());
            Ok(convert("w", plan))
        });
        let migrated = migrated.map(drop).map_err(code_and_text);
        has_ended.recv_timeout(Duration::from_secs(30)).expect("the shutdown ends");
        lock(&rig.at_load).take();
        let service = service_with(rig.dir.path(), rig.chain.clone());
        let wallet = load(&service, "w");
        if step == Some(2) {
            // The last load had begun.
            assert_eq!(migrated, Ok(()));
            assert_eq!(wallet.kind(), WalletKind::Descriptor);
            assert_eq!(names(rig.dir.path()), ["w", "w_solvables", "w_watchonly"]);
            continue;
        }
        assert_eq!(migrated, Err(code_and_text(dashd_wallet_api::ChainError::Stopped.into())));
        assert_same(&format!("{step:?}"), &old, &opened(&*wallet).expect("opens"));
        assert_eq!(names(rig.dir.path()), ["w"], "{step:?}");
        assert_eq!(names(&rig.path("w")), [&*backup_of("w"), "wallet.dat"], "{step:?}");
    }
}

/// The unload at the start waits for every handle, and a shutdown closes the file under them.
#[test]
fn a_shutdown_while_a_handle_holds_a_migration_up() {
    let rig = Rig::new();
    let old = rig.old_wallet(None);
    let handle = rig.service.get("w").expect("is loaded");
    let (ended, has_ended) = channel();
    let service = Arc::clone(&rig.service);
    let migrating = thread::spawn(move || {
        let migrated = migrate(&service, "w", None).map(drop).map_err(code_and_text);
        ended.send(migrated).expect("somebody waits");
    });
    while rig.service.get("w").is_some() {
        thread::yield_now();
    }
    let early = has_ended.recv_timeout(Duration::from_millis(100));
    assert!(early.is_err(), "it waits for the handle");
    rig.service.shutdown().expect("shuts down");
    let migrated = has_ended.recv_timeout(Duration::from_secs(30)).expect("it ends");
    let (code, _) = migrated.expect_err("there is no service any more");
    assert_eq!(code, -1);
    migrating.join().expect("ends");
    drop(handle);
    let service = service_with(rig.dir.path(), rig.chain.clone());
    assert_same("after it", &old, &opened(&*load(&service, "w")).expect("opens"));
}

/// The descriptor wallet makes the scan that the legacy one still owed.
#[test]
fn an_owed_scan_survives_a_migration() {
    for is_loaded in [true, false] {
        let rig = Rig::new();
        let wallet = old_wallet(&rig.service, &rig.chain, "w", None);
        let reservation = wallet.reserve_rescan(false).expect("is free");
        // As if the wallet had this key for the first time after the payment.
        let late = p2pkh(&key(2).key_id());
        rig.chain.set_time(START);
        rig.chain.mine(vec![pay(41, &[(&late, 90)])]);
        wallet.sync_with_chain().expect("syncs");
        with_ops(&*wallet, |ops| {
            ops.import_keys(&mut [(key(2), Birth::Time(START))].into_iter()).map(drop)
        })
        .expect("imports");
        let loaded = rig.service.loaded("w");
        loaded.locked(|ops| ops.owe_scan(START)).expect("writes");
        drop((loaded, reservation));
        let before = seen(&[&*wallet]);
        let paid = format!("tx {}", pay(41, &[(&late, 90)]).txid());
        assert!(!before.contains_key(&paid));
        drop(wallet);
        if !is_loaded {
            rig.unload("w");
        }
        let migrated = migrate(&rig.service, "w", None).expect("migrates");
        let extra = migrated.extra.iter().map(|one| &*one.wallet);
        let after = seen(&[&*migrated.wallet.wallet].into_iter().chain(extra).collect::<Vec<_>>());
        assert!(after.contains_key(&paid), "the scan was made");
        let blocks = |seen: &State| {
            seen.iter()
                .filter(|(key, text)| key.starts_with("tx ") && text.contains("Confirmed"))
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        };
        let expected: std::collections::BTreeSet<_> =
            blocks(&before).into_iter().chain([paid]).collect();
        assert_eq!(blocks(&after), expected.into_iter().collect::<Vec<_>>());
    }
}
