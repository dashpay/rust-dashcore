//! A wallet that does not load, or not unlock, gives its secret keys to a new one.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use dash_signing::key_io::{decode_secret, encode_ext_pubkey};
use dashd_wallet_api::{
    Birth, CreateOptions, HdSecrets, IsMine, KeyId, LockState, Pool, RootImport, Script,
    SecretBytes, SeedImport, Wallet, WalletError, WalletImport, WalletLoader as _, with_ops,
};
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;

use super::encrypt::{FIRST, SECOND, WIF, has, lock_state, needles, secret, unlock};
use super::imports::{dashd, import, requests};
use super::keys::{descriptors, hex, key_io};
use super::legacy::{Line, again, dump, key, legacy, no_chain, secrets, seeded, service_with};
use super::registry::other_hd;
use super::{
    KEYPOOL, ahead, blank, code_and_text, create, create_keyed, hd, label, load, params, service,
    set_label,
};
use crate::export::seed_of;
use crate::keys::Keystore;
use crate::keys::record::{has_only_master, phrase_seed, wallet_id};
use crate::{HdDefaults, WalletService};

// `the_ranges_go_on_where_they_were` gives out more addresses than a new pool has.
const _: () = assert!(KEYPOOL < 9);

const KIND: &str =
    "The file does not say rightly of which kind the wallet was: the new one is a descriptor";

/// A label's script.
const FRIEND: &[u8] = b"a friend's script";

/// Whether these are the lines, each by a part of it.
fn say(notes: &[String], parts: &[&str]) -> bool {
    let has = |(note, part): (&String, &&str)| note.contains(part);
    notes.len() == parts.len() && notes.iter().zip(parts).all(has)
}

/// The new wallet `new` from what is left of `w`, unlocked, and the lines about it without that of
/// the address book.
pub(super) fn recover(
    service: &WalletService,
    passphrase: Option<&str>,
) -> Result<(Arc<dyn Wallet>, Vec<String>), WalletError> {
    let mut asked = 0;
    let recovered = service.recover("w", &mut || {
        asked += 1;
        Ok(secret(passphrase.unwrap_or_default()))
    })?;
    assert_eq!(asked, 1);
    service.import("new", recovered.plan)?;
    let wallet = load(service, "new");
    let state = match passphrase {
        Some(_) => LockState::Locked,
        None => LockState::Unencrypted,
    };
    assert_eq!(lock_state(&*wallet), state);
    if let Some(passphrase) = passphrase {
        unlock(&*wallet, passphrase)?;
    }
    let (book, notes): (Vec<_>, Vec<_>) =
        recovered.notes.into_iter().partition(|note| note.starts_with("The address book is as"));
    assert!(book.len() == 1 || label(&*wallet, FRIEND).is_none());
    Ok((wallet, notes))
}

/// The descriptors with their secret keys, without their times.
fn keys_of(wallet: &dyn Wallet) -> BTreeSet<String> {
    let Value::Array(all) = descriptors(wallet, true) else {
        panic!("an array");
    };
    all.iter().map(|one| without(one, &["timestamp"])).collect()
}

/// An object's text without some of its keys. The others are sorted, whatever order `serde_json`
/// keeps.
fn without(object: &Value, keys: &[&str]) -> String {
    let mut sorted: BTreeMap<_, _> = object.as_object().expect("an object").iter().collect();
    sorted.retain(|key, _| !keys.contains(&key.as_str()));
    serde_json::to_string(&sorted).expect("JSON")
}

/// Their strings alone.
pub(super) fn strings_of(wallet: &dyn Wallet) -> BTreeSet<String> {
    let Value::Array(all) = descriptors(wallet, true) else {
        panic!("an array");
    };
    all.iter().map(|one| one["desc"].as_str().expect("a string").to_owned()).collect()
}

fn owns_all(wallet: &dyn Wallet, scripts: &[Script]) -> bool {
    with_ops(wallet, |ops| {
        Ok(scripts.iter().all(|script| ops.is_mine(script) == IsMine::SPENDABLE))
    })
    .expect("reads")
}

fn edit(dir: &Path, sql: &str) {
    let conn = Connection::open(dir.join("w/wallet.dat")).expect("opens");
    conn.execute_batch(sql).expect(sql);
}

fn copy_of(from: &Path) -> (TempDir, Arc<WalletService>) {
    let (dir, service) = service();
    fs::create_dir(dir.path().join("w")).expect("makes it");
    fs::copy(from.join("w/wallet.dat"), dir.path().join("w/wallet.dat")).expect("copies");
    (dir, service)
}

/// A closed wallet `w` with a seed, other keys, a label and a used address, and its descriptors.
fn whole(encrypted: bool) -> (TempDir, BTreeSet<String>, Vec<Vec<u8>>) {
    let (dir, service) = service();
    let wallet = create_keyed(&service, "w");
    for mut json in requests(&dashd(), "keys").into_iter().take(4) {
        // New addresses come from the seed.
        json["active"] = false.into();
        import(&*wallet, &json).expect("imports");
    }
    set_label(&*wallet, FRIEND, "friend").expect("writes");
    // The new wallet's pools are full.
    with_ops(&*wallet, |ops| {
        ops.new_destination("", None)?;
        ops.top_up(None)
    })
    .expect("an address");
    let (before, needles) = (keys_of(&*wallet), needles(&service.loaded("w")));
    if encrypted {
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
    }
    drop(wallet);
    service.shutdown().expect("closes");
    (dir, before, needles)
}

/// The accounts of another seed beside this wallet's.
fn swap_accounts(dir: &Path) {
    let (words, passphrase) = (hd().mnemonic, other_hd().passphrase);
    let mut other = Keystore::empty(false, &params())
        .with_mnemonic(words.as_bytes(), passphrase.as_bytes(), hd().mnemonic_bits)
        .expect("the other's");
    let conn = Connection::open(dir.join("w/wallet.dat")).expect("opens");
    let flags = conn.query_row("SELECT value FROM meta WHERE key = 'flags'", (), |row| row.get(0));
    let mut keys = Keystore::read(&conn, u64::from_le_bytes(flags.expect("reads"))).expect("reads");
    keys.swap_accounts(&mut other);
    keys.write(&conn).expect("writes");
}

#[test]
fn edited_public_data_loses_no_key() {
    let edits: [(&str, &[&str]); 18] = [
        ("", &[]),
        ("swap", &[]),
        ("DELETE FROM scripts", &[]),
        ("UPDATE descriptors SET xpubs = x''", &[]),
        ("UPDATE descriptors SET range_end = 9000000000000 WHERE range_end = 1", &[]),
        ("UPDATE descriptors SET secret_key_ids = x''", &[]),
        ("UPDATE descriptors SET internal = NULL WHERE internal = 0", &[]),
        ("DELETE FROM scripts; UPDATE descriptors SET active = 0", &[]),
        ("UPDATE descriptors SET id = randomblob(32)", &[]),
        ("UPDATE descriptors SET backing_account = 0, backing_chain = 0", &[]),
        (
            "DELETE FROM descriptors WHERE backing_chain IS NOT NULL AND internal IS NULL",
            &["was not in the file"],
        ),
        (
            "INSERT INTO descriptors SELECT zeroblob(32), descriptor, range_start, range_end,
                 next_index, created, active, internal, label, backing_account, backing_chain,
                 xpubs, secret_key_ids FROM descriptors WHERE internal = 1",
            &["is there twice"],
        ),
        ("UPDATE meta SET value = zeroblob(8)", &[KIND]),
        ("DELETE FROM meta", &[KIND]),
        ("DROP TABLE imported", &["The table imported cannot be read"]),
        ("INSERT INTO txs SELECT x'00', x'00', 3, NULL, NULL, NULL, 0, 0, 0, 0, 0, x'00'", &[]),
        ("UPDATE sealed SET key_id = randomblob(20) WHERE key_id <> x''", &[]),
        (
            "DELETE FROM scripts;
             UPDATE descriptors SET active = 1, internal = 0 WHERE descriptor LIKE '%/*h)%'",
            &["gave out new addresses, and no longer does"],
        ),
    ];
    for encrypted in [false, true] {
        let (whole, before, needles) = whole(encrypted);
        for (sql, lines) in edits {
            let (dir, service) = copy_of(whole.path());
            match sql {
                "swap" => swap_accounts(dir.path()),
                sql => edit(dir.path(), sql),
            }
            let file = || fs::read(dir.path().join("w/wallet.dat")).expect("reads");
            let old = file();
            if !sql.is_empty() {
                let opens = service.load("w", None).map(|loaded| match encrypted {
                    true => unlock(&*loaded.wallet, FIRST),
                    false => Ok(()),
                });
                assert!(!matches!(opens, Ok(Ok(()))), "{sql}: the wallet is damaged");
                service.shutdown().expect("closes");
            }
            fs::write(dir.path().join("w/wallet.dat"), &old).expect("writes");

            let service = again(dir.path(), HdDefaults::default());
            let (new, notes) =
                recover(&service, encrypted.then_some(FIRST)).expect("the keys are there");
            assert!(say(&notes, lines), "{sql}: {notes:?}");
            assert_eq!(keys_of(&*new), before, "{sql}");
            assert_eq!(label(&*new, FRIEND).as_deref(), Some("friend"));
            assert!(old == file(), "the old wallet stays as it is");
            let made = fs::read(dir.path().join("new/wallet.dat")).expect("reads");
            assert!(!encrypted || needles.iter().all(|needle| !has(&made, needle)));
        }
    }
}

/// How many addresses were given out counts, but a number that nobody can reach does not.
#[test]
fn the_ranges_go_on_where_they_were() {
    let (dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let given = with_ops(&*wallet, |ops| (0..9).map(|_| ops.new_destination("", None)).collect());
    let given: Vec<_> = given.expect("addresses");
    let next = ahead(&*wallet, Pool::External, 2);
    drop(wallet);
    service.shutdown().expect("closes");
    edit(dir.path(), "UPDATE descriptors SET next_index = -5 WHERE internal = 1");
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, None).expect("the keys are there");
    let line = "was at address -5, which cannot be: it has 3 and is at 0";
    assert!(say(&notes, &[line]), "{notes:?}");
    assert_eq!(ahead(&*new, Pool::External, 2), next);
    assert!(owns_all(&*new, &given));
}

/// What does not open is named, and costs only itself.
#[test]
fn a_sealed_key_that_does_not_open_loses_only_itself() {
    let (whole, ..) = whole(true);
    let before = {
        let (_dir, service) = copy_of(whole.path());
        let wallet = load(&service, "w");
        unlock(&*wallet, FIRST).expect("unlocks");
        strings_of(&*wallet)
    };
    let conn = Connection::open(whole.path().join("w/wallet.dat")).expect("opens");
    let keys: Vec<(Vec<u8>, Vec<u8>, String)> = conn
        .prepare(
            "SELECT source, pubkey, descriptor FROM sealed JOIN descriptors ON id = source
             ORDER BY descriptor",
        )
        .and_then(|mut statement| {
            statement.query_map((), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?.collect()
        })
        .expect("reads");
    drop(conn);
    assert_eq!(keys.len(), 4);
    let recovered = |sql: &str| {
        let (dir, service) = copy_of(whole.path());
        edit(dir.path(), sql);
        let (new, notes) = recover(&service, Some(FIRST)).expect("the other keys are there");
        (strings_of(&*new), notes)
    };
    for (id, pubkey, text) in &keys {
        let row = format!("source = x'{}'", hex(id));
        for sql in [
            format!("UPDATE sealed SET record = zeroblob(80) WHERE {row}"),
            format!(
                "UPDATE sealed SET record =
                 (SELECT record FROM sealed WHERE pubkey <> x'{}' LIMIT 1) WHERE {row}",
                hex(pubkey)
            ),
            format!("UPDATE sealed SET record = NULL, secret = randomblob(32) WHERE {row}"),
        ] {
            let (left, notes) = recovered(&sql);
            assert!(left.is_subset(&before) && left.len() + 1 == before.len(), "{sql}");
            let no_key = format!(
                "The descriptor {text} is left out: the wallet has no secret key of it that opens"
            );
            let not_open =
                format!("The secret key of the public key {} does not open", hex(pubkey));
            assert_eq!(notes, [not_open, no_key], "{sql}");
        }
    }
    // A key whose descriptor is gone gets one that has its addresses, unless another one has it.
    let (left, notes) = recovered("DELETE FROM descriptors WHERE descriptor LIKE 'pkh(0%'");
    assert_eq!(left.len() + 1, before.len());
    assert!(say(&notes, &["is in the new wallet without its descriptor"]), "{notes:?}");
    assert!(left.is_subset(&before));
    let edited = "UPDATE descriptors SET descriptor = 'pkh()' WHERE descriptor LIKE 'combo(0%'
                      OR descriptor LIKE 'pkh(0%'";
    let (left, notes) = recovered(edited);
    assert!(left.is_subset(&before) && left.iter().any(|text| text.starts_with("combo(c")));
    assert_eq!((left.len() + 1, notes.len()), (before.len(), 4), "{notes:?}");
}

/// A descriptor can need the key that is lost for each of its scripts. Its other key stays.
#[test]
fn a_descriptor_that_cannot_be_derived_does_not_stop_the_others() {
    let (dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let before = strings_of(&*wallet);
    let requests = requests(&dashd(), "keys");
    let inside = |i: usize| {
        let text = requests[i]["desc"].as_str().expect("a string");
        text.split(['(', ')']).nth(1).expect("a key").to_owned()
    };
    let (single, hardened) = (inside(1), inside(3));
    assert!(hardened.ends_with("/*h"));
    let both = serde_json::json!({
        "desc": format!("sh(multi(1,{hardened},{single}))"), "timestamp": 1, "range": [0, 2],
    });
    import(&*wallet, &both).expect("imports");
    drop(wallet);
    service.shutdown().expect("closes");
    let master = "SELECT pubkey FROM sealed WHERE source <> x''";
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    let pubkeys: Vec<Vec<u8>> = conn
        .prepare(master)
        .and_then(|mut rows| rows.query_map((), |row| row.get(0))?.collect())
        .expect("reads");
    drop(conn);
    let own = decode_secret(&single, &key_io()).expect("a key").pubkey();
    let lost_one = pubkeys.iter().find(|pubkey| **pubkey != own).expect("the other");
    edit(
        dir.path(),
        &format!("UPDATE sealed SET secret = zeroblob(32) WHERE pubkey = x'{}'", hex(lost_one)),
    );
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, None).expect("the other keys are there");
    assert!(notes.len() == 3 && notes[1].contains("has no scripts without"), "{notes:?}");
    let new: Vec<_> = strings_of(&*new).difference(&before).cloned().collect();
    assert!(new.len() == 1 && new[0].starts_with(&format!("combo({single})")), "{new:?}");
}

/// A key in clear is not one of an encrypted wallet: somebody else may have put it there, to
/// receive what is sent to this wallet.
#[test]
fn a_planted_key_is_not_taken() {
    let (dir, before, _) = whole(true);
    let (other_dir, other) = service();
    let wallet = create(&other, "w");
    import(&*wallet, &requests(&dashd(), "keys")[0]).expect("imports");
    drop(wallet);
    other.shutdown().expect("closes");
    let file = other_dir.path().join("w/wallet.dat");
    edit(
        dir.path(),
        &format!(
            "ATTACH '{}' AS other;
             DELETE FROM sealed WHERE source IN (SELECT source FROM other.sealed);
             INSERT INTO sealed SELECT * FROM other.sealed;",
            file.display()
        ),
    );
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, Some(FIRST)).expect("the wallet's keys are there");
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert_eq!(keys_of(&*new).len() + 1, before.len());
}

#[test]
fn a_wrong_passphrase_and_a_wallet_without_keys_are_refused() {
    let (dir, ..) = whole(true);
    let service = again(dir.path(), HdDefaults::default());
    let refused = |passphrase| recover(&service, passphrase).map(drop).map_err(code_and_text);
    let wrong = "Error: The wallet passphrase entered was incorrect.";
    assert_eq!(refused(Some(SECOND)), Err((-14, wrong.into())));
    assert!(!dir.path().join("new").exists());

    let (_dir, service) = self::service();
    let options = [
        blank(),
        CreateOptions {
            disable_private_keys: true,
            ..blank()
        },
    ];
    for options in options {
        drop(service.create("w", options).expect("creates"));
        let open = service.recover("w", &mut || Ok(secret(""))).map(drop);
        assert!(open.is_err(), "it is loaded");
        service.unload(service.get("w").expect("is loaded"), None).expect("unloads");
        let refused = service.recover("w", &mut || Ok(secret(""))).map(drop);
        let text = "The wallet \"w\" cannot be recovered: it has no secret key that opens";
        assert_eq!(refused.map_err(code_and_text), Err((-4, text.into())));
        fs::remove_dir_all(service.wallet_dir().join("w")).expect("removes");
    }
}

type Keys = BTreeSet<(KeyId, Option<Vec<u8>>)>;

fn legacy_keys(wallet: &dyn Wallet) -> Keys {
    let lines = with_ops(wallet, |ops| Ok(dump(ops))).expect("reads");
    let keys = lines.into_iter().filter_map(|line| match line {
        Line::Key(_, id, _, _, secret) => Some((id, secret)),
        Line::Script(..) => None,
    });
    keys.collect()
}

#[test]
fn a_legacy_wallet_keeps_its_seed_and_its_loose_keys() {
    let kinds: [(fn() -> HdDefaults, bool); 3] =
        [(hd, true), (|| seeded("00112233"), true), (no_chain, false)];
    for (hd, is_hd) in kinds {
        for encrypted in [false, true] {
            let (dir, service) = service_with(hd());
            let wallet = service.create("w", legacy()).expect("creates").wallet;
            let redeem = [0x51];
            with_ops(&*wallet, |ops| {
                ops.import_key(&key(1), Birth::Genesis)?;
                ops.import_key(&key(2), Birth::Genesis)?;
                ops.import_scripts(&[&redeem], 1)?;
                ops.new_destination("", None).map(drop)
            })
            .expect("writes");
            if encrypted {
                wallet.encrypt(&secret(FIRST)).expect("encrypts");
                unlock(&*wallet, FIRST).expect("unlocks");
            }
            let before = legacy_keys(&*wallet);
            let seed = with_ops(&*wallet, |ops| Ok(secrets(ops))).expect("reads");
            drop(wallet);
            service.shutdown().expect("closes");
            drop(service);
            edit(dir.path(), "DELETE FROM scripts; DELETE FROM keypool; DELETE FROM key_meta");
            let whole = fs::read(dir.path().join("w/wallet.dat")).expect("reads");

            let passphrase = encrypted.then_some(FIRST);
            let service = again(dir.path(), HdDefaults::default());
            assert!(service.load("w", None).is_err() || !is_hd);
            service.shutdown().expect("closes");
            fs::write(dir.path().join("w/wallet.dat"), &whole).expect("writes");
            let service = again(dir.path(), HdDefaults::default());
            let (new, notes) = recover(&service, passphrase).expect("the keys are there");
            assert_eq!(
                notes,
                ["The redeem script 51 is left out: nothing shows that the wallet had it"]
            );
            assert!(before.is_subset(&legacy_keys(&*new)));
            assert_eq!(with_ops(&*new, |ops| Ok(secrets(ops))), Ok(seed.clone()));
            drop(new);
            service.shutdown().expect("closes");

            // One of the loose keys is damaged.
            fs::remove_dir_all(dir.path().join("new")).expect("removes");
            let id = key(1).key_id();
            edit(
                dir.path(),
                &format!(
                    "UPDATE imported SET public = x'00' WHERE hex(script) LIKE '%{}%'",
                    hex(&id)
                ),
            );
            let service = again(dir.path(), HdDefaults::default());
            let (new, notes) = recover(&service, passphrase).expect("the other keys are there");
            assert_eq!(notes.len(), 2, "{notes:?}");
            let left: Keys = before.iter().filter(|(one, _)| *one != id).cloned().collect();
            let keys = legacy_keys(&*new);
            assert!(left.is_subset(&keys) && !keys.iter().any(|(one, _)| *one == id));
        }
    }
}

/// Without the seed itself the master key still has every address.
#[test]
fn a_legacy_wallet_that_lost_its_seed_becomes_a_descriptor_wallet() {
    for encrypted in [false, true] {
        let (dir, service) = service_with(seeded("00112233"));
        let wallet = service.create("w", legacy()).expect("creates").wallet;
        with_ops(&*wallet, |ops| {
            ops.import_scripts(&[&[0x51]], 1)?;
            ops.import_key(&key(1), Birth::Genesis).map(drop)
        })
        .expect("writes");
        let mut scripts = wallet.monitor_set().scripts;
        // A descriptor of its own has no script with the bare key.
        scripts.retain(|script| script.len() == 25);
        assert!(scripts.len() > 2 * KEYPOOL as usize);
        if encrypted {
            wallet.encrypt(&secret(FIRST)).expect("encrypts");
        }
        drop(wallet);
        service.shutdown().expect("closes");
        let column = ["secret", "record"][usize::from(encrypted)];
        edit(dir.path(), &format!("UPDATE sealed SET {column} = x'00'"));
        let service = again(dir.path(), HdDefaults::default());
        let (new, notes) = recover(&service, encrypted.then_some(FIRST)).expect("has the keys");
        let lines = [
            "does not open",
            "is lost and its master key is not",
            "The redeem script 51 is left out",
        ];
        assert!(say(&notes, &lines), "{notes:?}");
        assert!(owns_all(&*new, &scripts));
        assert_eq!(keys_of(&*new).len(), 4);
    }
}

/// The rows beside the keystore have secret keys of their own.
#[test]
fn a_lost_keystore_leaves_the_other_rows() {
    let (dir, service) = service_with(seeded("00112233"));
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    with_ops(&*wallet, |ops| ops.import_key(&key(1), Birth::Genesis).map(drop)).expect("writes");
    let before = legacy_keys(&*wallet);
    drop(wallet);
    service.shutdown().expect("closes");
    edit(dir.path(), "UPDATE keystore SET core = x'00'");
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, None).expect("the seed is there");
    let lines = [
        "The keystore cannot be read, and with it the master key",
        "The master key is made of the seed that is stored beside it",
    ];
    assert_eq!(notes, lines);
    assert!(before.is_subset(&legacy_keys(&*new)));
}

/// A key that was in clear, or is not the wallet's own, does not come in with the passphrase.
#[test]
fn a_loose_key_in_clear_is_not_one_of_an_encrypted_wallet() {
    let (other_dir, other) = service_with(no_chain());
    let wallet = other.create("w", legacy()).expect("creates").wallet;
    with_ops(&*wallet, |ops| ops.import_key(&key(1), Birth::Genesis).map(drop)).expect("writes");
    drop(wallet);
    other.shutdown().expect("closes");
    let (dir, before, _) = whole(true);
    let file = other_dir.path().join("w/wallet.dat");
    let plant = "INSERT INTO imported SELECT * FROM other.imported";
    edit(dir.path(), &format!("ATTACH '{}' AS other; {plant}", file.display()));
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, Some(FIRST)).expect("the wallet's keys are there");
    assert!(!notes.is_empty() && notes.iter().all(|note| note.contains("does not open")));
    assert_eq!(keys_of(&*new), before);
}

/// The file alone cannot say that a wallet had no passphrase.
#[test]
fn the_owner_says_whether_there_is_a_passphrase() {
    let (sealed, ..) = whole(true);
    let (clear, ..) = whole(false);
    let refused = |from: &TempDir, sql: &str, passphrase: &str| {
        let (dir, service) = copy_of(from.path());
        edit(dir.path(), sql);
        let refused = recover(&service, Some(passphrase)).map(drop).expect_err(sql);
        assert!(!dir.path().join("new").exists());
        code_and_text(refused)
    };
    let text = |why| (-4, format!("The wallet \"w\" cannot be recovered: {why}"));
    let no_passphrase = "you gave a passphrase and the file says that it has none. If it had one, \
                         somebody has changed the file and the keys in it can be theirs";
    let no_keystore = "its keystore cannot be read, and no key of an encrypted wallet opens \
                       without it";
    let broken = "UPDATE keystore SET core = x'00'";
    assert_eq!(refused(&sealed, "", ""), text("it is encrypted and needs its passphrase"));
    assert_eq!(refused(&clear, "", FIRST), text(no_passphrase));
    for (from, passphrase) in [(&sealed, FIRST), (&sealed, ""), (&clear, FIRST)] {
        assert_eq!(refused(from, broken, passphrase), text(no_keystore));
    }
}

/// The key of an empty seed is anybody's. A phrase that was stored beside the master key gives it
/// back.
#[test]
fn an_empty_seed_is_not_one() {
    let made = Keystore::empty(false, &params())
        .with_mnemonic(hd().mnemonic.as_bytes(), hd().passphrase.as_bytes(), 0)
        .expect("a keystore");
    for has_phrase in [false, true] {
        let (dir, service) = service();
        let wallet = create_keyed(&service, "w");
        import(&*wallet, &requests(&dashd(), "keys")[0]).expect("imports");
        let before = strings_of(&*wallet);
        drop(wallet);
        service.unload(service.get("w").expect("is loaded"), None).expect("unloads");
        let mut plan = service.recover("w", &mut || Ok(secret(""))).expect("is whole").plan;
        let phrase = has_phrase.then(|| HdSecrets {
            seed: secret(""),
            mnemonic: hd().mnemonic,
            passphrase: hd().passphrase,
        });
        plan.seed = seed_of(&made, phrase).expect("a master key");
        fs::remove_dir_all(dir.path().join("w")).expect("removes");
        service.import("w", plan).expect("imports");
        edit(dir.path(), "UPDATE keystore SET core = x'00'");
        let (new, notes) = recover(&service, None).expect("the imported key is there");
        let lost = "The keystore cannot be read, and with it the master key";
        let new = strings_of(&*new);
        if has_phrase {
            let made = "The master key is made of the recovery phrase that is stored beside it";
            assert_eq!(notes, [lost, made]);
            assert_eq!(new, before);
        } else {
            let left_out = ["is left out: the wallet has no secret key"; 3];
            let stored = "A stored seed is not the one of the master key";
            assert!(say(&notes, &[&[lost, stored][..], &left_out].concat()), "{notes:?}");
            assert!(new.len() == 1 && new.is_subset(&before));
        }
    }
}

/// The wallet's own record is damaged: its other keys stay, and its seed is stored beside it.
#[test]
fn a_master_key_that_does_not_open_loses_only_itself() {
    let (dir, service) = service_with(seeded("00112233"));
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    with_ops(&*wallet, |ops| ops.import_key(&key(1), Birth::Genesis).map(drop)).expect("writes");
    let before = legacy_keys(&*wallet);
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    drop(wallet);
    service.shutdown().expect("closes");
    let path = dir.path().join("w/wallet.dat");
    let write = |core: &[u8]| {
        let conn = Connection::open(&path).expect("opens");
        conn.execute("UPDATE keystore SET core = ?1", [core]).expect("writes");
    };
    let conn = Connection::open(&path).expect("opens");
    let whole: Vec<u8> =
        conn.query_row("SELECT core FROM keystore", (), |row| row.get(0)).expect("reads");
    drop(conn);
    let service = again(dir.path(), HdDefaults::default());
    let lines = [
        "The master key does not open",
        "The master key is made of the seed that is stored beside it",
    ];
    let mut damaged = whole.clone();
    // Its record is somewhere in there. Of the other bytes the passphrase needs all.
    let found = (0..whole.len()).rev().find_map(|at| {
        damaged.clone_from(&whole);
        damaged[at] ^= 1;
        write(&damaged);
        service.recover("w", &mut || Ok(secret(FIRST))).ok().filter(|one| one.notes == lines)
    });
    assert!(found.is_some(), "the record of the master key");
    let (new, notes) = recover(&service, Some(FIRST)).expect("the other keys are there");
    assert_eq!(notes, lines);
    assert!(before.is_subset(&legacy_keys(&*new)));
}

/// An edited descriptor can have a secret key in it, and so could a line about it.
#[test]
fn a_secret_key_in_a_descriptor_is_not_shown() {
    let (dir, ..) = whole(true);
    let secret = format!("UPDATE descriptors SET descriptor = 'pkh({WIF})' WHERE internal = 0");
    edit(dir.path(), &secret);
    let service = again(dir.path(), HdDefaults::default());
    let (_new, notes) = recover(&service, Some(FIRST)).expect("the keys are there");
    let file = fs::read(dir.path().join("new/wallet.dat")).expect("reads");
    assert!(notes.len() == 2 && !notes.iter().any(|note| note.contains(WIF)), "{notes:?}");
    assert!(!has(&file, WIF.as_bytes()));
}

/// A key whose row names no descriptor, or one that it is not a key of.
#[test]
fn a_key_without_its_descriptor_stays() {
    for encrypted in [false, true] {
        let (whole, before, _) = whole(encrypted);
        let (dir, service) = copy_of(whole.path());
        edit(dir.path(), "UPDATE sealed SET source = substr(source, 1, 31) WHERE source <> x''");
        let (new, notes) =
            recover(&service, encrypted.then_some(FIRST)).expect("the keys are there");
        let left_out = notes.iter().filter(|note| note.contains("is left out")).count();
        let without = notes.iter().filter(|note| note.contains("without its descriptor")).count();
        assert_eq!((left_out, without, notes.len()), (4, 4, 8), "{notes:?}");
        assert_eq!(keys_of(&*new).intersection(&before).count(), 4);
    }
    let (dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let request = &requests(&dashd(), "keys")[0];
    import(&*wallet, request).expect("imports");
    let before = strings_of(&*wallet);
    drop(wallet);
    service.shutdown().expect("closes");
    let other = key(9);
    let row = format!(
        "INSERT INTO sealed SELECT source, x'01', x'{}', x'{}', NULL FROM sealed WHERE source <> x''",
        hex(other.pubkey()),
        hex(&other.secret()[..])
    );
    edit(dir.path(), &row);
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, None).expect("the keys are there");
    assert!(say(&notes, &["is in the new wallet without its descriptor"]), "{notes:?}");
    let new = strings_of(&*new);
    assert!(before.is_subset(&new) && new.len() == before.len() + 1, "{new:?}");
}

/// The rows of the seed: one with another seed beside it, and one that does not say what it is.
#[test]
fn the_seed_of_the_master_key_is_the_one_that_is_taken() {
    let (whole, service) = service_with(seeded("00112233"));
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let before = with_ops(&*wallet, |ops| Ok(secrets(ops)));
    drop(wallet);
    service.shutdown().expect("closes");
    let other = format!("0100000000000000aa{}", "00".repeat(16));
    let second = format!(
        "UPDATE sealed SET key_id = x'02' WHERE source = x'';
         INSERT INTO sealed SELECT x'', x'01', x'', x'{other}', NULL"
    );
    for (sql, lines) in [
        (&second[..], &["A stored seed is not the one of the master key"][..]),
        ("UPDATE sealed SET source = x'01'", &[]),
    ] {
        let (dir, service) = copy_of(whole.path());
        edit(dir.path(), sql);
        let (new, notes) = recover(&service, None).expect("the seed is there");
        assert!(say(&notes, lines), "{sql}: {notes:?}");
        assert_eq!(with_ops(&*new, |ops| Ok(secrets(ops))), before);
    }

    // It is in the row of a key, which is gone.
    let (dir, service) = self::service();
    import(&*create_keyed(&service, "w"), &requests(&dashd(), "keys")[0]).expect("imports");
    service.unload(service.get("w").expect("is loaded"), None).expect("unloads");
    let mut plan = service.recover("w", &mut || Ok(secret(""))).expect("is whole").plan;
    // A seed without its phrase has a row of its own.
    plan.seed.as_mut().expect("a seed").phrase = None;
    plan.encrypt_with = Some(secret(FIRST));
    fs::remove_dir_all(dir.path().join("w")).expect("removes");
    service.import("w", plan).expect("imports");
    service.shutdown().expect("closes");
    let sql = "UPDATE sealed SET record = (SELECT record FROM sealed WHERE source = x'')";
    edit(dir.path(), sql);
    let service = again(dir.path(), HdDefaults::default());
    let (_, notes) = recover(&service, Some(FIRST)).expect("the seed is there");
    let lines = ["The secret key of the public key", "A stored seed is not", "is left out"];
    assert!(say(&notes, &lines), "{notes:?}");
}

/// A damaged table can give a row twice.
#[test]
fn a_row_that_is_there_twice_counts_once() {
    let (dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    with_ops(&*wallet, |ops| ops.import_key(&key(1), Birth::Genesis).map(drop)).expect("writes");
    set_label(&*wallet, FRIEND, "friend").expect("writes");
    let before = legacy_keys(&*wallet);
    drop(wallet);
    service.shutdown().expect("closes");
    for table in ["imported", "address_book"] {
        let twice = format!(
            "CREATE TABLE copy AS SELECT * FROM {table} UNION ALL SELECT * FROM {table};
             DROP TABLE {table}; ALTER TABLE copy RENAME TO {table}"
        );
        edit(dir.path(), &twice);
    }
    let service = again(dir.path(), HdDefaults::default());
    let (new, notes) = recover(&service, None).expect("the keys are there");
    assert!(notes.len() == before.len() + 1 && notes.iter().all(|note| note.contains("twice")));
    assert!(before.is_subset(&legacy_keys(&*new)));
    assert_eq!(label(&*new, FRIEND).as_deref(), Some("friend"));
}

/// How many keys a legacy wallet had made.
#[test]
fn a_number_that_cannot_be_is_named() {
    let (whole, service) = service_with(seeded("00112233"));
    drop(service.create("w", legacy()).expect("creates"));
    service.shutdown().expect("closes");
    for (sql, line) in [
        ("DELETE FROM hd_accounts", "it starts at its first one"),
        ("UPDATE hd_accounts SET external_next = -1", "which cannot be"),
        ("UPDATE hd_accounts SET internal_next = 9000000000000", "which cannot be"),
    ] {
        let (dir, service) = copy_of(whole.path());
        edit(dir.path(), sql);
        let recovered = service.recover("w", &mut || Ok(secret(""))).expect("the seed is there");
        assert!(say(&recovered.notes, &[line]), "{sql}: {:?}", recovered.notes);
        let counters = recovered.plan.hd_counters;
        assert!(counters.iter().all(|one| (KEYPOOL..=1_000_000).contains(&one.next_index)));
    }
}

/// Of a master key and what it was made of, the damaged one is not taken: each byte of the
/// keystore's record is damaged once.
fn each_byte_of_the_record_damaged(hd: HdDefaults, options: CreateOptions) {
    let has_descriptors = options.descriptors;
    let (dir, service) = service_with(hd);
    let wallet = service.create("w", options).expect("creates").wallet;
    let mut scripts = wallet.monitor_set().scripts;
    scripts.retain(|script| script.len() == 25);
    assert!(scripts.len() >= 2 * KEYPOOL as usize);
    drop(wallet);
    service.shutdown().expect("closes");
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    let core = "SELECT core FROM keystore";
    let whole: Vec<u8> = conn.query_row(core, (), |row| row.get(0)).expect("reads");
    let service = again(dir.path(), HdDefaults::default());
    let (mut readable, mut replaced, mut seen) = (0, Vec::new(), HashSet::new());
    for at in 0..whole.len() {
        let mut damaged = whole.clone();
        damaged[at] ^= 1;
        conn.execute("UPDATE keystore SET core = ?1", [&damaged]).expect("writes");
        let recovered = service.recover("w", &mut || Ok(secret("")));
        let unread = "The keystore cannot be read";
        let Ok(recovered) = recovered else {
            assert!(recovered.is_err_and(|e| code_and_text(e).1.contains(unread)), "{at}");
            continue;
        };
        readable += usize::from(!recovered.notes.iter().any(|note| note.contains(unread)));
        if recovered.notes.iter().any(|note| note.contains("is damaged")) {
            replaced.push(at);
        }
        // One import for all that recover to the same.
        if !seen.insert((root_of(&recovered.plan), recovered.notes.clone())) {
            continue;
        }
        let name = format!("new {at}");
        service.import(&name, recovered.plan).expect("imports");
        let new = load(&service, &name);
        assert!(owns_all(&*new, &scripts), "{at}: {:?}", recovered.notes);
        service.unload(new, None).expect("unloads");
    }
    // Its secret and its chain code.
    assert_eq!(replaced.len(), 64);
    assert!(readable > replaced.len());

    // What tells the right one, each on its own: the wallet's ID, its descriptors, its addresses
    // for change.
    let mut damaged = whole.clone();
    damaged[replaced[0]] ^= 1;
    conn.execute("UPDATE keystore SET core = ?1", [&damaged]).expect("writes");
    let id = whole.windows(32).position(|part| part == wallet_id(&whole)).expect("its ID");
    let mut no_id = damaged.clone();
    no_id[id] ^= 1;
    let internal = "SELECT id FROM descriptors WHERE internal = 1";
    let mut left = vec![(&damaged, "DELETE FROM scripts; DELETE FROM descriptors".to_owned())];
    if has_descriptors {
        left.push((&no_id, "DELETE FROM scripts".into()));
        let others = format!("DELETE FROM scripts WHERE source NOT IN ({internal})");
        left.push((&no_id, format!("{others}; DELETE FROM descriptors")));
    }
    for (core, sql) in left {
        let (copy, service) = copy_of(dir.path());
        edit(copy.path(), &sql);
        let conn = Connection::open(copy.path().join("w/wallet.dat")).expect("opens");
        conn.execute("UPDATE keystore SET core = ?1", [core]).expect("writes");
        let (new, notes) = recover(&service, None).expect("recovers");
        assert!(owns_all(&*new, &scripts), "{sql}: {notes:?}");
        assert!(!is_unproven(&notes), "{notes:?}");
    }

    // Nothing tells it, or there is nothing else to take.
    let nothing = "DELETE FROM scripts; DELETE FROM descriptors";
    for (core, sql, expected) in [
        (&no_id, nothing, true),
        (&damaged, "DELETE FROM sealed", has_only_master(&whole)),
        (&whole, nothing, false),
    ] {
        let (copy, service) = copy_of(dir.path());
        edit(copy.path(), sql);
        let conn = Connection::open(copy.path().join("w/wallet.dat")).expect("opens");
        conn.execute("UPDATE keystore SET core = ?1", [core]).expect("writes");
        let recovered = service.recover("w", &mut || Ok(secret(""))).expect("recovers");
        assert_eq!(is_unproven(&recovered.notes), expected, "{sql}: {:?}", recovered.notes);
    }
}

fn is_unproven(notes: &[String]) -> bool {
    let line = "Nothing in the file shows that this master key is the wallet's";
    notes.iter().any(|note| note.starts_with(line))
}

fn root_of(plan: &WalletImport) -> Vec<Vec<u8>> {
    let Some(SeedImport {
        root,
        phrase,
    }) = &plan.seed
    else {
        return Vec::new();
    };
    let mut parts = match root {
        RootImport::Seed(seed) => vec![seed.as_bytes().to_vec()],
        RootImport::MasterKey {
            secret,
            chain_code,
        } => vec![secret.to_vec(), chain_code.to_vec()],
    };
    parts.extend(phrase.iter().map(|phrase| phrase.mnemonic.as_bytes().to_vec()));
    parts
}

#[test]
fn a_damaged_master_key_is_not_taken_for_a_descriptor_wallets() {
    each_byte_of_the_record_damaged(hd(), CreateOptions::default());
}

#[test]
fn a_damaged_master_key_is_not_taken_for_a_legacy_wallets() {
    each_byte_of_the_record_damaged(hd(), legacy());
}

#[test]
fn a_damaged_master_key_is_not_taken_for_a_seeds() {
    each_byte_of_the_record_damaged(seeded("00112233"), legacy());
}

/// A wallet whose seed and phrase are in the row beside its record, and that row.
fn with_stored_secrets() -> (TempDir, BTreeSet<String>, Vec<u8>) {
    let (dir, before, _) = whole(false);
    let service = again(dir.path(), HdDefaults::default());
    let (wallet, _) = recover(&service, None).expect("is whole");
    drop(wallet);
    service.shutdown().expect("closes");
    fs::rename(dir.path().join("w"), dir.path().join("first")).expect("moves");
    fs::rename(dir.path().join("new"), dir.path().join("w")).expect("moves");
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    let row = conn.query_row(STORED, (), |row| row.get(0)).expect("a row");
    (dir, before, row)
}

const STORED: &str = "SELECT secret FROM sealed WHERE source = x''";

/// The master key and the seed are damaged, and the phrase beside them is not; or the seed alone.
#[test]
fn a_phrase_beside_a_damaged_seed_is_used() {
    let (dir, before, mut row) = with_stored_secrets();
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    let core = "SELECT core FROM keystore";
    let mut core: Vec<u8> = conn.query_row(core, (), |row| row.get(0)).expect("reads");
    let whole_row = row.clone();
    // After the length of the seed.
    row[8] ^= 1;
    conn.execute("UPDATE sealed SET secret = ?1 WHERE source = x''", [&row]).expect("writes");
    let master = core.windows(32).position(|part| part == wallet_id(&core)).expect("its ID") + 40;
    let not_own = "A stored seed is not the one of the master key";
    for is_damaged in [false, true] {
        let mut lines = vec![not_own];
        if is_damaged {
            core[master] ^= 1;
            conn.execute("UPDATE keystore SET core = ?1", [&core]).expect("writes");
            lines = vec!["The master key is damaged: the new wallet has the one that the recovery"];
        }
        let (copy, service) = copy_of(dir.path());
        let (new, notes) = recover(&service, None).expect("the phrase is there");
        assert!(say(&notes, &lines), "{notes:?}");
        assert_eq!(keys_of(&*new), before);
        drop(new);
        service.shutdown().expect("closes");
        let conn = Connection::open(copy.path().join("new/wallet.dat")).expect("opens");
        let stored: Vec<u8> = conn.query_row(STORED, (), |row| row.get(0)).expect("a row");
        assert!(stored == whole_row, "{is_damaged}");
    }
}

/// A phrase is used that Core refuses by now, or whose passphrase it would cut, when only it says
/// what the master key was.
#[test]
fn a_phrase_that_core_does_not_read_is_used() {
    let of = |phrase: &str, passphrase: String| HdSecrets {
        seed: secret(""),
        mnemonic: secret(phrase),
        passphrase: SecretBytes::new(passphrase.into()),
    };
    let long = String::from_utf8(hd().mnemonic.as_bytes().to_vec()).expect("text");
    let old = "abandon ".repeat(12);
    for (mut secrets, is_bip39) in
        [(of(old.trim_end(), "x".into()), false), (of(&long, "x".repeat(300)), true)]
    {
        let seed = phrase_seed(&secrets, is_bip39);
        assert!(!is_bip39 || seed != phrase_seed(&secrets, false));
        let made = Keystore::empty(false, &params()).with_seed(&seed).expect("a keystore");
        secrets.seed = SecretBytes::new(seed);
        let (dir, service) = service();
        drop(create_keyed(&service, "w"));
        service.unload(service.get("w").expect("is loaded"), None).expect("unloads");
        let mut plan = service.recover("w", &mut || Ok(secret(""))).expect("is whole").plan;
        plan.seed = seed_of(&made, Some(secrets)).expect("a master key");
        let master = encode_ext_pubkey(made.master().expect("a master key"), &key_io());
        for (own, _) in plan.descriptors.iter_mut().filter(|(_, is_own)| *is_own) {
            let path = own.descriptor.split(['/', ')']).skip(1).collect::<Vec<_>>();
            let path = path[..path.len() - 1].join("/");
            own.descriptor = format!("pkh({master}/{path})");
        }
        fs::remove_dir_all(dir.path().join("w")).expect("removes");
        service.import("w", plan).expect("imports");
        let before = strings_of(&*load(&service, "w"));
        service.unload(service.get("w").expect("is loaded"), None).expect("unloads");

        let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
        let whole: Vec<u8> = conn.query_row(STORED, (), |row| row.get(0)).expect("a row");
        let core = "SELECT core FROM keystore";
        let mut core: Vec<u8> = conn.query_row(core, (), |row| row.get(0)).expect("reads");
        let mut damaged = whole.clone();
        damaged[8] ^= 1;
        let master = core.windows(32).position(|part| part == wallet_id(&core)).expect("its ID");
        core[master + 40] ^= 1;
        conn.execute("UPDATE sealed SET secret = ?1 WHERE source = x''", [&damaged])
            .expect("writes");
        conn.execute("UPDATE keystore SET core = ?1", [&core]).expect("writes");
        drop(conn);
        let (new, notes) = recover(&service, None).expect("the phrase is there");
        let lines = [
            "The master key is damaged: the new wallet has the one that the recovery phrase",
            "A stored seed is not the one of the master key",
        ];
        assert!(say(&notes, &lines), "{notes:?}");
        assert_eq!(strings_of(&*new), before);
        drop(new);
        service.shutdown().expect("closes");
        let conn = Connection::open(dir.path().join("new/wallet.dat")).expect("opens");
        let stored: Vec<u8> = conn.query_row(STORED, (), |row| row.get(0)).expect("a row");
        assert!(stored == whole);
    }
}

/// The new wallet does not have a phrase that is none of it.
#[test]
fn a_damaged_phrase_beside_a_seed_is_left_out() {
    let (dir, before, row) = with_stored_secrets();
    let phrase = ["mnemonic", "mnemonicpassphrase"];
    let bare = |key: &String| without(&serde_json::from_str(key).expect("JSON"), &phrase);
    let expected: BTreeSet<_> = before.iter().map(bare).collect();
    assert_ne!(expected, before);
    // The seed and the two other parts, each after its length.
    let seed = [&row[..8 + 64], &[0; 16]].concat();
    let phrase = hd().mnemonic.as_bytes().len();
    let flipped = |at: usize| {
        let mut damaged = row.clone();
        damaged[at] ^= 1;
        damaged
    };
    let without_words = [&row[..8 + 64], &[0; 8], &row[8 + 64 + 8 + phrase..]].concat();
    for damaged in [flipped(8 + 64 + 8), flipped(row.len() - 1), without_words] {
        let (copy, service) = copy_of(dir.path());
        let conn = Connection::open(copy.path().join("w/wallet.dat")).expect("opens");
        conn.execute("UPDATE sealed SET secret = ?1 WHERE source = x''", [&damaged])
            .expect("writes");
        let (new, notes) = recover(&service, None).expect("the seed is there");
        let line = "phrase that is stored does not make the master key, and is left out";
        assert!(say(&notes, &[line]), "{notes:?}");
        assert_eq!(keys_of(&*new), expected);
        drop(new);
        service.shutdown().expect("closes");
        let conn = Connection::open(copy.path().join("new/wallet.dat")).expect("opens");
        let stored: Vec<u8> = conn.query_row(STORED, (), |row| row.get(0)).expect("a row");
        assert!(stored == seed);
    }
}
