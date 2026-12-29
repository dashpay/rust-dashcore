//! `importdescriptors`, against what dashd does with the same requests.

use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;

use dash_signing::key_io::{
    Destination, decode_ext_key, decode_secret, encode_ext_pubkey, extract_destination, hash160,
};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    Birth, CreateOptions, DescriptorImport, ImportOutcome, IsMine, KeyUse, Pool, Script, Wallet,
    WalletError, WalletLoader as _, WalletOps, with_ops,
};
use rusqlite::Connection;
use serde_json::{Value, json};

use super::keys::{descriptors, hex, key_io, list, script, text};
use super::ledger::pay;
use super::{KEYPOOL, blank, code_and_text, create_keyed, open, service, service_with};
use crate::WalletService;
use crate::ledger::Seen;
use crate::wallet::LoadedWallet;

/// What dashd v24.0.7 did, by `contrib/node/wl2a-keystore/capture_imports.py`.
pub(super) fn dashd() -> Value {
    let text = include_str!("../../../contrib/node/wl2a-keystore/imports.json");
    serde_json::from_str(text).expect("JSON")
}

/// An entry of `importdescriptors`, as the command gives it to the wallet.
pub(super) fn request(json: &Value) -> DescriptorImport {
    let flag = |name: &str| json[name].as_bool().unwrap_or(false);
    let int = |json: &Value| json.as_i64().map(|i| i32::try_from(i).expect("an index"));
    let range = json.get("range").map(|range| {
        let [start, last] = list(range) else {
            panic!("{range}");
        };
        (int(start).expect("a number"), int(last).expect("a number") + 1)
    });
    DescriptorImport {
        descriptor: text(&json["desc"]).to_owned(),
        active: flag("active"),
        internal: flag("internal"),
        range,
        next_index: int(&json["next_index"]).or(range.map(|(start, _)| start)),
        timestamp: Birth::Time(json["timestamp"].as_i64().expect("a time")),
        label: json["label"].as_str().map(str::to_owned),
    }
}

pub(super) fn import(wallet: &dyn Wallet, json: &Value) -> Result<ImportOutcome, WalletError> {
    with_ops(wallet, |ops| ops.import_descriptor(&request(json)))
}

fn wallet(service: &WalletService, name: &str) -> Arc<dyn Wallet> {
    if name == "own" {
        return create_keyed(service, name);
    }
    let options = CreateOptions {
        disable_private_keys: name == "watch",
        ..blank()
    };
    service.create(name, options).expect("creates").wallet
}

/// Makes the call of a step, and compares the answer.
fn call(wallet: &LoadedWallet, step: &Value) {
    let answer = &step["answer"];
    if let Some(json) = step.get("import") {
        let ours = match import(wallet, json) {
            Ok(_) => json!({"success": true}),
            Err(e) => {
                let (code, message) = code_and_text(e);
                json!({"success": false, "error": {"code": code, "message": message}})
            }
        };
        assert_eq!(ours, *answer, "{json}");
    } else if let Some(address) = step.get("pay") {
        let paid = pay(1, &[(&script(address), 1)]);
        wallet
            .scope(|ops| ops.state.write(|state| state.sync(&paid, Seen::Nowhere, true)))
            .expect("writes");
    } else {
        let internal = step["call"] == "getrawchangeaddress";
        let given = with_ops(wallet, |ops| {
            // The command asks this first.
            if !ops.can_get_addresses(internal) {
                return Ok(None);
            }
            match internal {
                true => ops.new_change_destination(),
                false => ops.new_destination("", None),
            }
            .map(Some)
        });
        let expected = answer.get("result").map(script);
        assert_eq!(given, Ok(expected), "{answer}");
    }
}

/// `getaddressinfo` of an address, as far as Core's answer is defined: of several descriptors with
/// the address, Core shows any one.
fn check_address(ops: &dyn WalletOps, theirs: &Value) {
    let script = script(&theirs["address"]);
    let info = ops.address_info(&script);
    assert_eq!(hex(&script), text(&theirs["scriptPubKey"]));
    assert_eq!(info.is_mine.contains(IsMine::SPENDABLE), theirs["ismine"], "{theirs}");
    assert_eq!(info.solvable, theirs["solvable"], "{theirs}");
    assert_eq!(info.is_change, theirs["ischange"], "{theirs}");
    assert_eq!(json!(Vec::from_iter(info.label)), theirs["labels"], "{theirs}");
    let parents = ops.parent_descriptors(&script).len();
    assert_eq!(parents > 0, theirs.get("parent_desc").is_some(), "{theirs}");
    if info.parent_descriptor.as_deref() == theirs["parent_desc"].as_str() {
        assert_eq!(info.timestamp, theirs["timestamp"].as_i64(), "{theirs}");
        let path = info.origin.map(|origin| {
            origin.path.iter().fold("m".to_owned(), |path, step| match step >> 31 {
                0 => format!("{path}/{step}"),
                _ => format!("{path}/{}h", step & 0x7fff_ffff),
            })
        });
        assert_eq!(path.as_deref(), theirs["hdkeypath"].as_str(), "{theirs}");
    } else {
        assert!(parents > 1, "{theirs}");
    }
}

fn check(wallet: &dyn Wallet, step: &Value) {
    assert_eq!(descriptors(wallet, false), step["descriptors"]);
    let listed = with_ops(wallet, |ops| ops.descriptors(true, &mut |_, _| ()));
    let theirs = &step["with_secrets"];
    match theirs.get("result") {
        Some(theirs) => assert_eq!(descriptors(wallet, true), theirs["descriptors"]),
        None => {
            let (code, message) = code_and_text(listed.expect_err("fails"));
            assert_eq!(json!({"code": code, "message": message}), *theirs);
        }
    }
    with_ops(wallet, |ops| {
        let info = ops.info();
        assert_eq!(json!([info.key_pool_size, info.key_pool_size_internal]), step["sizes"]);
        list(&step["info"]).iter().for_each(|theirs| check_address(ops, theirs));
        Ok(())
    })
    .expect("reads");
}

/// What imports change: the descriptors, the scripts, and the address book.
fn shown(wallet: &dyn Wallet) -> (Value, BTreeSet<Script>, Vec<String>) {
    let mut labels = Vec::new();
    with_ops(wallet, |ops| {
        ops.address_book(&mut |entry| labels.push(format!("{entry:?}")));
        // It is an error when a secret key is missing.
        let mut secrets = Vec::new();
        let all = ops.descriptors(true, &mut |info, _| secrets.push(info.descriptor.clone()));
        labels.push(format!("{all:?} {secrets:?}"));
        Ok(())
    })
    .expect("reads");
    (descriptors(wallet, false), wallet.monitor_set().scripts.into_iter().collect(), labels)
}

/// A seed that a wallet gets later comes beside what it had.
#[test]
fn an_upgrade_to_hd_keeps_the_imports() {
    let (_dir, service) = service();
    let wallet = wallet(&service, "keys");
    let generation = || wallet.monitor_set().import_generation;
    let before = generation();
    import(&*wallet, &requests(&dashd(), "keys")[0]).expect("imports");
    assert_eq!(generation(), before + 1);
    let all = |wallet: &dyn Wallet| list(&descriptors(wallet, true)).to_vec();
    let [imported] = &all(&*wallet)[..] else {
        panic!("one descriptor");
    };
    let scripts = wallet.monitor_set().scripts;

    let failed = with_ops(&*wallet, |ops| {
        ops.upgrade_to_hd(None, None)?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert!(failed.is_err());
    assert_eq!(all(&*wallet), std::slice::from_ref(imported));
    with_ops(&*wallet, |ops| ops.upgrade_to_hd(None, None)).expect("upgrades");
    let now = all(&*wallet);
    assert_eq!((now.len(), now.contains(imported)), (4, true));
    assert!(scripts.iter().all(|script| wallet.monitor_set().scripts.contains(script)));
    drop(scripts);
    service.unload(wallet, None).expect("unloads");
    assert_eq!(all(&*service.load("keys", None).expect("loads").wallet), now);
}

/// Every import is first made in a closure that fails, which leaves nothing. After every step the
/// wallet is loaded from its file.
#[test]
fn imports_are_dashds() {
    let dashd = dashd();
    for name in ["keys", "watch", "own"] {
        let (dir, service) = service();
        service.unload(wallet(&service, name), None).expect("unloads");
        let mut now = open(dir.path(), name, KEYPOOL);
        for (i, step) in list(&dashd[name]).iter().enumerate() {
            if let Some(json) = step.get("import") {
                let before = shown(&*now);
                let undone = with_ops(&*now, |ops| {
                    let _ = ops.import_descriptor(&request(json));
                    Err::<(), _>(WalletError::Misc("undo".into()))
                });
                assert_eq!(undone, Err(WalletError::Misc("undo".into())));
                assert_eq!(shown(&*now), before, "{name} {i}");
            }
            call(&now, step);
            check(&*now, step);
            let kept = shown(&*now);
            drop(now);
            now = open(dir.path(), name, KEYPOOL);
            assert_eq!(shown(&*now), kept, "{name} {i}");
        }
    }
}

/// The requests of the wallet `name`, up to the first with an error.
pub(super) fn requests(dashd: &Value, name: &str) -> Vec<Value> {
    let requests = list(&dashd[name]).iter().filter(|step| step["answer"]["success"] == true);
    requests.map(|step| step["import"].clone()).collect()
}

#[test]
fn an_import_says_what_is_new() {
    let dashd = dashd();
    let requests = requests(&dashd, "keys");
    let (_dir, service) = service();
    let wallet = wallet(&service, "keys");
    let added = |json: &Value| match import(&*wallet, json).expect("imports") {
        ImportOutcome::Added(scripts) => scripts.len(),
        ImportOutcome::AlreadyPresent => 0,
        ImportOutcome::Upgraded(_) => panic!("a descriptor is never watched only"),
    };
    let combo = added(&requests[0]);
    assert!(combo > 1);
    assert_eq!(added(&requests[0]), 0);
    assert_eq!(added(&requests[1]), 1, "its script is there already, in another descriptor");
    // Five indexes, and three from the next one on.
    assert_eq!(added(&requests[2]), 5);
    let mut longer = requests[2].clone();
    longer["range"] = json!([0, 6]);
    assert_eq!(added(&longer), 2);
}

#[test]
fn imports_that_are_refused() {
    let dashd = dashd();
    let (_dir, service) = service();
    let keys = wallet(&service, "keys");
    let error = |wallet: &dyn Wallet, json: &Value, change: &dyn Fn(&mut DescriptorImport)| {
        let mut request = request(json);
        change(&mut request);
        let given = request.descriptor.clone();
        let failed = with_ops(wallet, |ops| ops.import_descriptor(&request));
        let (code, text) = code_and_text(failed.expect_err("is refused"));
        (code, text.replace(&given, "DESC"))
    };
    let [single, .., ranged] = &requests(&dashd, "keys")[..3] else {
        panic!("three requests");
    };
    let before = shown(&*keys);
    type Case<'a> = (&'a Value, &'a dyn Fn(&mut DescriptorImport), i32, &'a str);
    let cases: [Case<'_>; 5] = [
        (single, &|r| r.descriptor = "pkh()".into(), -5, "The descriptor cannot be parsed"),
        (ranged, &|r| r.range = None, -8, "a ranged descriptor needs a range"),
        (ranged, &|r| r.next_index = Some(9), -8, "next_index is out of range"),
        (ranged, &|r| r.range = Some((-1, 4)), -8, "End of range is too high"),
        (
            // Without the secret key that its last step needs.
            &requests(&dashd, "keys")[3],
            &|r| {
                let public = r.descriptor.split('(').nth(1).expect("a key").split('/').next();
                let key = decode_ext_key(public.expect("a key"), &key_io());
                let public = key.expect("a key").neuter();
                let public = encode_ext_pubkey(&public, &key_io());
                r.descriptor = format!("pkh({public}/1/*h)");
            },
            -4,
            "Could not add descriptor",
        ),
    ];
    for (json, change, code, text) in cases {
        let found = error(&*keys, json, change);
        assert_eq!(found.0, code, "{found:?}");
        assert!(found.1.starts_with(text), "{found:?}");
        assert_eq!(shown(&*keys), before);
    }

    let watch = wallet(&service, "watch");
    let refused = error(&*watch, single, &|_| ());
    let text = "Cannot import private keys to a wallet with private keys disabled";
    assert_eq!(refused, (-4, text.to_owned()));
}

/// An imported key signs for its scripts and for no others, also after a load.
#[test]
fn imported_keys_sign() {
    let dashd = dashd();
    let (dir, service) = service();
    let wallet = wallet(&service, "keys");
    for json in requests(&dashd, "keys") {
        import(&*wallet, &json).expect("imports");
    }
    service.unload(wallet, None).expect("unloads");
    let wallet = open(dir.path(), "keys", KEYPOOL);
    let scripts = wallet.monitor_set().scripts;
    with_ops(&*wallet, |ops| {
        for script in &scripts {
            let solving = ops.solving_data(script).expect("solvable");
            ops.with_signing_data(&[script], KeyUse::General, &mut |data| {
                let ids = solving.pubkeys.iter().map(|key| hash160(&key.pubkey));
                assert_eq!(ids.filter(|id| data.key(id).is_some()).count(), 1);
            })?;
            if let Some(Destination::PkHash(id)) = extract_destination(script) {
                let mut found = None;
                assert!(ops.with_key(&id, KeyUse::General, &mut |key| found = Some(key.key_id()))?);
                assert_eq!(found, Some(id));
            }
        }
        Ok(())
    })
    .expect("reads");
}

/// Reserves an address of the receiving pool, keeps one, and gives one back, which comes again.
fn reserve_and_give_back(wallet: &dyn Wallet) -> Vec<u8> {
    let (kept, given_back, again) = with_ops(wallet, |ops| {
        let kept = ops.reserve_destination(Pool::External)?;
        let (script, pubkey) = (kept.script.clone(), kept.pubkey.clone());
        ops.keep_destination(kept)?;
        assert_eq!(extract_destination(&script), Some(Destination::PkHash(hash160(&pubkey))));
        let next = ops.reserve_destination(Pool::External)?;
        let given_back = next.script.clone();
        ops.return_destination(next);
        let again = ops.reserve_destination(Pool::External)?;
        let script_again = again.script.clone();
        ops.return_destination(again);
        Ok((script, given_back, script_again))
    })
    .expect("reserves");
    assert_eq!(given_back, again);
    assert_ne!(kept, given_back);
    kept
}

/// Another descriptor can have the scripts of a pool, and be the first of the two.
#[test]
fn a_pool_shares_its_scripts() {
    let dashd = dashd();
    let keys = requests(&dashd, "keys");
    let [pool, combo] = [2, 4].map(|n| request(&keys[n]));
    for first in ["combo", "pool"] {
        let (dir, service) = service();
        let wallet = wallet(&service, "keys");
        let order = match first {
            "combo" => [&combo, &pool],
            _ => [&pool, &combo],
        };
        for import in order {
            with_ops(&*wallet, |ops| ops.import_descriptor(import)).expect("imports");
        }
        let one = reserve_and_give_back(&*wallet);
        let shared = with_ops(&*wallet, |ops| Ok(ops.parent_descriptors(&one).len()));
        assert_eq!(shared, Ok(2));
        service.unload(wallet, None).expect("unloads");
        assert_ne!(reserve_and_give_back(&*open(dir.path(), "keys", KEYPOOL)), one);
    }

    // One without keys.
    let watch = requests(&dashd, "watch");
    let (_dir, service) = service();
    let wallet = wallet(&service, "watch");
    let pool = request(&watch[4]);
    let first = &list(&dashd["watch"])[5]["answer"]["result"];
    let mut address = request(&watch[0]);
    address.descriptor = format!("addr({})", text(first));
    for import in [&address, &pool] {
        with_ops(&*wallet, |ops| ops.import_descriptor(import)).expect("imports");
    }
    assert_eq!(reserve_and_give_back(&*wallet), script(first));
}

/// As in Core, a pool of `pk()` gives out addresses of the keys, whose scripts are not its own.
#[test]
fn a_pool_of_pk() {
    let (_dir, service) = service();
    let wallet = wallet(&service, "keys");
    let mut import = request(&requests(&dashd(), "keys")[2]);
    let text = import.descriptor.split('#').next().expect("a text");
    import.descriptor = text.replacen("pkh(", "pk(", 1);
    with_ops(&*wallet, |ops| ops.import_descriptor(&import)).expect("imports");
    let given = reserve_and_give_back(&*wallet);
    let mine = with_ops(&*wallet, |ops| Ok(ops.is_mine(&given)));
    assert!(mine.expect("reads").is_empty());
}

/// A pool with nothing left still gives addresses when the wallet has its key.
#[test]
fn a_pool_that_is_used_up() {
    let dashd = dashd();
    for (name, n) in [("watch", 4), ("keys", 2)] {
        let (dir, service) = service();
        let wallet = wallet(&service, name);
        import(&*wallet, &requests(&dashd, name)[n]).expect("imports");
        service.unload(wallet, None).expect("unloads");
        let conn = Connection::open(dir.path().join(name).join("wallet.dat")).expect("opens");
        let edited = conn.execute("UPDATE descriptors SET next_index = range_end", []);
        assert_eq!(edited.expect("edits"), 1);
        drop(conn);
        let wallet = open(dir.path(), name, KEYPOOL);
        let gives = with_ops(&*wallet, |ops| Ok(ops.can_get_addresses(false)));
        assert_eq!(gives.expect("reads"), name == "keys", "{name}");
    }
}

/// Core: wallet/rpc/backup.cpp:1912, whose times start at 1.
#[test]
fn the_time_of_an_import() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    chain.set_time(1_700_003_000);
    let block = chain.mine(Vec::new());
    let service = service_with(dir.path(), chain);
    let wallet = wallet(&service, "keys");
    for (birth, created) in [
        (Birth::Genesis, 1),
        (Birth::Time(0), 1),
        (Birth::Time(2), 2),
        (Birth::Height(block.height), 1_700_003_000),
        (Birth::Height(9), 1),
    ] {
        let mut import = request(&requests(&dashd(), "keys")[0]);
        import.timestamp = birth;
        with_ops(&*wallet, |ops| ops.import_descriptor(&import)).expect("imports");
        assert_eq!(descriptors(&*wallet, false)[0]["timestamp"], created);
    }
}

/// Every way in which the secret keys can differ from what the descriptors say.
#[test]
fn load_fails_on_missing_descriptor_secret() {
    let dashd = dashd();
    let (dir, service) = service();
    let wallet = wallet(&service, "keys");
    for json in requests(&dashd, "keys") {
        import(&*wallet, &json).expect("imports");
    }
    service.unload(wallet, None).expect("unloads");
    let file = dir.path().join("keys").join("wallet.dat");
    let good = fs::read(&file).expect("reads");
    let error = |sql: &str| {
        fs::write(&file, &good).expect("writes");
        let conn = Connection::open(&file).expect("opens");
        conn.execute_batch(sql).expect("edits");
        assert!(sql.starts_with("SELECT") || conn.changes() > 0, "{sql}");
        drop(conn);
        service.load("keys", None).map(|_| ()).map_err(|e| (e.code(), e.to_string()))
    };
    let corrupt =
        format!("Wallet loading failed. Error loading {}: Wallet corrupted", file.display());
    let one = "source = (SELECT id FROM descriptors WHERE descriptor LIKE 'combo(03%')";
    let bad = [
        ("a missing key", format!("DELETE FROM sealed WHERE {one}")),
        (
            "a key too many",
            format!(
                "INSERT INTO sealed (source, key_id, pubkey, secret)
                     SELECT zeroblob(32), key_id, pubkey, secret FROM sealed WHERE {one}"
            ),
        ),
        (
            "an id twice",
            "UPDATE descriptors SET secret_key_ids = CAST(secret_key_ids || secret_key_ids AS BLOB)
                 WHERE descriptor LIKE 'combo(03%'"
                .into(),
        ),
        (
            "both at once",
            format!(
                "INSERT INTO sealed (source, key_id, pubkey, secret)
                     SELECT zeroblob(32), key_id, pubkey, secret FROM sealed WHERE {one};
                 UPDATE descriptors SET secret_key_ids = CAST(secret_key_ids || secret_key_ids AS BLOB)
                     WHERE descriptor LIKE 'combo(03%'"
            ),
        ),
        ("a key nobody has", format!("UPDATE sealed SET source = zeroblob(32) WHERE {one}")),
        (
            "another secret",
            format!("UPDATE sealed SET secret = x'{}' WHERE {one}", "09".repeat(32)),
        ),
        ("a secret that is none", format!("UPDATE sealed SET secret = zeroblob(32) WHERE {one}")),
        ("another id", format!("UPDATE sealed SET key_id = zeroblob(20) WHERE {one}")),
        ("a sealed key", format!("UPDATE sealed SET record = secret, secret = NULL WHERE {one}")),
        (
            "no ids",
            "UPDATE descriptors SET secret_key_ids = x'' WHERE descriptor LIKE 'combo(03%'".into(),
        ),
        (
            "half an id",
            "UPDATE descriptors SET secret_key_ids = zeroblob(10) WHERE descriptor LIKE 'raw%'
                 OR descriptor LIKE 'combo(03%'"
                .into(),
        ),
        (
            "two that give receiving addresses",
            "UPDATE descriptors SET active = 1, internal = 0 WHERE descriptor LIKE 'pkh(tpub%'"
                .into(),
        ),
    ];
    for (what, sql) in bad {
        assert_eq!(error(&sql), Err((-4, corrupt.clone())), "{what}");
    }
    let mismatch =
        "Wallet file verification failed. Script registry does not match the wallet's keys.";
    let hardened = "SELECT id FROM descriptors WHERE descriptor LIKE '%/1/*h)%'";
    let bad = [
        ("no xpubs", "UPDATE descriptors SET xpubs = x'' WHERE xpubs <> x''".to_owned()),
        (
            "keys of a hardened step that its secret key does not give",
            format!(
                "UPDATE scripts SET (script, pubkeys) = (SELECT script, pubkeys FROM scripts
                     WHERE source = (SELECT id FROM descriptors WHERE descriptor LIKE
                     'pkh(tpub%/0/*)%') AND idx = 0) WHERE idx = 1 AND source = ({hardened})"
            ),
        ),
        (
            "a missing script of a combo()",
            "DELETE FROM scripts WHERE length(script) = 25 AND source = (SELECT id FROM descriptors
                 WHERE descriptor LIKE 'combo(03%')"
                .to_owned(),
        ),
    ];
    for (what, sql) in bad {
        assert_eq!(error(&sql), Err((-4, mismatch.to_owned())), "{what}");
    }
    assert_eq!(error("SELECT 1"), Ok(()));
}

/// The keys are right, and the wallet must not have any.
#[test]
fn a_watching_wallet_with_a_key_does_not_load() {
    let (dir, service) = service();
    let single = request(&requests(&dashd(), "keys")[0]);
    let wif = single.descriptor.split(['(', ')']).nth(1).expect("a key");
    let public = decode_secret(wif, &key_io()).expect("a key").pubkey();
    for name in ["keys", "watch"] {
        let wallet = wallet(&service, name);
        let mut import = request(&requests(&dashd(), "keys")[0]);
        if name == "watch" {
            import.descriptor = format!("combo({})", hex(&public));
        }
        with_ops(&*wallet, |ops| ops.import_descriptor(&import)).expect("imports");
        service.unload(wallet, None).expect("unloads");
    }
    let conn = Connection::open(dir.path().join("watch/wallet.dat")).expect("opens");
    let keys = dir.path().join("keys/wallet.dat");
    conn.execute("ATTACH ?1 AS keys", [keys.to_str().expect("a path")]).expect("attaches");
    conn.execute_batch(
        "INSERT INTO sealed SELECT * FROM keys.sealed;
         UPDATE descriptors SET secret_key_ids = (SELECT secret_key_ids FROM keys.descriptors);",
    )
    .expect("edits");
    drop(conn);
    let (code, text) = code_and_text(service.load("watch", None).expect_err("is refused"));
    assert_eq!(code, -4);
    assert!(text.ends_with("Wallet corrupted"), "{text}");
}

/// The scan that an import asks for is owed until it was made, and finds what both descriptors of a
/// script were paid.
#[test]
fn an_import_owes_a_scan() {
    let (_dir, service) = service();
    let requests = requests(&dashd(), "keys");
    let wallet = wallet(&service, "keys");
    let loaded = service.loaded("keys");
    let owed = || loaded.locked(|ops| Ok(ops.state.scan_owed())).expect("reads");
    import(&*wallet, &requests[0]).expect("imports");
    assert_eq!(owed(), None, "nobody has reserved a scan");
    let reservation = wallet.reserve_rescan(false).expect("is free");
    let Ok(ImportOutcome::AlreadyPresent) = import(&*wallet, &requests[0]) else {
        panic!("it is there");
    };
    assert_eq!(owed(), requests[0]["timestamp"].as_i64());
    import(&*wallet, &requests[1]).expect("imports");
    let time = requests[1]["timestamp"].as_i64().expect("a time");
    assert_eq!(owed(), Some(time), "the earlier one");
    assert_eq!(wallet.rescan_from_time(&*reservation, time, true), Ok(time));
    assert_eq!(owed(), None);
}

/// Core: wallet/rpc/addresses.cpp:297-301. The pools of all active descriptors together have to
/// have twice what was asked for.
#[test]
fn a_refill_counts_the_active_pools() {
    let (_dir, service) = service();
    let requests = requests(&dashd(), "keys");
    let active: Vec<_> = requests.iter().filter(|json| json["active"] == true).collect();
    let wallet = wallet(&service, "keys");
    let refill = |size| {
        let done = with_ops(&*wallet, |ops| ops.top_up(size));
        done.map_err(code_and_text)
    };
    let refused = Err((-4, "Error refreshing keypool.".to_owned()));
    assert_eq!((refill(None), refill(Some(0))), (Ok(()), Ok(())));
    assert_eq!(refill(Some(1)), refused);
    import(&*wallet, active[0]).expect("imports");
    assert_eq!((refill(None), refill(Some(20))), (Ok(()), refused));
    import(&*wallet, active[1]).expect("imports");
    assert_eq!(refill(Some(20)), Ok(()));
}
