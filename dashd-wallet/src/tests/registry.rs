//! What a load checks of the scripts, and what a write that fails takes back.

use std::fs;
use std::sync::{Arc, Mutex};

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    MonitorSet, Pool, Script, SecretBytes, Wallet, WalletError, WalletListener, WalletLoader as _,
    WalletOps, with_ops,
};
use rusqlite::Connection;
use tempfile::TempDir;

use super::ledger::{info, pay};
use super::{KEYPOOL, State, ahead, config, create_keyed, hd, load, open, params, service, state};
use crate::inbox::Event;
use crate::keys::Keystore;
use crate::ledger::Seen;
use crate::state::{Place, WalletState};
use crate::wallet::LoadedWallet;
use crate::{HdDefaults, ServiceConfig, WalletService, lock};

const MISMATCH: &str =
    "Wallet file verification failed. Script registry does not match the wallet's keys.";

/// Takes the rows of a descriptor from the database `other`.
const TAKE: &str =
    "INSERT INTO descriptors SELECT * FROM other.descriptors WHERE backing_account = 0
         AND backing_chain = 0;
     INSERT INTO scripts SELECT * FROM other.scripts WHERE source IN (SELECT id FROM
         other.descriptors WHERE backing_account = 0 AND backing_chain = 0);";

const DROP: &str = "DELETE FROM scripts WHERE source IN (SELECT id FROM descriptors
         WHERE backing_account = 0 AND backing_chain = 0);
     DELETE FROM descriptors WHERE backing_account = 0 AND backing_chain = 0;";

/// The receive descriptor of the other wallet under the name of this one's.
const RENAME: &str = "CREATE TEMP TABLE own AS SELECT id, descriptor FROM descriptors
         WHERE backing_account = 0 AND backing_chain = 0;
     DELETE FROM scripts WHERE source = (SELECT id FROM own);
     UPDATE descriptors SET xpubs = (SELECT xpubs FROM other.descriptors
         WHERE backing_account = 0 AND backing_chain = 0) WHERE id = (SELECT id FROM own);
     INSERT INTO scripts SELECT script, (SELECT id FROM own), idx, pubkeys, created
         FROM other.scripts WHERE source = (SELECT id FROM other.descriptors
         WHERE backing_account = 0 AND backing_chain = 0);";

/// The receive descriptor of this wallet under the string and the id of the other one's.
const RESTRING: &str = "CREATE TEMP TABLE own AS SELECT id FROM descriptors
         WHERE backing_account = 0 AND backing_chain = 0;
     UPDATE scripts SET source = (SELECT id FROM other.descriptors
         WHERE backing_account = 0 AND backing_chain = 0) WHERE source = (SELECT id FROM own);
     UPDATE descriptors SET (id, descriptor) = (SELECT id, descriptor FROM other.descriptors
         WHERE backing_account = 0 AND backing_chain = 0) WHERE id = (SELECT id FROM own);";

pub(super) fn other_hd() -> HdDefaults {
    HdDefaults {
        passphrase: SecretBytes::new(b"another".to_vec()),
        ..hd()
    }
}

/// A wallet with a seed of its own, and the SQL that opens its file as `other`.
fn other_wallet() -> (TempDir, String) {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let config = ServiceConfig {
        hd: other_hd(),
        ..config(dir.path())
    };
    let service = WalletService::new(config, FakeChain::new());
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let file = dir.path().join("w/wallet.dat");
    let attach = format!("ATTACH '{}' AS other;", file.to_str().expect("text"));
    (dir, attach)
}

/// Every way in which rows and keys can differ fails the load.
#[test]
fn rows_that_do_not_match_the_keys_do_not_load() {
    let (dir, service) = service();
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let (_other, attach) = other_wallet();

    let file = dir.path().join("w").join("wallet.dat");
    let good = fs::read(&file).expect("reads");
    let error = |sql: &str| {
        fs::write(&file, &good).expect("writes");
        let conn = Connection::open(&file).expect("opens");
        conn.execute_batch(&format!("{attach} BEGIN; {sql}; COMMIT;")).expect("edits");
        drop(conn);
        service.load("w", None).map(|_| ()).map_err(|e| (e.code(), e.to_string()))
    };
    let mismatch = [
        (
            "a changed script",
            "UPDATE scripts SET script = x'51' WHERE script = (SELECT max(script) FROM scripts)",
        ),
        ("a changed index", "UPDATE scripts SET idx = 1 - idx WHERE idx < 2"),
        ("a changed key", "UPDATE scripts SET pubkeys = zeroblob(33) WHERE idx = 2"),
        (
            "a changed source",
            "UPDATE scripts SET source = (SELECT max(id) FROM descriptors) WHERE idx = 0",
        ),
        ("a missing row", "DELETE FROM scripts WHERE script = (SELECT max(script) FROM scripts)"),
        ("no rows", "DELETE FROM scripts"),
        ("an extra row", "INSERT INTO scripts VALUES (x'51', zeroblob(32), 0, x'', NULL)"),
        (
            "an extra row of a descriptor",
            "INSERT INTO scripts SELECT x'51', source, 3, pubkeys, NULL FROM scripts LIMIT 1",
        ),
        ("a longer range", "UPDATE descriptors SET range_end = range_end + 1"),
        ("a very long range", "UPDATE descriptors SET range_end = 2147483648"),
        ("a shorter range", "UPDATE descriptors SET range_end = range_end - 1"),
        ("no xpubs", "UPDATE descriptors SET xpubs = x''"),
        ("a missing descriptor", DROP),
        ("an extra descriptor", TAKE),
        ("a descriptor of another seed", &format!("{DROP} {TAKE}")),
        ("scripts of another seed", RENAME),
        ("a string of another seed", RESTRING),
    ];
    for (what, sql) in mismatch {
        assert_eq!(error(sql), Err((-4, MISMATCH.to_owned())), "{what}");
    }
    let corrupt =
        format!("Wallet loading failed. Error loading {}: Wallet corrupted", file.display());
    let bad = [
        ("a descriptor that is none", "UPDATE descriptors SET descriptor = 'pkh()'"),
        ("a next index past the range", "UPDATE descriptors SET next_index = range_end + 1"),
        ("another id", "UPDATE descriptors SET id = zeroblob(32) WHERE active = 0"),
        ("an id of one byte", "UPDATE descriptors SET id = x'00' WHERE active = 0"),
        ("a negative index", "UPDATE descriptors SET next_index = -1"),
        ("two receiving pools", "UPDATE descriptors SET internal = 0 WHERE active = 1"),
        ("an active CoinJoin pool", "UPDATE descriptors SET active = 1"),
        ("no backing", "UPDATE descriptors SET backing_account = NULL"),
        ("no keys", "DELETE FROM keystore"),
        ("keys that are none", "UPDATE keystore SET core = x'00'"),
        (
            "descriptors in a legacy wallet",
            "UPDATE meta SET value = zeroblob(8) WHERE key = 'flags';
             UPDATE meta SET value = x'0100000000000000' WHERE key = 'kind'",
        ),
        (
            "a seed in a blank wallet",
            "UPDATE meta SET value = x'0000000006000000' WHERE key = 'flags'",
        ),
        (
            "a seed in a wallet without secret keys",
            "UPDATE meta SET value = x'0000000005000000' WHERE key = 'flags'",
        ),
    ];
    for (what, sql) in bad {
        assert_eq!(error(sql), Err((-4, corrupt.clone())), "{what}");
    }
    assert_eq!(error("SELECT 1"), Ok(()));
}

/// The seed of one wallet with the accounts, the xpubs and the scripts of another.
#[test]
fn accounts_of_another_seed_do_not_load() {
    let (dir, service) = service();
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let (_other, attach) = other_wallet();
    let keystore = |hd: &HdDefaults| {
        let (words, passphrase) = (hd.mnemonic.as_bytes(), hd.passphrase.as_bytes());
        Keystore::empty(false, &params()).with_mnemonic(words, passphrase, hd.mnemonic_bits)
    };
    let mut keys = keystore(&hd()).expect("the wallet's");
    keys.swap_accounts(&mut keystore(&other_hd()).expect("the other's"));
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    conn.execute_batch(&attach).expect("attaches");
    keys.write(&conn).expect("writes");
    conn.execute_batch(
        "CREATE TEMP TABLE pairs AS SELECT o.id AS theirs, m.id AS ours, o.xpubs AS xpubs
             FROM other.descriptors o JOIN main.descriptors m
             USING (backing_account, backing_chain);
         UPDATE descriptors SET xpubs = (SELECT xpubs FROM pairs WHERE ours = id);
         DELETE FROM main.scripts;
         INSERT INTO main.scripts SELECT script, ours, idx, pubkeys, created
             FROM other.scripts JOIN pairs ON source = theirs;",
    )
    .expect("edits");
    drop(conn);
    let error = service.load("w", None).map(|_| ()).expect_err("the keys do not match");
    assert_eq!((error.code(), error.to_string()), (-4, MISMATCH.to_owned()));
}

/// Everything about the scripts that a wallet has in memory.
#[derive(Debug, PartialEq)]
struct Registry {
    state: State,
    monitor_set: MonitorSet,
    pools: Vec<Option<(u32, u32, Vec<u8>)>>,
    /// Which descriptor and index each key is found at.
    keys: Vec<Option<Script>>,
}

const POOLS: [Pool; 3] = [Pool::External, Pool::Internal, Pool::CoinJoin];

fn registry(wallet: &LoadedWallet, scripts: &[Script]) -> Registry {
    let mut monitor_set = wallet.monitor_set();
    monitor_set.scripts.sort();
    let (pools, keys) = wallet
        .scope(|ops| {
            let registry = ops.state.registry();
            let pools = POOLS.map(|pool| {
                registry.pool(pool).map(|source| {
                    let position = source.descriptor.position();
                    (position.next_index, position.range_end, source.descriptor.xpubs())
                })
            });
            let keys = scripts.iter().map(|script| {
                let (source, index) = registry.find_key(&script[3..23].try_into().expect("20"))?;
                source.descriptor.entries(index..index + 1)?.remove(0).scripts.pop()
            });
            Ok((pools.to_vec(), keys.collect()))
        })
        .expect("reads");
    Registry {
        state: state(wallet),
        monitor_set,
        pools,
        keys,
    }
}

#[derive(Default)]
struct Added(Mutex<Vec<(Vec<Script>, u64)>>);

impl WalletListener for Added {
    fn scripts_added(&self, _wallet: &str, scripts: &[Script], generation: u64) {
        lock(&self.0).push((scripts.to_vec(), generation));
    }
}

/// Uses every pool past its end.
fn change(ops: &mut dyn WalletOps) -> Result<Vec<Script>, WalletError> {
    let mut given = Vec::new();
    for _ in 0..KEYPOOL + 2 {
        given.push(ops.new_destination("label", None)?);
        given.push(ops.new_change_destination()?);
        let reserved = ops.reserve_destination(Pool::CoinJoin)?;
        given.push(reserved.script.clone());
        ops.keep_destination(reserved)?;
    }
    let reserved = ops.reserve_destination(Pool::Internal)?;
    ops.return_destination(reserved);
    ops.top_up(Some(2 * KEYPOOL))?;
    Ok(given)
}

#[test]
fn a_rollback_restores_the_pools() {
    let (dir, service) = service();
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let wallet = open(dir.path(), "w", KEYPOOL);
    let added = Arc::new(Added::default());
    let _subscription = wallet.subscribe(added.clone());
    let halfway = || WalletError::Misc("halfway".into());

    // What it would give out, to look for afterwards.
    let mut given = Vec::new();
    let failed = with_ops(&*wallet, |ops| {
        given = change(ops)?;
        Err::<(), _>(halfway())
    });
    assert_eq!(failed, Err(halfway()));
    let last = given[given.len() - 3].clone();
    let before = registry(&wallet, &given);
    assert_eq!(before.keys.iter().flatten().count(), 3 * KEYPOOL as usize);
    assert_eq!(before.monitor_set.scripts.len(), 3 * KEYPOOL as usize);
    assert!(lock(&added.0).is_empty());

    // The whole closure, then one write of a closure that goes on.
    let failed = with_ops(&*wallet, |ops| {
        assert_eq!(change(ops)?, given, "it starts from the same place");
        assert!(!ops.is_mine(&last).is_empty(), "it sees its own writes");
        Err::<(), _>(halfway())
    });
    assert_eq!(failed, Err(halfway()));
    assert_eq!(registry(&wallet, &given), before);
    wallet
        .scope(|ops| {
            let failed: Result<(), _> = ops.state.write(|state| {
                let (_, script) = state.hand_out(Pool::External)?;
                state.use_script(&given[3 * (KEYPOOL as usize - 1)], None)?;
                assert_ne!(script, state.hand_out(Pool::External)?.1);
                Err(halfway())
            });
            assert_eq!(failed, Err(halfway()));
            Ok(())
        })
        .expect("commits");
    assert_eq!(registry(&wallet, &given), before);
    assert!(lock(&added.0).is_empty());
    // Nothing of it is in the file either.
    drop(wallet);
    let wallet = open(dir.path(), "w", KEYPOOL);
    let mut again = registry(&wallet, &given);
    again.monitor_set.generation = before.monitor_set.generation;
    assert_eq!(again, before);

    // The same changes, kept.
    let _subscription = wallet.subscribe(added.clone());
    let mut watched = wallet.monitor_set();
    assert_eq!(with_ops(&*wallet, change), Ok(given.clone()));
    for (scripts, generation) in lock(&added.0).drain(..) {
        assert!(generation > watched.generation);
        assert!(scripts.iter().all(|script| !watched.scripts.contains(script)));
        watched.scripts.extend(scripts);
        watched.generation = generation;
    }
    watched.scripts.sort();
    let after = registry(&wallet, &given);
    assert_eq!(watched, after.monitor_set);
    assert_eq!(after.keys.iter().flatten().collect::<Vec<_>>(), given.iter().collect::<Vec<_>>());
    drop(wallet);
    let mut loaded = registry(&open(dir.path(), "w", KEYPOOL), &given);
    loaded.monitor_set.generation = after.monitor_set.generation;
    assert_eq!(loaded, after);
}

/// The write of one descriptor's change fails after another's went through.
#[test]
fn a_database_error_restores_the_pools() {
    let (dir, service) = service();
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let wallet = open(dir.path(), "w", KEYPOOL);
    let mut given = Vec::new();
    let undone = with_ops(&*wallet, |ops| {
        given = change(ops)?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert!(undone.is_err());
    let before = registry(&wallet, &given);
    let failed = wallet.scope(|ops| {
        ops.state.hand_out(Pool::External)?;
        let failed = ops.state.write(|state| {
            state.hand_out(Pool::Internal)?;
            state.sql(|conn| conn.execute_batch("DROP TABLE scripts"))?;
            // The caller goes on after the first error.
            let first = state.hand_out(Pool::Internal);
            assert!(matches!(first, Err(WalletError::Database(_))), "{first:?}");
            state.hand_out(Pool::External)
        });
        assert!(matches!(failed, Err(WalletError::Database(_))), "{failed:?}");
        Ok(())
    });
    assert!(matches!(failed, Err(WalletError::Database(_))), "{failed:?}");
    assert_eq!(registry(&wallet, &given), before);
    drop(wallet);
    let wallet = open(dir.path(), "w", KEYPOOL);
    assert_eq!(registry(&wallet, &given), before);
}

#[test]
fn a_used_address_moves_its_pool() {
    let (dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let mut scripts = Vec::new();
    let failed = with_ops(&*wallet, |ops| {
        scripts = change(ops)?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert!(failed.is_err());
    service.unload(wallet, None).expect("unloads");
    let wallet = open(dir.path(), "w", KEYPOOL);
    let next = |pool| {
        let failed: Result<(), _> = wallet.scope(|ops| {
            let Place::Descriptor(_, index) = ops.state.hand_out(pool)?.0 else {
                panic!("not a legacy wallet");
            };
            Err(WalletError::Misc(index.to_string()))
        });
        failed.expect_err("is undone").to_string()
    };
    let labels = || {
        let mut labels = Vec::new();
        with_ops(&*wallet, |ops| {
            ops.address_book(&mut |entry| labels.push((entry.script.clone(), entry.label.clone())));
            Ok(())
        })
        .expect("reads");
        labels.sort();
        labels
    };
    // The receive, change and CoinJoin scripts of index `i` are at `3 * i` and on.
    let used = |script: &[u8]| {
        let paid = pay(1, &[(script, 1)]);
        let sync = |state: &mut WalletState| state.sync(&paid, Seen::Nowhere, true);
        wallet.scope(|ops| ops.state.write(sync)).expect("writes")
    };
    with_ops(&*wallet, |ops| ops.set_address_book(&scripts[0], "mine", None)).expect("writes");
    assert!(used(&scripts[3]));
    assert_eq!((next(Pool::External), next(Pool::Internal)), ("2".into(), "0".into()));
    let mut expected =
        vec![(scripts[0].clone(), Some("mine".into())), (scripts[3].clone(), Some(String::new()))];
    expected.sort();
    assert_eq!(labels(), expected);
    // An earlier one, a change address, a CoinJoin address and a script of someone else.
    assert!(used(&scripts[0]) && used(&scripts[4]) && used(&scripts[2]));
    assert!(!used(b"not ours"));
    assert_eq!(labels(), expected);
    let indexes = POOLS.map(next);
    assert_eq!(indexes, ["2", "2", "1"]);
    let sizes = registry(&wallet, &[]).pools.into_iter().flatten();
    assert!(sizes.map(|(next, end, _)| end - next).all(|size| size == KEYPOOL));
    drop(wallet);
    let wallet = load(&service, "w");
    assert!(!with_ops(&*wallet, |ops| Ok(ops.is_mine(&scripts[12]))).expect("reads").is_empty());
}

/// What the ledger learns of a script that is paid: the addresses that its pool passed. The address
/// book is the ledger's to write.
#[test]
fn a_used_script_tells_what_its_pool_passed() {
    let (dir, service) = service();
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let wallet = open(dir.path(), "w", KEYPOOL);
    let used = |script: &[u8]| {
        let used = wallet.scope(|ops| ops.state.write(|state| state.use_script(script, None)));
        let used = used.expect("writes").into_iter();
        used.map(|used| (used.script, used.internal)).collect::<Vec<_>>()
    };
    for (pool, internal) in POOLS.into_iter().zip([Some(false), Some(true), None]) {
        let next = ahead(&*wallet, pool, 3);
        let expected: Vec<_> = next.iter().map(|script| (script.clone(), internal)).collect();
        assert_eq!(used(&next[1]), expected[..2]);
        assert_eq!(used(&next[0]), []);
        assert_eq!(used(&next[2]), expected[2..]);
    }
    assert_eq!(used(b"not ours"), []);
    assert!(!state(&*wallet).keys().any(|key| key.starts_with("address ")));
}

/// A block that pays two addresses of a pool fails at different places after the first of them.
#[test]
fn an_error_in_a_block_takes_back_the_ledger_and_the_pools() {
    let chain = FakeChain::new();
    let (dir, service) = service();
    service.unload(create_keyed(&service, "w"), None).expect("unloads");
    let wallet = open(dir.path(), "w", KEYPOOL);
    let next = ahead(&*wallet, Pool::External, 2 * KEYPOOL as usize);
    let paid = [(1, KEYPOOL), (2, 2 * KEYPOOL)];
    let paid = paid.map(|(n, end)| pay(n, &[(&next[end as usize - 1], 1)]));
    let block = info(&chain, &chain.mine(paid.to_vec()).hash);
    let before = registry(&wallet, &next);

    // The closure goes on after it.
    wallet
        .scope(|ops| {
            let failed: Result<(), _> = ops.state.write(|state| {
                state.block_connected(&block)?;
                assert_eq!(state.ledger().len(), 2);
                assert_eq!(state.address_book().len(), next.len());
                Err(WalletError::Misc("halfway".into()))
            });
            assert_eq!(failed, Err(WalletError::Misc("halfway".into())));
            Ok(())
        })
        .expect("commits");
    assert_eq!(registry(&wallet, &next), before);
    drop(wallet);

    let connect =
        |wallet: &LoadedWallet| wallet.scope(|ops| ops.apply(Event::Connected(block.clone())));
    for table in ["scripts", "address_book", "txs"] {
        let wallet = open(dir.path(), "w", KEYPOOL);
        let trigger = format!(
            "CREATE TEMP TRIGGER stop BEFORE INSERT ON main.{table}
             WHEN (SELECT count(*) FROM main.txs) = 1
             BEGIN SELECT RAISE(ABORT, 'no more {table}'); END"
        );
        wallet.scope(|ops| ops.state.sql(|conn| conn.execute_batch(&trigger))).expect("works");
        let failed = connect(&wallet).expect_err("fails");
        assert!(matches!(&failed, WalletError::Database(e) if e.contains(table)), "{failed}");
        assert_eq!(registry(&wallet, &next), before, "{table}");
        drop(wallet);
        assert_eq!(registry(&open(dir.path(), "w", KEYPOOL), &next), before, "{table}");
    }
    let wallet = open(dir.path(), "w", KEYPOOL);
    connect(&wallet).expect("works");
    let after = registry(&wallet, &next);
    assert_eq!(after.monitor_set.scripts.len(), 5 * KEYPOOL as usize);
    assert_eq!(after.keys.iter().flatten().count(), next.len());
}
