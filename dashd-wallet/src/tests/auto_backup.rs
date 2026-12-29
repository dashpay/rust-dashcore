//! `-createwalletbackups` on wallets with their files.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AutoBackup, CreateOptions, LockState, Pool, Wallet, WalletError, WalletKind, WalletLoader as _,
    flags, with_ops,
};
use rusqlite::Connection;
use tempfile::TempDir;

use super::encrypt::{FIRST, SECOND, secret, unlock};
use super::migrate::{convert, make_old, migrate};
use super::{
    KEYPOOL, NEXT, TABLE, code_and_text, config, create_keyed, create_legacy, load, params,
    set_label, state,
};
use crate::auto_backup::AutoBackups;
use crate::db::{OsFs, Storage};
use crate::keys::Kdf;
use crate::{ServiceConfig, WalletService};

const NOW: i64 = 1_700_000_000;
const EXISTS: &str = "Failed to create backup, file already exists! This could happen if you \
                      restarted wallet in less than 60 seconds. You can continue if you are ok \
                      with this.";

fn rig_config(dir: &TempDir, setting: i64) -> ServiceConfig {
    let backups = AutoBackups::new(setting, Ok(dir.path().join("backups")));
    ServiceConfig {
        backups: Arc::new(backups),
        ..config(dir.path())
    }
}

struct Rig {
    dir: TempDir,
    chain: Arc<FakeChain>,
    service: Arc<WalletService>,
}

impl Rig {
    /// A service with `-createwalletbackups=<setting>`.
    fn new(setting: i64) -> Rig {
        Rig::with(setting, |_| {})
    }

    fn with(setting: i64, change: impl FnOnce(&mut ServiceConfig)) -> Rig {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let chain = FakeChain::new();
        chain.set_time(NOW);
        let mut config = rig_config(&dir, setting);
        change(&mut config);
        Rig {
            service: WalletService::new(config, chain.clone()),
            chain,
            dir,
        }
    }

    /// The next version of the program, which adds a table and changes rows.
    fn newer(&self) -> Arc<WalletService> {
        let storage = Storage::new(&params(), Arc::new(OsFs), NEXT, false);
        WalletService::with_storage(
            rig_config(&self.dir, 1),
            (storage, Kdf::new(&params())),
            self.chain.clone(),
        )
    }

    fn backups(&self) -> PathBuf {
        self.dir.path().join("backups")
    }

    fn files(&self) -> Vec<String> {
        let entries = fs::read_dir(self.backups()).expect("lists");
        let mut names: Vec<_> = entries
            .map(|entry| entry.expect("an entry").file_name().into_string().expect("UTF-8"))
            .collect();
        names.sort();
        names
    }

    fn create_legacy(&self, name: &str) -> Arc<dyn Wallet> {
        let options = CreateOptions {
            blank: true,
            descriptors: false,
            ..CreateOptions::default()
        };
        let loaded = self.service.create(name, options).expect("creates");
        assert_eq!(loaded.warnings, Vec::<String>::new());
        loaded.wallet
    }

    fn unload(&self, wallet: Arc<dyn Wallet>) {
        self.service.unload(wallet, None).expect("unloads");
    }
}

/// `keys_left` of `getwalletinfo` and of `getcoinjoininfo`, and what the client sees.
fn keys_left(wallet: &dyn Wallet) -> (i64, AutoBackup) {
    with_ops(wallet, |ops| {
        assert_eq!(ops.info().keys_left, ops.keys_left_since_backup());
        Ok((ops.keys_left_since_backup(), ops.auto_backup_state()))
    })
    .expect("reads")
}

fn fill(wallet: &dyn Wallet) {
    with_ops(wallet, |ops| ops.set_flag(flags::BLANK_WALLET, false)).expect("writes");
}

/// Blank or not: Core has not read the flags yet.
#[test]
fn a_load_backs_a_legacy_wallet_up() {
    let rig = Rig::new(2);
    let wallet = rig.create_legacy("w");
    assert!(!rig.backups().exists());
    set_label(&*wallet, b"a", "one").expect("writes");
    let first = state(&*wallet);
    rig.unload(wallet);

    let loaded = rig.service.load("w", None).expect("loads");
    assert_eq!(loaded.warnings, Vec::<String>::new());
    assert_eq!(rig.files(), ["w.2023-11-14-22-13"]);
    set_label(&*loaded.wallet, b"a", "two").expect("writes");
    let second = state(&*loaded.wallet);
    rig.unload(loaded.wallet);

    let again = rig.service.load("w", None).expect("loads all the same");
    assert_eq!(again.warnings, [EXISTS]);
    assert_eq!(state(&*again.wallet), second);
    rig.unload(again.wallet);

    let copy = rig.backups().join("w.2023-11-14-22-13");
    let copy = rig.service.restore(&copy, "copy", None).expect("restores");
    assert_eq!(state(&*copy.wallet), first, "it is of the first load");

    for minute in 1..=2 {
        rig.chain.set_time(NOW + 60 * minute);
        rig.unload(load(&rig.service, "w"));
    }
    assert_eq!(rig.files(), ["copy.2023-11-14-22-13", "w.2023-11-14-22-14", "w.2023-11-14-22-15"]);
}

/// The backup of a load has what the wallet had before its tables changed.
#[test]
fn a_load_backs_up_before_it_migrates() {
    let rig = Rig::new(1);
    let wallet = rig.create_legacy("w");
    with_ops(&*wallet, |ops| ops.ext_put(TABLE, b"k", b"v")).expect("writes");
    let before = state(&*wallet);
    rig.unload(wallet);

    let newer = rig.newer();
    let wallet = load(&newer, "w");
    assert_ne!(state(&*wallet), before);
    newer.unload(wallet, None).expect("unloads");

    let copy = rig.backups().join("w.2023-11-14-22-13");
    let copy = rig.service.restore(&copy, "copy", None).expect("is of the version before");
    assert_eq!(state(&*copy.wallet), before);
}

/// The automatic backup of a migration is of the same file as the one beside the wallet.
// Core: wallet/wallet.cpp:5154
#[test]
fn a_migration_backs_the_legacy_wallet_up() {
    let rig = Rig::new(2);
    rig.unload(make_old(&rig.service, &rig.chain, "w", None));
    rig.chain.set_time(NOW + 60);
    let migrated = migrate(&rig.service, "w", None).expect("migrates");
    assert_eq!(migrated.wallet.warnings, Vec::<String>::new());
    assert_eq!(rig.files(), ["w.2023-11-14-22-13", "w.2023-11-14-22-14"]);
    let restored =
        |file: &Path, name: &str| rig.service.restore(file, name, None).expect("restores").wallet;
    let copy = restored(&rig.backups().join("w.2023-11-14-22-14"), "copy");
    let beside = restored(&migrated.backup, "beside");
    assert_eq!(copy.kind(), WalletKind::Legacy);
    assert_eq!(state(&*copy), state(&*beside));

    rig.unload(copy);
    fs::remove_dir_all(rig.backups()).expect("removes");
    fs::write(rig.backups(), "").expect("writes");
    let refused = migrate(&rig.service, "copy", None).map(drop).expect_err("does not open");
    let place = rig.backups().display().to_string();
    let text = format!("Wallet loading failed. {place} is not a valid backup folder!");
    assert_eq!(code_and_text(refused), (-4, text));
    assert_eq!(load(&rig.service, "copy").kind(), WalletKind::Legacy);
}

/// Its tables stay as they are, so there is nothing to back up.
#[test]
fn a_wallet_of_no_kind_is_not_written_to() {
    let rig = Rig::new(1);
    rig.unload(rig.create_legacy("w"));
    let file = rig.dir.path().join("w/wallet.dat");
    Connection::open(&file)
        .and_then(|conn| conn.execute_batch("DELETE FROM meta WHERE key = 'flags'"))
        .expect("edits");
    let before = fs::read(&file).expect("reads");
    let error = rig.newer().load("w", None).expect_err("has no kind");
    assert!(error.to_string().ends_with("Wallet corrupted"), "{error}");
    assert!(fs::read(&file).expect("reads") == before, "it was written to");
    assert!(!rig.backups().exists());
}

#[test]
fn a_wallet_of_a_newer_version_gets_no_backup() {
    let rig = Rig::new(1);
    rig.unload(rig.create_legacy("w"));
    let newer = rig.newer();
    newer.unload(load(&newer, "w"), None).expect("unloads");
    rig.chain.set_time(NOW + 60);
    let error = rig.service.load("w", None).expect_err("is too new");
    assert!(error.to_string().contains("written by a newer version"), "{error}");
    assert_eq!(rig.files(), ["w.2023-11-14-22-13"]);
}

/// A link that was there is not written through.
#[test]
fn a_load_follows_no_link() {
    let rig = Rig::new(1);
    rig.unload(rig.create_legacy("w"));
    fs::create_dir(rig.backups()).expect("creates");
    let target = rig.dir.path().join("mine");
    super::symlink(&target, rig.backups().join("w.2023-11-14-22-13")).expect("links");
    let loaded = rig.service.load("w", None).expect("loads");
    assert_eq!(loaded.warnings, [EXISTS]);
    assert!(!target.exists());
}

#[test]
fn a_load_at_start_warns() {
    let rig = Rig::new(1);
    rig.unload(rig.create_legacy("w"));
    rig.unload(load(&rig.service, "w"));
    let names = ["w".to_owned()];
    assert_eq!(rig.service.load_named(&names).expect("loads"), names);
    assert_eq!(rig.chain.init_warnings(), [EXISTS]);
}

/// The counts are dashd v24.0.7's: a load counts the keys before it fills the pool.
#[test]
fn a_descriptor_wallet_needs_none() {
    let rig = Rig::new(10);
    let use_a_key = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| ops.new_destination("", None)).expect("an address");
    };
    let wallet = create_keyed(&rig.service, "w");
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    assert_eq!(keys_left(&*wallet), (0, AutoBackup::NotNeeded));
    wallet.auto_backup().expect("nothing to do");
    rig.unload(wallet);
    let loaded = rig.service.load("w", None).expect("loads");
    assert_eq!(loaded.warnings, Vec::<String>::new());
    let info = with_ops(&*loaded.wallet, |ops| Ok(ops.info())).expect("reads");
    assert_eq!(info.key_pool_size, KEYPOOL);
    for _ in 0..2 {
        let left = i64::from(KEYPOOL) - 1;
        assert_eq!(keys_left(&*loaded.wallet), (left, AutoBackup::NotNeeded));
        // Which only a legacy wallet counts.
        use_a_key(&*loaded.wallet);
    }
    assert!(!rig.backups().exists());
}

#[test]
fn an_open_wallet_is_backed_up() {
    let rig = Rig::new(3);
    let wallet = rig.create_legacy("w");
    wallet.auto_backup().expect("a blank one is passed over");
    assert!(!rig.backups().exists());
    fill(&*wallet);
    assert_eq!(keys_left(&*wallet), (0, AutoBackup::KeysLeft(0)));
    with_ops(&*wallet, |ops| ops.top_up(None)).expect("fills it");
    for label in ["one", "two"] {
        set_label(&*wallet, b"a", label).expect("writes");
        wallet.auto_backup().expect("backs up");
        assert_eq!(rig.files(), ["w.2023-11-14-22-13"], "one a minute, the latest");
    }
    let copy = rig.backups().join("w.2023-11-14-22-13");
    let copy = rig.service.restore(&copy, "copy", None).expect("restores");
    assert_eq!(state(&*copy.wallet), state(&*wallet));
}

#[test]
fn a_failure_turns_them_off_for_every_wallet() {
    let rig = Rig::new(3);
    let (wallet, other) = (rig.create_legacy("w"), rig.create_legacy("other"));
    fill(&*other);
    rig.unload(wallet);
    fs::write(rig.backups(), "").expect("writes");
    let error = |error| {
        code_and_text(error)
            .1
            .replace(rig.dir.path().to_str().expect("UTF-8"), "DIR")
            .replace('\\', "/")
    };
    let failed = rig.service.load("w", None).map(drop).expect_err("does not load");
    assert_eq!(error(failed), "Wallet loading failed. DIR/backups is not a valid backup folder!");
    assert_eq!(keys_left(&*other).1, AutoBackup::Failed);
    rig.unload(load(&rig.service, "w"));
    other.auto_backup().expect("they are off");

    let rig = Rig::new(3);
    let wallet = rig.create_legacy("a/b");
    fill(&*wallet);
    // Core too has no directory for it.
    wallet.auto_backup().expect("only a warning");
    assert_eq!(keys_left(&*wallet).1, AutoBackup::Failed);
    assert_eq!(rig.files(), Vec::<String>::new());

    let off = Rig::new(0);
    let wallet = off.create_legacy("w");
    fill(&*wallet);
    assert_eq!(keys_left(&*wallet), (0, AutoBackup::Off));
    off.unload(wallet);
    off.unload(load(&off.service, "w"));
    assert!(!off.backups().exists());
}

/// The backup of a wallet made with a passphrase comes before its keys are locked.
// Core: wallet/wallet.cpp:485-492
#[test]
fn a_wallet_made_with_a_passphrase_leaves_them_on() {
    let rig = Rig::new(3);
    let other = create_legacy(&rig.service, "other");
    let options = CreateOptions {
        descriptors: false,
        passphrase: Some(secret(FIRST)),
        ..CreateOptions::default()
    };
    let loaded = rig.service.create("w", options).expect("creates");
    assert_eq!(loaded.warnings, Vec::<String>::new());
    assert_eq!(rig.files(), ["other.2023-11-14-22-13", "w.2023-11-14-22-13"]);
    let full = i64::from(KEYPOOL);
    for wallet in [&loaded.wallet, &other] {
        assert_eq!(keys_left(&**wallet), (full, AutoBackup::KeysLeft(full)));
    }
    let lock_state = with_ops(&*loaded.wallet, |ops| Ok(ops.lock_state())).expect("reads");
    assert_eq!(lock_state, LockState::Locked);
    let copy = rig.service.restore(&rig.backups().join("w.2023-11-14-22-13"), "copy", None);
    unlock(&*copy.expect("restores").wallet, FIRST).expect("has the same keys");
}

#[test]
fn a_new_wallet_needs_its_backup() {
    let rig = Rig::new(3);
    fs::write(rig.backups(), "").expect("writes");
    let options = CreateOptions {
        descriptors: false,
        ..CreateOptions::default()
    };
    let failed = rig.service.create("w", options).map(drop).expect_err("has no backup");
    let error = code_and_text(failed)
        .1
        .replace(rig.dir.path().to_str().expect("UTF-8"), "DIR")
        .replace('\\', "/");
    assert_eq!(error, "Wallet creation failed. DIR/backups is not a valid backup folder!");
}

#[test]
fn a_failed_backup_removes_no_other() {
    let rig = Rig::new(1);
    let wallet = create_legacy(&rig.service, "w");
    rig.chain.set_time(NOW + 60);
    fs::create_dir(rig.backups().join("w.2023-11-14-22-14")).expect("creates");
    wallet.auto_backup().expect("only a warning");
    assert_eq!(keys_left(&*wallet).1, AutoBackup::Failed);
    assert_eq!(rig.files(), ["w.2023-11-14-22-13", "w.2023-11-14-22-14"]);
}

/// Two nodes can have one backup directory and wallets of one name.
#[test]
fn what_another_node_writes_stays() {
    let rig = Rig::new(1);
    let wallet = create_legacy(&rig.service, "w");
    rig.chain.set_time(NOW + 60);
    let theirs = rig.backups().join("w.2023-11-14-22-14.0123456789abcdef.rdashd-backup");
    fs::write(&theirs, "of another node").expect("writes");
    let full = i64::from(KEYPOOL);
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    with_ops(&*wallet, |ops| ops.top_up(None)).expect("fills it");
    wallet.auto_backup().expect("backs up");
    assert_eq!(keys_left(&*wallet), (full, AutoBackup::KeysLeft(full)));
    let theirs = theirs.file_name().and_then(|name| name.to_str()).expect("a name");
    assert_eq!(rig.files(), ["w.2023-11-14-22-14", theirs]);
}

#[test]
fn a_failed_call_gives_the_count_back() {
    let rig = Rig::new(1);
    rig.unload(create_keyed(&rig.service, "w"));
    let wallet = load(&rig.service, "w");
    let undone = with_ops(&*wallet, |ops| {
        ops.clear_keys_left()?;
        assert_eq!(ops.keys_left_since_backup(), 0);
        Err::<(), _>(WalletError::Misc("undone".into()))
    });
    assert_eq!(undone, Err(WalletError::Misc("undone".into())));
    assert_eq!(keys_left(&*wallet).0, i64::from(KEYPOOL));
    with_ops(&*wallet, |ops| ops.clear_keys_left()).expect("clears");
    assert_eq!(keys_left(&*wallet).0, 0);
}

/// An address that stays with somebody takes one from the count, also when the pool is filled up
/// again. Only a backup or a load counts the pool anew.
// Core: wallet/wallet.cpp:1812-1822, :3830, wallet/walletdb.cpp:1041
#[test]
fn a_legacy_wallet_counts_the_keys_it_gives_away() {
    let rig = Rig::new(1);
    let wallet = create_legacy(&rig.service, "w");
    let full = i64::from(KEYPOOL);
    assert_eq!(rig.files(), ["w.2023-11-14-22-13"]);
    assert_eq!(keys_left(&*wallet), (full, AutoBackup::KeysLeft(full)));

    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    with_ops(&*wallet, |ops| {
        let kept = ops.reserve_destination(Pool::Internal)?;
        let returned = ops.reserve_destination(Pool::External)?;
        ops.return_destination(returned);
        ops.keep_destination(kept)
    })
    .expect("an address");
    let undone = with_ops(&*wallet, |ops| {
        ops.new_destination("", None)?;
        Err::<(), _>(WalletError::Misc("undone".into()))
    });
    assert!(undone.is_err());
    with_ops(&*wallet, |ops| ops.top_up(None)).expect("fills it");
    assert_eq!(keys_left(&*wallet).0, full - 2);

    wallet.auto_backup().expect("backs up");
    assert_eq!(keys_left(&*wallet).0, full);

    with_ops(&*wallet, |ops| ops.new_keypool()).expect("makes it anew");
    assert_eq!(keys_left(&*wallet).0, 0);
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    assert_eq!(keys_left(&*wallet).0, -1);
    with_ops(&*wallet, |ops| ops.top_up(None)).expect("fills it");
    rig.unload(wallet);
    assert_eq!(keys_left(&*load(&rig.service, "w")).0, full);
}

/// Only the external pool counts. A wallet without a chain has no other one.
#[test]
fn a_backup_counts_the_external_pool() {
    let full = i64::from(KEYPOOL);
    for use_hd in [true, false] {
        let rig = Rig::with(1, |config| config.hd.use_hd = Some(use_hd));
        let wallet = create_legacy(&rig.service, "w");
        assert_eq!(keys_left(&*wallet).0, full, "{use_hd}");
        with_ops(&*wallet, |ops| ops.new_change_destination()).expect("an address");
        assert_eq!(keys_left(&*wallet).0, full - 1, "{use_hd}");
        wallet.auto_backup().expect("backs up");
        let left = full - i64::from(!use_hd);
        assert_eq!(keys_left(&*wallet).0, left, "{use_hd}");
        rig.unload(wallet);
        // The load counts what is stored, and then fills the pool.
        assert_eq!(keys_left(&*load(&rig.service, "w")).0, left, "{use_hd}");
    }
}

#[test]
fn a_failed_backup_leaves_the_count_running() {
    let rig = Rig::new(1);
    let wallet = create_legacy(&rig.service, "w");
    fs::remove_dir_all(rig.backups()).expect("removes");
    fs::write(rig.backups(), "").expect("writes");
    wallet.auto_backup().expect_err("no directory");
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    assert_eq!(keys_left(&*wallet), (i64::from(KEYPOOL) - 1, AutoBackup::Failed));
}

/// The backup of a locked wallet is written, and turns the others off until an unlock fills the
/// pool.
// Core: wallet/wallet.cpp:3833, :4254-4258
#[test]
fn an_unlock_turns_the_backups_on_again() {
    let rig = Rig::new(1);
    let wallet = create_legacy(&rig.service, "w");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    fs::remove_dir_all(rig.backups()).expect("removes");
    wallet.auto_backup().expect("only a warning");
    assert_eq!(rig.files(), ["w.2023-11-14-22-13"]);
    assert_eq!(keys_left(&*wallet).1, AutoBackup::KeypoolNotFilled);

    unlock(&*wallet, SECOND).expect_err("another passphrase");
    assert_eq!(keys_left(&*wallet).1, AutoBackup::KeypoolNotFilled);
    unlock(&*wallet, FIRST).expect("unlocks");
    let (left, state) = keys_left(&*wallet);
    assert_eq!(state, AutoBackup::KeysLeft(left));
    wallet.auto_backup().expect("backs up");
    assert_eq!(keys_left(&*wallet), (KEYPOOL.into(), AutoBackup::KeysLeft(KEYPOOL.into())));

    // So does a command that brings the passphrase.
    wallet.lock().expect("locks");
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    wallet.auto_backup().expect("only a warning");
    let pool = || with_ops(&*wallet, |ops| Ok(ops.info().key_pool_size)).expect("reads");
    let left = i64::from(KEYPOOL) - 1;
    assert_eq!((pool(), keys_left(&*wallet)), (KEYPOOL - 1, (left, AutoBackup::KeypoolNotFilled)));
    with_ops(&*wallet, |ops| ops.with_passphrase(&secret(FIRST), &mut |_| Ok(()))).expect("runs");
    assert_eq!((pool(), keys_left(&*wallet)), (KEYPOOL, (left, AutoBackup::KeysLeft(left))));
}

#[test]
fn a_legacy_wallet_without_backups_counts_none() {
    let rig = Rig::new(0);
    rig.unload(create_legacy(&rig.service, "w"));
    let wallet = load(&rig.service, "w");
    assert_eq!(keys_left(&*wallet), (i64::from(KEYPOOL), AutoBackup::Off));
    with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    assert_eq!(keys_left(&*wallet).0, 0);
}

/// A migration fills the key pools of such a wallet when it unlocks it, and turns the backups on
/// again at once. One that fails leaves the pools as they were.
// Core: wallet/wallet.cpp:4257
#[test]
fn a_migration_fills_the_pools_of_a_locked_wallet() {
    let rig = Rig::new(3);
    let other = create_legacy(&rig.service, "other");
    let wallet = make_old(&rig.service, &rig.chain, "w", Some(FIRST));
    with_ops(&*wallet, |ops| {
        let taken = ops.reserve_destination(Pool::Internal)?;
        ops.keep_destination(taken)
    })
    .expect("takes a key for change");
    wallet.lock().expect("locks");
    rig.chain.set_time(NOW + 60);
    wallet.auto_backup().expect("backs up");
    drop(wallet);

    let pool = || {
        let wallet = rig.service.get("w").expect("is loaded");
        with_ops(&*wallet, |ops| Ok(ops.info().key_pool_size_internal)).expect("reads")
    };
    let before = pool();
    assert_eq!(keys_left(&*other).1, AutoBackup::KeypoolNotFilled);
    let mut converted = 0;
    let failed = rig.service.migrate("w", Some(&secret(FIRST)), &mut |plan| {
        converted = plan.key_pool.iter().filter(|key| key.internal).count();
        assert!(matches!(keys_left(&*other).1, AutoBackup::KeysLeft(_)));
        Err(WalletError::Misc("on purpose".into()))
    });
    assert_eq!(failed.map(drop), Err(WalletError::Misc("on purpose".into())));
    assert_eq!((before, converted), (KEYPOOL - 1, KEYPOOL as usize));
    assert_eq!(pool(), before);
    assert!(matches!(keys_left(&*other).1, AutoBackup::KeysLeft(_)));

    rig.chain.set_time(NOW + 120);
    let wallet = rig.service.get("w").expect("is loaded");
    wallet.auto_backup().expect("backs up");
    assert_eq!(keys_left(&*other).1, AutoBackup::KeypoolNotFilled);
    drop(wallet);
    drop(migrate(&rig.service, "w", Some(FIRST)).expect("migrates"));
    assert_eq!(pool(), KEYPOOL);
    assert!(matches!(keys_left(&*other).1, AutoBackup::KeysLeft(_)));
}

/// Another wallet that is locked turns the backups off meanwhile. Neither a wallet whose key pool was
/// not filled turns them on again, nor one that is not encrypted, nor a wrong passphrase.
#[test]
fn other_migrations_leave_the_backups_off() {
    let rig = Rig::new(3);
    drop(make_old(&rig.service, &rig.chain, "open", None));
    drop(make_old(&rig.service, &rig.chain, "w", Some(FIRST)));
    drop(make_old(&rig.service, &rig.chain, "refused", Some(FIRST)));
    let other = make_old(&rig.service, &rig.chain, "other", Some(FIRST));
    other.lock().expect("locks");
    rig.chain.set_time(NOW + 60);
    let migrated = rig.service.migrate("w", Some(&secret(FIRST)), &mut |plan| {
        assert!(matches!(keys_left(&*other).1, AutoBackup::KeysLeft(_)));
        other.auto_backup().expect("backs up");
        Ok(convert("w", plan))
    });
    drop(migrated.expect("migrates"));
    assert_eq!(keys_left(&*other).1, AutoBackup::KeypoolNotFilled);
    drop(migrate(&rig.service, "open", None).expect("migrates"));
    assert_eq!(keys_left(&*other).1, AutoBackup::KeypoolNotFilled);
    migrate(&rig.service, "refused", Some(SECOND)).expect_err("another passphrase");
    assert_eq!(keys_left(&*other).1, AutoBackup::KeypoolNotFilled);
}
