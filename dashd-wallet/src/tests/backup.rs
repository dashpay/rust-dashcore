//! `backupwallet` and `restorewallet`. The errors are those of Core's `wallet_backup.py`.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{CreateOptions, Wallet, WalletLoader as _};

use super::encrypt::names;
use super::{
    State, assert_owner_only, code_and_text, create, load, params, service, service_with,
    set_label, state, symlink,
};
use crate::WalletService;
use crate::db::tables::ALL;
use crate::db::{OsFs, Storage};

fn restored(service: &WalletService, backup: &Path, name: &str) -> State {
    let wallet = service.restore(backup, name, None).expect("restores").wallet;
    let found = state(&*wallet);
    service.unload(wallet, None).expect("unloads");
    found
}

fn backup_error(wallet: &dyn Wallet, dest: &Path) -> String {
    let (code, text) = code_and_text(wallet.backup(dest).expect_err("no backup"));
    assert_eq!(code, -4);
    text
}

#[test]
fn a_backup_restores() {
    let (dir, service) = service();
    let (outside, _) = super::service();
    let copy = outside.path().join("wallet.bak");
    let wallet = create(&service, "w");
    set_label(&*wallet, b"a", "one").expect("writes");
    wallet.backup(&copy).expect("backs up");
    let first = state(&*wallet);
    assert_owner_only(&copy);
    assert_eq!(restored(&service, &copy, "first"), first);
    assert_eq!(names(&dir.path().join("first")), ["wallet.dat"]);

    set_label(&*wallet, b"a", "two").expect("writes");
    // What a crash has left.
    fs::write(outside.path().join("wallet.bak.rdashd-backup"), "x").expect("writes");
    wallet.backup(&copy).expect("replaces a backup");
    assert_eq!(names(outside.path()), ["wallet.bak"]);
    let second = state(&*wallet);
    assert_ne!(first, second);
    fs::create_dir(dir.path().join("second")).expect("creates");
    fs::write(dir.path().join("second/note"), "mine").expect("writes");
    assert_eq!(restored(&service, &copy, "second"), second);
    assert_eq!(names(&dir.path().join("second")), ["note", "wallet.dat"]);
    assert_eq!(restored(&service, &copy, ""), second);
    assert_eq!(state(&*wallet), second);
}

#[test]
fn a_backup_follows_a_link() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let path = |name: &str| dir.path().join(name);
    fs::create_dir(path("far")).expect("creates");
    symlink("far/link", path("link")).expect("links");
    symlink("copy", path("far/link")).expect("links");
    for label in ["one", "two"] {
        set_label(&*wallet, b"a", label).expect("writes");
        wallet.backup(&path("link")).expect("backs up");
        assert_eq!(names(&path("far")), ["copy", "link"]);
        assert!(path("link").is_symlink() && path("far/link").is_symlink());
        assert_eq!(restored(&service, &path("link"), label), state(&*wallet));
    }
}

/// What lies under the name of the unfinished copy is no copy of ours when it is a link.
#[test]
fn a_backup_leaves_what_a_link_names() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let path = |name: &str| dir.path().join(name);
    fs::write(path("notes"), "mine").expect("writes");
    symlink("notes", path("copy.rdashd-backup")).expect("links");
    let done = wallet.backup(&path("copy"));
    assert_eq!(fs::read(path("notes")).expect("reads"), b"mine", "{done:?}");
    assert_eq!(done.is_ok(), path("copy").is_file());
}

/// A load and a restore would remove the backup.
#[test]
fn a_reserved_name_is_no_backup() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let path = |name: &str| dir.path().join(name);
    fs::create_dir(path("other")).expect("creates");
    symlink("wallet.dat.rdashd-old", path("other/link")).expect("links");
    for name in [
        "other/wallet.dat.rdashd-new",
        "other/wallet.dat-journal",
        "other/link",
        "copy.rdashd-backup",
    ] {
        let text = backup_error(&*wallet, &path(name));
        assert!(text.contains("The name is reserved"), "{text}");
    }
    assert_eq!(names(&path("other")), ["link"]);

    wallet.backup(&path("rdashd-old")).expect("backs up");
    fs::rename(path("rdashd-old"), path("other/wallet.dat.rdashd-old")).expect("renames");
    wallet.backup(&path("copy")).expect("backs up");
    fs::create_dir(path("third")).expect("creates");
    symlink("../copy", path("third/wallet.dat.rdashd-old")).expect("links");
    for name in ["other/wallet.dat.rdashd-old", "other/link", "third/wallet.dat.rdashd-old"] {
        let error = service.restore(&path(name), "other", None).map(drop).expect_err("reserved");
        let (code, text) = code_and_text(error);
        assert_eq!(code, -8);
        assert!(text.contains("is reserved"), "{text}");
    }
    assert_eq!(names(&path("other")), ["link", "wallet.dat.rdashd-old"]);
}

/// Of a wallet whose encryption was cut short only the old file is there, until it is loaded.
#[test]
fn a_backup_takes_no_unfinished_wallets_place() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let path = |name: &str| dir.path().join(name);
    service.unload(create(&service, "cut"), None).expect("unloads");
    fs::rename(path("cut/wallet.dat"), path("cut/wallet.dat.rdashd-old")).expect("renames");
    let old = fs::read(path("cut/wallet.dat.rdashd-old")).expect("reads");
    let error = backup_error(&*wallet, &path("cut/wallet.dat"));
    assert!(error.contains("The wallet there has to be loaded first"), "{error}");
    assert_eq!(fs::read(path("cut/wallet.dat.rdashd-old")).expect("reads"), old);
    assert!(!path("cut/wallet.dat").exists());
    load(&service, "cut");
    wallet.backup(&path("cut/wallet.dat")).expect_err("in use");
}

/// Another process loads or makes the wallet there.
#[test]
fn a_backup_waits_for_no_wallet_directory() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let there = dir.path().join("other");
    fs::create_dir(&there).expect("creates");
    let locked = File::create(there.join("wallet.dat.rdashd-lock")).expect("creates");
    locked.lock().expect("locks");
    let text = backup_error(&*wallet, &there.join("wallet.dat"));
    assert!(text.contains("Unable to obtain an exclusive lock"), "{text}");
    assert_eq!(names(&there), Vec::<String>::new());
    let copy = dir.path().join("copy");
    wallet.backup(&copy).expect("backs up");
    service.restore(&copy, "other", None).expect_err("is locked");
    assert!(there.is_dir());
    // A command that starts in another test may have a copy of the descriptor.
    locked.unlock().expect("unlocks");
    wallet.backup(&there.join("wallet.dat")).expect("backs up");
    assert_eq!(state(&*load(&service, "other")), state(&*wallet));
}

#[test]
fn a_backup_replaces_no_file_in_use() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let other = create(&service, "other");
    set_label(&*wallet, b"a", "mine").expect("writes");
    set_label(&*other, b"a", "other").expect("writes");
    let before = state(&*other);
    let path = |name: &str| dir.path().join(name);
    for taken in ["w/wallet.dat", "other/wallet.dat"] {
        let text = backup_error(&*wallet, &path(taken));
        assert!(text.contains("Unable to obtain an exclusive lock"), "{text}");
    }
    backup_error(&*wallet, dir.path());
    backup_error(&*wallet, &path("nowhere/wallet.bak"));
    let text = backup_error(&*wallet, &path("nowhere/wallet.dat"));
    assert!(text.contains("back up to"), "{text}");
    fs::write(path("notes"), "no database").expect("writes");
    backup_error(&*wallet, &path("notes"));
    assert_eq!(fs::read(path("notes")).expect("reads"), b"no database");
    assert_eq!(names(dir.path()), ["notes", "other", "w"]);
    assert_eq!(names(&path("w")), ["wallet.dat", "wallet.dat-journal"]);

    set_label(&*wallet, b"b", "still").expect("writes");
    let mine = state(&*wallet);
    for (wallet, expected) in [(wallet, mine), (other, before)] {
        let name = wallet.name().to_owned();
        service.unload(wallet, None).expect("unloads");
        assert_eq!(state(&*load(&service, &name)), expected);
    }
}

#[test]
fn a_restore_that_fails_leaves_what_was_there() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name);
    let wallet = create(&service, "w");
    let copy = path("wallet.bak");
    wallet.backup(&copy).expect("backs up");
    let error = |backup: &Path, name: &str| {
        code_and_text(service.restore(backup, name, None).expect_err("does not restore"))
    };
    // With the system's separator only.
    let native = |name: &str| path(name).components().collect::<PathBuf>();
    let shown = |name: &str| native(name).display().to_string();

    let no_backup = (-8, "Backup file does not exist".to_owned());
    assert_eq!(error(&path("none"), "new"), no_backup);
    assert_eq!(error(&path("none"), "w"), no_backup);
    let exists = |how, name: &str| {
        let name = shown(name);
        (-36, format!("Failed to restore wallet. Database file exists {how}'{name}'."))
    };
    assert_eq!(error(&copy, "w"), exists("in ", "w/wallet.dat"));
    assert_eq!(error(&copy, "wallet.bak"), exists("", "wallet.bak"));
    fs::create_dir(path("dir")).expect("creates");
    fs::write(path("dir/wallet.dat"), "not a wallet").expect("writes");
    assert_eq!(error(&copy, "dir"), exists("in ", "dir/wallet.dat"));
    assert_eq!(fs::read(path("dir/wallet.dat")).expect("reads"), b"not a wallet");

    #[cfg(unix)]
    {
        let long = path(&"x".repeat(256));
        let text = format!(
            "Unexpected exception: filesystem error: status: File name too long [{}]",
            long.display()
        );
        assert_eq!(error(&long, "new"), (-4, text));
    }
    let not_copied = |from: &str, why: &str| {
        let text = format!(
            "Unexpected exception: filesystem error: cannot copy file: {why} [{}] [{}]",
            shown(from),
            shown("new/wallet.dat")
        );
        (-4, text)
    };
    assert_eq!(error(&path("dir"), "new"), not_copied("dir", "Operation not supported"));
    let used = not_copied("w/wallet.dat", "A loaded wallet uses it");
    assert_eq!(error(&native("w/wallet.dat"), "new"), used);

    fs::write(path("text"), "invalid wallet").expect("writes");
    let text = format!(
        "Wallet file verification failed. Failed to load database path '{}'. Data is not in \
         recognized format.",
        shown("new")
    );
    assert_eq!(error(&path("text"), "new"), (-18, text));
    let mut damaged = fs::read(&copy).expect("reads");
    damaged.truncate(4096);
    fs::write(path("damaged"), &damaged).expect("writes");
    fs::create_dir(path("kept")).expect("creates");
    for name in ["new", "kept"] {
        let (code, text) = error(&path("damaged"), name);
        assert!(code == -4 && text.starts_with("Wallet file verification failed. "), "{text}");
    }

    assert_eq!(
        names(dir.path()),
        ["damaged", "dir", "kept", "text", "w", "wallet.bak"],
        "nothing is left of a failed restore"
    );
    assert_eq!(names(&path("kept")), Vec::<String>::new());
    let again: Arc<dyn Wallet> = service.restore(&copy, "new", None).expect("restores").wallet;
    assert_eq!(state(&*again), state(&*wallet));
}

/// A shutdown stops the scan of a restore, which then leaves nothing: the backup is still there.
#[test]
fn a_restore_that_a_shutdown_stops_leaves_nothing() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let service = service_with(dir.path(), chain.clone());
    let wallet = service.create("w", CreateOptions::default()).expect("creates").wallet;
    let copy = dir.path().join("wallet.bak");
    wallet.backup(&copy).expect("backs up");
    for _ in 0..3 {
        chain.mine(Vec::new());
    }

    let stops = chain.clone();
    chain.on_read(move |_| stops.request_shutdown(true));
    let error = service.restore(&copy, "new", None).expect_err("is stopped");
    let text = "Wallet loading failed. Failed to rescan the wallet during initialization";
    assert_eq!(code_and_text(error), (-4, text.to_owned()));
    assert_eq!(names(dir.path()), ["w", "wallet.bak"]);

    chain.request_shutdown(false);
    chain.on_read(|_| {});
    service.restore(&copy, "new", None).expect("restores");
}

/// What a restore that fails removes is its own copy, not a backup that came after it.
#[test]
fn a_failed_restore_leaves_a_later_backup() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let copy = dir.path().join("wallet.bak");
    wallet.backup(&copy).expect("backs up");
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let new = dir.path().join("new");
    for replaced in [true, false] {
        let made = storage.restore(&copy, &new).expect("restores");
        drop(made.lock);
        if replaced {
            wallet.backup(&new.join("wallet.dat")).expect("backs up");
        }
        storage.remove_restored(&new, made.file, made.made_dir);
        assert_eq!(new.join("wallet.dat").exists(), replaced);
        if replaced {
            fs::remove_dir_all(&new).expect("removes");
        }
    }
    assert!(!new.exists());
}
