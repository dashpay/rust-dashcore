//! `encryptwallet`, `walletpassphrase`, `walletlock` and `walletpassphrasechange`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use dash_signing::key_io::{Destination, decode_secret, hash160};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    ChainError, CreateOptions, KeyOrigin, KeyUse, LockState, PubKeyInfo, SecretBytes, Wallet,
    WalletChain as _, WalletError, WalletListener, WalletLoader as _, with_ops,
};
use rusqlite::Connection;
use tempfile::TempDir;

use super::imports::{dashd, import, requests};
use super::keys::{descriptors, key_io};
use super::ledger::pay;
use super::legacy::again;
use super::registry::other_hd;
use super::{
    KEYPOOL, MNEMONIC, State, blank, code_and_text, config, create, create_keyed, create_legacy,
    label, load, open, open_with, params, service_with, set_label, state,
};
use crate::auto_backup::AutoBackups;
use crate::db::fs::WalletFs;
use crate::db::tables::ALL;
use crate::db::{OsFs, Storage};
use crate::keys::Kdf;
use crate::wallet::LoadedWallet;
use crate::{ServiceConfig, WalletService, lock};

pub(super) const FIRST: &str = "the first passphrase";
pub(super) const SECOND: &str = "the second passphrase";

/// The real files. While `fails` is set, it writes zeros only over the start of files that are not
/// journals. While `loses` is set, no file gets the name of a wallet. When an old file is about to
/// be wiped, `swap` gets its name, and the old one is called `moved`; with `early` that is before
/// the file with its name is looked at for the last time. `taken` gives the next file that is made
/// its place.
#[derive(Default)]
struct StubbornFs {
    fails: AtomicBool,
    loses: AtomicBool,
    swap: Mutex<Option<PathBuf>>,
    early: AtomicBool,
    taken: Mutex<Option<Taken>>,
    zeroed: Mutex<Vec<PathBuf>>,
}

/// Puts something under a name.
type Taken = Box<dyn FnOnce(&Path) -> io::Result<()> + Send>;

impl StubbornFs {
    fn swap(&self, old: &Path) -> io::Result<()> {
        if let Some(other) = lock(&self.swap).take() {
            fs::rename(old, old.with_file_name("moved"))?;
            fs::hard_link(other, old)?;
        }
        Ok(())
    }
}

impl WalletFs for StubbornFs {
    fn create(&self, path: &Path, file: &Path) -> io::Result<()> {
        OsFs.create(path, file)?;
        match lock(&self.taken).take() {
            Some(take) => fs::remove_file(path).and_then(|()| take(path)),
            None => Ok(()),
        }
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        OsFs.copy(from, to)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if self.loses.load(Ordering::SeqCst) && to.ends_with("wallet.dat") {
            return Err(io::Error::other("no"));
        }
        OsFs.rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        OsFs.remove(path)
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        OsFs.create_dir(path)
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        OsFs.remove_dir(path)
    }

    fn overwrite_zero(&self, path: &Path, file: &File, most: u64) -> io::Result<()> {
        if self.fails.load(Ordering::SeqCst) && !path.to_string_lossy().ends_with("-journal") {
            OsFs.overwrite_zero(path, file, most.min(512))?;
            return Err(io::Error::other("no"));
        }
        if path.ends_with("wallet.dat.rdashd-old") {
            self.swap(path)?;
        }
        OsFs.overwrite_zero(path, file, most)?;
        lock(&self.zeroed).push(path.to_owned());
        Ok(())
    }

    fn sync_file(&self, path: &Path, file: &File) -> io::Result<()> {
        OsFs.sync_file(path, file)
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        let old = path.join("wallet.dat.rdashd-old");
        if self.early.load(Ordering::SeqCst) && old.exists() {
            self.swap(&old)?;
        }
        OsFs.sync_dir(path)
    }
}

fn service_on(dir: &Path, fs: &Arc<StubbornFs>) -> Arc<WalletService> {
    let storage = Storage::new(&params(), fs.clone(), ALL, false);
    WalletService::with_storage(config(dir), (storage, Kdf::new(&params())), FakeChain::new())
}

/// A wallet whose file is lost has nothing to copy, and its last backup stays.
#[test]
fn a_lost_file_is_not_backed_up() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let (files, chain) = (Arc::new(StubbornFs::default()), FakeChain::new());
    let backups = dir.path().join("backups");
    let config = ServiceConfig {
        backups: Arc::new(AutoBackups::new(1, Ok(backups.clone()))),
        ..config(dir.path())
    };
    let storage = Storage::new(&params(), files.clone(), ALL, false);
    let service =
        WalletService::with_storage(config, (storage, Kdf::new(&params())), chain.clone());
    let wallet = create_legacy(&service, "w");
    let backed_up = || {
        let entries = fs::read_dir(&backups).expect("a directory");
        entries.map(|e| e.expect("reads").file_name()).collect::<Vec<_>>()
    };
    let before = backed_up();
    assert_eq!(before.len(), 1);
    files.loses.store(true, Ordering::SeqCst);
    let lost = wallet.encrypt(&secret(FIRST));
    assert!(matches!(lost, Err(WalletError::Database(_))), "{lost:?}");
    chain.set_time(chain.now() + 60);
    let copied = service.loaded("w").copy_to_backups();
    assert!(matches!(copied, Err(WalletError::Database(_))), "{copied:?}");
    assert_eq!(backed_up(), before);
}

/// The old file cannot be wiped: the user is told, and an unload does it.
#[test]
fn an_old_file_that_stays() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let fs = Arc::new(StubbornFs::default());
    let service = service_on(dir.path(), &fs);
    let old = dir.path().join("w").join("wallet.dat.rdashd-old");
    let wallet = create_keyed(&service, "w");
    let needles = needles(&service.loaded("w"));
    fs.fails.store(true, Ordering::SeqCst);
    let (code, text) = error(wallet.encrypt(&secret(FIRST)));
    assert_eq!(code, -16);
    let start = "Error: The wallet is encrypted, but its file from before is still there: ";
    assert!(text.starts_with(start) && text.contains(&*old.to_string_lossy()), "{text}");
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    let left = fs::read(&old).expect("is left");
    assert!(needles.iter().any(|needle| has(&left, needle)));
    // An unload that fails to do it leaves it to the next load.
    service.unload(wallet, None).expect("unloads");
    assert!(old.exists());
    let wallet = service.load("w", None).map(drop);
    assert!(wallet.expect_err("fails").to_string().contains("Failed to wipe"));
    fs.fails.store(false, Ordering::SeqCst);
    let wallet = load(&service, "w");
    assert!(!old.exists());
    unlock(&*wallet, FIRST).expect("unlocks");

    let wallet = create_keyed(&service, "again");
    let old = dir.path().join("again/wallet.dat.rdashd-old");
    fs.fails.store(true, Ordering::SeqCst);
    error(wallet.encrypt(&secret(FIRST)));
    fs.fails.store(false, Ordering::SeqCst);
    assert!(old.exists());
    service.unload(wallet, None).expect("unloads");
    assert!(!old.exists());
}

/// What the user has under the old file's name does not take the wallet's place, nor is it replaced.
#[test]
fn an_old_files_name_that_is_taken() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_on(dir.path(), &Arc::default());
    drop(create_keyed(&service, "w"));
    let old = dir.path().join("w/wallet.dat.rdashd-old");
    let unload = || {
        let wallet = service.get("w").expect("is loaded");
        service.unload(wallet, None).expect("unloads");
    };
    let taken = |old: &Path| {
        let wallet = load(&service, "w");
        assert_eq!(
            error(wallet.encrypt(&secret(FIRST))),
            (-16, "Error: Failed to encrypt the wallet.".into())
        );
        assert_eq!(lock_state(&*wallet), LockState::Unencrypted);
        set_label(&*wallet, b"a", "goes on").expect("writes");
        drop(wallet);
        unload();
        assert!(old.symlink_metadata().is_ok());
        assert!(dir.path().join("w/wallet.dat").is_file());
    };
    unload();
    super::symlink("nowhere", &old).expect("links");
    taken(&old);
    fs::remove_file(&old).expect("removes");
    fs::create_dir(&old).expect("creates");
    taken(&old);
    fs::remove_dir(&old).expect("removes");
    load(&service, "w").encrypt(&secret(FIRST)).expect("encrypts");
}

/// A name for the old file that leads to a wallet does not get that one wiped.
#[test]
fn an_old_files_name_for_another_file() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_on(dir.path(), &Arc::default());
    let others = again(dir.path(), other_hd());
    for (service, name, encrypts) in
        [(&service, "w", true), (&others, "plain", false), (&others, "sealed", true)]
    {
        let wallet = create_keyed(service, name);
        if encrypts {
            wallet.encrypt(&secret(FIRST)).expect("encrypts");
        }
        service.unload(wallet, None).expect("unloads");
    }
    // The seed of `w`, and keys that `w` does not have.
    let wallet = create_keyed(&service, "more");
    import_some(&*wallet);
    service.unload(wallet, None).expect("unloads");
    let file = |name: &str| dir.path().join(name).join("wallet.dat");
    // Of another network.
    fs::create_dir(dir.path().join("main")).expect("creates");
    let conn = Connection::open(file("main")).expect("opens");
    conn.execute_batch("PRAGMA application_id = 0x52445701; CREATE TABLE t (a);").expect("writes");
    drop(conn);
    let contents = || {
        ["w", "plain", "sealed", "more", "main"].map(|name| fs::read(file(name)).expect("reads"))
    };
    let (before, old) = (contents(), dir.path().join("w/wallet.dat.rdashd-old"));
    let refused = || {
        let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
        fs::remove_file(&old).expect("is there");
        assert!(contents() == before, "all are as they were");
        error
    };
    for name in ["w", "plain", "sealed", "more", "main"] {
        fs::copy(file(name), &old).expect("copies");
        let error = refused();
        assert!(error.contains("rdashd-old is not recognizably"), "{name}: {error}");
        fs::hard_link(file(name), &old).expect("links");
        let error = refused();
        assert!(error.contains("rdashd-old has another name too"), "{name}: {error}");
        super::symlink(file(name), &old).expect("links");
        let error = refused();
        assert!(error.contains("rdashd-old is a link, and is not followed"), "{name}: {error}");
        assert!(error.contains("Remove the link, load the wallet and unlock it"), "{error}");
    }
    let wallet = load(&others, "plain");
    let now = fs::read(file("plain")).expect("reads");
    fs::hard_link(file("plain"), &old).expect("links");
    let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
    assert!(error.contains("rdashd-old': A loaded wallet uses it"), "{error}");
    assert!(fs::read(file("plain")).expect("reads") == now);
    fs::remove_file(&old).expect("is there");
    drop(wallet);
    unlock(&*load(&service, "w"), FIRST).expect("unlocks");
}

/// A file that gets the old one's name between the check and the wipe is not wiped.
#[test]
fn an_old_file_that_is_swapped() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let files = Arc::new(StubbornFs::default());
    let service = service_on(dir.path(), &files);
    let [file, old, moved] = ["", ".rdashd-old", "moved"].map(|end| match end {
        "moved" => dir.path().join("w/moved"),
        end => dir.path().join(format!("w/wallet.dat{end}")),
    });
    let other = dir.path().join("other");
    fs::write(&other, "notes").expect("writes");
    let wallet = create_keyed(&service, "w");
    let before = fs::read(&file).expect("reads");
    let check = || {
        assert!(lock(&files.swap).is_none(), "it was swapped");
        assert_eq!(fs::read(&other).expect("reads"), b"notes");
        assert!(fs::read(&moved).expect("reads").iter().all(|byte| *byte == 0));
        assert!(!old.exists());
        fs::remove_file(&moved).expect("removes");
    };
    *lock(&files.swap) = Some(other.clone());
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    check();
    service.unload(wallet, None).expect("unloads");
    fs::write(&old, &before).expect("writes");
    *lock(&files.swap) = Some(other.clone());
    unlock(&*load(&service, "w"), FIRST).expect("unlocks");
    check();
}

/// Nor is one that has the old one's name before the last look at it, and the old one stays whole.
#[test]
fn an_old_file_that_is_swapped_early() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let files = Arc::new(StubbornFs::default());
    files.early.store(true, Ordering::SeqCst);
    let service = service_on(dir.path(), &files);
    let path = |name: &str| dir.path().join(name);
    let [file, old, moved] =
        ["wallet.dat", "wallet.dat.rdashd-old", "moved"].map(|name| path("w").join(name));
    fs::write(path("other"), "notes").expect("writes");
    let wallet = create_keyed(&service, "w");
    let before = fs::read(&file).expect("reads");
    let swap = || *lock(&files.swap) = Some(path("other"));
    let left = |error: &str| {
        assert!(error.contains("it can't be told from another file with its name"), "{error}");
        assert!(error.contains("only when you know that you need none"), "{error}");
        assert_eq!(fs::read(&old).expect("reads"), b"notes");
    };
    swap();
    left(&error(wallet.encrypt(&secret(FIRST))).1);
    assert!(fs::read(&moved).expect("reads") == before);
    // An unload tries again, with the file that the encryption had.
    fs::rename(&moved, &old).expect("renames");
    swap();
    service.unload(wallet, None).expect("unloads");
    assert_eq!(fs::read(&old).expect("reads"), b"notes");
    fs::rename(&moved, &old).expect("renames");
    assert!(fs::read(&old).expect("reads") == before);
    swap();
    left(&service.load("w", None).map(drop).expect_err("is refused").to_string());
    fs::rename(&moved, &old).expect("renames");
    unlock(&*load(&service, "w"), FIRST).expect("unlocks");
    assert!(!old.exists());
    assert_eq!(fs::read(path("other")).expect("reads"), b"notes");
}

/// Another file that has the wallet's name when it is encrypted is not taken for the wallet's.
// Windows does not rename a database that is open.
#[cfg(unix)]
#[test]
fn a_wallets_file_that_is_swapped() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_on(dir.path(), &Arc::default());
    let wallet = create_keyed(&service, "w");
    let [file, away] = ["wallet.dat", "away"].map(|name| dir.path().join("w").join(name));
    fs::rename(&file, &away).expect("renames");
    fs::write(&file, "notes").expect("writes");
    let failed = (-16, "Error: Failed to encrypt the wallet.".into());
    assert_eq!(error(wallet.encrypt(&secret(FIRST))), failed);
    assert_eq!(fs::read(&file).expect("reads"), b"notes");
    fs::rename(&away, &file).expect("renames");
    set_label(&*wallet, b"a", "goes on").expect("writes");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
}

/// Somebody gives a file that was just made another one's place. That one is left as it is.
#[test]
fn an_unfinished_file_that_is_swapped() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let files = Arc::new(StubbornFs::default());
    let service = service_on(dir.path(), &files);
    let path = |name: &str| dir.path().join(name);
    service.unload(create_keyed(&service, "other"), None).expect("unloads");
    let other = path("other/wallet.dat");
    let content = fs::read(&other).expect("reads");
    let wallet = create_keyed(&service, "w");
    wallet.backup(&path("good")).expect("backs up");
    let swaps: [fn(&Path, &Path) -> io::Result<()>; 3] = [
        |other, new| super::symlink(other, new),
        |other, new| fs::hard_link(other, new),
        |_, new| fs::write(new, "notes"),
    ];
    for swap in swaps {
        let refused = |what: &str, run: &dyn Fn() -> bool| {
            let other = other.clone();
            *lock(&files.taken) = Some(Box::new(move |new| swap(&other, new)));
            assert!(run(), "{what} takes another file");
            assert!(lock(&files.taken).is_none(), "{what} made none");
        };
        refused("a backup", &|| wallet.backup(&path("copy")).is_err());
        refused("a create", &|| service.create("new", CreateOptions::default()).is_err());
        refused("a restore", &|| service.restore(&path("good"), "new", None).is_err());
        refused("an encryption", &|| wallet.encrypt(&secret(FIRST)).is_err());
        assert_eq!(names(dir.path()), ["good", "other", "w"]);
        assert!(names(&path("w")).iter().all(|name| !name.contains("rdashd")));
        assert_eq!(fs::read(&other).expect("reads"), content);
        set_label(&*wallet, b"a", "goes on").expect("writes");
    }
    wallet.backup(&path("copy")).expect("backs up");
    service.create("new", CreateOptions::default()).expect("is made");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    load(&service, "other");
}

/// The same once the file is full: another wallet is not looked at in its place.
// Windows gives the name of an open file to no other.
#[cfg(unix)]
#[test]
fn a_full_file_that_is_swapped() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let (service, storage) = (
        service_on(dir.path(), &Arc::default()),
        Storage::new(&params(), Arc::new(OsFs), ALL, false),
    );
    service.unload(create_keyed(&service, "other"), None).expect("unloads");
    let new = dir.path().join("new");
    let swap = |_: &rusqlite::Transaction<'_>| {
        let made = new.join("wallet.dat.rdashd-new");
        fs::remove_file(&made).expect("removes");
        super::symlink("../other/wallet.dat", &made).expect("links");
        Ok(())
    };
    let made = storage.create_checked(&new, swap, |_| panic!("opens the other wallet"));
    made.expect_err("is not made");
    assert!(!new.exists());
    load(&service, "other");
}

/// A second name of another file under one of those that a wallet's directory has.
#[test]
fn second_names_of_other_files() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_on(dir.path(), &Arc::default());
    let wallet = create_keyed(&service, "w");
    let path = |name: &str| dir.path().join(name);
    // SQLite would write over it from the start, and play it back if it could.
    let notes = [b'n'; 5000];
    fs::write(path("notes"), notes).expect("writes");
    type Link = fn(PathBuf, PathBuf) -> io::Result<()>;
    let ways: [Link; 2] = [|from, to| fs::hard_link(from, to), |from, to| super::symlink(from, to)];
    let link = |way: Link, name: &str| way(path("notes"), path(name)).expect("links");
    let unchanged = |name: &str| {
        assert!(fs::read(path("notes")).expect("reads") == notes, "{name}");
    };

    for way in ways {
        link(way, "copy.rdashd-backup");
        wallet.backup(&path("copy")).expect("backs up");
        unchanged("an unfinished backup");
        assert!(path("copy.rdashd-backup").symlink_metadata().is_err());
        // With a write-ahead log SQLite uses the other two names.
        let conn = Connection::open(path("copy")).expect("opens");
        conn.execute_batch("PRAGMA journal_mode = WAL").expect("writes");
        drop(conn);
        for name in ["copy-journal", "copy-wal", "copy-shm"] {
            link(way, name);
            let error = wallet.backup(&path("copy")).expect_err("is refused").to_string();
            assert!(error.contains(&format!("{name}' is no file of its own")), "{error}");
            unchanged(name);
            fs::remove_file(path(name)).expect("is there");
        }
    }
    // The wallet has no journal yet.
    service.unload(wallet, None).expect("unloads");
    for way in ways {
        let wallet = load(&service, "w");
        link(way, "w/wallet.dat-journal");
        let failed = (-16, "Error: Failed to encrypt the wallet.".into());
        assert_eq!(error(wallet.encrypt(&secret(FIRST))), failed);
        assert_eq!(lock_state(&*wallet), LockState::Unencrypted);
        unchanged("the journal of a wallet that is encrypted");
        fs::remove_file(path("w/wallet.dat-journal")).expect("is there");
        set_label(&*wallet, b"a", "goes on").expect("writes");
        service.unload(wallet, None).expect("unloads");

        link(way, "w/wallet.dat-journal");
        let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
        assert!(error.contains("wallet.dat-journal' is no file of its own"), "{error}");
        unchanged("the journal of a wallet that is loaded");
        fs::remove_file(path("w/wallet.dat-journal")).expect("is there");

        link(way, "w/wallet.dat.rdashd-new");
        let wallet = load(&service, "w");
        unchanged("an unfinished wallet");
        assert!(path("w/wallet.dat.rdashd-new").symlink_metadata().is_err());
        set_label(&*wallet, b"a", "goes on").expect("writes");
        service.unload(wallet, None).expect("unloads");
    }
    for log in ["wallet.dat-journal", "wallet.dat-wal", "wallet.dat-shm"] {
        let dir = path(&format!("w/{log}"));
        fs::create_dir(&dir).expect("creates");
        let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
        let text = format!("{log}' is no file of its own but a directory");
        assert!(error.contains(&text) && !error.contains("remove"), "{error}");
        fs::remove_dir(dir).expect("removes");
    }
    // SQLite has the journal beside the file that a link names.
    fs::rename(path("w/wallet.dat"), path("real")).expect("renames");
    super::symlink(path("real"), path("w/wallet.dat")).expect("links");
    link(ways[0], "real-journal");
    let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
    assert!(error.contains("real-journal' is no file of its own"), "{error}");
    unchanged("the journal behind a link");
    fs::remove_file(path("real-journal")).expect("is there");
    load(&service, "w").encrypt(&secret(FIRST)).expect("encrypts");
}

/// The write-ahead log of the database that a backup replaces, and one without a database, are not
/// taken for the backup's. A backup that fails leaves that database what the log has.
#[test]
fn a_backup_beside_a_write_ahead_log() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let files = Arc::new(StubbornFs::default());
    let service = service_on(dir.path(), &files);
    let wallet = create_keyed(&service, "w");
    let path = |name: &str| dir.path().join(name);
    let conn = Connection::open(path("log")).expect("opens");
    conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE old (a)").expect("writes");
    // As a crash leaves them.
    fs::create_dir(path("kept")).expect("creates");
    for name in ["used", "kept/wallet.dat"] {
        fs::copy(path("log"), path(name)).expect("copies");
    }
    for name in ["used-wal", "free-wal", "kept/wallet.dat-wal"] {
        fs::copy(path("log-wal"), path(name)).expect("copies");
    }
    drop(conn);
    files.loses.store(true, Ordering::SeqCst);
    wallet.backup(&path("kept/wallet.dat")).expect_err("fails");
    files.loses.store(false, Ordering::SeqCst);
    let conn = Connection::open(path("kept/wallet.dat")).expect("opens");
    conn.execute_batch("SELECT * FROM old").expect("is there");
    drop(conn);
    for name in ["used", "free"] {
        wallet.backup(&path(name)).expect("backs up");
        for end in ["-journal", "-wal", "-shm"] {
            assert!(!path(&format!("{name}{end}")).exists(), "{name}{end}");
        }
        let conn = Connection::open(path(name)).expect("opens");
        let count = |table: &str| -> i64 {
            let sql = "SELECT count(*) FROM sqlite_master WHERE name = ?";
            conn.query_row(sql, [table], |row| row.get(0)).expect("reads")
        };
        assert_eq!((count("old"), count("keystore")), (0, 1), "{name}");
    }
    // A refusal changes nothing.
    let conn = Connection::open(path("a.rdashd-b")).expect("opens");
    conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (a)").expect("writes");
    let before = fs::read(path("a.rdashd-b")).expect("reads");
    let error = wallet.backup(&path("a.rdashd-b")).expect_err("is refused").to_string();
    assert!(error.contains("The name is reserved"), "{error}");
    assert!(fs::read(path("a.rdashd-b")).expect("reads") == before);
    drop(conn);
    let error = wallet.backup(&path("a-wal")).expect_err("is refused").to_string();
    assert!(error.contains("The name is reserved"), "{error}");
}

/// A file with the header of this program's wallets and other tables, and one with a journal: both
/// stay as they are.
#[test]
fn an_old_files_name_for_other_tables() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_on(dir.path(), &Arc::default());
    let wallet = create_keyed(&service, "w");
    import_some(&*wallet);
    let path = |name: &str| dir.path().join(name);
    let before = fs::read(path("w/wallet.dat")).expect("reads");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    service.unload(wallet, None).expect("unloads");
    let (old, journal) = (path("w/wallet.dat.rdashd-old"), path("w/wallet.dat.rdashd-old-journal"));
    let advises = |error: &str| {
        ["Move it to a place outside", "load the wallet and unlock it", "only when you know"]
            .iter()
            .all(|part| error.contains(part))
    };
    let refused = |content: &[u8], what: &str| {
        fs::write(&old, content).expect("writes");
        let error = service.load("w", None).map(drop).expect_err(what).to_string();
        assert!(error.contains("rdashd-old is not recognizably"), "{what}: {error}");
        if what.contains("(pubkey, secret)") {
            assert!(error.contains("a key is not the one that its row says"), "{error}");
        }
        assert!(advises(&error), "{error}");
        assert!(fs::read(&old).expect("reads") == content, "{what}");
    };
    let edited = |sql: &str| {
        fs::write(path("edited"), &before).expect("writes");
        let conn = Connection::open(path("edited")).expect("opens");
        conn.execute_batch(sql).expect("edits");
        drop(conn);
        fs::read(path("edited")).expect("reads")
    };
    // Not read into memory, however little of it is on the disk.
    fs::write(&old, &before).expect("writes");
    let sparse = fs::File::options().write(true).open(&old).expect("opens");
    sparse.set_len(3 << 30).expect("grows");
    drop(sparse);
    let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
    assert!(error.contains("rdashd-old is far larger than the wallet") && advises(&error));
    for sql in [
        "DROP TABLE keystore",
        "DROP TABLE schema_versions",
        "ALTER TABLE sealed RENAME COLUMN record TO records",
        "ALTER TABLE imported RENAME TO loose",
        "UPDATE schema_versions SET version = version + 1",
        "INSERT INTO schema_versions VALUES ('another', 1)",
        "DELETE FROM keystore",
        "UPDATE keystore SET core = x'01'",
        "UPDATE keystore SET core = zeroblob(length(core))",
        // Another key than the row says, one whose secret key is damaged, and one that is sealed.
        "UPDATE sealed SET (pubkey, secret) = (SELECT pubkey, secret FROM sealed AS other
            WHERE other.source <> x'' AND other.key_id <> sealed.key_id) WHERE source <> x''",
        "UPDATE sealed SET secret = zeroblob(32) WHERE source <> x''",
        "UPDATE sealed SET (secret, record) = (NULL, x'00') WHERE source <> x''",
    ] {
        refused(&edited(sql), sql);
    }
    let mut damaged = before.clone();
    damaged[4096..].fill(0);
    refused(&damaged, "only the first page is left");
    // No database for SQLite: its page size is no power of two.
    let mut damaged = before.clone();
    damaged[16..18].copy_from_slice(&[3, 3]);
    refused(&damaged, "a damaged header");
    // The same file as `wallet.dat` was, but a journal may have more.
    for log in ["-journal", "-wal"].map(|end| path(&format!("w/wallet.dat.rdashd-old{end}"))) {
        fs::write(&log, b"").expect("writes");
        refused(&before, "a journal beside the same file");
        assert!(log.exists());
        fs::remove_file(&log).expect("removes");
    }

    fs::write(path("edited"), &before).expect("writes");
    let conn = Connection::open(path("edited")).expect("opens");
    // Without syncs a journal is whole after each write.
    conn.execute_batch("PRAGMA synchronous = OFF; BEGIN; DELETE FROM keystore;").expect("writes");
    fs::copy(path("edited-journal"), &journal).expect("copies");
    drop(conn);
    let kept = fs::read(&journal).expect("reads");
    refused(&edited("DELETE FROM keystore; DELETE FROM sealed; DROP TABLE imported"), "a journal");
    assert!(fs::read(&journal).expect("reads") == kept);
    fs::remove_file(&journal).expect("removes");
    fs::remove_file(&old).expect("removes");
    unlock(&*load(&service, "w"), FIRST).expect("unlocks");
}

/// Nor does a file that is no wallet, and no link is followed, whatever it leads to.
#[test]
fn an_old_files_name_for_no_wallet() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_on(dir.path(), &Arc::default());
    let wallet = create_keyed(&service, "w");
    let (file, old) = (dir.path().join("w/wallet.dat"), dir.path().join("w/wallet.dat.rdashd-old"));
    let before = fs::read(&file).expect("reads");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    service.unload(wallet, None).expect("unloads");
    let (other, encrypted) = (dir.path().join("other"), fs::read(&file).expect("reads"));
    let refused = |at: &Path, content: &[u8], part: &str| {
        let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
        assert!(error.contains(part), "{error}");
        assert!(fs::read(at).expect("reads") == content);
        assert!(fs::read(&file).expect("reads") == encrypted);
        fs::remove_file(&old).expect("is there");
    };
    let page = [b'x'; 5000];
    let zeros = |n| [&vec![0; n], &page[..]].concat();
    let nearly = zeros(71);
    for content in [&b"rpcpassword=x"[..], &page, &nearly] {
        fs::write(&old, content).expect("writes");
        refused(&old, content, "rdashd-old is not recognizably");
    }
    let mut damaged = before.clone();
    damaged[4096..].fill(0);
    for content in [&page[..], &before, &damaged, &[0; 5000]] {
        fs::write(&other, content).expect("writes");
        super::symlink(&other, &old).expect("links");
        refused(&other, content, "rdashd-old is a link, and is not followed");
    }
    for few in [zeros(72), zeros(511)] {
        fs::write(&old, &few).expect("writes");
        refused(&old, &few, "it is no wallet of this program");
    }
    // What a wipe that has begun leaves at least.
    fs::write(&old, zeros(512)).expect("writes");
    drop(load(&service, "w"));
    assert!(!old.exists());
    service.unload(service.get("w").expect("is loaded"), None).expect("unloads");

    // Another program's database, which SQLite would write to.
    fs::remove_file(&other).expect("removes");
    let conn = Connection::open(&other).expect("opens");
    conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (a);").expect("writes");
    drop(conn);
    fs::rename(&file, dir.path().join("kept")).expect("renames");
    super::symlink(&other, &file).expect("links");
    fs::write(&old, &before).expect("writes");
    let database = fs::read(&other).expect("reads");
    let error = service.load("w", None).map(drop).expect_err("is refused").to_string();
    assert!(error.contains("Data is not in recognized format."), "{error}");
    assert!(fs::read(&other).expect("reads") == database);
    assert!(fs::read(&old).expect("reads") == before);
    fs::remove_file(&old).expect("is there");
    fs::rename(dir.path().join("kept"), &file).expect("renames");
    unlock(&*load(&service, "w"), FIRST).expect("unlocks");
}

/// `wallet.dat` is a link: nothing in clear stays where it leads.
#[test]
fn a_file_behind_a_link() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let elsewhere = tempfile::tempdir().expect("a directory under TMPDIR");
    let elsewhere = elsewhere.path().canonicalize().expect("is there");
    let fs = Arc::new(StubbornFs::default());
    let service = service_on(dir.path(), &fs);
    let wallet = create_keyed(&service, "w");
    service.unload(wallet, None).expect("unloads");
    let (link, real) = (dir.path().join("w/wallet.dat"), elsewhere.join("real.dat"));
    fs::copy(&link, &real).expect("copies");
    fs::remove_file(&link).expect("removes");
    super::symlink(&real, &link).expect("links");
    let wallet = load(&service, "w");
    set_label(&*wallet, b"a", "before").expect("writes");
    let beside_link = dir.path().join("w/wallet.dat-journal");
    fs::write(&beside_link, b"of the file that was here").expect("writes");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    assert!(lock(&fs.zeroed).contains(&beside_link));
    // On Windows SQLite has its own beside the link.
    let beside_real = lock(&fs.zeroed).contains(&elsewhere.join("real.dat-journal"));
    assert_eq!(beside_real, cfg!(unix));
    assert!(!elsewhere.join("real.dat-journal").exists());
    assert!(fs::read(&real).expect("reads").iter().all(|byte| *byte == 0));
    service.unload(wallet, None).expect("unloads");
    assert!(link.symlink_metadata().expect("is there").is_file());
    let wallet = load(&service, "w");
    unlock(&*wallet, FIRST).expect("unlocks");
    assert_eq!(label(&*wallet, b"a").as_deref(), Some("before"));
}

/// The secret key of the first request in `imports.json`.
pub(super) const WIF: &str = "cMceqPhHedrhbcR9eXgzmfWy7kRqLyAxMYwFT6ABDWsiwUp9Nsq9";

pub(super) const NEEDED: &str =
    "Error: Please enter the wallet passphrase with walletpassphrase first.";
const WRONG: &str = "Error: The wallet passphrase entered was incorrect.";
pub(super) const CORRUPT: &str =
    "Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt.";
const USES: [KeyUse; 5] =
    [KeyUse::General, KeyUse::CoinJoin, KeyUse::KeyPoolTopUp, KeyUse::Export, KeyUse::MessageSign];

pub(super) fn secret(text: &str) -> SecretBytes {
    SecretBytes::new(text.into())
}

pub(super) fn lock_state(wallet: &dyn Wallet) -> LockState {
    with_ops(wallet, |ops| Ok(ops.lock_state())).expect("reads")
}

/// What [`opened`] says of a wallet that is not encrypted.
pub(super) const NONE: &str = "none";

/// All that a wallet has once it is unlocked, and which passphrase opens it: exactly one.
pub(super) fn opened(wallet: &dyn Wallet) -> Result<State, String> {
    let opens = match lock_state(wallet) {
        LockState::Unencrypted => vec![NONE],
        _ => [FIRST, SECOND]
            .into_iter()
            .filter(|passphrase| wallet.unlock(&secret(passphrase), 100, false).is_ok())
            .collect(),
    };
    let [opens] = opens[..] else {
        return Err(format!("opened by {opens:?}"));
    };
    let mut state = state(wallet);
    state.insert("passphrase".into(), opens.into());
    Ok(state)
}

pub(super) fn error<T: std::fmt::Debug>(result: Result<T, WalletError>) -> (i32, String) {
    code_and_text(result.expect_err("fails"))
}

/// Gives a wallet descriptors with secret keys: a single one, a range, and one with a hardened
/// step, which takes the secret key to go on.
pub(super) fn import_some(wallet: &dyn Wallet) {
    for json in requests(&dashd(), "keys").iter().take(4) {
        import(wallet, json).expect("imports");
    }
}

/// What a wallet with those keys must never have in its files once it is encrypted: the bytes of
/// the mnemonic, of the master key and of the imported keys.
pub(super) fn needles(wallet: &LoadedWallet) -> Vec<Vec<u8>> {
    let mut needles = vec![MNEMONIC.as_bytes().to_vec()];
    let imported = decode_secret(WIF, &key_io()).expect("a key");
    needles.push(imported.secret.bytes().to_vec());
    let master = wallet.scope(|ops| {
        let keys = ops.state.keys();
        let id = hash160(&keys.master().expect("a seed").pubkey.serialize());
        Ok(keys.master_key(&id, KeyUse::Export).expect("the master key").secret.bytes().to_vec())
    });
    needles.push(master.expect("reads"));
    needles
}

pub(super) fn has(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

/// A service with a time that the test sets, and its wallet `w`.
struct Rig {
    dir: TempDir,
    chain: Arc<FakeChain>,
    service: Arc<WalletService>,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let chain = FakeChain::new();
        chain.set_time(1000);
        Rig {
            service: service_with(dir.path(), chain.clone()),
            dir,
            chain,
        }
    }

    /// An encrypted wallet, which is locked.
    fn encrypted(&self) -> Arc<dyn Wallet> {
        let wallet = create_keyed(&self.service, "w");
        import_some(&*wallet);
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        wallet
    }

    fn at(&self, time: i64) {
        self.chain.set_time(time);
        self.chain.fire_timers();
    }

    /// Changes the closed file, and loads it again.
    fn edited(&self, wallet: Arc<dyn Wallet>, sql: &str) -> Result<Arc<dyn Wallet>, WalletError> {
        self.service.unload(wallet, None).expect("unloads");
        let file = self.dir.path().join("w/wallet.dat");
        let changed = Connection::open(file).and_then(|conn| conn.execute_batch(sql));
        changed.expect("edits");
        self.service.load("w", None).map(|loaded| loaded.wallet)
    }
}

pub(super) fn unlock(wallet: &dyn Wallet, passphrase: &str) -> Result<(), WalletError> {
    wallet.unlock(&secret(passphrase), 100, false)
}

/// The files of a wallet but the lock's.
pub(super) fn names(dir: &Path) -> Vec<String> {
    let entries = fs::read_dir(dir).expect("lists");
    let mut names: Vec<_> = entries
        .map(|entry| entry.expect("an entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name != "wallet.dat.rdashd-lock")
        .collect();
    names.sort();
    names
}

#[test]
fn an_encrypted_wallet_has_the_same_keys_once_unlocked() {
    let rig = Rig::new();
    let wallet = create_keyed(&rig.service, "w");
    import_some(&*wallet);
    set_label(&*wallet, b"a", "one").expect("writes");
    let (before, public) = (descriptors(&*wallet, true), descriptors(&*wallet, false));
    let needles = needles(&rig.service.loaded("w"));
    let dir = rig.dir.path().join("w");
    let file = || fs::read(dir.join("wallet.dat")).expect("reads");
    assert!(needles[..2].iter().all(|needle| has(&file(), needle)), "the search finds them");

    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    assert_eq!(names(&dir), ["wallet.dat"]);
    let mut wallet = wallet;
    for _ in 0..2 {
        assert_eq!(lock_state(&*wallet), LockState::Locked);
        assert_eq!(descriptors(&*wallet, false), public);
        assert_eq!(label(&*wallet, b"a").as_deref(), Some("one"));
        assert_eq!(
            error(with_ops(&*wallet, |ops| ops.descriptors(true, &mut |_, _| ()))),
            (-13, NEEDED.into())
        );
        assert_eq!(error(unlock(&*wallet, SECOND)), (-14, WRONG.into()));
        assert_eq!(lock_state(&*wallet), LockState::Locked);
        unlock(&*wallet, FIRST).expect("unlocks");
        assert_eq!(lock_state(&*wallet), LockState::Unlocked);
        assert_eq!(descriptors(&*wallet, true), before);
        assert_eq!(needles, self::needles(&rig.service.loaded("w")));
        rig.service.unload(wallet, None).expect("unloads");
        assert!(!needles.iter().any(|needle| has(&file(), needle)));
        wallet = load(&rig.service, "w");
    }
    assert_eq!(names(&dir), ["wallet.dat"]);
}

/// Core: wallet/rpc/encrypt.cpp. What is wrong first is told first.
#[test]
fn refusals() {
    let rig = Rig::new();
    let plain = create(&rig.service, "plain");
    let wrong_state = |command: &str| {
        (-15, format!("Error: running with an unencrypted wallet, but {command} was called."))
    };
    let (none, right) = (secret(""), secret(FIRST));
    assert_eq!(error(plain.unlock(&none, -1, true)), wrong_state("walletpassphrase"));
    assert_eq!(error(plain.lock()), wrong_state("walletlock"));
    let changed = plain.change_passphrase(&none, &none);
    assert_eq!(error(changed), wrong_state("walletpassphrasechange"));
    let empty = (-8, "passphrase cannot be empty".to_owned());
    assert_eq!(error(plain.encrypt(&none)), empty);

    let watch = CreateOptions {
        disable_private_keys: true,
        ..blank()
    };
    let watch = rig.service.create("watch", watch).expect("creates").wallet;
    let nothing = "Error: wallet does not contain private keys, nothing to encrypt.";
    assert_eq!(error(watch.encrypt(&none)), (-16, nothing.into()));

    let wallet = rig.encrypted();
    let twice = "Error: running with an encrypted wallet, but encryptwallet was called.";
    assert_eq!(error(wallet.encrypt(&none)), (-15, twice.into()));
    let negative = (-8, "Timeout cannot be negative.".to_owned());
    assert_eq!(error(wallet.unlock(&none, -1, true)), negative);
    assert_eq!(error(wallet.unlock(&none, 0, true)), empty);
    assert_eq!(error(wallet.change_passphrase(&none, &right)), empty);
    assert_eq!(error(wallet.change_passphrase(&right, &none)), empty);
    let (code, text) = error(wallet.unlock(&secret("the first passphrase\0"), 1, false));
    assert_eq!(code, -14);
    assert_eq!(
        text,
        "Error: The wallet passphrase entered is incorrect. It contains a null character (ie - a \
         zero byte). If the passphrase was set with a version of this software prior to 23.0, \
         please try again with only the characters up to — but not including — the first null \
         character. If this is successful, please set a new passphrase to avoid this issue in the \
         future."
    );
    let (code, text) = error(wallet.change_passphrase(&secret("\0"), &right));
    assert_eq!(code, -14);
    assert_eq!(
        text,
        "Error: The old wallet passphrase entered is incorrect. It contains a null character (ie - \
         a zero byte). If the old passphrase was set with a version of this software prior to \
         23.0, please try again with only the characters up to — but not including — the first \
         null character."
    );

    unlock(&*wallet, FIRST).expect("unlocks");
    let already = (-17, "Error: Wallet is already fully unlocked.".to_owned());
    assert_eq!(error(wallet.unlock(&none, 0, true)), already);
    // It still wants the right passphrase, and stays unlocked.
    assert_eq!(error(unlock(&*wallet, SECOND)), (-14, WRONG.into()));
    assert_eq!(lock_state(&*wallet), LockState::Unlocked);
}

/// G-SEC: one function decides, for the wallet's own keys and for imported ones.
#[test]
fn every_use_in_every_lock_state() {
    let rig = Rig::new();
    let wallet = create_keyed(&rig.service, "w");
    let own = with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    import_some(&*wallet);
    let imported = hash160(&decode_secret(WIF, &key_io()).expect("a key").pubkey());
    let imported = Destination::PkHash(imported).script();
    let check = |state: LockState, allowed: &[KeyUse]| {
        assert_eq!(lock_state(&*wallet), state);
        for use_ in USES {
            with_ops(&*wallet, |ops| {
                let may = allowed.contains(&use_);
                let refusal = match use_ {
                    KeyUse::KeyPoolTopUp => {
                        (-12, "Error: Keypool ran out, please call keypoolrefill first".to_owned())
                    }
                    _ => (-13, NEEDED.to_owned()),
                };
                let mut results = vec![ops.require(use_)];
                for script in [&own, &imported] {
                    let mut keys = 0;
                    results.push(ops.with_signing_data(&[script], use_, &mut |data| {
                        let id = hash160(&data.public.pubkeys[0].pubkey);
                        keys += usize::from(data.key(&id).is_some());
                    }));
                    let id = hash160(&ops.solving_data(script).expect("known").pubkeys[0].pubkey);
                    let one = ops.with_key(&id, use_, &mut |key| {
                        assert_eq!(key.key_id(), id);
                        keys += 1;
                    });
                    results.push(one.map(|found| assert!(found)));
                    assert_eq!(
                        keys,
                        if may {
                            2
                        } else {
                            0
                        },
                        "{state:?} {use_:?}"
                    );
                }
                for result in results {
                    match may {
                        true => result?,
                        false => assert_eq!(code_and_text(result.expect_err("no")), refusal),
                    }
                }
                // It takes no key to say that there is none.
                ops.with_signing_data(&[b"not ours"], use_, &mut |_| ())?;
                assert!(!ops.with_key(&[7; 20], use_, &mut |_| panic!("no key"))?);
                Ok(())
            })
            .expect("reads");
        }
    };
    check(LockState::Unencrypted, &USES);
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    check(LockState::Locked, &[]);
    wallet.unlock(&secret(FIRST), 100, true).expect("unlocks");
    check(LockState::UnlockedMixingOnly, &[KeyUse::CoinJoin, KeyUse::KeyPoolTopUp]);
    unlock(&*wallet, FIRST).expect("unlocks the rest");
    check(LockState::Unlocked, &USES);
    wallet.lock().expect("locks");
    check(LockState::Locked, &[]);
}

/// A descriptor with a hardened step takes no secret key to hand out what it has derived, and none
/// is derived until the wallet is unlocked.
#[test]
fn an_unlock_tops_up_the_pools() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    let sizes = || {
        with_ops(&*wallet, |ops| {
            let info = ops.info();
            Ok((info.key_pool_size, info.key_pool_size_internal))
        })
        .expect("reads")
    };
    let change = || with_ops(&*wallet, |ops| ops.new_change_destination());
    let full = sizes();
    while change().is_ok() {}
    assert_eq!(sizes().1, 0);
    let ran_out = "Error: Keypool ran out, please call keypoolrefill first";
    assert_eq!(error(change()), (-12, ran_out.into()));
    with_ops(&*wallet, |ops| ops.top_up(None)).expect("the other pool is full");
    assert_eq!(sizes().1, 0);
    wallet.unlock(&secret(FIRST), 100, true).expect("unlocks");
    assert!(sizes().1 >= KEYPOOL && sizes().1 <= full.1, "{:?} {full:?}", sizes());
    change().expect("an address");
}

#[test]
fn an_import_into_an_encrypted_wallet_is_sealed() {
    let rig = Rig::new();
    let wallet = create_keyed(&rig.service, "w");
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    let requests = requests(&dashd(), "keys");
    let before = descriptors(&*wallet, false);
    assert_eq!(error(import(&*wallet, &requests[0])), (-13, NEEDED.into()));
    assert_eq!(descriptors(&*wallet, false), before, "nothing of it stays");
    wallet.unlock(&secret(FIRST), 100, true).expect("unlocks");
    assert_eq!(error(import(&*wallet, &requests[0])), (-13, NEEDED.into()));
    unlock(&*wallet, FIRST).expect("unlocks");
    import_some(&*wallet);
    let all = descriptors(&*wallet, true);
    wallet.lock().expect("locks");
    import(&*wallet, &requests[0]).expect("there is no new key to seal");
    rig.service.unload(wallet, None).expect("unloads");
    let bytes = fs::read(rig.dir.path().join("w/wallet.dat")).expect("reads");
    let key = decode_secret(WIF, &key_io()).expect("a key");
    assert!(!has(&bytes, key.secret.bytes()));
    let wallet = load(&rig.service, "w");
    unlock(&*wallet, FIRST).expect("unlocks");
    assert_eq!(descriptors(&*wallet, true), all);
}

#[test]
fn a_wallet_made_with_a_passphrase() {
    let rig = Rig::new();
    let with = |options| CreateOptions {
        passphrase: Some(secret(FIRST)),
        ..options
    };
    let plain = create_keyed(&rig.service, "plain");
    let wallet = rig.service.create("w", with(CreateOptions::default())).expect("creates").wallet;
    let empty = rig.service.create("blank", with(blank())).expect("creates").wallet;
    for wallet in [&wallet, &empty] {
        assert_eq!(lock_state(&**wallet), LockState::Locked);
        unlock(&**wallet, FIRST).expect("unlocks");
    }
    assert_eq!(descriptors(&*wallet, true), descriptors(&*plain, true));
    import_some(&*empty);
}

#[derive(Default)]
struct States(Mutex<Vec<LockState>>);

impl WalletListener for States {
    fn lock_state_changed(&self, _wallet: &str, state: LockState) {
        lock(&self.0).push(state);
    }
}

#[test]
fn the_relock_timer() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    let states = Arc::new(States::default());
    let _subscription = wallet.subscribe(states.clone());
    let until = || {
        with_ops(&*wallet, |ops| {
            assert_eq!(ops.info().unlocked_until, Some(ops.unlocked_until()));
            Ok(ops.unlocked_until())
        })
        .expect("reads")
    };
    let unlock = |timeout| wallet.unlock(&secret(FIRST), timeout, false).expect("unlocks");
    assert_eq!(until(), 0);
    unlock(10);
    assert_eq!(until(), 1010);
    rig.at(1009);
    assert_eq!(lock_state(&*wallet), LockState::Unlocked);
    // The last call counts.
    unlock(3);
    assert_eq!(until(), 1012);
    rig.at(1010);
    assert_eq!(lock_state(&*wallet), LockState::Unlocked);
    rig.at(1012);
    assert_eq!((lock_state(&*wallet), until()), (LockState::Locked, 0));

    // A timer of an unlock that has ended locks nothing.
    unlock(10);
    wallet.lock().expect("locks");
    assert_eq!(until(), 0);
    let loaded = rig.service.loaded("w");
    unlock(20);
    loaded.relock(1022);
    assert_eq!(lock_state(&*wallet), LockState::Unlocked);
    loaded.relock(1032);
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    drop(loaded);

    unlock(i64::MAX);
    assert_eq!(until(), 1012 + 100_000_000);
    unlock(0);
    rig.at(1012);
    use LockState::{Locked, Unlocked};
    assert_eq!(
        *lock(&states.0),
        [Unlocked, Locked, Unlocked, Locked, Unlocked, Locked, Unlocked, Locked]
    );

    // The timer does not keep the wallet.
    unlock(5);
    rig.service.unload(wallet, None).expect("unloads");
    rig.at(2000);
    let wallet = load(&rig.service, "w");
    assert_eq!(lock_state(&*wallet), LockState::Locked);

    rig.at(i64::MAX);
    wallet.unlock(&secret(FIRST), 1, false).expect("unlocks");
    rig.at(i64::MAX);
    assert_eq!(lock_state(&*wallet), LockState::Locked);
}

/// Core: wallet/rpc/encrypt.cpp:150, :213, :263, and its callback, which waits for the scan.
#[test]
fn relock_due_after_scan() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    unlock(&*wallet, FIRST).expect("unlocks");
    let scan = wallet.reserve_rescan(true).expect("is free");
    let refused = |before: &str| {
        (
            -4,
            format!(
                "Error: the wallet is currently being used to rescan the blockchain for related \
                 transactions. Please call `abortrescan` before {before}."
            ),
        )
    };
    assert_eq!(error(wallet.lock()), refused("locking the wallet"));
    let changed = wallet.change_passphrase(&secret(FIRST), &secret(SECOND));
    assert_eq!(error(changed), refused("changing the passphrase"));
    let plain = create(&rig.service, "plain");
    plain.encrypt(&secret(FIRST)).expect("encrypts");

    rig.at(1100);
    assert_eq!(lock_state(&*wallet), LockState::Unlocked, "the scan needs it");
    drop(scan);
    rig.at(1100);
    assert_eq!(lock_state(&*wallet), LockState::Locked);

    // Unlocked again during the scan: the relock that was due is not that one's.
    unlock(&*wallet, FIRST).expect("unlocks");
    let scan = wallet.reserve_rescan(true).expect("is free");
    rig.at(1200);
    unlock(&*wallet, FIRST).expect("unlocks for longer");
    drop(scan);
    rig.at(1299);
    assert_eq!(lock_state(&*wallet), LockState::Unlocked, "the timer of the last one counts");

    // The timer of the first scan is late, and the second scan has ended meanwhile.
    let loaded = rig.service.loaded("w");
    rig.at(1200);
    unlock(&*wallet, FIRST).expect("unlocks");
    assert!(loaded.scan.reserve(true));
    rig.at(1300);
    let first = loaded.scan.release().expect("a relock is due");
    let scan = wallet.reserve_rescan(true).expect("is free");
    unlock(&*wallet, FIRST).expect("unlocks for longer");
    rig.at(1400);
    drop(scan);
    loaded.relock_after_scan(first);
    rig.at(1400);
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    drop(loaded);
    rig.at(1200);
    unlock(&*wallet, FIRST).expect("unlocks");

    // One that needs no passphrase is in nobody's way.
    let scan = wallet.reserve_rescan(false).expect("is free");
    rig.at(1300);
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    drop(scan);

    // Dropped by a caller that has the wallet's lock, which another thread waits for.
    unlock(&*wallet, FIRST).expect("unlocks");
    let mut scan = wallet.reserve_rescan(true);
    rig.at(1400);
    thread::scope(|threads| {
        with_ops(&*wallet, |ops| {
            threads.spawn(|| wallet.lock().expect("locks"));
            thread::sleep(Duration::from_millis(100));
            drop(scan.take());
            assert_eq!(ops.lock_state(), LockState::Unlocked);
            Ok(())
        })
        .expect("reads");
    });
    let mut scan = Some(wallet.reserve_rescan(true).expect("is free"));
    unlock(&*wallet, FIRST).expect("unlocks");
    rig.at(1500);
    with_ops(&*wallet, |_| {
        drop(scan.take());
        assert!(wallet.reserve_rescan(true).is_none(), "it could wait for ever");
        assert_eq!(wallet.lock(), Err(ChainError::NoWait.into()));
        assert_eq!(unlock(&*wallet, FIRST), Err(ChainError::NoWait.into()));
        Ok(())
    })
    .expect("reads");
    assert_eq!(lock_state(&*wallet), LockState::Unlocked);
    rig.at(1500);
    assert_eq!(lock_state(&*wallet), LockState::Locked);
}

/// Core's `upgradetohd` and its scans that need the passphrase take `m_relock_mutex`.
#[test]
fn a_change_of_the_lock_state_waits_for_the_scan() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    unlock(&*wallet, FIRST).expect("unlocks");
    let relock = || {
        wallet
            .with_no_unlocked_scan(&mut |ops| ops.with_passphrase(&secret(FIRST), &mut |_| Ok(())))
    };
    let scan = wallet.reserve_rescan(true).expect("is free");
    thread::scope(|threads| {
        let relocked = threads.spawn(relock);
        thread::sleep(Duration::from_millis(100));
        assert!(!relocked.is_finished());
        assert_eq!(lock_state(&*wallet), LockState::Unlocked);
        drop(scan);
        relocked.join().expect("ends").expect("locks");
    });
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    let scan = wallet.reserve_rescan(false).expect("is free");
    relock().expect("does not wait for another scan");
    drop(scan);
    thread::scope(|threads| {
        let mut scan = None;
        let changing = wallet.with_no_unlocked_scan(&mut |_| {
            let scan = scan.insert(threads.spawn(|| wallet.reserve_rescan(true).is_some()));
            thread::sleep(Duration::from_millis(100));
            assert!(!scan.is_finished(), "none begins now");
            Ok(())
        });
        changing.expect("reads");
        assert!(scan.expect("spawned").join().expect("ends"));
    });

    let plain = create(&rig.service, "plain");
    let scan = plain.reserve_rescan(true).expect("is free");
    thread::scope(|threads| {
        let encrypted = threads.spawn(|| plain.encrypt(&secret(FIRST)));
        thread::sleep(Duration::from_millis(100));
        assert_eq!(lock_state(&*plain), LockState::Unencrypted);
        drop(scan);
        encrypted.join().expect("ends").expect("encrypts");
    });
    assert_eq!(lock_state(&*plain), LockState::Locked);
}

#[test]
fn a_new_passphrase() {
    let rig = Rig::new();
    let mut wallet = rig.encrypted();
    let change = |wallet: &dyn Wallet, old: &str, new: &str| {
        wallet.change_passphrase(&secret(old), &secret(new))
    };
    let first = |wallet: &dyn Wallet, mixing_only| {
        wallet.lock().expect("locks");
        wallet.unlock(&secret(FIRST), 100, mixing_only).expect("unlocks");
    };
    // The lock state stays.
    for state in [LockState::Locked, LockState::UnlockedMixingOnly, LockState::Unlocked] {
        match state {
            LockState::Locked => wallet.lock().expect("locks"),
            state => first(&*wallet, state == LockState::UnlockedMixingOnly),
        }
        let until = with_ops(&*wallet, |ops| Ok(ops.unlocked_until())).expect("reads");
        change(&*wallet, FIRST, SECOND).expect("changes");
        assert_eq!(lock_state(&*wallet), state);
        assert_eq!(with_ops(&*wallet, |ops| Ok(ops.unlocked_until())), Ok(until));
        wallet.lock().expect("locks");
        assert_eq!(error(unlock(&*wallet, FIRST)), (-14, WRONG.into()));
        rig.service.unload(wallet, None).expect("unloads");
        wallet = load(&rig.service, "w");
        assert_eq!(error(unlock(&*wallet, FIRST)), (-14, WRONG.into()));
        unlock(&*wallet, SECOND).expect("unlocks");
        change(&*wallet, SECOND, FIRST).expect("changes it back");
    }
    // Core locks before it tries the old one, and leaves the relock time.
    first(&*wallet, false);
    let states = Arc::new(States::default());
    let _subscription = wallet.subscribe(states.clone());
    let until = with_ops(&*wallet, |ops| Ok(ops.unlocked_until())).expect("reads");
    for _ in 0..2 {
        assert_eq!(error(change(&*wallet, SECOND, FIRST)), (-14, WRONG.into()));
        assert_eq!(lock_state(&*wallet), LockState::Locked);
        assert_eq!(*lock(&states.0), [LockState::Locked], "told once");
    }
    assert_eq!(with_ops(&*wallet, |ops| Ok(ops.unlocked_until())), Ok(until));
    unlock(&*wallet, FIRST).expect("it is still the first");
}

/// A file with other rows than it was encrypted with is refused when it is read, or at the first
/// unlock where only the keys tell. The wallet then stays locked.
#[test]
fn a_changed_file_does_not_unlock() {
    let not_read = [
        "DELETE FROM sealed WHERE key_id = (SELECT min(key_id) FROM sealed)",
        "UPDATE sealed SET secret = zeroblob(32), record = NULL",
        "UPDATE sealed SET key_id = zeroblob(20)",
        "UPDATE sealed SET record = zeroblob(120)",
        "UPDATE descriptors SET secret_key_ids = x'' WHERE length(secret_key_ids) > 0",
    ];
    // The right key, in clear.
    let key = decode_secret(WIF, &key_io()).expect("a key");
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let in_clear = format!(
        "UPDATE sealed SET secret = x'{}', record = NULL WHERE key_id = x'{}'",
        hex(key.secret.bytes()),
        hex(&hash160(&key.pubkey())),
    );
    for sql in not_read.into_iter().chain([in_clear.as_str()]) {
        let rig = Rig::new();
        let read = rig.edited(rig.encrypted(), sql).map(drop);
        let (code, text) = error(read);
        assert_eq!(code, -4, "{sql}");
        assert!(text.ends_with("Wallet corrupted"), "{sql}: {text}");
    }
    // The tag is the record's last bytes; its first ones say its kind and id.
    let not_unlocked = [
        "UPDATE sealed SET record = \
         CAST(substr(record, 1, length(record) - 1) || x'00' AS BLOB) \
         WHERE substr(record, -1) <> x'00'",
        "UPDATE sealed SET record = CAST(substr(record, 1, 5) || x'81' || substr(record, 7) AS BLOB)",
        "UPDATE sealed SET record = CAST(substr(record, 1, 8) || zeroblob(32) || substr(record, 41) \
         AS BLOB)",
    ];
    for sql in not_unlocked {
        let rig = Rig::new();
        let wallet = rig.edited(rig.encrypted(), sql).expect("a locked wallet cannot tell");
        let changed = wallet.change_passphrase(&secret(FIRST), &secret(SECOND));
        assert_eq!(error(changed), (-1, CORRUPT.into()), "{sql}");
        for mixing_only in [true, false] {
            let refused = wallet.unlock(&secret(FIRST), 100, mixing_only);
            assert_eq!(error(refused), (-1, CORRUPT.into()), "{sql}");
            assert_eq!(lock_state(&*wallet), LockState::Locked);
        }
        assert_eq!(error(unlock(&*wallet, SECOND)), (-14, WRONG.into()));
    }
}

/// The extended keys of a hardened step can only be checked with the secret key.
#[test]
fn a_changed_descriptor_does_not_unlock() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    let read = rig.edited(
        wallet,
        "UPDATE descriptors SET xpubs = (SELECT xpubs FROM descriptors WHERE length(xpubs) > 0 \
         AND length(secret_key_ids) = 0 LIMIT 1) \
         WHERE length(xpubs) > 0 AND length(secret_key_ids) > 0",
    );
    let refused = match read {
        Ok(wallet) => {
            let refused = error(unlock(&*wallet, FIRST));
            assert_eq!(lock_state(&*wallet), LockState::Locked);
            assert_eq!(refused, (-1, CORRUPT.into()));
            return;
        }
        Err(e) => code_and_text(e),
    };
    assert_eq!(refused.0, -4);
}

/// The wallet on a policy that writes more, as after an upgrade of the program.
fn with_policy(dir: &Path, kdf: Kdf) -> Arc<LoadedWallet> {
    open_with(dir, "w", KEYPOOL, FakeChain::new(), Arc::new(kdf))
}

/// The row of the keystore.
pub(super) fn keystore(dir: &Path) -> Vec<u8> {
    let conn = Connection::open(dir.join("w/wallet.dat")).expect("opens");
    conn.query_row("SELECT core FROM keystore", (), |row| row.get(0)).expect("a row")
}

#[test]
fn an_unlock_makes_an_old_derivation_slower() {
    let rig = Rig::new();
    rig.service.unload(rig.encrypted(), None).expect("unloads");
    let dir = rig.dir.path();
    let mut rows = vec![keystore(dir)];
    for _ in 0..2 {
        let wallet = with_policy(dir, Kdf::stronger());
        error(unlock(&*wallet, SECOND));
        unlock(&*wallet, FIRST).expect("unlocks");
        unlock(&*wallet, FIRST).expect("and once more");
        drop(wallet);
        rows.push(keystore(dir));
    }
    assert_ne!(rows[0], rows[1], "it is written again");
    assert_eq!(rows[1], rows[2], "once");
    unlock(&*open(dir, "w", KEYPOOL), FIRST).expect("an older program still opens it");
}

/// What is written takes as long as this machine allows, so another policy leaves it as it is.
#[test]
fn a_calibrated_derivation() {
    let rig = Rig::new();
    let dir = rig.dir.path();
    rig.service.unload(create_keyed(&rig.service, "w"), None).expect("unloads");
    let wallet = with_policy(dir, Kdf::calibrating());
    let kept = |passphrase| {
        let row = keystore(dir);
        unlock(&*with_policy(dir, Kdf::stronger()), passphrase).expect("unlocks");
        assert_eq!(keystore(dir), row, "it was slow enough");
    };
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    drop(wallet);
    kept(FIRST);
    let wallet = with_policy(dir, Kdf::calibrating());
    wallet.change_passphrase(&secret(FIRST), &secret(SECOND)).expect("changes");
    drop(wallet);
    kept(SECOND);
}

/// A step that fails takes back the unlock that came before it.
#[test]
fn a_failed_step_takes_the_unlock_back() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    let loaded = rig.service.loaded("w");
    let fail = || {
        let failed: Result<(), _> = loaded.scope(|ops| {
            ops.state.note_lock();
            let kdf = Kdf::stronger();
            assert!(ops.state.keys_mut().unlock(&secret(FIRST), false, &kdf).is_ok());
            assert_eq!(ops.state.keys().lock_state(), LockState::Unlocked);
            Err(ChainError::NoWait.into())
        });
        failed.expect_err("fails");
    };
    fail();
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    wallet.unlock(&secret(FIRST), 100, true).expect("unlocks");
    fail();
    assert_eq!(lock_state(&*wallet), LockState::UnlockedMixingOnly);
}

/// All rows of a table, as text.
fn rows(conn: &Connection, table: &str) -> Vec<String> {
    let mut statement = conn.prepare(&format!("SELECT * FROM {table}")).expect("a table");
    let columns = statement.column_count();
    let row = |row: &rusqlite::Row<'_>| {
        (0..columns).map(|column| row.get_ref(column).map(|value| format!("{value:?}"))).collect()
    };
    let rows = statement.query_map((), row).expect("reads");
    rows.map(|row: rusqlite::Result<Vec<_>>| row.expect("a row").join(" ")).collect()
}

/// Only the secret keys change their form: a transaction, a label and all else is in the new file.
#[test]
fn encryption_keeps_every_other_row() {
    let rig = Rig::new();
    let wallet = create_keyed(&rig.service, "w");
    import_some(&*wallet);
    set_label(&*wallet, b"a", "one").expect("writes");
    let own = with_ops(&*wallet, |ops| ops.new_destination("", None)).expect("an address");
    let tx = pay(1, &[(&own, 1000)]);
    let values = [("comment".to_owned(), "for a test".to_owned())].into();
    with_ops(&*wallet, |ops| {
        ops.set_dest_data(b"a", "rr0", Some(b"a request"))?;
        ops.commit_transaction(tx, values, vec![])
    })
    .expect("writes");
    let others = "INSERT INTO locked_coins VALUES (zeroblob(32), 1);
        INSERT INTO ext_kv (owner, key, value) VALUES ('a', x'01', x'02')";
    let wallet = rig.edited(wallet, others).expect("loads");
    rig.service.unload(wallet, None).expect("unloads");

    // An HD wallet, whose pool stays.
    let legacy = Rig::new();
    let old = super::encrypt_legacy::create_seeded(&legacy.service);
    let watched = PubKeyInfo {
        pubkey: super::legacy::key(4).pubkey().to_vec(),
        origin: Some(KeyOrigin {
            fingerprint: [1; 4],
            path: vec![2],
        }),
    };
    with_ops(&*old, |ops| {
        ops.import_pubkeys(&[watched], false, false, 1)?;
        ops.import_script_pubkeys(None, &[&[0x52]], false, 1)
    })
    .expect("imports");
    legacy.service.unload(old, None).expect("unloads");

    let read = |rig: &Rig| {
        let conn = Connection::open(rig.dir.path().join("w/wallet.dat")).expect("opens");
        let names = "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name";
        let mut names = conn.prepare(names).expect("reads");
        let names = names.query_map((), |row| row.get::<_, String>(0)).expect("reads");
        let names = names.map(|name| name.expect("a name"));
        names.map(|name| (name.clone(), rows(&conn, &name))).collect::<BTreeMap<_, _>>()
    };
    let mut empty: Option<Vec<String>> = None;
    for (rig, changed) in
        [(&rig, &["keystore", "sealed"][..]), (&legacy, &["imported", "keystore", "sealed"])]
    {
        let before = read(rig);
        let is_empty = |name: &String| before[name].is_empty();
        match &mut empty {
            Some(names) => names.retain(is_empty),
            None => empty = Some(before.keys().filter(|name| is_empty(name)).cloned().collect()),
        }
        let wallet = load(&rig.service, "w");
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        rig.service.unload(wallet, None).expect("unloads");
        for (name, after) in read(rig) {
            assert_eq!(before[&name] != after, changed.contains(&name.as_str()), "{name}");
        }
    }
    let empty = empty.expect("two wallets");
    assert!(empty.is_empty(), "no wallet has rows in {empty:?}");
}

/// A wallet that a panic has stopped can still be locked, and its timer locks it.
#[test]
fn a_poisoned_wallet_locks() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    for by_timer in [false, true] {
        let rig = Rig::new();
        let wallet = rig.encrypted();
        let states = Arc::new(States::default());
        let _subscription = wallet.subscribe(states.clone());
        unlock(&*wallet, FIRST).expect("unlocks");
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            with_ops(&*wallet, |_| -> Result<(), WalletError> { panic!("a bug in the caller") })
        }));
        assert!(panicked.is_err());
        match by_timer {
            true => rig.at(1100),
            false => wallet.lock().expect("locks"),
        }
        assert_eq!(*lock(&states.0), [LockState::Unlocked, LockState::Locked]);
    }
}

#[test]
fn a_service_that_shut_down_refuses() {
    let rig = Rig::new();
    let wallet = rig.encrypted();
    unlock(&*wallet, FIRST).expect("unlocks");
    rig.service.shutdown().expect("shuts down");
    for result in [
        unlock(&*wallet, FIRST),
        wallet.lock(),
        wallet.change_passphrase(&secret(FIRST), &secret(SECOND)),
    ] {
        assert_eq!(result, Err(ChainError::Stopped.into()));
    }
    rig.at(2000);
}

/// Only a wallet with keys of its own that are in clear, each time it is made, loaded or migrated.
// Core: wallet/wallet.cpp:3420
#[test]
fn a_wallet_that_is_not_encrypted_sets_the_nodes_warning() {
    for descriptors in [false, true] {
        for (blank, passphrase, warns) in [
            (false, None, true),
            (false, Some(secret(FIRST)), false),
            (true, None, false),
            (true, Some(secret(FIRST)), false),
        ] {
            let dir = tempfile::tempdir().expect("a directory under TMPDIR");
            let case = format!("{descriptors} {blank} {}", passphrase.is_some());
            let warned = |chain: &FakeChain| chain.misc_warning().starts_with("Make sure to");
            let chain = FakeChain::new();
            let service = service_with(dir.path(), chain.clone());
            let options = CreateOptions {
                blank,
                descriptors,
                passphrase,
                ..CreateOptions::default()
            };
            let wallet = service.create("w", options).expect("creates").wallet;
            assert_eq!(warned(&chain), warns, "made: {case}");
            service.unload(wallet, None).expect("unloads");

            let chain = FakeChain::new();
            let service = service_with(dir.path(), chain.clone());
            let wallet = service.load("w", None).expect("loads").wallet;
            assert_eq!(warned(&chain), warns, "loaded: {case}");
            let backup = dir.path().join("w.bak");
            wallet.backup(&backup).expect("backs up");
            service.unload(wallet, None).expect("unloads");

            chain.set_misc_warning("");
            service.restore(&backup, "copy", None).expect("restores");
            assert_eq!(warned(&chain), warns, "restored: {case}");

            chain.set_misc_warning("");
            let refuse = &mut |_| Err(WalletError::Misc("no".into()));
            service.migrate("w", None, refuse).map(drop).expect_err("is refused");
            assert_eq!(warned(&chain), warns, "opened to migrate: {case}");
        }
    }
}

/// Core has warned when a wallet does not load for one of its options.
// Core: wallet/wallet.cpp:3420-3431
#[test]
fn a_wallet_with_a_wrong_option_sets_it_too() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_with(dir.path(), FakeChain::new());
    let wallet = service.create("w", CreateOptions::default()).expect("creates").wallet;
    service.unload(wallet, None).expect("unloads");
    let chain = FakeChain::new();
    let config = ServiceConfig {
        options: Arc::new(|_| Err("wrong".into())),
        ..config(dir.path())
    };
    let error = WalletService::new(config, chain.clone()).load("w", None).map(drop);
    assert!(error.expect_err("does not load").to_string().ends_with("wrong"));
    assert!(chain.misc_warning().starts_with("Make sure to"));
}

/// Core goes by the active descriptors, not by whose keys they have.
// Core: wallet/scriptpubkeyman.cpp:2594
#[test]
fn a_watching_wallet_sets_it_with_an_active_range() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let service = service_with(dir.path(), chain.clone());
    let options = CreateOptions {
        disable_private_keys: true,
        ..blank()
    };
    let mut wallet = service.create("w", options).expect("creates").wallet;
    let requests = requests(&dashd(), "watch");
    for (active, warns) in [(false, false), (true, true)] {
        let json = requests.iter().find(|json| json["active"].as_bool().unwrap_or(false) == active);
        import(&*wallet, json.expect("such an import")).expect("imports");
        service.unload(wallet, None).expect("unloads");
        wallet = service.load("w", None).expect("loads").wallet;
        assert_eq!(!chain.misc_warning().is_empty(), warns, "{active}");
    }
}
