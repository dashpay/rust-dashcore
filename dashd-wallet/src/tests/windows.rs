//! What only Windows does with a wallet's files.

use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use dashd_wallet_api::SecretBytes;
use rusqlite::{Connection, Transaction};

use super::{create, params, service, service_at};
use crate::db::fs::{WalletFs as _, keep_unused, open_sole};
use crate::db::tables::ALL;
use crate::db::{OsFs, Storage};

const DELETE: u32 = 0x0001_0000;

fn icacls(path: &Path, args: &[&str]) -> String {
    let done = Command::new("icacls").arg(path).args(args).output().expect("runs");
    let text = String::from_utf8_lossy(&done.stdout).into_owned();
    assert!(done.status.success(), "{text}{}", String::from_utf8_lossy(&done.stderr));
    text
}

/// What somebody has set for the wallet's file or for a backup stays when another file replaces it.
#[test]
fn a_new_file_keeps_the_access_list_of_the_old_one() {
    // Everybody may read, the owner may do everything, and guests may read.
    const EVERYBODY: &str = "*S-1-1-0:R";
    const ONLY_OWNER: [&str; 3] = ["/inheritance:r", "/grant:r", "*S-1-3-4:F"];
    const GUESTS: &str = "*S-1-5-32-546:(OI)(CI)R";
    for set in [&ONLY_OWNER[..], &["/grant", EVERYBODY], &[]] {
        let (dir, service) = service();
        let wallet = create(&service, "w");
        let (file, copy) = (dir.path().join("w/wallet.dat"), dir.path().join("copy.dat"));
        wallet.backup(&copy).expect("backs up");
        for path in [&file, &copy] {
            let was = icacls(path, &[]);
            if !set.is_empty() {
                icacls(path, set);
                assert_ne!(icacls(path, &[]), was);
            }
        }
        let was = [&file, &copy].map(|path| icacls(path, &[]));
        // A file that takes over the directory's list has this one from now on.
        icacls(dir.path(), &["/grant", GUESTS]);
        let expected = [&file, &copy].map(|path| icacls(path, &[]));
        assert_eq!(expected == was, set == ONLY_OWNER, "{was:?} {expected:?}");

        wallet.encrypt(&SecretBytes::new(b"pass".to_vec())).expect("encrypts");
        wallet.backup(&copy).expect("backs up again");
        assert_eq!([&file, &copy].map(|path| icacls(path, &[])), expected, "{set:?}");
    }
}

/// The journal of another program that is writing to the wallet's file.
#[test]
fn a_file_in_use_is_not_replaced_and_keeps_its_journal() {
    let dir = tempfile::tempdir().expect("a directory");
    let w = dir.path().join("w");
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let fill = |value: &'static str| {
        move |tx: &Transaction<'_>| {
            tx.execute_batch(&format!(
                "CREATE TABLE more (v);
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
                 INSERT INTO more SELECT printf('%200s', '{value}') FROM n;"
            ))
        }
    };
    let rows = |conn: &Connection, value: &str| -> i64 {
        let sql = "SELECT count(*) FROM more WHERE trim(v) = ?";
        conn.query_row(sql, [value], |row| row.get(0)).expect("reads")
    };
    let lock = storage.create(&w, fill("old")).expect("creates").into_lock().expect("its lock");
    let write_new = || {
        let done = storage.write_successor(&w, &lock, fill("new"), |_| Ok(()));
        done.unwrap_or_else(|e| panic!("{}", e.text));
    };
    let (file, journal) = (w.join("wallet.dat"), w.join("wallet.dat-journal"));

    let other = Connection::open(&file).expect("opens");
    // Its pages go to the file before the commit.
    other
        .execute_batch(
            "PRAGMA cache_size = 1; PRAGMA cache_spill = 1;
             BEGIN IMMEDIATE; UPDATE more SET v = 'theirs';",
        )
        .expect("writes");
    let was = fs::read(&journal).expect("reads");
    assert!(was.len() > 100_000);
    write_new();
    let error = storage.replace(&w, &lock).expect_err("it is in use").text;
    assert!(error.starts_with("Failed to replace "), "{error}");
    assert!(fs::read(&journal).expect("reads") == was);
    other.execute_batch("ROLLBACK").expect("rolls back");
    assert_eq!(rows(&other, "old"), 3000);
    drop(other);

    write_new();
    storage.replace(&w, &lock).unwrap_or_else(|e| panic!("{}", e.text));
    assert_eq!(rows(&Connection::open(&file).expect("opens"), "new"), 3000);
}

/// The guard stays until the new file has the name, so this may not need the second try without it.
#[test]
fn a_file_is_replaced_that_only_we_have_open() {
    let dir = tempfile::tempdir().expect("a directory");
    let (new, file) = (dir.path().join("new"), dir.path().join("file"));
    fs::write(&new, "new").expect("writes");
    fs::write(&file, "old").expect("writes");
    let guard = keep_unused(&file).expect("nobody has it open").expect("it is there");
    OsFs.rename(&new, &file).expect("renames");
    assert_eq!(fs::read(&file).expect("reads"), b"new");
    drop(guard);
}

/// One that another program writes to is not wiped.
#[test]
fn a_file_to_wipe_is_not_in_use() {
    let dir = tempfile::tempdir().expect("a directory");
    let name = dir.path().join("name");
    let other = File::create(&name).expect("creates");
    open_sole(&name, false).expect_err("it is in use");
    open_sole(&name, true).expect("opens");
    drop(other);
    open_sole(&name, false).expect("opens");
}

/// Else a file with two names could lose the one that was opened before the names are counted, and
/// what is under the other one would be wiped.
#[test]
fn a_file_to_wipe_keeps_its_name() {
    let dir = tempfile::tempdir().expect("a directory");
    let (name, other) = (dir.path().join("name"), dir.path().join("other"));
    File::create(&name).expect("creates");
    let file = open_sole(&name, true).expect("opens");
    fs::remove_file(&name).expect_err("it is open");
    fs::rename(&name, &other).expect_err("it is open");
    drop(file);

    let remover = OpenOptions::new().access_mode(DELETE).open(&name).expect("opens");
    open_sole(&name, true).expect_err("somebody may remove it");
    drop(remover);
    open_sole(&name, true).expect("opens");
}

/// A share flushes files and no directories. This one is there for administrators, as on the CI.
#[test]
fn a_wallet_on_a_network_share() {
    let local = tempfile::tempdir().expect("a directory");
    let path = local.path().to_str().expect("UTF-8");
    let share = PathBuf::from(format!(r"\\localhost\{}", path.replacen(':', "$", 1)));
    if std::env::var_os("CI").is_none() && !share.is_dir() {
        return;
    }
    let copy = share.join("copy.dat");
    let service = service_at(&share);
    let wallet = create(&service, "w");
    for _ in 0..2 {
        wallet.backup(&copy).expect("backs up");
    }
    wallet.encrypt(&SecretBytes::new(b"pass".to_vec())).expect("encrypts");
    wallet.backup(&copy).expect("backs up again");
    for path in ["copy.dat", "w/wallet.dat"] {
        let file = fs::read(local.path().join(path)).expect("reads");
        assert!(file.starts_with(b"SQLite format 3"), "{path}");
    }
}

/// A read-only file is not replaced, as by Core.
#[test]
fn a_rename_takes_long_paths() {
    let dir = tempfile::tempdir().expect("a directory");
    let long = dir.path().join("d".repeat(200)).join("e".repeat(200));
    fs::create_dir_all(&long).expect("creates");
    let (new, file) = (long.join("new"), long.join("file"));
    for text in ["1", "2"] {
        fs::write(&new, text).expect("writes");
        OsFs.rename(&new, &file).expect("renames");
        assert_eq!(fs::read_to_string(&file).expect("reads"), text);
        assert!(!new.exists());
    }
    OsFs.rename(&new, &file).expect_err("there is none");

    fs::write(&new, "3").expect("writes");
    let set = |is_read_only| {
        let mut rights = fs::metadata(&file).expect("reads").permissions();
        rights.set_readonly(is_read_only);
        fs::set_permissions(&file, rights).expect("sets");
    };
    set(true);
    OsFs.rename(&new, &file).expect_err("it is read-only");
    set(false);
    assert_eq!([&file, &new].map(|path| fs::read_to_string(path).expect("reads")), ["2", "3"]);
}

/// The link itself is replaced, and the file that it names is left alone.
#[test]
fn a_link_is_replaced_without_a_right_to_its_file() {
    let dir = tempfile::tempdir().expect("a directory");
    let (w, other) = (dir.path().join("w"), dir.path().join("other"));
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let lock = storage.create(&w, |_| Ok(())).expect("creates").into_lock().expect("its lock");
    fs::create_dir(&other).expect("creates");
    let (file, target) = (w.join("wallet.dat"), other.join("target"));
    fs::rename(&file, &target).expect("moves");
    std::os::windows::fs::symlink_file(&target, &file).expect("links");
    let was = fs::read(&target).expect("reads");
    icacls(&target, &["/deny", "*S-1-1-0:(DE)"]);
    icacls(&other, &["/deny", "*S-1-1-0:(DC)"]);
    File::options().access_mode(DELETE).open(&target).expect_err("no right to remove it");

    let done = storage
        .write_successor(&w, &lock, |_| Ok(()), |_| Ok(()))
        .and_then(|()| storage.replace(&w, &lock))
        .and_then(|()| storage.sync_name(&w));
    icacls(&other, &["/remove:d", "*S-1-1-0"]);
    icacls(&target, &["/remove:d", "*S-1-1-0"]);
    done.unwrap_or_else(|e| panic!("{}", e.text));
    assert!(!file.is_symlink());
    assert!(fs::read(&target).expect("reads") == was);
}
