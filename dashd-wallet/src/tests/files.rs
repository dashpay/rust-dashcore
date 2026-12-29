//! Names, paths and files that are not ours. The cases are those of Core's
//! `wallet_multiwallet.py`.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    CreateOptions, LoaderListener, SecretBytes, Wallet, WalletChain as _, WalletError,
    WalletLoader as _,
};
use rusqlite::Connection;

use super::{
    assert_owner_only, blank, code_and_text, config, create, load, params, service, service_at,
    set_label, symlink, with_options,
};
use crate::db::tables::ALL;
use crate::db::{OsFs, Storage};
use crate::{Options, ServiceConfig, WalletService, lock};

const IN_USE: &str = "Wallet file verification failed. SQLiteDatabase: Unable to obtain an \
                      exclusive lock on the database, is it being used by another instance of \
                      Dash Core?\n";

fn load_error(service: &WalletService, name: &str) -> (i32, String) {
    code_and_text(service.load(name, None).expect_err("does not load"))
}

fn create_error(service: &WalletService, name: &str) -> (i32, String) {
    code_and_text(service.create(name, blank()).expect_err("is not made"))
}

fn make(service: &WalletService, name: &str) {
    let wallet = create(service, name);
    assert_eq!(wallet.name(), name);
    service.unload(wallet, None).expect("unloads");
}

#[test]
fn a_name_is_a_path() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name);
    let (outside, _) = super::service();
    fs::create_dir(path("w7")).expect("creates");
    symlink("w7", path("w7_symlink")).expect("links");
    let external = outside.path().join("extern/w6").display().to_string();
    for (name, file) in [
        ("", "wallet.dat"),
        ("w", "w/wallet.dat"),
        ("sub/w5", "sub/w5/wallet.dat"),
        ("w7_symlink", "w7/wallet.dat"),
        (&*external, &*format!("{external}/wallet.dat")),
    ] {
        make(&service, name);
        assert_owner_only(&path(file));
        make_again_fails(&service, name, &path(name));
    }
    let nested = Path::new("sub").join("w5").display().to_string();
    let listed = service.list_wallet_dir().expect("lists");
    assert_eq!(listed, ["", &*nested, "w", "w7", "w7_symlink"]);
}

fn make_again_fails(service: &WalletService, name: &str, path: &Path) {
    let path = path.display().to_string();
    let path = path.trim_end_matches(std::path::is_separator);
    let text = format!(
        "Wallet file verification failed. Failed to create database path '{path}'. Database \
         already exists."
    );
    assert_eq!(create_error(service, name), (-4, text));
}

#[test]
fn a_bad_path_has_cores_text() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name);
    fs::create_dir(path("empty")).expect("creates");
    fs::write(path("w8"), [1; 600]).expect("writes");
    symlink("w8", path("w8_symlink")).expect("links");
    symlink("nowhere", path("dangling")).expect("links");
    let not_found = |name: &str, why: &str| {
        let path = path(name);
        let text = format!(
            "Wallet file verification failed. Failed to load database path '{}'. {why}",
            path.display()
        );
        (-18, text)
    };
    let invalid = |name: &str| {
        let text = format!(
            "Wallet file verification failed. Invalid -wallet path '{name}'. -wallet path should \
             point to a directory where wallet.dat and database/log.?????????? files can be \
             stored, a location where such a directory could be created, or (for backwards \
             compatibility) the name of an existing data file in -walletdir (\"{}\")",
            dir.path().display()
        );
        (-4, text)
    };
    assert_eq!(load_error(&service, "none"), not_found("none", "Path does not exist."));
    assert_eq!(load_error(&service, "w8/none"), not_found("w8/none", "Path does not exist."));
    let unknown = "Data is not in recognized format.";
    assert_eq!(load_error(&service, "empty"), not_found("empty", unknown));
    assert_eq!(load_error(&service, "w8"), not_found("w8", unknown));
    for name in ["w8_symlink", "dangling", "./w8"] {
        assert_eq!(load_error(&service, name), invalid(name));
        assert_eq!(create_error(&service, name), invalid(name));
    }
    let (code, text) = create_error(&service, "w8/bad");
    let expected = "Wallet file verification failed. filesystem error: ";
    assert!(code == -4 && text.starts_with(expected), "{text}");
    assert_eq!(fs::read(path("w8")).expect("reads"), [1; 600]);
}

#[test]
fn the_list_skips_what_it_cannot_read() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name);
    symlink("..", path("recursive_dir_symlink")).expect("links");
    fs::create_dir(path("self_walletdat_symlink")).expect("creates");
    symlink("wallet.dat", path("self_walletdat_symlink/wallet.dat")).expect("links");
    make(&service, "w1");
    #[cfg(unix)]
    let set_mode = {
        use std::os::unix::fs::PermissionsExt as _;

        make(&service, "no_access/inner");
        |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(path("no_access"), mode).expect("sets the mode");
        }
    };
    #[cfg(unix)]
    set_mode(0o000);
    let listed = service.list_wallet_dir();
    #[cfg(unix)]
    set_mode(0o700);
    assert_eq!(listed.expect("lists"), ["w1"]);
}

#[test]
fn wallet_dir_is_checked() {
    let (dir, _) = service();
    let file = dir.path().join("file");
    fs::write(&file, "").expect("writes");
    let missing = dir.path().join("missing");
    let relative = Path::new("src");
    assert!(relative.is_dir(), "tests run in the crate's directory");
    for (wallet_dir, why) in [
        (&*missing, "does not exist"),
        (&*file, "is not a directory"),
        (relative, "is a relative path"),
    ] {
        let service = service_at(wallet_dir);
        let text = format!("Specified -walletdir \"{}\" {why}", wallet_dir.display());
        let verified = service.verify_startup_wallets();
        assert_eq!(code_and_text(verified.expect_err("does not start")), (-4, text.clone()));
        let loaded = service.load_startup_wallets();
        assert_eq!(code_and_text(loaded.expect_err("does not start")), (-4, text.clone()));
        assert_eq!(service.wallet_dir(), Path::new(""));
        let text = format!("Wallet file verification failed. {text}");
        assert_eq!(create_error(&service, "w"), (-4, text));
    }

    let datadir = |datadir: &Path| {
        let config = ServiceConfig {
            wallet_dir: None,
            ..config(datadir)
        };
        WalletService::offline(config).wallet_dir()
    };
    assert_eq!(datadir(dir.path()), dir.path());
    let wallets = dir.path().join("wallets");
    fs::create_dir(&wallets).expect("creates");
    assert_eq!(datadir(dir.path()), wallets);
}

#[test]
fn startup_loads_the_named_wallets() {
    let (dir, first) = service();
    for name in ["", "w1", "w2"] {
        make(&first, name);
    }
    fs::write(dir.path().join("broken"), "").expect("writes");

    // The first call warns of the repeated name and the missing one, and the second skips them.
    make(&first, "sub/w");
    let names = ["w1", "none", "w1", "", "sub/w", "sub//w"].map(str::to_owned);
    let chain = FakeChain::new();
    let service = WalletService::new(config(dir.path()), chain.clone());
    assert_eq!(service.verify_named(&names), Ok(()));
    let missing = format!(
        "Skipping -wallet path that doesn't exist. Failed to load database path '{}'. Path does \
         not exist.",
        dir.path().join("none").display()
    );
    let repeated = ["w1", "sub//w"].map(|name| format!("Ignoring duplicate -wallet {name}."));
    let warnings = [&[missing][..], &repeated].concat();
    assert_eq!(chain.init_warnings(), warnings);
    assert!(service.wallets().is_empty(), "it loads nothing");
    assert_eq!(service.load_named(&names).expect("loads"), ["w1", "", "sub/w"]);
    assert_eq!(chain.init_warnings(), warnings);
    let loaded: Vec<_> = service.wallets().iter().map(|w| w.name().to_owned()).collect();
    assert_eq!(loaded, ["w1", "", "sub/w"]);
    let other = service_at(dir.path());
    for error in [other.verify_named(&names).err(), other.load_named(&names).err()] {
        assert_eq!(error.as_deref(), IN_USE.strip_prefix("Wallet file verification failed. "));
    }
    service.shutdown().expect("shuts down");

    let names = ["w1", "./broken"].map(str::to_owned);
    let error = service_at(dir.path()).verify_named(&names).expect_err("a bad name");
    assert!(error.starts_with("Invalid -wallet path './broken'."), "{error}");
}

#[test]
fn the_unnamed_wallet_is_a_default() {
    let (dir, service) = service();
    let list = |wallet_arg_set| {
        let chain = FakeChain::new();
        let config = ServiceConfig {
            wallet_arg_set,
            ..config(dir.path())
        };
        let service = WalletService::new(config, chain.clone());
        service.verify_startup_wallets().expect("starts");
        // The fake gives no list back, so nothing is loaded.
        assert_eq!(service.load_startup_wallets().expect("starts"), [""; 0]);
        chain.rw_setting("wallet")
    };
    assert_eq!(list(false), None, "there is none");
    make(&service, "");
    assert_eq!(list(false).as_deref(), Some("[\"\"]"));
    assert_eq!(list(true), None);
}

#[test]
fn load_on_startup_changes_the_setting() {
    let (dir, _) = service();
    let chain = FakeChain::new();
    let service = WalletService::new(config(dir.path()), chain.clone());
    let setting = || chain.rw_setting("wallet");
    // JSON escapes it, and Windows has no names with a quote.
    let (name, listed) = match cfg!(windows) {
        true => (r"a\b", r#"["a\\b"]"#),
        false => ("a\"b", r#"["a\"b"]"#),
    };
    let options = CreateOptions {
        load_on_startup: Some(true),
        ..blank()
    };
    let wallet = service.create(name, options).expect("creates").wallet;
    let other = create(&service, "other");
    assert_eq!(setting().as_deref(), Some(listed));
    assert!(service.unload(wallet, None).expect("unloads").is_empty());
    let wallet = service.load(name, Some(true)).expect("loads").wallet;
    assert_eq!(setting().as_deref(), Some(listed), "it is there once");

    chain.set_settings_read_only(true);
    let warning = |outcome: &str| {
        format!(
            "Wallet load on startup setting could not be updated, so wallet {outcome} next node \
             startup."
        )
    };
    let warnings = service.unload(wallet, Some(false)).expect("unloads");
    assert_eq!(warnings, [warning("may still be loaded")]);
    let warnings = service.unload(other, Some(true)).expect("unloads");
    assert_eq!(warnings, [warning("may not be loaded")]);
    chain.set_settings_read_only(false);
    let wallet = service.load(name, Some(false)).expect("loads").wallet;
    assert_eq!(setting().as_deref(), Some("[]"));
    service.unload(wallet, Some(false)).expect("unloads");
}

/// Files that carry what Core's have in their first bytes, not files Core made.
#[test]
fn open_refuses_core_file() {
    let (dir, service) = service();
    let magic = i32::from_be_bytes(params().message_start);
    let mut berkeley = vec![0; 8192];
    berkeley[12..16].copy_from_slice(&[0x62, 0x31, 0x05, 0x00]);
    for name in ["descriptors", "legacy"] {
        let path = dir.path().join(name);
        fs::create_dir(&path).expect("creates");
        let file = path.join("wallet.dat");
        if name == "legacy" {
            fs::write(&file, &berkeley).expect("writes");
        } else {
            let conn = Connection::open(&file).expect("opens");
            conn.pragma_update(None, "application_id", magic).expect("sets the id");
            conn.execute_batch("CREATE TABLE main (key BLOB PRIMARY KEY, value BLOB)")
                .expect("creates");
        }
        let before = fs::read(&file).expect("reads");
        let text = format!(
            "Wallet file verification failed. Failed to load database path '{}'. It is a Dash \
             Core wallet; import it with rdash-wallet import-core.",
            path.display()
        );
        assert_eq!(load_error(&service, name), (-18, text));
        make_again_fails(&service, name, &path);
        assert_eq!(fs::read(&file).expect("reads"), before);
        assert_eq!(fs::read_dir(&path).expect("lists").count(), 1);
    }
    assert!(service.list_wallet_dir().expect("lists").is_empty());

    // At startup it is skipped, so that a directory shared with Dash Core works.
    make(&service, "w");
    let names = ["legacy", "w"].map(str::to_owned);
    let chain = FakeChain::new();
    let service = WalletService::new(config(dir.path()), chain.clone());
    assert_eq!(service.verify_named(&names), Ok(()));
    let text = format!(
        "Skipping -wallet legacy. Failed to load database path '{}'. It is a Dash Core wallet; \
         import it with rdash-wallet import-core.",
        dir.path().join("legacy").display()
    );
    assert_eq!(chain.init_warnings(), [text]);
    assert_eq!(service.load_named(&names).expect("loads"), ["w"]);
}

/// The names a user may give a copy.
#[test]
fn copies_beside_a_wallet_stay() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name);
    let copies = [("wallet.dat.old", "one"), ("wallet.dat.new", "two")];
    for (_, name) in copies {
        let wallet = create(&service, name);
        set_label(&*wallet, name.as_bytes(), name).expect("writes");
        service.unload(wallet, None).expect("unloads");
    }
    make(&service, "loaded");
    fs::create_dir(path("created")).expect("creates");
    for (copy, name) in copies {
        for wallet in ["loaded", "created"] {
            fs::copy(path(name).join("wallet.dat"), path(wallet).join(copy)).expect("copies");
        }
    }
    let check = |wallet: &str| {
        for (copy, name) in copies {
            let bytes = |path: PathBuf| fs::read(path).expect("reads");
            assert!(bytes(path(wallet).join(copy)) == bytes(path(name).join("wallet.dat")));
        }
    };
    for (name, wallet) in
        [("loaded", load(&service, "loaded")), ("created", create(&service, "created"))]
    {
        check(name);
        set_label(&*wallet, b"a", "").expect("writes");
        service.unload(wallet, None).expect("unloads");
        check(name);
    }
}

/// Whatever a crash left of its bytes.
#[test]
fn an_unfinished_wallet_is_removed() {
    let (dir, service) = service();
    make(&service, "whole");
    let whole = fs::read(dir.path().join("whole/wallet.dat")).expect("reads");
    let mut torn = whole.clone();
    torn[8..512].fill(0);
    let left = [&whole[..], &torn, &whole[..100], &[0; 4096], &[]];
    for (i, bytes) in left.into_iter().enumerate() {
        for exists in [true, false] {
            let name = format!("{i} {exists}");
            let path = |file: &str| dir.path().join(&name).join(file);
            if exists {
                make(&service, &name);
            } else {
                fs::create_dir(path("")).expect("creates");
            }
            fs::write(path("wallet.dat.rdashd-new"), bytes).expect("writes");
            let mut same = fs::File::open(path("wallet.dat.rdashd-new")).expect("opens");
            let wallet = if exists {
                load(&service, &name)
            } else {
                create(&service, &name)
            };
            assert!(!path("wallet.dat.rdashd-new").exists(), "{name}");
            // It can have secret keys in clear.
            let mut now = Vec::new();
            same.read_to_end(&mut now).expect("reads");
            assert_eq!(now, vec![0; bytes.len()], "{name}");
            service.unload(wallet, None).expect("unloads");
        }
    }
}

/// No crash of ours leaves either of them.
#[test]
fn what_only_has_the_name_of_an_unfinished_wallet_stays() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name).join("wallet.dat.rdashd-new");
    let mut core = vec![0; 8192];
    core[12..16].copy_from_slice(&[0x62, 0x31, 0x05, 0x00]);
    fs::create_dir(dir.path().join("w")).expect("creates");
    fs::write(path("w"), &core).expect("writes");
    let (_, text) = create_error(&service, "w");
    assert!(text.contains(&path("w").display().to_string()), "{text}");
    assert_eq!(fs::read(path("w")).expect("reads"), core);

    make(&service, "");
    make(&service, "wallet.dat.rdashd-new");
    let wallet = load(&service, "");
    assert!(path("").join("wallet.dat").is_file());
    service.unload(wallet, None).expect("unloads");
}

/// SQLite would play it back into the new file.
#[test]
fn a_journal_from_before_does_not_change_a_new_wallet() {
    let (dir, service) = service();
    let path = |name: &str| dir.path().join(name);
    let other = create(&service, "other");
    set_label(&*other, b"a", "the other's").expect("writes");
    service.unload(other, None).expect("unloads");
    let conn = Connection::open(path("other/wallet.dat")).expect("opens");
    // Without syncs a journal is whole after each write.
    conn.execute_batch("PRAGMA synchronous = OFF; BEGIN; DELETE FROM address_book;")
        .expect("writes");
    fs::create_dir(path("w")).expect("creates");
    fs::copy(path("other/wallet.dat-journal"), path("w/wallet.dat-journal")).expect("copies");
    drop(conn);

    let wallet = create(&service, "w");
    assert_eq!(super::label(&*wallet, b"a"), None);
    service.unload(wallet, None).expect("unloads");
    assert_eq!(super::label(&*load(&service, "w"), b"a"), None);
}

#[test]
fn second_open_fails() {
    let (dir, service) = service();
    let wallet = create(&service, "w");
    let text = "Wallet \"w\" is already loaded.".to_owned();
    assert_eq!(load_error(&service, "w"), (-35, text));
    // The same file by another name, and from another service.
    assert_eq!(load_error(&service, "./w"), (-4, IN_USE.to_owned()));
    let other = service_at(dir.path());
    assert_eq!(load_error(&other, "w"), (-4, IN_USE.to_owned()));
    assert_eq!(other.list_wallet_dir().expect("lists"), ["w"]);
    // A program that takes no lock on the directory meets SQLite's.
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    conn.busy_timeout(Duration::ZERO).expect("sets");
    conn.execute_batch("BEGIN EXCLUSIVE").expect_err("is locked");
    set_label(&*wallet, b"a", "still writes").expect("writes");
    drop(conn);
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&other, "w");
    assert_eq!(super::label(&*wallet, b"a").as_deref(), Some("still writes"));
}

#[test]
fn create_refuses_what_core_or_this_slice_does() {
    let (_dir, service) = service();
    let error = |options: CreateOptions| {
        code_and_text(service.create("w", options).expect_err("is refused"))
    };
    let passphrase = || Some(SecretBytes::new(b"pass".to_vec()));
    let with_keys = CreateOptions::default;
    let cases = [
        (
            CreateOptions {
                external_signer: true,
                ..with_keys()
            },
            -4,
            "Private keys must be disabled when using an external signer",
        ),
        (
            CreateOptions {
                disable_private_keys: true,
                passphrase: passphrase(),
                ..with_keys()
            },
            -4,
            "Passphrase provided but private keys are disabled. A passphrase is only used to \
             encrypt private keys, so cannot be used for wallets with private keys disabled.",
        ),
        (
            CreateOptions {
                disable_private_keys: true,
                external_signer: true,
                descriptors: false,
                ..with_keys()
            },
            -4,
            "Descriptor support must be enabled when using an external signer",
        ),
    ];
    for (options, code, text) in cases {
        assert_eq!(error(options), (code, text.to_owned()));
    }
    let watch_only = CreateOptions {
        disable_private_keys: true,
        passphrase: Some(SecretBytes::new(Vec::new())),
        ..with_keys()
    };
    let created = service.create("w", watch_only).expect("creates");
    assert!(created.warnings.is_empty());
    let info = dashd_wallet_api::with_ops(&*created.wallet, |ops| Ok(ops.info())).expect("reads");
    assert!(!info.private_keys_enabled && info.descriptors);
}

#[test]
fn an_unknown_flag_or_a_damaged_file_does_not_load() {
    let (dir, service) = service();
    let file = dir.path().join("w").join("wallet.dat");
    make(&service, "w");
    let edit = |sql: &str| {
        Connection::open(&file).and_then(|conn| conn.execute_batch(sql)).expect("edits");
    };
    let text =
        |why: &str| (-4, format!("Wallet loading failed. Error loading {}: {why}", file.display()));
    edit("UPDATE meta SET value = x'0000000000000040' WHERE key = 'flags'");
    assert_eq!(load_error(&service, "w"), text("Wallet requires newer version of Dash Core"));
    edit("UPDATE meta SET value = x'00' WHERE key = 'flags'");
    assert_eq!(load_error(&service, "w"), text("Wallet corrupted"));
    edit("DELETE FROM meta");
    assert_eq!(load_error(&service, "w"), text("Wallet corrupted"));

    // The count of free pages is wrong; then a page is not one of SQLite's, which ends the check.
    let verify = "Wallet file verification failed.";
    let cases = [
        (39..40, 1, format!("{verify} Failed to verify database\n")),
        (
            4096..8192,
            0xff,
            format!("{verify} SQLiteDatabase: Failed to execute statement to verify database: "),
        ),
    ];
    let whole = fs::read(&file).expect("reads");
    for (range, byte, expected) in cases {
        let mut bytes = whole.clone();
        bytes[range].fill(byte);
        fs::write(&file, bytes).expect("writes");
        let (code, text) = load_error(&service, "w");
        assert!(code == -4 && text.starts_with(&expected), "{text}");
    }

    // The first page alone is what `wallet_backup.py` restores.
    let part = dir.path().join("part");
    fs::write(&part, &whole[..4096]).expect("writes");
    let error = service.restore(&part, "new", None).expect_err("is refused");
    let new = dir.path().join("new");
    let corrupt = format!(
        "{verify} \"{}\" corrupt. Try restoring a backup.",
        new.join("wallet.dat").display()
    );
    assert_eq!(code_and_text(error), (-4, corrupt));
    assert!(!new.exists());
}

#[test]
fn loads_at_once_are_told_apart() {
    let (_dir, service) = service();
    make(&service, "w");
    let service = &service;
    let results: Vec<_> = thread::scope(|scope| {
        let loads: Vec<_> = (0..8).map(|_| scope.spawn(|| service.load("w", None))).collect();
        loads.into_iter().map(|load| load.join().expect("no panic")).collect()
    });
    let (loaded, errors): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    assert_eq!(loaded.len(), 1);
    for error in errors.into_iter().map(Result::unwrap_err) {
        let expected = [
            WalletError::AlreadyLoaded("Wallet \"w\" is already loaded.".into()),
            WalletError::Wallet("Wallet already loading.".into()),
        ];
        assert!(expected.contains(&error), "{error:?}");
    }
    assert_eq!(Arc::strong_count(&service.wallets()[0]), 4, "with its inbox");
}

/// The options are read at each load. A bad one fails it, and a strange one is warned of.
#[test]
fn a_load_reads_the_options() {
    let (dir, service) = service();
    make(&service, "w");
    let read = Options {
        warnings: vec!["high".into(), "higher".into()],
        ..Options::default()
    };
    let chain = FakeChain::new();
    let service = WalletService::new(with_options(dir.path(), read.clone()), chain.clone());
    let loaded = service.load("w", None).expect("loads");
    assert_eq!(loaded.warnings, ["high", "higher"]);
    service.unload(loaded.wallet, None).expect("unloads");
    /// What the chain has warned of by the time a wallet is loaded.
    struct Warned(Arc<FakeChain>, Mutex<Vec<String>>);
    impl LoaderListener for Warned {
        fn loaded(&self, _wallet: &Arc<dyn Wallet>) {
            *lock(&self.1) = self.0.init_warnings();
        }
    }
    let warned = Arc::new(Warned(chain.clone(), Mutex::default()));
    let _subscribed = service.subscribe(warned.clone());
    service.load_named(&["w".into()]).expect("loads");
    assert_eq!(*lock(&warned.1), ["high\nhigher"]);
    service.shutdown().expect("shuts down");
    // It warns of them also when the load fails later on.
    for _ in 0..3 {
        chain.mine(Vec::new());
    }
    chain.prune(1..=2);
    let options = with_options(dir.path(), read);
    let error = WalletService::new(options, chain.clone()).load_named(&["w".into()]);
    let error = error.expect_err("the missed blocks are gone");
    assert!(error.starts_with("Prune: "), "{error}");
    assert_eq!(chain.init_warnings(), ["high\nhigher"; 2]);

    let config = ServiceConfig {
        options: Arc::new(|_| Err("bad".into())),
        ..config(dir.path())
    };
    let service = WalletService::new(config, chain);
    assert_eq!(load_error(&service, "w"), (-4, "Wallet loading failed. bad".into()));
    // The file comes first.
    let file = dir.path().join("w/wallet.dat");
    let edited = Connection::open(&file).and_then(|conn| conn.execute_batch("DELETE FROM meta"));
    edited.expect("edits");
    let (_, text) = load_error(&service, "w");
    assert!(text.ends_with("Wallet corrupted"), "{text}");
}

/// Between its fork and its exec, a command has a copy of every descriptor.
#[cfg(unix)]
#[test]
fn a_command_that_starts_keeps_no_wallet_locked() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (dir, service) = service();
    make(&service, "w");
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let done = AtomicBool::new(false);
    let refused = thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    std::process::Command::new("true").status().expect("runs");
                }
            });
        }
        let opens = (0..200).map(|_| storage.open(&dir.path().join("w"), false));
        let refused = opens.filter(Result::is_err).count();
        done.store(true, Ordering::Relaxed);
        refused
    });
    assert_eq!(refused, 0);
}

/// Recovery and creation come before SQLite's lock, so they need the directory's.
#[test]
fn only_one_has_a_wallets_directory() {
    let (dir, _) = service();
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let (w, again) = (dir.path().join("w"), dir.path().join("./w"));
    let in_use = IN_USE.strip_prefix("Wallet file verification failed. ").expect("the prefix");

    // The first has the directory before it has made the file.
    let db = storage.create(&w, |_| {
        let error = storage.create(&again, |_| Ok(())).err().expect("is locked");
        assert_eq!(error.text, in_use);
        Ok(())
    });
    let db = db.expect("creates");
    let unfinished = w.join("wallet.dat.rdashd-new");
    fs::write(&unfinished, "").expect("writes");
    assert_eq!(storage.open(&again, false).err().expect("is locked").text, in_use);
    assert!(unfinished.exists(), "an open that is refused changes nothing");
    drop(db);
    drop(storage.open(&again, false).expect("opens"));
    assert!(!unfinished.exists());

    // Without the lock there is no wallet.
    let lock = w.join("wallet.dat.rdashd-lock");
    assert_owner_only(&lock);
    fs::remove_file(&lock).expect("removes");
    fs::create_dir(&lock).expect("creates");
    fs::write(&unfinished, "").expect("writes");
    let error = storage.open(&w, false).err().expect("is not locked").text;
    assert!(error.starts_with(&format!("Failed to lock '{}': ", lock.display())), "{error}");
    assert!(unfinished.exists());
}

#[test]
fn a_directory_without_a_wallet_gets_no_lock_file() {
    let (dir, _) = service();
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let path = |name: &str| dir.path().join(name);
    storage.open(dir.path(), false).err().expect("has no wallet");
    assert_eq!(fs::read_dir(dir.path()).expect("lists").count(), 0);

    // What a crash left is still removed.
    fs::write(path("wallet.dat.rdashd-new"), "").expect("writes");
    storage.open(dir.path(), false).err().expect("has no wallet");
    assert!(!path("wallet.dat.rdashd-new").exists());
}
