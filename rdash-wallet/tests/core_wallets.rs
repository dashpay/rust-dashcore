//! `info` and `dump` against what `dash-wallet` v24.0.7 did with the same wallets and arguments.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rusqlite::Connection;

const WARNING: &str = "The dumpfile may contain private keys. To ensure the safety of your Bitcoin, \
                       do not share the dumpfile.\n";

struct Row(&'static str, &'static str, &'static str, &'static str, &'static str, [u32; 3]);

/// Name, format, descriptors, encrypted, HD; key pool, transactions, address book.
#[rustfmt::skip]
const WALLETS: [Row; 14] = [
    Row("bdb-encrypted",       "bdb",    "no",  "yes", "yes", [8, 10, 6]),
    Row("bdb-hd",              "bdb",    "no",  "no",  "yes", [7, 11, 11]),
    Row("bdb-hdseed",          "bdb",    "no",  "no",  "yes", [7, 5, 3]),
    Row("bdb-nonhd-encrypted", "bdb",    "no",  "yes", "no",  [4, 5, 3]),
    Row("bdb-nonhd",           "bdb",    "no",  "no",  "no",  [3, 5, 4]),
    Row("bdb-undone",          "bdb",    "no",  "no",  "yes", [7, 8, 6]),
    Row("bdb-watch",           "bdb",    "no",  "no",  "no",  [0, 10, 2]),
    Row("bdb-weak",            "bdb",    "no",  "no",  "yes", [7, 10, 6]),
    Row("desc-encrypted",      "sqlite", "yes", "yes", "yes", [8, 10, 6]),
    Row("desc-migrated",       "sqlite", "yes", "no",  "yes", [8, 5, 4]),
    Row("desc-mnemonic",       "sqlite", "yes", "no",  "yes", [8, 8, 6]),
    Row("desc-nomnemonic",     "sqlite", "yes", "no",  "yes", [15, 5, 4]),
    Row("desc-watch",          "sqlite", "yes", "no",  "yes", [9, 3, 2]),
    Row("desc-weak",           "sqlite", "yes", "no",  "yes", [8, 10, 6]),
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../dash-coreimport/tests/data/wallet").join(name)
}

/// A data directory with every wallet.
fn datadir() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    for Row(name, ..) in WALLETS {
        let dir = home.path().join("regtest/wallets").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(fixture(&format!("{name}.dat")), dir.join("wallet.dat")).unwrap();
    }
    home
}

fn tool(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rdash-wallet"))
        .arg(format!("-datadir={}", home.display()))
        .args(args)
        .output()
        .unwrap()
}

/// Its standard output, with nothing on standard error.
fn done(output: Output) -> String {
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

/// Its standard error, with nothing on standard output.
fn refused(output: Output) -> String {
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn info_is_what_core_prints() {
    let home = datadir();
    for Row(name, format, descriptors, encrypted, hd, [pool, txs, book]) in WALLETS {
        let file = home.path().join("regtest/wallets").join(name).join("wallet.dat");
        let before = std::fs::read(&file).unwrap();
        assert_eq!(
            done(tool(home.path(), &["-regtest", &format!("-wallet={name}"), "info"])),
            format!(
                "Wallet info\n===========\nName: {name}\nFormat: {format}\n\
                 Descriptors: {descriptors}\nEncrypted: {encrypted}\n\
                 HD (hd seed available): {hd}\nKeypool Size: {pool}\nTransactions: {txs}\n\
                 Address Book: {book}\n"
            )
        );
        assert!(before == std::fs::read(&file).unwrap(), "{name}");
        assert_eq!(std::fs::read_dir(file.parent().unwrap()).unwrap().count(), 1, "{name}");
    }
}

#[test]
fn dump_is_what_core_writes() {
    let home = datadir();
    for Row(name, ..) in WALLETS {
        let file = home.path().join(name);
        let args = [
            "-regtest",
            &format!("-wallet={name}"),
            &format!("-dumpfile={}", file.display()),
            "dump",
        ];
        assert_eq!(done(tool(home.path(), &args)), WARNING);
        let written = std::fs::read(&file).unwrap();
        assert!(written == std::fs::read(fixture(&format!("{name}.records"))).unwrap(), "{name}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        // A second dump leaves the first alone.
        assert_eq!(
            refused(tool(home.path(), &args)),
            format!(
                "File {} already exists. If you are sure this is what you want, move it out of the \
                 way first.\n",
                file.display()
            )
        );
        assert!(written == std::fs::read(&file).unwrap(), "{name}");
    }
}

/// The path of a dump is shown as it was given. A link is never written through, as Core does when
/// there is nothing behind it.
#[test]
fn a_dump_goes_to_a_new_file_beside_the_caller() {
    let home = datadir();
    let wallet = home.path().join("regtest/wallets/desc-watch");
    let before = std::fs::read(wallet.join("wallet.dat")).unwrap();
    let dump = |file: &str| {
        let args = ["-regtest", "-wallet=desc-watch", &format!("-dumpfile={file}"), "dump"];
        Command::new(env!("CARGO_BIN_EXE_rdash-wallet"))
            .current_dir(home.path())
            .arg(format!("-datadir={}", home.path().display()))
            .args(args)
            .output()
            .unwrap()
    };
    assert_eq!(done(dump("./x")), WARNING);
    let written = std::fs::read(home.path().join("x")).unwrap();
    assert!(written == std::fs::read(fixture("desc-watch.records")).unwrap());
    let there = "/./x already exists. If you are sure this is what you want, move it out";
    assert!(refused(dump("./x")).contains(there));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("behind", home.path().join("link")).unwrap();
        assert!(refused(dump("link")).contains("/link already exists."));
        assert!(!home.path().join("behind").exists());
    }
    assert!(before == std::fs::read(wallet.join("wallet.dat")).unwrap());
    assert_eq!(std::fs::read_dir(wallet).unwrap().count(), 1);
}

#[test]
fn a_wallet_is_found_as_core_finds_it() {
    let home = datadir();
    let wallets = home.path().join("regtest/wallets");
    std::fs::create_dir(wallets.join("empty")).unwrap();
    std::fs::write(wallets.join("text"), "not a wallet").unwrap();
    std::fs::copy(fixture("bdb-hd.records"), wallets.join("dumped")).unwrap();
    // Shorter than any wallet is.
    let bdb = std::fs::read(fixture("bdb-hd.dat")).unwrap();
    std::fs::write(wallets.join("short"), &bdb[..4095]).unwrap();
    let refusal = |net: &str, wallet: &str| {
        refused(tool(home.path(), &[net, &format!("-wallet={wallet}"), "info"]))
    };
    let failed = |path: &Path, why: &str| {
        format!("Failed to load database path '{}'. {why}\n", path.display())
    };
    assert_eq!(refusal("-regtest", "no"), failed(&wallets.join("no"), "Path does not exist."));
    // The last one is a wallet of descriptors by its file, which Core does not take.
    for name in ["empty", "text", "dumped", "short", "desc-watch/wallet.dat"] {
        assert_eq!(
            refusal("-regtest", name),
            failed(&wallets.join(name), "Data is not in recognized format.")
        );
    }
    assert_eq!(
        refusal("-regtest", "text/w"),
        failed(&wallets.join("text/w"), "Path does not exist.")
    );
    assert_eq!(refusal("-regtest", ""), failed(&wallets, "Data is not in recognized format."));

    // Only a wallet of descriptors says which network it is of.
    let named = |name: &str| wallets.join(name).display().to_string();
    let other = named("desc-watch");
    assert_eq!(
        refusal("-testnet", &other),
        failed(Path::new(&other), "Data is not in recognized format.")
    );
    for (net, name) in [("-regtest", "bdb-hd/wallet.dat"), ("-testnet", &named("bdb-hd"))] {
        let text = done(tool(home.path(), &[net, &format!("-wallet={name}"), "info"]));
        assert!(text.contains(&format!("\nName: {name}\nFormat: bdb\n")));
    }

    // The unnamed wallet is in the wallet directory itself, and without one in the network's.
    let dat = wallets.join("wallet.dat");
    std::fs::copy(wallets.join("desc-weak/wallet.dat"), &dat).unwrap();
    assert!(done(tool(home.path(), &["-regtest", "info"])).contains("\nName: \nFormat: sqlite\n"));
    let bare = tempfile::tempdir().unwrap();
    std::fs::create_dir(bare.path().join("regtest")).unwrap();
    std::fs::copy(&dat, bare.path().join("regtest/wallet.dat")).unwrap();
    assert!(done(tool(bare.path(), &["-regtest", "info"])).contains("\nTransactions: 10\n"));
}

#[test]
fn wrong_arguments_get_cores_answers() {
    let home = datadir();
    for (args, answer) in [
        (&["foo"][..], "Error parsing command line arguments: Invalid command 'foo'"),
        (&["-foo"], "Error parsing command line arguments: Invalid parameter -foo"),
        (&[], "No method provided. Run `rdash-wallet -help` for valid methods."),
        (
            &["info", "create", "x"],
            "Error: Additional arguments provided (create, x). Methods do not take arguments. \
             Please refer to `-help`.",
        ),
        (
            &["-wallet=desc-watch", "dump"],
            "No dump file provided. To use dump, -dumpfile=<filename> must be provided.",
        ),
        (
            &["-wallet=desc-watch", "-dumpfile=/none/x", "dump"],
            "Unable to open /none/x for writing",
        ),
        (
            &["-dumpfile=x", "info"],
            "The -dumpfile option can only be used with the \"dump\" and \"createfromdump\" commands.",
        ),
    ] {
        let args = [&["-regtest"], args].concat();
        assert_eq!(refused(tool(home.path(), &args)), format!("{answer}\n"), "{args:?}");
    }
    let none = home.path().join("none");
    assert_eq!(
        refused(tool(&none, &["info"])),
        format!("Error: Specified data directory \"{}\" does not exist.\n", none.display())
    );
    let bare = Command::new(env!("CARGO_BIN_EXE_rdash-wallet")).output().unwrap();
    assert_eq!(bare.status.code(), Some(1));
    assert!(String::from_utf8(bare.stdout).unwrap().contains("\nUsage:  rdash-wallet "));
    assert_eq!(String::from_utf8(bare.stderr).unwrap(), "Error: too few parameters\n");
}

/// Edits a copy of the wallet `name`, a SQLite file, as `w`, and shows it.
fn edited(home: &Path, name: &str, edit: impl FnOnce(&Connection) -> usize) -> Output {
    let dir = home.join("regtest/wallets/w");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("wallet.dat");
    std::fs::copy(fixture(&format!("{name}.dat")), &file).unwrap();
    assert_ne!(edit(&Connection::open(&file).unwrap()), 0);
    tool(home, &["-regtest", "-wallet=w", "info"])
}

fn typed(kind: &str, rest: &[u8]) -> Vec<u8> {
    [&[kind.len() as u8], kind.as_bytes(), rest].concat()
}

/// Sets a column of the first record of `kind`.
fn set(db: &Connection, column: &str, kind: &str, to: &[u8]) -> usize {
    let first = "SELECT key FROM main WHERE substr(key, 1, ?2) = ?3 LIMIT 1";
    let kind = typed(kind, b"");
    let sql = format!("UPDATE main SET {column} = ?1 WHERE key = ({first})");
    db.execute(&sql, (to, kind.len() as i64, kind)).unwrap()
}

fn add(db: &Connection, key: Vec<u8>, value: &[u8]) -> usize {
    db.execute("INSERT INTO main VALUES (?1, ?2)", (key, value)).unwrap()
}

fn active(db: &Connection) -> Vec<u8> {
    let key = typed("activeexternalspk", b"\x01");
    db.query_row(
        "SELECT value FROM main WHERE substr(key, 1, 18) = substr(?1, 1, 18)",
        (key,),
        |row| row.get(0),
    )
    .unwrap()
}

/// What Core says of wallets with a record that is damaged or unusual. The texts have no end of the
/// line there either.
#[test]
fn an_unusual_wallet_is_shown_as_core_shows_it() {
    const RESCAN: &str = "Error reading w! Some transaction data might be missing or incorrect. \
                          Wallet requires a rescan.";
    const OTHER: &str = "Error reading w! All keys read correctly, but transaction data or address \
                         book entries might be missing or incorrect.";
    type Edit = fn(&Connection) -> usize;
    let home = datadir();
    let shown = |[pool, txs, addresses]: [u32; 3], hd: &str| {
        format!(
            "Wallet info\n===========\nName: w\nFormat: sqlite\nDescriptors: yes\nEncrypted: no\n\
             HD (hd seed available): {hd}\nKeypool Size: {pool}\nTransactions: {txs}\n\
             Address Book: {addresses}\n"
        )
    };
    let rows: [(Edit, [u32; 3], &str); 13] = [
        (|db| set(db, "value", "tx", b"\x05"), [8, 8, 6], RESCAN),
        (|db| set(db, "key", "tx", &typed("tx", &[7; 10])), [8, 7, 6], RESCAN),
        (|db| set(db, "key", "tx", &typed("tx", &[7; 32])), [8, 8, 6], RESCAN),
        (|db| set(db, "value", "purpose", b"\x05"), [8, 8, 6], OTHER),
        (|db| set(db, "value", "bestblock_nomerkle", b"\x05"), [8, 8, 6], ""),
        (|db| set(db, "value", "version", b"\x05"), [8, 8, 6], ""),
        (|db| add(db, b"\x09ab".to_vec(), b""), [8, 8, 6], OTHER),
        (|db| add(db, typed("activeexternalspk", b"\x07"), &active(db)), [8, 8, 6], OTHER),
        (|db| set(db, "value", "activeinternalspk", &active(db)), [4, 8, 6], ""),
        (
            |db| {
                let sql = "DELETE FROM main WHERE substr(key, 2, 6) = CAST('active' AS BLOB)";
                db.execute(sql, ()).unwrap()
            },
            [0, 8, 6],
            "",
        ),
        // Addresses that do not read, each with a place for its label and one for its purpose.
        (|db| add(db, typed("name", b"\x03foo"), b"\x01x"), [8, 8, 7], ""),
        (
            |db| {
                add(db, typed("name", b"\x03foo"), b"\x01x")
                    + add(db, typed("purpose", b"\x03foo"), b"\x04send")
                    + add(db, typed("destdata", b"\x03foo\x04used"), b"\x011")
                    + add(db, typed("destdata", b"\x03foo\x03rr1"), b"\x011")
                    + add(db, typed("destdata", b"\x03foo\x03rr2"), b"\x011")
                    + add(db, typed("name", b"\x01\xff"), b"\x01x")
            },
            [8, 8, 12],
            "",
        ),
        // The same address with a space before it.
        (
            |db| {
                let sql = "INSERT INTO main SELECT CAST(substr(key, 1, 5) AS BLOB) || x'2320' || \
                           substr(key, 7), value FROM main \
                           WHERE substr(key, 2, 4) = CAST('name' AS BLOB) LIMIT 1";
                db.execute(sql, ()).unwrap()
            },
            [8, 8, 6],
            "",
        ),
    ];
    for (n, (edit, counts, warning)) in rows.into_iter().enumerate() {
        let output = edited(home.path(), "desc-mnemonic", edit);
        assert!(output.status.success(), "{n}");
        let hd = if counts[0] == 0 {
            "no"
        } else {
            "yes"
        };
        assert_eq!(String::from_utf8(output.stdout).unwrap(), shown(counts, hd), "{n}");
        assert_eq!(String::from_utf8(output.stderr).unwrap(), warning, "{n}");
    }

    let rows: [(Edit, &str); 6] = [
        (
            |db| set(db, "value", "minversion", &120_201u32.to_le_bytes()),
            ": Wallet requires newer version of Dash Core",
        ),
        (
            |db| set(db, "value", "flags", &(1u64 << 34 | 1 << 40).to_le_bytes()),
            ": Wallet corrupted",
        ),
        (|db| add(db, typed("mkey", b"\x01\0\0\0"), b"\x05"), ": Wallet corrupted"),
        (|db| add(db, typed("key", b"\x01"), b"\x05"), ""),
        (|db| set(db, "value", "walletdescriptor", b"\x05"), ""),
        // Core shows it, and says that all keys read correctly.
        (
            |db| set(db, "value", "walletdescriptorkey", b"\x05"),
            ": record 7 (walletdescriptorkey) is damaged: malformed serialization: cut off at \
             offset 1\n",
        ),
    ];
    for (edit, why) in rows {
        let text = refused(edited(home.path(), "desc-mnemonic", edit));
        assert_eq!(text, format!("Error loading w{why}"));
    }

    // An active descriptor of a single key.
    let output = edited(home.path(), "desc-nomnemonic", |db| {
        db.execute(
            "UPDATE main SET value = (SELECT substr(key, 18, 32) FROM main \
             WHERE substr(key, 1, 17) = ?1 AND instr(value, x'2a') = 0) \
             WHERE substr(key, 1, 18) = ?2",
            (typed("walletdescriptor", b""), typed("activeexternalspk", b"")),
        )
        .unwrap()
    });
    let text = done(output);
    assert!(text.contains("\nHD (hd seed available): no\nKeypool Size: 9\n"), "{text}");

    // The addresses of another network do not read either.
    std::fs::create_dir_all(home.path().join("wallets/w")).unwrap();
    std::fs::copy(fixture("bdb-hd.dat"), home.path().join("wallets/w/wallet.dat")).unwrap();
    let text = done(tool(home.path(), &["-wallet=w", "info"]));
    assert!(text.ends_with("\nTransactions: 11\nAddress Book: 22\n"), "{text}");
}

/// This process has the wallets open as dashd would.
#[cfg(unix)]
#[test]
fn a_wallet_that_core_has_open_is_refused_as_core_refuses_it() {
    use rustix::fs::{FlockOperation, fcntl_lock};

    let home = datadir();
    let wallets = home.path().join("regtest/wallets");
    let refusal = |name: &str| {
        let wallet = format!("-wallet={name}");
        let file = format!("-dumpfile={}", home.path().join("dump").display());
        let info = refused(tool(home.path(), &["-regtest", &wallet, "info"]));
        assert_eq!(refused(tool(home.path(), &["-regtest", &wallet, &file, "dump"])), info);
        info
    };
    std::fs::rename(wallets.join("bdb-hd"), wallets.join("a&b \"c\"")).unwrap();
    let lock = std::fs::File::create(wallets.join("a&b \"c\"/.walletlock")).unwrap();
    fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
    assert_eq!(
        refusal("a&b \"c\""),
        format!(
            "Error initializing wallet database environment \"{}/a&&b &\"c&\"\"!\n",
            wallets.display()
        )
    );
    let core = Connection::open(wallets.join("desc-watch/wallet.dat")).unwrap();
    core.execute_batch("PRAGMA locking_mode = exclusive; BEGIN EXCLUSIVE; COMMIT").unwrap();
    assert_eq!(
        refusal("desc-watch"),
        "SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by \
         another instance of Dash Core?\n\n"
    );
}
