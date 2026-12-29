//! `create`, `createfromdump`, `dump` and `info` over the node's own wallets, as `tool_wallet.py` and
//! `dash-wallet` v24.0.7 have them.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../dash-coreimport/tests/data/wallet").join(name)
}

fn tool(home: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rdash-wallet"))
        .arg(format!("-datadir={}", home.display()))
        .arg("-regtest")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may be refused before it reads.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

/// Its standard output, with nothing on standard error.
fn done(output: Output) -> String {
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

/// Its standard error, with nothing on standard output.
fn refused(output: Output) -> String {
    refused_with(1, output)
}

/// [`refused`] for `create`, whose exit status is 0 where it makes no wallet, as Core's.
fn not_created(output: Output) -> String {
    refused_with(0, output)
}

fn refused_with(status: i32, output: Output) -> String {
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
    assert_eq!(output.status.code(), Some(status));
    String::from_utf8(output.stderr).unwrap()
}

fn info(
    name: &str,
    [descriptors, encrypted, hd]: [&str; 3],
    [pool, txs, book]: [u32; 3],
) -> String {
    format!(
        "Wallet info\n===========\nName: {name}\nFormat: sqlite\nDescriptors: {descriptors}\n\
         Encrypted: {encrypted}\nHD (hd seed available): {hd}\nKeypool Size: {pool}\n\
         Transactions: {txs}\nAddress Book: {book}\n"
    )
}

#[test]
fn a_new_wallet_is_shown_as_core_shows_it() {
    let home = tempfile::tempdir().unwrap();
    let rows: [(&str, &[&str], [&str; 3], u32); 5] = [
        ("foo", &[], ["yes", "no", "yes"], 2000),
        ("sub/foo", &["-descriptors"], ["yes", "no", "yes"], 2000),
        ("", &["-descriptors=1", "-legacy=0"], ["yes", "no", "yes"], 2000),
        ("old", &["-legacy"], ["no", "no", "yes"], 2000),
        ("older", &["-legacy", "-usehd=0"], ["no", "no", "no"], 1000),
    ];
    for (name, options, kind, pool) in rows {
        let wallet = format!("-wallet={name}");
        let args = [&[&wallet[..]], options, &["create"]].concat();
        let shown = info(name, kind, [pool, 0, 0]);
        let created = done(tool(home.path(), &args, ""));
        assert_eq!(created, format!("Topping up keypool...\n{shown}"));
        assert_eq!(done(tool(home.path(), &[&wallet, "info"], "")), shown);

        let file = home.path().join("regtest").join("wallets").join(name).join("wallet.dat");
        let before = std::fs::read(&file).unwrap();
        let there = not_created(tool(home.path(), &args, ""));
        assert!(there.starts_with("Failed to create database path '"), "{there}");
        assert!(there.ends_with("'. Database already exists.\n"), "{there}");
        assert!(before == std::fs::read(&file).unwrap());
    }
}

#[test]
fn wrong_arguments_get_cores_answers() {
    let home = tempfile::tempdir().unwrap();
    let dump = fixture("bdb-hd.records");
    let dump = format!("-dumpfile={}", dump.display());
    let missing = home.path().join("no");
    let nothing = format!("-dumpfile={}", missing.display());
    let does_not_exist = format!("Dump file {} does not exist.", missing.display());
    let cases: [(&[&str], &str); 12] = [
        (&["create"], "Wallet name must be provided when creating a new wallet."),
        (
            &["create", "x"],
            "Error: Additional arguments provided (x). Methods do not take arguments. Please refer \
             to `-help`.",
        ),
        (
            &["-wallet=w", "-legacy", "-descriptors", "create"],
            "Only one of -legacy or -descriptors can be set to true, not both",
        ),
        (
            &["-wallet=w", "-legacy=0", "create"],
            "One of -legacy or -descriptors must be set to true (or omitted)",
        ),
        (
            &["-wallet=w", "-descriptors", &dump, "createfromdump"],
            "The -descriptors option can only be used with the 'create' command.",
        ),
        (
            &["-wallet=w", "-legacy", "info"],
            "The -legacy option can only be used with the 'create' command.",
        ),
        (
            &["-wallet=w", "-format=bdb", "create"],
            "The -format option can only be used with the \"createfromdump\" command.",
        ),
        (
            &["-wallet=w", &dump, "create"],
            "The -dumpfile option can only be used with the \"dump\" and \"createfromdump\" commands.",
        ),
        (
            &["-wallet=w", "createfromdump"],
            "No dump file provided. To use createfromdump, -dumpfile=<filename> must be provided.",
        ),
        (&["-wallet=w", "wipetxes"], "There is no wallet of rdashd's with the name \"w\"."),
        (&["-wallet=w", &nothing, "createfromdump"], &does_not_exist),
        (
            &["-wallet=w", "-format=notaformat", &dump, "createfromdump"],
            "Unknown wallet file format \"notaformat\" provided. Please provide one of \"bdb\" or \
             \"sqlite\".",
        ),
    ];
    for (args, answer) in cases {
        assert_eq!(refused(tool(home.path(), args, "")), format!("{answer}\n"), "{args:?}");
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn a_refused_wallet_leaves_nothing() {
    let home = tempfile::tempdir().unwrap();
    let dump = format!("-dumpfile={}", fixture("bdb-hd.records").display());
    // It is no name of a file.
    let wallet = format!("-wallet={}", "x".repeat(300));
    let refusals = [
        not_created(tool(home.path(), &[&wallet, "create"], "")),
        refused(tool(home.path(), &[&wallet, &dump, "createfromdump"], "")),
    ];
    for refusal in refusals {
        let path = refusal
            .strip_prefix("Failed to access database path '")
            .and_then(|rest| rest.split_once("': filesystem error: symlink_status: "));
        let (path, why) = path.unwrap_or_else(|| panic!("{refusal}"));
        assert!(why.ends_with(&format!(" [{path}]\n")), "{refusal}");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }
    // The lock of an import stays, and the place for wallets with it.
    let record = fixture("bdb-hd.records");
    refused(tool(home.path(), &[&wallet, "import-core", record.to_str().unwrap()], ""));
    let names = |dir: &Path| {
        let names = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name());
        let mut names: Vec<_> = names.map(|name| name.into_string().unwrap()).collect();
        names.sort();
        names
    };
    assert_eq!(names(&home.path().join("regtest")), [".lock", "wallets"]);
    assert!(names(&home.path().join("regtest/wallets")).is_empty());
}

/// The command `create` or `createfromdump` for the wallet `name`.
fn made(home: &Path, name: &str, command: &str) -> Output {
    let wallet = format!("-wallet={name}");
    let dump = format!("-dumpfile={}", fixture("bdb-watch.records").display());
    match command {
        "create" => tool(home, &[&wallet, command], ""),
        _ => tool(home, &[&wallet, &dump, command], ""),
    }
}

#[test]
fn a_new_wallet_can_be_anywhere() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let other = tempfile::tempdir().unwrap();
    let absolute = other.path().join("w");
    let shared = other.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(shared.join("notes"), "mine").unwrap();
    let wallets = home.join("regtest/wallets");
    for (name, place) in [
        (absolute.to_str().unwrap(), absolute.clone()),
        (shared.to_str().unwrap(), shared.clone()),
        ("../../up", home.join("up")),
        ("./dot", wallets.join("dot")),
    ] {
        for (command, kind, pool, book) in [
            ("create", ["yes", "no", "yes"], 2000, 0),
            ("createfromdump", ["no", "no", "no"], 0, 2),
        ] {
            let output = done(made(home, name, command));
            assert_eq!(output.is_empty(), command == "createfromdump", "{output}");
            let file = place.join("wallet.dat");
            let before = std::fs::read(&file).unwrap();
            let txs = if command == "create" {
                0
            } else {
                10
            };
            let wallet = format!("-wallet={name}");
            let shown = done(tool(home, &[&wallet, "info"], ""));
            assert_eq!(shown, info(name, kind, [pool, txs, book]));
            for command in ["create", "createfromdump"] {
                let status = i32::from(command != "create");
                let there = refused_with(status, made(home, name, command));
                assert!(there.ends_with("'. Database already exists.\n"), "{there}");
            }
            assert!(before == std::fs::read(&file).unwrap());
            let (output, dump) = dumped(home, name, "dump", "");
            assert_eq!(done(output), DUMP_WARNING);
            std::fs::remove_file(dump).unwrap();
            assert_eq!(done(tool(home, &[&wallet, "wipetxes"], "")), "");
            let shown = done(tool(home, &[&wallet, "info"], ""));
            assert_eq!(shown, info(name, kind, [pool, 0, book]));
            std::fs::remove_file(&file).unwrap();
        }
    }
    assert_eq!(std::fs::read(shared.join("notes")).unwrap(), b"mine");

    // The commands that Core has not keep to the wallets' directory.
    let record = fixture("bdb-hd.records");
    for args in [
        &["-wallet=../../up", "import-core", record.to_str().unwrap()][..],
        &["-wallet=../../up", "import-mnemonic"],
        &["-wallet=../../up", "masternodekeys"],
        &["-wallet=../../up", "recover", "new"],
        &["-wallet=dot", "recover", "../../new"],
    ] {
        let outside = refused(tool(home, args, ""));
        assert!(outside.ends_with("leads out of the wallets' directory\n"), "{outside}");
    }
}

#[test]
fn a_new_wallet_goes_into_the_wallets_directory_there_is() {
    // The directory of the network, before and after.
    for (before, place) in [(None, "wallets/w"), (Some(""), "w"), (Some("wallets"), "wallets/w")] {
        for command in ["create", "createfromdump"] {
            let home = tempfile::tempdir().unwrap();
            let network = home.path().join("regtest");
            if let Some(dir) = before {
                std::fs::create_dir_all(network.join(dir)).unwrap();
            }
            done(made(home.path(), "w", command));
            assert!(network.join(place).join("wallet.dat").is_file(), "{command} {before:?}");
        }
    }
}

/// As Core has it for its own wallets of descriptors.
#[test]
fn a_wallet_is_known_by_its_directory_and_network() {
    let home = tempfile::tempdir().unwrap();
    done(made(home.path(), "w", "create"));
    let wallets = home.path().join("regtest/wallets");
    std::fs::copy(wallets.join("w/wallet.dat"), wallets.join("plain")).unwrap();
    let w = wallets.join("w").display().to_string();
    done(tool(home.path(), &[&format!("-wallet={w}"), "info"], ""));
    let dump = format!("-dumpfile={}", home.path().join("dump").display());
    for (net, name) in [("-regtest", "plain"), ("-regtest", "w/wallet.dat"), ("-testnet", &*w)] {
        for command in [&["info"][..], &[&dump, "dump"]] {
            let output = Command::new(env!("CARGO_BIN_EXE_rdash-wallet"))
                .arg(format!("-datadir={}", home.path().display()))
                .args([net, &format!("-wallet={name}")])
                .args(command)
                .output()
                .unwrap();
            let path = wallets.join(name);
            assert_eq!(
                refused(output),
                format!(
                    "Failed to load database path '{}'. Data is not in recognized format.\n",
                    path.display()
                )
            );
        }
    }
}

#[test]
fn a_new_wallet_takes_the_place_of_no_file() {
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let there = "'. Database already exists.\n";
    let part = "which can be part of another wallet.\n";
    for (dir, file, end) in [
        ("junk", "wallet.dat", there),
        ("journal", "wallet.dat-journal", part),
        ("log", "wallet.dat-wal", part),
        ("index", "wallet.dat-shm", part),
        ("", "file", there),
    ] {
        let place = other.path().join(dir);
        std::fs::create_dir_all(&place).unwrap();
        std::fs::write(place.join(file), "mine").unwrap();
        let name = if dir.is_empty() {
            place.join(file)
        } else {
            place.clone()
        };
        for command in ["create", "createfromdump"] {
            let status = i32::from(command != "create");
            let refusal = refused_with(status, made(home.path(), name.to_str().unwrap(), command));
            assert!(refusal.ends_with(end), "{refusal}");
            assert_eq!(std::fs::read(place.join(file)).unwrap(), b"mine");
            if !dir.is_empty() {
                assert_eq!(std::fs::read_dir(&place).unwrap().count(), 1, "{dir}");
            }
        }
    }
    for command in ["create", "createfromdump"] {
        for name in ["../wallet.dat-journal", "x/wallet.dat-wal", "wallet.dat-shm"] {
            let taken = refused(made(home.path(), name, command));
            assert!(taken.ends_with("is that of a file of the node's\n"), "{taken}");
        }
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn a_new_wallet_follows_no_link_to_nowhere() {
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let [nowhere, place, link] = ["nowhere", "place", "link"].map(|name| other.path().join(name));
    std::fs::create_dir(&place).unwrap();
    std::os::unix::fs::symlink(&nowhere, place.join("wallet.dat")).unwrap();
    std::os::unix::fs::symlink(&nowhere, &link).unwrap();
    for (name, why) in [(&place, "Database already exists."), (&link, "Invalid -wallet path")] {
        for command in ["create", "createfromdump"] {
            let status = i32::from(command != "create");
            let refusal = refused_with(status, made(home.path(), name.to_str().unwrap(), command));
            assert!(refusal.contains(why), "{refusal}");
            assert!(!nowhere.exists());
            assert_eq!(std::fs::read_link(place.join("wallet.dat")).unwrap(), nowhere);
            assert_eq!(std::fs::read_link(&link).unwrap(), nowhere);
            assert_eq!(std::fs::read_dir(&place).unwrap().count(), 1);
        }
    }
}

const DUMP_WARNING: &str = "The dumpfile may contain private keys. To ensure the safety of your \
                            Bitcoin, do not share the dumpfile.\n";

fn dumped(home: &Path, name: &str, file: &str, typed: &str) -> (Output, PathBuf) {
    let path = home.join(file);
    let options = [format!("-wallet={name}"), format!("-dumpfile={}", path.display())];
    (tool(home, &[&options[0], &options[1], "dump"], typed), path)
}

#[test]
fn a_wallet_is_made_of_its_dump() {
    // Core tells of the same.
    let rows: [(&str, [&str; 3], [u32; 3]); 6] = [
        ("bdb-hd", ["no", "no", "yes"], [7, 11, 11]),
        ("bdb-encrypted", ["no", "yes", "yes"], [8, 10, 6]),
        ("bdb-watch", ["no", "no", "no"], [0, 10, 2]),
        ("desc-mnemonic", ["yes", "no", "yes"], [8, 8, 6]),
        ("desc-encrypted", ["yes", "yes", "yes"], [8, 10, 6]),
        ("desc-migrated", ["yes", "no", "yes"], [8, 5, 4]),
    ];
    // Each has a home of its own: most of the time goes to the keys and the passphrases.
    std::thread::scope(|scope| {
        for (name, kind, counts) in rows {
            scope.spawn(move || a_wallet_of_core_comes_back(name, kind, counts));
        }
        for name in ["created", "older", "phrase"] {
            scope.spawn(move || a_wallet_of_the_node_comes_back(name));
        }
    });
}

fn a_wallet_of_core_comes_back(name: &str, kind: [&str; 3], counts: [u32; 3]) {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let truth = std::fs::read(fixture(&format!("{name}.json"))).unwrap();
    let truth: Value = serde_json::from_slice(&truth).unwrap();
    let passphrase = truth["wallet_passphrase"].as_str().filter(|text| !text.is_empty());
    let typed = passphrase.map(|text| format!("{text}\n")).unwrap_or_default();
    let wallet = format!("-wallet={name}");
    let dump = format!("-dumpfile={}", fixture(&format!("{name}.records")).display());
    let made = tool(home, &[&wallet, &dump, "createfromdump"], &typed);
    assert_eq!(done(made), "", "{name}");
    let file = home.join("regtest/wallets").join(name).join("wallet.dat");
    let before = std::fs::read(&file).unwrap();
    assert_eq!(done(tool(home, &[&wallet, "info"], "")), info(name, kind, counts));
    assert!(before == std::fs::read(&file).unwrap(), "{name}");

    // What is dumped again makes the same wallet, and the same dump.
    if !typed.is_empty() {
        let (output, path) = dumped(home, name, "wrong", "wrong\n");
        let why = "Error: The wallet passphrase entered was incorrect.\n";
        assert_eq!(refused(output), why, "{name}");
        assert!(!path.exists());
    }
    let (output, first) = dumped(home, name, &format!("{name}.1"), &typed);
    assert_eq!(done(output), DUMP_WARNING, "{name}");
    assert!(before == std::fs::read(&file).unwrap(), "{name}");
    let refusal = refused(dumped(home, name, &format!("{name}.1"), "").0);
    assert!(refusal.starts_with(&format!("File {} already exists.", first.display())));
    // No directory, and a file for one: no passphrase is asked for.
    for file in ["none/x".to_owned(), format!("{name}.1/x")] {
        let (output, path) = dumped(home, name, &file, "");
        let why = format!("Unable to open {} for writing\n", path.display());
        assert_eq!(refused(output), why, "{name}");
    }

    let copy = format!("{name}-copy");
    let options = [format!("-wallet={copy}"), format!("-dumpfile={}", first.display())];
    done(tool(home, &[&options[0], &options[1], "createfromdump"], &typed));
    assert_eq!(done(tool(home, &[&options[0], "info"], "")), info(&copy, kind, counts));
    let (output, second) = dumped(home, &copy, &format!("{name}.2"), &typed);
    assert_eq!(done(output), DUMP_WARNING, "{name}");
    let [first, second] = [first, second].map(|path| std::fs::read_to_string(path).unwrap());
    assert!(first.starts_with("BITCOIN_CORE_WALLET_DUMP,1\nformat,sqlite\n"));
    // Core: wallet/crypter.h CMasterKey: 48 bytes and 8 of salt, each after its size.
    let master = first.lines().find_map(|line| line.strip_prefix("046d6b657901000000,"));
    assert_eq!(master.is_some(), !typed.is_empty(), "{name}");
    if let Some(master) = master {
        let number = |at: usize| u32::from_str_radix(&master[at..at + 8], 16).unwrap();
        let [method, rounds] = [116, 124].map(|at| number(at).swap_bytes());
        assert_eq!(method, 0);
        assert!((25_000..=10_000_000).contains(&rounds), "{rounds}");
    }
    // An encrypted one has a new key each time.
    assert_eq!(first == second, typed.is_empty(), "{name}");
    assert_eq!(first.lines().count(), second.lines().count(), "{name}");

    // Only the transactions go.
    assert_eq!(done(tool(home, &[&wallet, "wipetxes"], "")), "", "{name}");
    let [keys, _, addresses] = counts;
    assert_eq!(done(tool(home, &[&wallet, "info"], "")), info(name, kind, [keys, 0, addresses]));
}

/// Core had no part in it, and keeps the phrase beside each key of it.
fn a_wallet_of_the_node_comes_back(name: &str) {
    let phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let wallet = format!("-wallet={name}");
    let typed = format!("{phrase}\n\n");
    done(match name {
        "phrase" => tool(home, &[&wallet, "import-mnemonic"], &typed),
        "older" => tool(home, &[&wallet, "-legacy", "create"], ""),
        _ => tool(home, &[&wallet, "create"], ""),
    });
    let (output, first) = dumped(home, name, "1", "");
    assert_eq!(done(output), DUMP_WARNING, "{name}");
    let dump = format!("-dumpfile={}", first.display());
    done(tool(home, &["-wallet=copy", &dump, "createfromdump"], ""));
    let (output, second) = dumped(home, "copy", "2", "");
    assert_eq!(done(output), DUMP_WARNING, "{name}");
    let [first, second] = [first, second].map(|path| std::fs::read_to_string(path).unwrap());
    assert!(first == second, "{name}");
    let phrase: String = phrase.bytes().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(first.contains(&phrase), name == "phrase", "{name}");
}

#[test]
fn a_dump_needs_a_file_and_a_new_wallet() {
    let home = tempfile::tempdir().unwrap();
    let dump = format!("-dumpfile={}", fixture("bdb-watch.records").display());
    let args = ["-wallet=other", "-format=sqlite", &dump, "createfromdump"];
    assert_eq!(
        done(tool(home.path(), &args, "")),
        "Warning: Dumpfile wallet format \"bdb\" does not match command line specified format \
         \"sqlite\".\n"
    );
    let there = home.path().join("regtest/wallets/other");
    assert_eq!(
        refused(tool(home.path(), &["-wallet=other", &dump, "createfromdump"], "")),
        format!("Failed to create database path '{}'. Database already exists.\n", there.display())
    );
    let refusal = refused(tool(home.path(), &["-wallet=other", "dump"], ""));
    let missing = "No dump file provided. To use dump, -dumpfile=<filename> must be provided.\n";
    assert_eq!(refusal, missing);
}

#[test]
fn a_damaged_dump_makes_no_wallet() {
    let home = tempfile::tempdir().unwrap();
    let good = std::fs::read_to_string(fixture("bdb-watch.records")).unwrap();
    let (body, checksum) = good.split_at(good.find("checksum,").unwrap());
    let computed = checksum.trim_end().strip_prefix("checksum,").unwrap();
    let ones = "1".repeat(64);
    let version = "Error: Dumpfile version is not supported. This version of dash-wallet only \
                   supports version 1 dumpfiles. Got dumpfile with version ";
    let empty = "BITCOIN_CORE_WALLET_DUMP,1\nformat,sqlite\nchecksum,\
                 eaf1e0966d29052b8554eb44cf4d628064dc2533ef395e57d72a0e1dac9d413d\n";
    let file = home.path().join("damaged");
    let dump = format!("-dumpfile={}", file.display());
    for (text, answer) in [
        (good.replacen("DUMP,1", "DUMP,0", 1), format!("{version}0")),
        (good.replacen("DUMP,1", "DUMP,2", 1), format!("{version}2")),
        (
            good.replacen("BITCOIN_CORE_WALLET_DUMP", "not_the_right_magic", 1),
            "Error: Dumpfile identifier record is incorrect. Got \"not_the_right_magic\", expected \
             \"BITCOIN_CORE_WALLET_DUMP\"."
                .to_owned(),
        ),
        (
            format!("{body}checksum,{ones}\n"),
            format!(
                "Error: Dumpfile checksum does not match. Computed {computed}, expected {ones}"
            ),
        ),
        (body.to_owned(), "Error: Missing checksum".to_owned()),
        (
            format!("{body}checksum,2222222222\n"),
            "Error: Checksum is not the correct size".to_owned(),
        ),
        (
            format!("{body}checksum,{}\n", "3".repeat(66)),
            "Error: Checksum is not the correct size".to_owned(),
        ),
    ] {
        std::fs::write(&file, text).unwrap();
        for name in ["-wallet=badload", "-wallet="] {
            let refusal = refused(tool(home.path(), &[name, &dump, "createfromdump"], ""));
            assert_eq!(refusal, format!("{answer}\n"));
        }
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
    }
    // One without records is a wallet without keys, as with Core.
    std::fs::write(&file, empty).unwrap();
    let made = tool(home.path(), &["-wallet=empty", &dump, "createfromdump"], "");
    assert_eq!(done(made), "");
}

#[test]
fn a_dump_whose_wallet_would_not_load_makes_none() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let good = std::fs::read_to_string(fixture("desc-watch.records")).unwrap();
    let body = &good[..good.find("checksum,").unwrap()];
    let file = home.join("records");
    let dump = format!("-dumpfile={}", file.display());
    let make = |name: &str, body: &str| {
        let wallet = format!("-wallet={name}");
        let run = |checksum: &str| {
            std::fs::write(&file, format!("{body}checksum,{checksum}\n")).unwrap();
            tool(home, &[&wallet, &dump, "createfromdump"], "")
        };
        // The refusal of a wrong checksum has the right one.
        let wrong = refused(run(&"0".repeat(64)));
        run(wrong.split("Computed ").nth(1).unwrap().split(',').next().unwrap())
    };
    // "walletdescriptor" after its size.
    let record = body.lines().find(|line| line.starts_with("1077616c6c657464657363")).unwrap();
    let cut = format!("{},00\n", record.split(',').next().unwrap());
    let record = format!("{record}\n");

    // Of the records with one key the last counts.
    for body in [body.replace(&record, &cut), format!("{body}{cut}")] {
        let why = "the wallet has a descriptor that does not read\n";
        assert_eq!(refused(make("w", &body)), why);
        assert_eq!(std::fs::read_dir(home).unwrap().count(), 1);
    }
    assert_eq!(done(make("w", &body.replace(&record, &format!("{cut}{record}")))), "");
    assert_eq!(done(make("plain", body)), "");
    let [first, second] = ["w", "plain"].map(|name| {
        let (output, path) = dumped(home, name, name, "");
        assert_eq!(done(output), DUMP_WARNING);
        std::fs::read(path).unwrap()
    });
    assert!(first == second);
}

#[test]
fn what_a_new_wallet_does_not_have_is_named() {
    let home = tempfile::tempdir().unwrap();
    let dump = format!("-dumpfile={}", fixture("bdb-v16-loose.records").display());
    let output = tool(home.path(), &["-wallet=w", &dump, "createfromdump"], "");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"");
    let notes = [28, 29].map(|number| {
        format!("Warning: record {number} (acentry): a record type nothing has read for years\n")
    });
    assert_eq!(String::from_utf8(output.stderr).unwrap(), notes.concat());
    assert!(home.path().join("regtest/wallets/w/wallet.dat").is_file());
}

#[test]
fn a_damaged_wallet_gives_its_keys_to_a_new_one() {
    std::thread::scope(|scope| {
        for (name, descriptors) in
            [("bdb-hd", "no"), ("bdb-encrypted", "no"), ("desc-encrypted", "yes")]
        {
            scope.spawn(move || a_wallet_is_recovered(name, descriptors));
        }
    });
}

fn a_wallet_is_recovered(name: &str, descriptors: &str) {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let truth = std::fs::read(fixture(&format!("{name}.json"))).unwrap();
    let truth: Value = serde_json::from_slice(&truth).unwrap();
    let passphrase = truth["wallet_passphrase"].as_str().filter(|text| !text.is_empty());
    let typed = format!("{}\n", passphrase.unwrap_or_default());
    let wallet = format!("-wallet={name}");
    let dump = format!("-dumpfile={}", fixture(&format!("{name}.records")).display());
    done(tool(home, &[&wallet, &dump, "createfromdump"], &typed));
    let wallets = home.join("regtest/wallets");
    let file = wallets.join(name).join("wallet.dat");
    rusqlite::Connection::open(&file).unwrap().execute_batch("DELETE FROM scripts").unwrap();
    let damaged = std::fs::read(&file).unwrap();
    assert!(refused(tool(home, &[&wallet, "info"], "")).contains("does not match"), "{name}");

    let recover = |args: &[&str], typed: &str| tool(home, &[&[&wallet[..]], args].concat(), typed);
    let usage = "Usage: -wallet=<damaged wallet> recover <new wallet>\n";
    assert_eq!(refused(recover(&["recover"], "")), usage);
    assert_eq!(refused(recover(&["recover", "a", "b"], "")), usage);
    let there = refused(recover(&["recover", name], ""));
    assert!(there.ends_with("'. Database already exists.\n"), "{there}");
    let outside = refused(recover(&["recover", "../new"], ""));
    assert!(outside.ends_with("leads out of the wallets' directory\n"), "{outside}");
    let taken = refused(recover(&["recover", "wallet.dat-journal"], ""));
    assert!(taken.ends_with("is that of a file of the node's\n"), "{taken}");
    // The node gives a wallet such a name.
    let missing = refused(tool(home, &["-wallet=wallet.dat-journal", "recover", "new"], ""));
    assert!(missing.contains("does not exist"), "{missing}");
    let missing = refused(tool(home, &["-wallet=none", "recover", "new"], ""));
    assert!(missing.contains("does not exist"), "{missing}");
    let wrong = refused(recover(&["recover", "new"], "wrong\n"));
    let text = match passphrase {
        Some(_) => "Error: The wallet passphrase entered was incorrect.\n",
        None => "you gave a passphrase and the file says that it has none.",
    };
    assert!(wrong.contains(text), "{wrong}");
    assert!(!wallets.join("new").exists() && !wallets.join("none").exists());

    let output = recover(&["recover", "new"], &typed);
    let warnings = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{warnings}");
    assert!(warnings.lines().all(|line| line.starts_with("Warning: ")), "{warnings}");
    let answer = String::from_utf8(output.stdout).unwrap();
    assert!(answer.starts_with(&format!("The wallet \"new\" has the keys of \"{name}\".")));
    let shown = done(tool(home, &["-wallet=new", "info"], ""));
    let encrypted = if passphrase.is_some() {
        "yes"
    } else {
        "no"
    };
    let lines = [
        format!("Descriptors: {descriptors}\nEncrypted: {encrypted}\n"),
        "HD (hd seed available): yes\n".to_owned(),
        "Transactions: 0\n".to_owned(),
    ];
    assert!(lines.iter().all(|line| shown.contains(line)), "{shown}");
    assert!(damaged == std::fs::read(&file).unwrap(), "{name}: the old wallet stays");
}
