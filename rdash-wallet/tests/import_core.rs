//! `import-core` and `import-mnemonic` over wallets that Dash Core made: what the new wallet
//! holds is what `getbalances` and `listtransactions` said of the old one. `import-core` without
//! `-wallet` takes a whole data directory (US-NODE-18).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dash_params::{ChainParamsBuilder, Network, Release};
use dashd_wallet::{HdDefaults, Options, ServiceConfig, WalletService};
use dashd_wallet_api::{AddressInfo, IsMine, SecretBytes, Wallet, WalletLoader as _};
use rustix::termios::{InputModes, LocalModes, OptionalActions, tcgetattr, tcsetattr};
use serde_json::{Value, json};

/// As `sha256sum` prints it.
const BDB_WATCH_SHA256: &str = "8102fd797b182315629d030bbdce05a6fdb8d43fa4e945a8c7fce9e4ed19b82e";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../dash-coreimport/tests/data/wallet").join(name)
}

fn truth(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixture(&format!("{name}.json"))).unwrap()).unwrap()
}

fn command(home: &Path, args: &[&str], input: Stdio) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rdash-wallet"));
    command
        .arg(format!("-datadir={}", home.display()))
        .arg("-regtest")
        .args(args)
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn start(home: &Path, args: &[&str], input: Stdio) -> Child {
    command(home, args, input).spawn().unwrap()
}

fn tool(home: &Path, args: &[&str], input: &str) -> Output {
    let mut child = start(home, args, Stdio::piped());
    // One that refuses its arguments does not read this.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn done(output: Output) -> String {
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

fn refused(output: Output) -> String {
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}

/// All that `getbalances` counts of the wallet's own coins and of the watch-only ones, in duffs.
fn balances(truth: &Value) -> [i64; 2] {
    let balances = &truth["rpc"]["getbalances"];
    ["mine", "watchonly"].map(|owner| {
        ["trusted", "untrusted_pending", "immature"]
            .iter()
            // Core leaves out what is watched where there is none.
            .map(|part| match &balances[owner] {
                Value::Null if owner == "watchonly" => 0,
                of_owner => of_owner[part].as_str().unwrap().replace('.', "").parse().unwrap(),
            })
            .sum()
    })
}

/// The same of a report.
fn unspent(report: &str) -> [i64; 2] {
    ["Unspent coins: ", "Unspent coins that are only watched: "].map(|label| {
        let line = report.lines().find_map(|line| line.strip_prefix(label));
        let Some(line) = line else {
            assert_ne!(label, "Unspent coins: ", "{report}");
            return 0;
        };
        let amount = line.split_once(", ").unwrap().1.strip_suffix(" DASH").unwrap();
        let (whole, part) = amount.split_once('.').unwrap();
        format!("{whole}{part:0<8}").parse().unwrap()
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes(hex: &Value) -> Vec<u8> {
    let hex = hex.as_str().unwrap();
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect()
}

/// The part of `getaddressinfo` that is the wallet's own.
fn address_info(info: AddressInfo) -> Value {
    let mut shown = json!({
        "ismine": info.is_mine.contains(IsMine::SPENDABLE),
        "iswatchonly": info.is_mine.contains(IsMine::WATCH_ONLY),
        "solvable": info.solvable,
        "ischange": info.is_change,
        "labels": Vec::from_iter(info.label),
    });
    let mut add = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            shown[name] = value;
        }
    };
    add("timestamp", info.timestamp.map(Value::from));
    add(
        "hdchainid",
        info.hd_chain_id.map(|mut id| {
            id.reverse();
            hex(&id).into()
        }),
    );
    add("parent_desc", info.parent_descriptor.map(Value::from));
    shown
}

/// The new wallet, as a node without a chain loads it.
fn load(home: &Path, name: &str) -> Arc<dyn Wallet> {
    let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let loader = WalletService::offline(ServiceConfig {
        params: Arc::new(params),
        datadir: home.join("regtest"),
        wallet_dir: None,
        wallet_arg_set: true,
        unsafe_sync: false,
        cross_chain: false,
        options: Arc::new(|_| Ok(Options::default())),
        backups: Arc::default(),
        keypool: 1000,
        hd: HdDefaults::default(),
        hd_later: None,
        signer: String::new(),
        coinjoin_enabled: false,
        coinjoin_rounds: Arc::default(),
    });
    let loaded = loader.load(name, None).unwrap();
    assert_eq!(loaded.warnings, Vec::<String>::new(), "{name}");
    loaded.wallet
}

/// The descriptor of an address, and since when it is watched. Where that is not known, Core wrote
/// 0 before v18, and has written 1 since.
fn source(info: &Value) -> (Option<&str>, Option<i64>) {
    (info["parent_desc"].as_str(), info["timestamp"].as_i64())
}

/// Every fact of the old wallet that dashd told, asked of the new one.
fn holds_what_core_said(home: &Path, name: &str, truth: &Value) {
    let rpc = &truth["rpc"];
    let outpoints = |coins: &Value| -> BTreeSet<(String, u64)> {
        let coins = coins.as_array().unwrap().iter();
        coins
            .map(|c| (c["txid"].as_str().unwrap().to_owned(), c["vout"].as_u64().unwrap()))
            .collect()
    };
    load(home, name)
        .with(&mut |ops| {
            for of_core in rpc["getaddressinfo"].as_array().unwrap() {
                let info = address_info(ops.address_info(&bytes(&of_core["scriptPubKey"])));
                for field in
                    ["ismine", "iswatchonly", "solvable", "ischange", "labels", "hdchainid"]
                {
                    assert_eq!(info.get(field), of_core.get(field), "{name}: {field} of {of_core}");
                }
                let (ours, cores) = (source(&info), source(of_core));
                match name {
                    // Two descriptors make each script, `combo()` and `pkh()` of the same keys.
                    // Core tells of the one that comes first in memory.
                    "desc-migrated" => {
                        let listed = rpc["listdescriptors"]["descriptors"].as_array().unwrap();
                        let known =
                            |d: &Value| ours == (d["desc"].as_str(), d["timestamp"].as_i64());
                        assert!(listed.iter().any(known), "{name}: {ours:?} of {of_core}");
                    }
                    // v23.1.0 wrote `'` where later versions write `h`.
                    "desc-weak" => {
                        let plain = |(text, time): (Option<&str>, _)| {
                            let text = text.unwrap().replace('\'', "h");
                            (text.split('#').next().unwrap().to_owned(), time)
                        };
                        assert_eq!(plain(ours), plain(cores), "{name}: {of_core}");
                    }
                    _ => assert_eq!(ours, cores, "{name}: {of_core}"),
                }
            }
            let mut labels = BTreeSet::new();
            ops.address_book(&mut |entry| labels.extend(entry.label.clone()));
            let of_core = rpc["listlabels"].as_array().unwrap().iter();
            assert_eq!(labels, of_core.map(|l| l.as_str().unwrap().to_owned()).collect(), "{name}");

            let locked: BTreeSet<_> = ops
                .locked_coins()
                .iter()
                .map(|c| (c.txid().to_string(), u64::from(c.index())))
                .collect();
            assert_eq!(locked, outpoints(&rpc["listlockunspent"]), "{name}");
            let mut unspent = BTreeSet::new();
            ops.unspent_outpoints(&mut |tx, vout| {
                unspent.insert((tx.txid().to_string(), u64::from(vout)));
            });
            assert!(unspent.is_superset(&outpoints(&rpc["listunspent"])), "{name}");
            assert!(unspent.is_superset(&locked), "{name}");

            assert_eq!(rpc["getwalletinfo"]["txcount"], ops.tx_count(), "{name}");
            let mut txs = BTreeSet::new();
            ops.txs_ordered(&mut |tx| txs.insert(tx.tx.txid().to_string()) || true);
            for tx in rpc["listtransactions"].as_array().unwrap() {
                assert!(txs.contains(tx["txid"].as_str().unwrap()), "{name}: {tx}");
            }
            Ok(())
        })
        .unwrap();
}

fn imports_as_core_tells_it(name: &str) {
    let home = tempfile::tempdir().unwrap();
    let truth = truth(name);
    let passphrase = truth["wallet_passphrase"].as_str().unwrap_or_default();
    let file = fixture(&format!("{name}.dat"));
    let before = std::fs::read(&file).unwrap();
    let wallet = format!("-wallet={name}");
    let args = [&wallet, "import-core", file.to_str().unwrap()];
    let report = done(tool(home.path(), &args, &format!("{passphrase}\n")));
    assert!(report.contains(&format!("\nWallet \"{name}\" is written.\n")), "{report}");
    assert_eq!(unspent(&report), balances(&truth), "{report}");
    holds_what_core_said(home.path(), name, &truth);
    if !passphrase.is_empty() {
        let wallet = load(home.path(), name);
        assert!(wallet.unlock(&SecretBytes::new(b"wrong".to_vec()), 60, false).is_err());
        wallet.unlock(&SecretBytes::new(passphrase.into()), 60, false).unwrap();
    }
    assert!(before == std::fs::read(&file).unwrap());
    assert_eq!(
        refused(tool(home.path(), &args, "")),
        format!("Error: there is a wallet \"{name}\" already\n")
    );
}

macro_rules! imports {
    ($($test:ident: $name:literal,)*) => {
        $(#[test]
        fn $test() {
            imports_as_core_tells_it($name);
        })*
    };
}

imports! {
    bdb_encrypted: "bdb-encrypted",
    bdb_hd: "bdb-hd",
    bdb_hdseed: "bdb-hdseed",
    bdb_mixed: "bdb-mixed",
    bdb_nonhd: "bdb-nonhd",
    bdb_nonhd_encrypted: "bdb-nonhd-encrypted",
    bdb_undone: "bdb-undone",
    bdb_watch: "bdb-watch",
    bdb_weak: "bdb-weak",
    desc_encrypted: "desc-encrypted",
    desc_migrated: "desc-migrated",
    desc_mixed: "desc-mixed",
    desc_mnemonic: "desc-mnemonic",
    desc_nomnemonic: "desc-nomnemonic",
    desc_watch: "desc-watch",
    desc_weak: "desc-weak",
    bdb_v16_hd: "bdb-v16-hd",
    bdb_v16_loose: "bdb-v16-loose",
    bdb_v17_hd: "bdb-v17-hd",
    bdb_v17_loose: "bdb-v17-loose",
    bdb_v18_hd: "bdb-v18-hd",
    bdb_v18_loose: "bdb-v18-loose",
    bdb_v19_hd: "bdb-v19-hd",
    bdb_v19_loose: "bdb-v19-loose",
    bdb_v20_hd: "bdb-v20-hd",
    bdb_v20_loose: "bdb-v20-loose",
    bdb_v21_hd: "bdb-v21-hd",
    bdb_v21_loose: "bdb-v21-loose",
    bdb_v22_hd: "bdb-v22-hd",
    bdb_v22_loose: "bdb-v22-loose",
    desc_v21_encrypted: "desc-v21-encrypted",
    desc_v21_open: "desc-v21-open",
    desc_v22_encrypted: "desc-v22-encrypted",
    desc_v22_open: "desc-v22-open",
}

/// What the tool says when `typed` is typed at its first prompt, and what the terminal showed.
/// `meanwhile` runs before the typing.
fn typed_at_a_prompt(
    home: &Path,
    args: &[&str],
    typed: &[u8],
    meanwhile: impl FnOnce(),
) -> (Output, String) {
    at_a_terminal(home, args, |_, screen| {
        meanwhile();
        screen.write_all(typed).unwrap();
    })
}

/// What the tool says to what `act` does with it and its terminal from the first prompt on, and what
/// the terminal showed.
fn at_a_terminal(
    home: &Path,
    args: &[&str],
    act: impl FnOnce(&mut Child, &mut File),
) -> (Output, String) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let screen = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&screen).unwrap();
    unlockpt(&screen).unwrap();
    let name = ptsname(&screen, Vec::new()).unwrap().into_string().unwrap();
    let terminal = OpenOptions::new().read(true).write(true).open(name).unwrap();
    // As a terminal that shows UTF-8 sets it.
    let mut utf8 = tcgetattr(&terminal).unwrap();
    utf8.input_modes |= InputModes::IUTF8 | InputModes::IXON;
    tcsetattr(&terminal, OptionalActions::Now, &utf8).unwrap();
    let modes = || {
        let modes = tcgetattr(&terminal).unwrap();
        (modes.local_modes, modes.input_modes, format!("{:?}", modes.special_codes))
    };
    let before = modes();
    assert!(before.0.contains(LocalModes::ECHO));

    let mut screen = File::from(screen);
    let mut child = command(home, args, terminal.try_clone().unwrap().into());
    // The terminal's own keys give signals to the programs that have it as theirs.
    let own_terminal = || {
        // A shell lets what it starts in the background ignore these.
        for signal in [libc::SIGINT, libc::SIGQUIT] {
            // SAFETY: the default action is one for each signal.
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
        rustix::process::setsid()?;
        Ok(rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?)
    };
    // SAFETY: these are system calls, which a child may make before it is another program.
    unsafe { std::os::unix::process::CommandExt::pre_exec(&mut child, own_terminal) };
    let mut child = child.spawn().unwrap();
    let begun = Instant::now();
    while modes().0.contains(LocalModes::ECHO) {
        assert!(begun.elapsed() < Duration::from_secs(60), "no prompt");
        std::thread::sleep(Duration::from_millis(5));
    }
    act(&mut child, &mut screen);
    let said = child.wait_with_output().unwrap();
    assert_eq!(modes(), before, "the terminal is as it was");
    // So that there is something to read.
    (&terminal).write_all(b"$").unwrap();
    let written = Instant::now();
    let mut shown = Vec::new();
    while !shown.contains(&b'$') {
        assert!(written.elapsed() < Duration::from_secs(60), "{shown:?}");
        let mut part = [0; 4096];
        let length = screen.read(&mut part).unwrap();
        shown.extend_from_slice(&part[..length]);
    }
    (said, String::from_utf8(shown).unwrap())
}

#[test]
fn a_terminal_shows_no_secret_and_is_left_as_it_was() {
    let home = tempfile::tempdir().unwrap();
    let args = ["-wallet=new", "-encrypt", "import-mnemonic"];
    let typed = |typed: &[u8]| {
        let (said, shown) = typed_at_a_prompt(home.path(), &args, typed, || ());
        assert_eq!(shown, "$");
        refused(said)
    };
    // Ctrl-C, Ctrl-\ and Ctrl-Z, none with the end of the line; and Ctrl-D.
    for key in [b"\x03", b"\x1c", b"\x1a"] {
        let said = typed(&[b"abandon ability", &key[..]].concat());
        assert_eq!(said, "Recovery phrase: \nError: interrupted\n");
    }
    assert_eq!(typed(b"\x04"), "Recovery phrase: \nError: no input for: Recovery phrase\n");
    let end = "Passphrase for the new wallet: \nThe same again: \nError: the passphrases differ\n";
    let phrase = "abandon ".repeat(11);
    let said = typed(format!("{phrase}about\n\nfirst\nsecond\n").as_bytes());
    assert!(said.ends_with(end), "{said}");
    // A line, a word and characters that are taken back.
    let said = typed(
        format!("wrong\x15{phrase}wrong \x17abou\u{e9}x\x7f\x7ft\r\rfirst\rfirst\u{e9}\r")
            .as_bytes(),
    );
    assert!(said.ends_with(end), "{said}");
}

#[test]
fn a_control_key_is_no_part_of_a_passphrase() {
    let home = tempfile::tempdir().unwrap();
    let args = ["-wallet=new", "-encrypt", "import-mnemonic"];
    let phrase = "abandon ".repeat(11);
    // Ctrl-V, Ctrl-Q, an arrow key, and a zero.
    for key in ["\u{16}", "\u{11}", "x\u{1b}[A", "\0"] {
        let typed = format!("{phrase}about\n\n{key}\n{key}\n");
        let (said, _) = typed_at_a_prompt(home.path(), &args, typed.as_bytes(), || ());
        let said = refused(said);
        let end = "Passphrase for the new wallet: \nError: a control key was typed. To paste, use \
                   the terminal's own key or menu\n";
        assert!(said.ends_with(end), "{said}");
        assert!(!home.path().join("regtest").exists());
    }
    // A pipe is not typed at.
    let said = done(tool(home.path(), &args, &format!("{phrase}about\n\n\u{16}\n")));
    assert!(said.contains("Wallet \"new\" is written.\n") && !said.contains("encrypted"), "{said}");
}

#[test]
fn a_signal_at_a_prompt_leaves_the_terminal_as_it_was() {
    use std::os::unix::process::ExitStatusExt as _;

    use rustix::process::{Pid, Signal, kill_process};
    let home = tempfile::tempdir().unwrap();
    let args = ["-wallet=new", "-encrypt", "import-mnemonic"];
    for signal in [Signal::TERM, Signal::HUP, Signal::INT, Signal::QUIT] {
        let (said, shown) = at_a_terminal(home.path(), &args, |child, _| {
            kill_process(Pid::from_child(child), signal).unwrap();
        });
        assert_eq!(said.status.signal(), Some(signal.as_raw()));
        assert_eq!(shown, "$");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_crash_leaves_no_file_with_the_memory() {
    use std::os::unix::fs::MetadataExt as _;

    let home = tempfile::tempdir().unwrap();
    let args = ["-wallet=new", "-encrypt", "import-mnemonic"];
    at_a_terminal(home.path(), &args, |child, screen| {
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
        let core = limits.lines().find(|line| line.starts_with("Max core file size")).unwrap();
        assert_eq!(core.split_whitespace().skip(4).collect::<Vec<_>>(), ["0", "0", "bytes"]);
        // The kernel gives these files of a program that is not dumpable to root.
        let owner = |path: String| std::fs::metadata(path).unwrap().uid();
        let ours = owner("/proc/self/stat".to_owned());
        assert!(ours == 0 || owner(format!("/proc/{}/stat", child.id())) != ours);
        screen.write_all(b"\x03").unwrap();
    });
}

#[test]
fn a_wallet_that_changes_meanwhile_is_not_imported() {
    let home = tempfile::tempdir().unwrap();
    let truth = truth("bdb-encrypted");
    let file = home.path().join("wallet.dat");
    std::fs::copy(fixture("bdb-encrypted.dat"), &file).unwrap();
    let args = ["-wallet=new", "import-core", file.to_str().unwrap()];
    let typed = format!("{}\n", truth["wallet_passphrase"].as_str().unwrap());
    let (said, _) = typed_at_a_prompt(home.path(), &args, typed.as_bytes(), || {
        let mut file = OpenOptions::new().append(true).open(&file).unwrap();
        file.write_all(&[0]).unwrap();
    });
    let said = refused(said);
    assert!(said.ends_with("wallet.dat changed while it was read\n"), "{said}");
    assert!(!home.path().join("regtest").exists());
}

/// How many of the addresses that Core made from the phrase the new wallet can spend from.
fn has_the_addresses_of_the_phrase(home: &Path, name: &str, truth: &Value) -> usize {
    let of_core = truth["rpc"]["getaddressinfo"].as_array().unwrap();
    let from_phrase = of_core.iter().filter(|info| info.get("hdkeypath").is_some());
    let mut count = 0;
    load(home, name)
        .with(&mut |ops| {
            for info in from_phrase.clone() {
                let script = bytes(&info["scriptPubKey"]);
                assert_eq!(ops.is_mine(&script), IsMine::SPENDABLE, "{info}");
                count += 1;
            }
            Ok(())
        })
        .unwrap();
    count
}

#[test]
fn a_phrase_imports_as_the_wallet_it_is_of() {
    let home = tempfile::tempdir().unwrap();
    for name in ["bdb-hd", "desc-mnemonic"] {
        let truth = truth(name);
        let text = |field: &str| truth[field].as_str().unwrap();
        let typed = format!("{}\n{}\n", text("mnemonic"), text("mnemonic_passphrase"));
        let wallet = format!("-wallet={name}");
        let args = [&wallet, "-birth=2014-12-01", "import-mnemonic"];
        let report = done(tool(home.path(), &args, &typed));
        assert!(report.starts_with(&format!("Wallet \"{name}\" is written.\n")), "{report}");
        assert_eq!(unspent(&report), [0, 0]);
        assert!(has_the_addresses_of_the_phrase(home.path(), name, &truth) > 6);
    }
}

#[test]
fn the_text_and_the_directory_of_a_wallet_import_too() {
    let home = tempfile::tempdir().unwrap();
    let truth = truth("bdb-hd");
    // `dash-wallet dump` writes all of a wallet, and `dumpwallet` its keys.
    let import = |name: &str, file: &Path| {
        let wallet = format!("-wallet={name}");
        let args = [&wallet, "import-core", file.to_str().unwrap()].map(str::to_owned);
        done(tool(home.path(), &args.each_ref().map(String::as_str), ""))
    };
    import("records", &fixture("bdb-hd.records"));
    holds_what_core_said(home.path(), "records", &truth);
    assert_eq!(unspent(&import("dump", &fixture("bdb-hd.dump"))), [0, 0]);
    has_the_addresses_of_the_phrase(home.path(), "dump", &truth);

    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("wallet.dat");
    std::fs::copy(fixture("bdb-hd.dat"), &file).unwrap();
    let report = import("directory", directory.path());
    assert!(report.starts_with(&format!("Read {} (", file.display())), "{report}");

    // SQLite would read `w.dat` for this name.
    std::fs::copy(fixture("desc-watch.dat"), directory.path().join("file:w.dat")).unwrap();
    let args = ["-wallet=relative", "import-core", "file:w.dat"];
    let mut relative = command(home.path(), &args, Stdio::null());
    done(relative.current_dir(directory.path()).output().unwrap());
}

#[test]
fn a_new_passphrase_locks_the_wallet() {
    let home = tempfile::tempdir().unwrap();
    let file = fixture("bdb-nonhd.dat");
    let args = ["-wallet=new", "-encrypt", "import-core", file.to_str().unwrap()];
    done(tool(home.path(), &args, "first and second\n"));
    let wallet = load(home.path(), "new");
    let unlock = |passphrase: &str| wallet.unlock(&SecretBytes::new(passphrase.into()), 60, false);
    assert!(unlock("first").is_err());
    unlock("first and second").unwrap();

    let truth = truth("bdb-nonhd-encrypted");
    let file = fixture("bdb-nonhd-encrypted.dat");
    let args = ["-wallet=open", "-encrypt=0", "import-core", file.to_str().unwrap()];
    let old = format!("{}\n", truth["wallet_passphrase"].as_str().unwrap());
    let report = done(tool(home.path(), &args, &old));
    assert!(
        report.contains("  the wallet: it was encrypted, and the new one is not\n"),
        "{report}"
    );
    let wallet = load(home.path(), "open");
    let mut locks = Some(0);
    wallet
        .with(&mut |ops| {
            locks = ops.info().unlocked_until;
            Ok(())
        })
        .unwrap();
    assert_eq!(locks, None);
}

#[test]
fn a_report_says_what_is_imported_and_what_is_not() {
    let home = tempfile::tempdir().unwrap();
    let file = fixture("bdb-watch.dat");
    let args = ["-wallet=new", "import-core", file.to_str().unwrap()];
    let expected = format!(
        "Read {} (SHA-256 {BDB_WATCH_SHA256}), and left it as it was.\n\
         Wallet \"new\" is written.\n  \
         addresses: 2\n  \
         transactions: 10\n  \
         watched scripts: 3\n\
         Unspent coins: 0, 0.00 DASH\n\
         Unspent coins that are only watched: 8, 2502.25002925 DASH\n\
         The wallet has no secret keys: it watches these coins, and can spend none.\n\
         The node finds what is newer once it loads the wallet.\n",
        file.display()
    );
    assert_eq!(done(tool(home.path(), &args, "")), expected);
}

#[test]
fn what_cannot_be_imported_is_refused_before_anything_is_written() {
    let home = tempfile::tempdir().unwrap();
    let file = fixture("bdb-encrypted.dat");
    let file = file.to_str().unwrap();
    let watch = fixture("bdb-watch.dat");
    let watch = watch.to_str().unwrap();
    let missing = home.path().join("nothing");
    let many = fixture("desc-mnemonic.dat");
    let many = many.to_str().unwrap();
    let cases: [(&[&str], &str); 19] = [
        (
            &["-wallet=wallet.dat.rdashd-lock", "import-core", many],
            "is that of a file of the node's",
        ),
        (&["-wallet=a/wallet.dat-journal", "import-core", many], "is that of a file of the node's"),
        (&["-wallet=a/Wallet.dat-wal.", "import-core", many], "is that of a file of the node's"),
        (&["-wallet=w", "-maxaddresses=9", "import-core", many], "use -maxaddresses="),
        (&["import-core", file], "name the new wallet with -wallet=<name>"),
        (&["-wallet=w", "import-core"], "import-core takes one argument: the wallet's file"),
        (&["-wallet=w", "import-core", file, file], "import-core takes one argument"),
        (&["-wallet=w", "import-mnemonic", "abandon"], "import-mnemonic takes no argument"),
        (&["-wallet=w", "-weakchecksum", "import-core", file], "-weakchecksum can only be used"),
        (&["-wallet=w", "-birth=today", "import-mnemonic"], "-birth=today: it is not YYYY-MM-DD"),
        (&["-wallet=w", "-mnemonicrules=x", "import-mnemonic"], "it is core or bip39"),
        (&["-wallet=w", "-birth=today", "import-core", file], "-birth can only be used"),
        (&["-wallet=w", "-encrypt=yes", "import-core", file], "-encrypt=yes: it is 0 or 1"),
        (&["-wallet=../w", "import-core", file], "leads out of the wallets' directory"),
        (&["-wallet=/w", "import-core", file], "leads out of the wallets' directory"),
        (&["-wallet=w", "-encrypt", "import-core", watch], "has no secret keys to encrypt"),
        (&["-wallet=w", "import-core", missing.to_str().unwrap()], "nothing: "),
        (&["-wallet=w", "import-core", file], "the passphrase is wrong"),
        (&["-wallet=w", "import-mnemonic"], "the phrase's checksum is wrong"),
    ];
    let typed = format!("{}\n\n", ["abandon"; 12].join(" "));
    for (args, text) in cases {
        let refusal = refused(tool(home.path(), args, &typed));
        assert!(refusal.starts_with("Error: ") && refusal.contains(text), "{refusal}");
        assert!(!refusal.contains("abandon"), "{refusal}");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0, "{refusal}");
    }

    // A directory of Dash Core's is not written to.
    std::fs::create_dir_all(home.path().join("regtest/evodb")).unwrap();
    let refusal = refused(tool(home.path(), &["-wallet=w", "import-core", file], ""));
    assert!(refusal.contains("Dash Core data directory"), "{refusal}");
    assert_eq!(std::fs::read_dir(home.path().join("regtest")).unwrap().count(), 1);
}

/// A data directory of Dash Core's: the names of its wallets with the fixtures they are, but for
/// `far`, which only the settings name.
const IN_WALLET_DIR: [(&str, &str); 5] = [
    ("", "bdb-hd"),
    ("described", "desc-encrypted"),
    ("old.dat", "bdb-nonhd"),
    ("sub/sealed", "bdb-encrypted"),
    ("watch", "desc-watch"),
];

fn put(file: &Path, content: impl AsRef<[u8]>) {
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, content).unwrap();
}

fn put_wallet(file: &Path, name: &str) {
    put(file, std::fs::read(fixture(&format!("{name}.dat"))).unwrap());
}

fn core_datadir(home: &Path) -> PathBuf {
    let core = home.join("core");
    let net = core.join("regtest");
    let wallets = net.join("wallets");
    std::fs::create_dir_all(net.join("blocks")).unwrap();
    for (name, of) in IN_WALLET_DIR {
        let file = match name {
            "old.dat" => wallets.join(name),
            _ => wallets.join(name).join("wallet.dat"),
        };
        put_wallet(&file, of);
    }
    // Neither is one of Core's wallets: a copy, and what is no wallet.
    put_wallet(&wallets.join("copy.bak"), "bdb-hd");
    put(&wallets.join("notes/wallet.dat"), [b'x'; 5000]);
    put_wallet(&home.join("disk/far/wallet.dat"), "desc-mnemonic");
    put(&core.join("dash.conf"), "regtest=1\nserver=1\n[regtest]\nwallet=old.dat\n");
    let named = json!({"wallet": ["old.dat", home.join("disk/far"), "gone"]});
    put(&net.join("settings.json"), named.to_string());
    core
}

/// Every file under `dir`, with its content and when it was written.
fn files(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.insert(path.clone(), (Vec::new(), path.metadata().unwrap().modified().unwrap()));
            found.extend(files(&path));
        } else {
            // A link to nothing has neither.
            let content = if path.exists() {
                std::fs::read(&path).unwrap()
            } else {
                Vec::new()
            };
            let of = path.metadata().or_else(|_| path.symlink_metadata()).unwrap();
            found.insert(path.clone(), (content, of.modified().unwrap()));
        }
    }
    found
}

fn passphrase_of(name: &str) -> String {
    truth(name)["wallet_passphrase"].as_str().unwrap().to_owned()
}

#[test]
fn all_wallets_of_a_data_directory_import() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let core = core_datadir(&home);
    let before = [files(&core), files(&home.join("disk"))];
    let ours = home.join("ours");
    std::fs::create_dir(&ours).unwrap();
    let args = ["import-core", core.to_str().unwrap()];
    // The second one's passphrase is wrong the first time.
    let [described, sealed] = ["desc-encrypted", "bdb-encrypted"].map(passphrase_of);
    let run = |typed: String| {
        let said = tool(&ours, &args, &typed);
        assert_eq!(said.status.code(), Some(1));
        assert_eq!(
            String::from_utf8(said.stderr).unwrap(),
            "Error: not every wallet is imported; the list above says which and why\n"
        );
        String::from_utf8(said.stdout).unwrap()
    };
    let end = |report: &str, count: usize| {
        let end = format!("\nImported {count} of 7 wallets of {}.\n", core.display());
        report.split_once(&end).unwrap_or_else(|| panic!("{report}")).1.to_owned()
    };
    let wallets = core.join("regtest/wallets");
    let gone = format!(
        "  failed: wallet \"gone\" ({}): No such file or directory (os error 2)\n",
        wallets.join("gone").display()
    );
    let first = run(format!("wrong\n{sealed}\n"));
    assert_eq!(
        end(&first, 5),
        format!(
            "  imported: wallet \"\"\n  imported: wallet \"old.dat\"\n  imported: wallet \
             \"sub/sealed\"\n  imported: wallet \"watch\"\n  imported: wallet \"far\"\n  failed: \
             wallet \"described\" ({}): the passphrase is wrong\n{gone}",
            wallets.join("described").display()
        )
    );
    assert_eq!(first.matches("\nThe node finds what is newer once").count(), 5);
    assert!(first.contains("\nWallet \"described\" failed: the passphrase is wrong\n"));

    let second = end(&run(format!("{described}\n")), 1);
    assert!(second.starts_with("  imported: wallet \"described\"\n  failed: "), "{second}");
    assert_eq!(second.matches("): there is a wallet \"").count(), 5, "{second}");

    assert!(before == [files(&core), files(&home.join("disk"))]);
    for (name, of) in IN_WALLET_DIR.into_iter().chain([("far", "desc-mnemonic")]) {
        holds_what_core_said(&ours, name, &truth(of));
    }
    let unlock = |name, typed: &str| {
        load(&ours, name).unlock(&SecretBytes::new(typed.into()), 60, false).unwrap();
    };
    unlock("described", &described);
    unlock("sub/sealed", &sealed);
}

#[test]
fn ctrl_c_ends_the_import_of_all() {
    let home = tempfile::tempdir().unwrap();
    let core = core_datadir(home.path());
    let ours = home.path().join("ours");
    std::fs::create_dir(&ours).unwrap();
    let args = ["import-core", core.to_str().unwrap()];
    let (said, _) = typed_at_a_prompt(&ours, &args, b"\x03", || ());
    let asked = String::from_utf8(said.stderr).unwrap();
    assert!(asked.starts_with("Passphrase of the wallet to import (\"described\"): \n"), "{asked}");
    let report = String::from_utf8(said.stdout).unwrap();
    assert!(report.contains("\nImported 1 of 7 wallets of "), "{report}");
    assert_eq!(report.matches("): interrupted\n").count(), 5, "{report}");
    assert_eq!(said.status.code(), Some(1));
}

#[test]
fn the_settings_say_where_the_wallets_are() {
    let home = tempfile::tempdir().unwrap();
    let path = |name: &str| home.path().join(name);
    let text = |name: &str| path(name).to_str().unwrap().to_owned();
    std::fs::create_dir(path("ours")).unwrap();
    std::fs::create_dir_all(path("core/regtest/blocks")).unwrap();
    // Without `wallets` the data directory is the wallets'.
    put_wallet(&path("core/regtest/wallet.dat"), "bdb-hd");
    // Neither is for this network.
    put(&path("core/dash.conf"), "walletdir=/nowhere\n[test]\nwalletdir=/nowhere\n");
    // Core removes an empty one.
    put(&path("core/regtest/settings.json"), "");
    put_wallet(&path("disk/w/wallet.dat"), "bdb-watch");
    let run = |args: &[&str]| tool(&path("ours"), args, "");

    let report = done(run(&["import-core", &text("core")]));
    assert!(report.contains("\nImported 1 of 1 wallets of "), "{report}");
    holds_what_core_said(&path("ours"), "", &truth("bdb-hd"));
    assert_eq!(std::fs::read(path("core/regtest/settings.json")).unwrap(), b"");

    // A `dash.conf` that is elsewhere, with a file for another network that is not there.
    let conf = format!("[main]\nincludeconf=gone\n[regtest]\nwalletdir={}\n", text("disk"));
    put(&path("etc/dash.conf"), conf);
    let report = done(run(&["import-core", &text("core"), &text("etc/dash.conf")]));
    assert!(report.ends_with("\n  imported: wallet \"w\"\n"), "{report}");
    holds_what_core_said(&path("ours"), "w", &truth("bdb-watch"));

    put(&path("core/regtest/settings.json"), json!({"walletdir": text("more")}).to_string());
    put_wallet(&path("more/m/wallet.dat"), "desc-watch");
    let report = done(run(&["import-core", &text("core")]));
    assert!(report.ends_with("\n  imported: wallet \"m\"\n"), "{report}");

    put(&path("core/regtest/settings.json"), "{}");
    put_wallet(&path("disk/w2/wallet.dat"), "bdb-watch");
    let conf = format!("[regtest]\nwalletdir={}\nwallet={}\n", text("etc"), text("disk/w2"));
    put(&path("etc/dash.conf"), conf);
    let report = done(run(&["import-core", &text("core"), &text("etc/dash.conf")]));
    assert!(report.ends_with("\n  imported: wallet \"w2\"\n"), "{report}");

    put(&path("test.conf"), "testnet=1\n");
    put(&path("relative.conf"), "regtest=1\n[regtest]\nwalletdir=disk\n");
    put(&path("empty.conf"), format!("[regtest]\nwalletdir={}\n", text("etc")));
    let cases = [
        (vec!["import-core".to_owned(), text("disk/w")], "is no data directory of Dash Core"),
        (vec!["import-core".to_owned(), text("core"), text("test.conf")], "for another network"),
        (vec!["import-core".to_owned(), text("core"), text("relative.conf")], "is no directory"),
        (vec!["import-core".to_owned(), text("core"), text("empty.conf")], "there is no wallet in"),
        (vec!["import-core".to_owned(), text("core"), text("none")], "could not be opened"),
        (
            vec!["-birth=2020-01-01".to_owned(), "import-core".to_owned(), text("core")],
            "-birth can only be used with import-mnemonic",
        ),
    ];
    for (args, why) in cases {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let refusal = refused(run(&args));
        assert!(refusal.starts_with("Error: ") && refusal.contains(why), "{refusal}");
    }
}

#[test]
fn wallets_that_need_a_name_of_their_own_are_told() {
    use std::os::unix::fs::symlink;
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let net = home.join("core/regtest");
    std::fs::create_dir_all(home.join("ours")).unwrap();
    std::fs::create_dir_all(net.join("blocks")).unwrap();
    // The default wallet is a link, as is the way to one of the others.
    put_wallet(&home.join("disk/first.dat"), "bdb-watch");
    std::fs::create_dir(net.join("wallets")).unwrap();
    symlink(home.join("disk/first.dat"), net.join("wallets/wallet.dat")).unwrap();
    put_wallet(&home.join("disk/savings/wallet.dat"), "desc-watch");
    symlink(home.join("disk/savings"), net.join("wallets/linked")).unwrap();
    // In place of the wallets' directory, before Core had one.
    put_wallet(&net.join("wallet.dat"), "bdb-hd");
    put_wallet(&home.join("more/linked/wallet.dat"), "bdb-nonhd");
    put_wallet(&net.join("wallets/bad\u{1b}[2K/wallet.dat"), "bdb-hd");
    let dump = home.join("disk/dump.txt");
    std::fs::copy(fixture("bdb-hd.dump"), &dump).unwrap();
    // A link to nothing is one wallet, though the directory and the settings both have it.
    symlink(home.join("disk/none"), net.join("wallets/away")).unwrap();
    let hidden = home.join("disk/x\u{1b}[2K/plain");
    put_wallet(&hidden.join("wallet.dat"), "bdb-hd");
    let named =
        json!({"wallet": ["./linked/", "../", home.join("more/linked"), dump, "away", hidden]});
    put(&net.join("settings.json"), named.to_string());

    let core = home.join("core");
    let before = files(&core);
    let said = tool(&home.join("ours"), &["import-core", core.to_str().unwrap()], "");
    assert_eq!(said.status.code(), Some(1));
    let report = String::from_utf8(said.stdout).unwrap();
    let (_, end) = report.split_once("\nImported 2 of 8 wallets of ").expect(&report);
    let lines: Vec<_> = end.lines().skip(1).collect();
    assert_eq!(lines[..2], ["  imported: wallet \"\"", "  imported: wallet \"linked\""]);
    let failures = [
        ("wallet \"bad\\u{1b}[2K\" (", "its path has a control character: import it by itself"),
        ("wallet \"../\" (", "it needs a name: import it by itself"),
        ("wallet \"linked\" (", "another wallet has this name here: import it by itself"),
        ("wallet \"dump.txt\" (", "not a Dash Core wallet file"),
        ("wallet \"away\" (", "No such file or directory"),
        ("wallet \"plain\" (", "its path has a control character: import it by itself"),
    ];
    assert_eq!(lines.len(), 8, "{report}");
    for (line, (start, why)) in lines[2..].iter().zip(failures) {
        assert!(line.starts_with(&format!("  failed: {start}")), "{line}");
        assert!(line.contains(why), "{line}");
    }
    assert!(!report.contains('\u{1b}'));
    assert!(before == files(&core));
}

#[test]
fn nothing_is_written_where_the_wallets_are_read() {
    let home = tempfile::tempdir().unwrap();
    let core = core_datadir(home.path());
    let far = home.path().join("disk/far");
    std::os::unix::fs::symlink(&far, home.path().join("link")).unwrap();
    let before = [files(&core), files(&home.path().join("disk"))];
    for ours in [far.clone(), core.join("regtest/wallets"), home.path().join("link")] {
        let _ = std::fs::create_dir(ours.join("new"));
        let refusal =
            refused(tool(&ours.join("new"), &["import-core", core.to_str().unwrap()], ""));
        assert!(refusal.contains(", which this command only reads."), "{refusal}");
        let _ = std::fs::remove_dir(ours.join("new"));
    }
    let after = [files(&core), files(&home.path().join("disk"))];
    assert!(before.iter().zip(&after).all(|(before, after)| before.keys().eq(after.keys())));
}

#[test]
fn a_new_passphrase_is_not_taken_from_a_pipe_for_all() {
    let home = tempfile::tempdir().unwrap();
    let core = core_datadir(home.path());
    let ours = home.path().join("ours");
    std::fs::create_dir(&ours).unwrap();
    let [described, sealed] = ["desc-encrypted", "bdb-encrypted"].map(passphrase_of);
    let args = ["-encrypt=1", "import-core", core.to_str().unwrap()];
    let said = tool(&ours, &args, &format!("{described}\n{sealed}\nnew\n"));
    let report = String::from_utf8(said.stdout).unwrap();
    assert!(report.contains("\nImported 2 of 7 wallets of "), "{report}");
    let refusal = "): its new passphrase must be typed at a terminal, unless";
    assert_eq!(report.matches(refusal).count(), 4, "{report}");
}

#[test]
fn what_is_typed_between_two_prompts_is_not_shown_or_taken() {
    let home = tempfile::tempdir().unwrap();
    let core = core_datadir(home.path());
    let ours = home.path().join("ours");
    std::fs::create_dir(&ours).unwrap();
    let args = ["import-core", core.to_str().unwrap()];
    let [described, sealed] = ["desc-encrypted", "bdb-encrypted"].map(passphrase_of);
    let (said, shown) = at_a_terminal(&ours, &args, |child, screen| {
        // One more line than there are prompts before the next wallet's.
        screen.write_all(format!("{described}\nahead\n").as_bytes()).unwrap();
        let mut asked = child.stderr.take().unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut text = Vec::new();
            let mut byte = [0];
            while asked.read(&mut byte).unwrap() > 0 {
                text.push(byte[0]);
                if text.ends_with(b"(\"sub/sealed\"): ") {
                    tell.send(()).unwrap();
                }
            }
        });
        let begun = Instant::now();
        while told.try_recv().is_err() {
            assert!(begun.elapsed() < Duration::from_secs(300), "no second prompt");
            screen.write_all(b"x").unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
        // The keys since the prompt are taken back.
        screen.write_all(format!("\u{15}{sealed}\n").as_bytes()).unwrap();
        reader.join().unwrap();
    });
    assert_eq!(shown, "$");
    let report = String::from_utf8(said.stdout).unwrap();
    assert!(report.contains("\nImported 6 of 7 wallets of "), "{report}");
}

#[test]
fn ctrl_c_between_two_prompts_ends_the_import_of_all() {
    let home = tempfile::tempdir().unwrap();
    let core = core_datadir(home.path());
    let ours = home.path().join("ours");
    std::fs::create_dir(&ours).unwrap();
    let args = ["import-core", core.to_str().unwrap()];
    let typed = format!("{}\n\u{3}", passphrase_of("desc-encrypted"));
    let (said, _) = typed_at_a_prompt(&ours, &args, typed.as_bytes(), || ());
    let report = String::from_utf8(said.stdout).unwrap();
    assert!(report.contains("\nImported 1 of 7 wallets of "), "{report}");
    assert_eq!(report.matches("): interrupted\n").count(), 5, "{report}");
}

#[test]
fn ctrl_c_while_a_wallet_is_made_ends_the_program() {
    use std::os::unix::process::ExitStatusExt as _;
    let home = tempfile::tempdir().unwrap();
    let core = core_datadir(home.path());
    let ours = home.path().join("ours");
    std::fs::create_dir(&ours).unwrap();
    let args = ["import-core", core.to_str().unwrap()];
    let (said, shown) = at_a_terminal(&ours, &args, |_, screen| {
        writeln!(screen, "{}", passphrase_of("desc-encrypted")).unwrap();
        let begun = Instant::now();
        // The terminal takes its keys again, and shows none.
        loop {
            let modes = tcgetattr(&*screen).unwrap().local_modes;
            if modes.contains(LocalModes::ISIG) {
                assert!(!modes.contains(LocalModes::ECHO));
                break;
            }
            assert!(begun.elapsed() < Duration::from_secs(60), "still at the prompt");
            std::thread::sleep(Duration::from_millis(1));
        }
        screen.write_all(b"\x03").unwrap();
    });
    assert_eq!(said.status.signal(), Some(rustix::process::Signal::INT.as_raw()));
    assert!(!shown.contains(&passphrase_of("desc-encrypted")), "{shown}");
    let report = String::from_utf8(said.stdout).unwrap();
    assert!(!report.contains("Imported "), "{report}");
}

/// A directory of Core's without a wallet, with these settings.
fn settings_alone(home: &Path, conf: &str) -> PathBuf {
    let core = home.join("core");
    std::fs::create_dir_all(core.join("regtest/wallets")).unwrap();
    std::fs::create_dir_all(core.join("regtest/blocks")).unwrap();
    std::fs::create_dir_all(home.join("ours")).unwrap();
    if !conf.is_empty() {
        put(&core.join("dash.conf"), conf);
    }
    core
}

fn refusal_of_all(home: &Path, core: &Path) -> String {
    refused(tool(&home.join("ours"), &["import-core", core.to_str().unwrap()], ""))
}

fn fifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

fn sparse(path: &Path, start: &[u8]) {
    put(path, start);
    OpenOptions::new().write(true).open(path).unwrap().set_len(1 << 40).unwrap();
}

#[test]
fn settings_that_are_no_small_file_are_refused() {
    let small = "larger than 4194304 bytes";
    let case = |conf: &str, make: &dyn Fn(&Path), why: &str| {
        let home = tempfile::tempdir().unwrap();
        let core = settings_alone(home.path(), conf);
        make(&core);
        let refusal = refusal_of_all(home.path(), &core);
        assert!(refusal.contains(why), "{refusal}");
    };
    case("", &|core| fifo(&core.join("dash.conf")), "dash.conf: not a regular file");
    case("includeconf=more\n", &|core| fifo(&core.join("more")), "more: not a regular file");
    case("includeconf=/dev/zero\n", &|_| (), "/dev/zero: not a regular file");
    case("", &|core| sparse(&core.join("dash.conf"), b""), small);
    case("includeconf=more\n", &|core| sparse(&core.join("more"), b""), small);
    case("", &|core| sparse(&core.join("regtest/settings.json"), b"{"), small);
    case("", &|core| fifo(&core.join("regtest/settings.json")), "not a regular file");
    for file in ["dash.conf", "regtest/settings.json"] {
        let nowhere = |core: &Path| {
            let _ = std::fs::remove_file(core.join(file));
            std::os::unix::fs::symlink("nowhere", core.join(file)).unwrap();
        };
        case("", &nowhere, &format!("{file}: No such file"));
    }
}

#[test]
fn a_file_that_is_too_large_for_a_wallet_is_not_read() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("wallet.dat");
    sparse(&file, &std::fs::read(fixture("bdb-hd.dat")).unwrap()[..4096]);
    let args = ["-wallet=new", "import-core", file.to_str().unwrap()];
    let refusal = refused(tool(home.path(), &args, ""));
    assert!(refusal.contains("the wallet file is larger than 1073741824 bytes"), "{refusal}");
}

#[test]
fn names_and_lines_of_the_source_do_nothing_to_the_terminal() {
    const BAD: &str = "x\u{1b}[2K\u{202e}y";
    let clean = |said: &str| {
        assert!(!said.contains(['\u{1b}', '\u{202e}']), "{said:?}");
        assert!(said.contains("x\\u{1b}[2K\\u{202e}y"), "{said:?}");
    };
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    for conf in [format!("walletdir=/{BAD}\n"), format!("includeconf={BAD}\n")] {
        let conf = format!("[regtest]\n{conf}");
        clean(&refusal_of_all(home, &settings_alone(home, &conf)));
    }
    // By a link or an option each file of settings can be any file.
    let core = settings_alone(home, "includeconf=other\n");
    put(&home.join("any"), "server=1\nroot:secret\n");
    put(&core.join("other"), "server=1\nroot:secret\n");
    let refusal = refusal_of_all(home, &core);
    assert!(refusal.ends_with("parse error on line 2 of other\n"), "{refusal}");
    let linked = settings_alone(&home.join("linked"), "");
    std::os::unix::fs::symlink(home.join("any"), linked.join("dash.conf")).unwrap();
    let refusal = refusal_of_all(home, &linked);
    assert!(refusal.ends_with("/dash.conf\n") && !refusal.contains("secret"), "{refusal}");
    for json in ["\"secret\"", "{\"secret\": 1, \"secret\": 2}"] {
        put(&home.join("json"), json);
        let conf = format!("settings={}\n", home.join("json").display());
        let refusal = refusal_of_all(home, &settings_alone(&home.join("named"), &conf));
        assert!(refusal.contains("json") && !refusal.contains("secret"), "{refusal}");
    }
    put(&core.join("other"), format!("includeconf={BAD}\n"));
    clean(&refusal_of_all(home, &core));

    // The directory that a link leads to.
    let far = home.join(BAD);
    put_wallet(&far.join("wallet.dat"), "bdb-hd");
    std::fs::create_dir(far.join(".walletlock")).unwrap();
    std::fs::create_dir(core.join("regtest/wallets/linked")).unwrap();
    let link = core.join("regtest/wallets/linked/wallet.dat");
    std::os::unix::fs::symlink(far.join("wallet.dat"), link).unwrap();
    put(&core.join("dash.conf"), "");
    let taken = "wallet.dat-journal";
    put_wallet(&core.join("regtest/wallets").join(taken).join("wallet.dat"), "bdb-hd");
    let said = tool(&home.join("ours"), &["import-core", core.to_str().unwrap()], "");
    let report = String::from_utf8(said.stdout).unwrap();
    clean(&report);
    assert!(report.contains("\"wallet.dat-journal\" is that of a file of the node's"), "{report}");
    assert_eq!(said.status.code(), Some(1));

    // The path of a wallet that is imported.
    let file = far.join("wallet.dat");
    std::fs::remove_dir(far.join(".walletlock")).unwrap();
    clean(&done(tool(home, &["-wallet=new", "import-core", file.to_str().unwrap()], "")));

    let ours = home.join("regtest/.lock");
    let said = refused(tool(home, &["-wallet=lock", "import-core", ours.to_str().unwrap()], ""));
    assert!(said.contains("is a lock file"), "{said}");
}

#[test]
fn a_wallet_that_is_written_is_told_as_written() {
    if !Path::new("/dev/full").exists() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let full = || OpenOptions::new().write(true).open("/dev/full").unwrap();
    let ours = home.path().join("ours");
    std::fs::create_dir(&ours).unwrap();
    let core = core_datadir(home.path());
    let run = |args: &[&str]| {
        let said = command(&ours, args, Stdio::null()).stdout(full()).output().unwrap();
        assert_eq!(said.status.code(), Some(1));
        String::from_utf8(said.stderr).unwrap()
    };
    let file = fixture("bdb-hd.dat");
    let said = run(&["-wallet=one", "import-core", file.to_str().unwrap()]);
    assert!(said.starts_with("Error: the wallet is written, but the report"), "{said}");
    load(&ours, "one");
    let said = run(&["import-core", core.to_str().unwrap()]);
    assert!(said.starts_with("Imported 4 of 7 wallets of "), "{said}");
    assert!(said.contains("\n  imported: wallet \"watch\"\n"), "{said}");
    assert!(said.contains("\nError: the list above could not be written"), "{said}");
    load(&ours, "watch");
}
