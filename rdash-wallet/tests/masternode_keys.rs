//! `masternodekeys` against the values of the mobile wallets. Mainnet: dashj's
//! `AuthenticationGroupExtensionTest.keyTest` (420b9d3473), which Dash Wallet for Android runs on.
//! Testnet: the registration of DashSync's `DSProviderTransactionsTests` (d3c1497a7b), which Dash
//! Wallet for iOS runs on. Both are of the same phrase.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const PHRASE: &str =
    "enemy check owner stumble unaware debris suffer peanut good fabric bleak outside";

/// Of `PHRASE` on mainnet. dashj's test does not have the operator's public key in the basic form,
/// which differs from the legacy one in the three bits before the coordinate.
const PUBLIC: &str = "\
Masternode keys 0
=================
Owner address: XpPxDdCV5is57YvZyDejDchDH4GjUHrBc8
Owner public key: 03877e1b244bea3d8428bb1d295b1a17a7970ed0c11b735b07536ef2e48b77c0fc
Voting address: XbcgsvqyH7FGYCcQ7wTL9MXTgUpADsrq6J
";
const OPERATOR: &str = "\
Operator public key: \
aefa464e7d58cfd90f3bb1bac18598928ffc7c112d4c64455c0ec72915fcab770a402c439ccc728288f3369ebbd530a5
Operator public key (legacy): \
8efa464e7d58cfd90f3bb1bac18598928ffc7c112d4c64455c0ec72915fcab770a402c439ccc728288f3369ebbd530a5
Platform node ID: c9bbba6a3ad5e87fb11af4f10458a52d3160259c
Platform public key: 08e2698fdcaa0af8416966ba9349b0c8dfaa80ed7f4094e032958a343e45f4b6
";
const SECRET: &str = "\
Owner secret key: XHijNmcUwgsGNYqyXbF9FRAern3PVSe6TkR8w7NwPEByVbUnztFG
Voting secret key: XFUtHmbYJdzBFzUxLuZLJAWkCjrTAUFMtBtweVQwtPnF6mYMiXjc
Operator secret key (masternodeblsprivkey): \
0461b8370ac28e7d7c453ab769d6edc97e9a79e400ae100bfbbf7ea9d834fd2c
Platform secret key: 7898dbaa7ab9b550e3befcd53dc276777ffc8a27124f830c04e17fcf74b9e071
Platform secret key (Tenderdash node_key.json): \
eJjbqnq5tVDjvvzVPcJ2d3/8iicST4MMBOF/z3S54HEI4mmP3KoK+EFpZrqTSbDI36qA7X9AlOAylYo0PkX0tg==
";
const HINT: &str = "The secret keys are printed with -showsecrets.\n";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../dash-coreimport/tests/data/wallet").join(name)
}

fn tool(home: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rdash-wallet"))
        .arg(format!("-datadir={}", home.display()))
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
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}

/// Every file below `home`, with what is in it.
fn files(home: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut below = vec![home.to_owned()];
    while let Some(dir) = below.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => below.push(path),
                false => drop(files.insert(path.clone(), std::fs::read(path).unwrap())),
            }
        }
    }
    files
}

fn import_phrase(home: &Path, options: &[&str], phrase: &str, typed: &str) {
    let args = [options, &["import-mnemonic"]].concat();
    done(tool(home, &args, &format!("{phrase}\n{typed}\n")));
}

fn shows_no_secret(text: &str) {
    for line in SECRET.lines() {
        let secret = line.rsplit(' ').next().unwrap();
        assert!(secret.len() > 50 && !text.contains(secret), "{line}");
    }
}

#[test]
fn the_keys_are_those_of_the_mobile_wallets() {
    let home = tempfile::tempdir().unwrap();
    import_phrase(home.path(), &["-wallet=main"], PHRASE, "");
    let before = files(home.path());
    let shown = done(tool(home.path(), &["-wallet=main", "masternodekeys"], ""));
    let voting = shown.strip_prefix(PUBLIC).and_then(|rest| rest.split_once('\n'));
    let (voting, rest) = voting.unwrap_or_else(|| panic!("{shown}"));
    assert!(voting.starts_with("Voting public key: 0"), "{shown}");
    assert_eq!(rest, format!("{OPERATOR}\n{HINT}"));
    shows_no_secret(&shown);
    let args = ["-wallet=main", "-showsecrets", "masternodekeys", "0", "2"];
    let all = done(tool(home.path(), &args, ""));
    let first = format!("{}{SECRET}\n", &shown[..shown.len() - HINT.len() - 1]);
    let second = all.strip_prefix(&first).unwrap_or_else(|| panic!("{all}"));
    assert!(second.starts_with("Masternode keys 1\n=================\nOwner address: X"));
    shows_no_secret(second);
    let args = ["-wallet=main", "-showsecrets", "masternodekeys", "1"];
    assert_eq!(done(tool(home.path(), &args, "")), second);
    assert!(files(home.path()) == before, "a file has changed");

    import_phrase(home.path(), &["-testnet", "-wallet=test"], PHRASE, "");
    let shown = done(tool(home.path(), &["-testnet", "-wallet=test", "masternodekeys"], ""));
    for line in [
        "Owner address: yRxHYGLf9G4UVYdtAoB2iAzR3sxxVaZB6y",
        "Voting address: yfbxyP4ctRJR1rs3A8C3PdXA4Wtcrw7zTi",
        "Operator public key (legacy): 157b10706659e25eb362b5d902d809f9160b1688e201ee6e94b40f9b5062d7\
         074683ef05a2d5efb7793c47059c878dfa",
    ] {
        assert!(shown.lines().any(|shown| shown == line), "{line}\n{shown}");
    }
}

#[test]
fn an_encrypted_wallet_asks_for_its_passphrase() {
    let home = tempfile::tempdir().unwrap();
    import_phrase(home.path(), &["-wallet=w", "-encrypt"], PHRASE, "\npass phrase");
    let before = files(home.path());
    for args in
        [&["-wallet=w", "masternodekeys"][..], &["-wallet=w", "-showsecrets", "masternodekeys"]]
    {
        let text = refused(tool(home.path(), args, ""));
        assert_eq!(text, "no input for: Passphrase of the wallet\n");
        let text = refused(tool(home.path(), args, "another\n"));
        assert_eq!(text, "Error: The wallet passphrase entered was incorrect.\n");
        let shown = done(tool(home.path(), args, "pass phrase\n"));
        assert!(shown.starts_with(PUBLIC), "{shown}");
        assert_eq!(shown.contains(SECRET), args.len() == 3);
    }
    assert!(files(home.path()) == before, "a file has changed");
}

/// Against the operator keys of Dash Core's `getnewoperatorkey`, which comes with v24.1.
// Core: v24.1.0-rc.3 src/wallet/test/platformkeys_tests.cpp operator_key_vectors
#[test]
fn the_operator_keys_are_those_of_dash_core() {
    let phrase = "similar behave slot swim scissors throw planet view ghost laugh drift calm";
    let home = tempfile::tempdir().unwrap();
    import_phrase(home.path(), &["-regtest", "-wallet=plain"], phrase, "");
    import_phrase(home.path(), &["-regtest", "-wallet=pass"], phrase, "custom-passphrase");
    let shown = |wallet: &str| {
        let args = ["-regtest", wallet, "-showsecrets", "masternodekeys", "0", "2"];
        done(tool(home.path(), &args, ""))
    };
    let [plain, pass] = ["-wallet=plain", "-wallet=pass"].map(shown);
    let line = |text: &str, name: &str, index: usize| {
        text.lines().filter_map(|line| line.strip_prefix(name)).nth(index).unwrap().to_owned()
    };
    let secret = "Operator secret key (masternodeblsprivkey): ";
    assert_eq!(
        line(&plain, "Operator public key: ", 0),
        "a5776ac29c3f02a57157d05303248615ce4676a8fc06e61602ecc5cf3d6c0ecbf6a438edd5b6f3d51941cea51894065b"
    );
    assert_eq!(
        [line(&plain, secret, 0), line(&plain, secret, 1), line(&pass, secret, 0)],
        [
            "60a5ae2824bf8dcd7b37b751b73ba419d0ebfe6f6f58aaf6a26eaa9ec43fd686",
            "51a5ec2e84ef20a7ab8cb6b7d591711604973abc2528ebb7cd2ae835833eb1c5",
            "6ab36f50b340904e85d52fbab8223459b1d0b415ac950d7c02eb2b1503d808a4",
        ]
    );
}

/// Dash Core's own wallets against wallets of their phrases, whose seed is made again: a legacy one,
/// whose seed is stored, and a migrated one, which has only the master key and the phrase.
#[test]
fn wallets_of_dash_core_have_the_keys_of_their_phrases() {
    let home = tempfile::tempdir().unwrap();
    for (name, has_passphrase) in [("bdb-hd", true), ("desc-migrated", false)] {
        let truth = std::fs::read(fixture(&format!("{name}.json"))).unwrap();
        let truth: Value = serde_json::from_slice(&truth).unwrap();
        let text = |field: &str| truth[field].as_str().unwrap();
        assert_eq!(!text("mnemonic_passphrase").is_empty(), has_passphrase);
        let file = fixture(&format!("{name}.dat"));
        let [old, new] = ["old", "new"].map(|which| format!("-wallet={name}-{which}"));
        let args = ["-regtest", &old, "import-core", file.to_str().unwrap()];
        assert!(tool(home.path(), &args, "").status.success());
        let options = ["-regtest", &new];
        import_phrase(home.path(), &options, text("mnemonic"), text("mnemonic_passphrase"));
        let [old, new] = [&old, &new].map(|wallet| {
            let args = ["-regtest", wallet, "-showsecrets", "masternodekeys", "3"];
            done(tool(home.path(), &args, ""))
        });
        assert!(old.starts_with("Masternode keys 3\n"));
        assert_eq!(old, new, "{name}");
    }
}

#[test]
fn what_cannot_be_shown_is_refused() {
    let home = tempfile::tempdir().unwrap();
    import_phrase(home.path(), &["-regtest", "-wallet=w"], PHRASE, "");
    let refusal = |args: &[&str]| {
        refused(tool(home.path(), &[&["-regtest", "-wallet=w"], args].concat(), ""))
    };
    for (operands, text) in [
        (&["x"][..], "Invalid index 'x'"),
        (&["-1"], "Invalid index '-1'"),
        (&["0", "y"], "Invalid count 'y'"),
        (&["0", "0"], "The count is not in the range of 1 to 100"),
        (&["0", "101"], "The count is not in the range of 1 to 100"),
        (&["2147483648"], "The last index is above 2147483647"),
        (&["2147483647", "2"], "The last index is above 2147483647"),
        (&["4294967295", "100"], "The last index is above 2147483647"),
        (&["0", "1", "2"], "masternodekeys takes [<index> [<count>]]"),
    ] {
        let args = [&["masternodekeys"], operands].concat();
        assert_eq!(refusal(&args), format!("Error: {text}\n"));
    }
    let shown =
        done(tool(home.path(), &["-regtest", "-wallet=w", "masternodekeys", "2147483647"], ""));
    assert!(
        shown.starts_with("Masternode keys 2147483647\n==========================\n"),
        "{shown}"
    );
    assert_eq!(
        refusal(&["-showsecrets", "info"]),
        "The -showsecrets option can only be used with the 'masternodekeys' command.\n"
    );

    let keys = |name: &str| {
        let wallet = format!("-wallet={name}");
        refused(tool(home.path(), &["-regtest", &wallet, "-showsecrets", "masternodekeys"], ""))
    };
    let missing = "Error: There is no wallet of rdashd's with the name \"none\". One of Dash \
                   Core's has to be imported first, with import-core\n";
    assert_eq!(keys("none"), missing);
    // Loose keys only; the seed of `sethdseed`, a key of 32 bytes; descriptors of a master key without
    // its seed; no secret keys.
    for name in ["bdb-nonhd", "bdb-hdseed", "desc-nomnemonic", "desc-watch"] {
        let (wallet, file) = (format!("-wallet={name}"), fixture(&format!("{name}.dat")));
        let args = ["-regtest", &wallet, "import-core", file.to_str().unwrap()];
        assert!(tool(home.path(), &args, "").status.success());
        let text = format!(
            "Error: The wallet \"{name}\" has no recovery phrase or seed that masternode keys are \
             made of\n"
        );
        assert_eq!(keys(name), text);
    }
}
