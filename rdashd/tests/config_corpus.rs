//! NODE-03: a configuration corpus on rdashd and on dashd v24. Both get the same command line and
//! the same `dash.conf`, and must exit with the same code and the same stderr.
//!
//! The options are dashd's as rdashd's init registers them, hidden ones included, and must hold
//! every option of the oracle's own `-help-debug`. Every run ends with `-bind=foo`: an accepted configuration goes through
//! the whole of init and stops at that bind, and a refused one stops at its own error before it.
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use dash_args::{ArgsManager, Program};
use dash_params::{ChainParamsBuilder, Network, Release};

use common::core_cache::copy_tree;
use common::{
    RDASHD, RetainedHome, RpcNode, command, datadir_arg, debug_log, find_dashd, finish, free_port,
    private_dir, read, stderr,
};

/// Options without a comparable run: those that print and end, detach or write to the terminal,
/// the `-bind` the runs use themselves, `-stopafterblockimport`, whose stop races that bind, and
/// `-natpmp`, whose thread in dashd can take minutes to stop on a host without a gateway.
const LEFT_OUT: &[&str] = &[
    "-?",
    "-h",
    "-help",
    "-help-debug",
    "-version",
    "-printcrashinfo",
    "-daemon",
    "-daemonwait",
    "-printtoconsole",
    "-bind",
    "-stopafterblockimport",
    "-natpmp",
];

/// What the runs end with when the configuration is accepted.
const ACCEPTED: &str = "Error: Cannot resolve -bind address: 'foo'\n";

/// One configuration: arguments, and the files of the data directory.
#[derive(Clone, Default)]
struct Case {
    name: String,
    args: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
    /// Ends without the runs' `-bind=foo`.
    own_bind: bool,
    /// Runs without `-datadir`: the files are in the default one, `$HOME/.dashcore`, for which
    /// rdashd has `$HOME/.rdashcore`.
    default_datadir: bool,
}

impl Case {
    /// Whether the case names `option`, in its arguments or in a file.
    fn names(&self, option: &str) -> bool {
        let negated = format!("no{option}");
        let named = |text: &str| {
            text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == option || w == negated)
        };
        self.args.iter().any(|arg| named(arg))
            || self.files.iter().any(|(_, text)| named(&String::from_utf8_lossy(text)))
    }

    fn write_files(&self, home: &Path, datadir: &Path) {
        for (name, content) in &self.files {
            let path = match name.strip_prefix("~/") {
                Some(name) => home.join(name),
                None => datadir.join(name),
            };
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
    }

    /// The run's arguments after the data directory.
    fn arguments(&self, ports: [u16; 2]) -> Vec<String> {
        // The command line goes before the files, so an option the case names is left to it.
        let mut args: Vec<String> = [("dns", 0), ("port", ports[0]), ("rpcport", ports[1])]
            .into_iter()
            .filter(|(option, _)| !self.names(option))
            .map(|(option, value)| format!("-{option}={value}"))
            .collect();
        args.extend(self.args.iter().cloned());
        if !self.own_bind {
            args.push("-bind=foo".into());
        }
        args
    }
}

fn end_of(binary: &Path, home: &Path, args: &[String]) -> Output {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Relative paths in a value are the run's own.
    let child = command(binary, home, &args)
        .current_dir(home)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child)
}

/// The path and text of every settings file below `dir`, whatever `-settings` names it, sorted. An
/// empty `banlist.json` stays out: dashd writes one, by itself or at some errors of its init,
/// where rdashd has not begun it.
// Core: banman.cpp:16-44
fn json_files(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(json_files(&path));
            continue;
        }
        let mut start = Vec::new();
        std::fs::File::open(&path).unwrap().take(1 << 20).read_to_end(&mut start).unwrap();
        let json: Option<serde_json::Value> = serde_json::from_slice(&start).ok();
        let object = json.as_ref().is_some_and(serde_json::Value::is_object);
        let no_bans = path.ends_with("banlist.json")
            && json.is_some_and(|list| list["banned_nets"] == serde_json::json!([]));
        if (object || path.extension().is_some_and(|e| e == "json")) && !no_bans {
            found.push(format!("{}: {:?}\n", path.display(), String::from_utf8_lossy(&start)));
        }
    }
    found.sort();
    found
}

/// Below `$HOME`: dashd's default data directory, and rdashd's.
const DEFAULT_DATADIRS: [&str; 2] = if cfg!(target_os = "macos") {
    ["Library/Application Support/DashCore", "Library/Application Support/RDashCore"]
} else {
    [".dashcore", ".rdashcore"]
};

/// Taken by the cases that set the RPC port, since their two nodes may name the same one.
static OWN_RPC_PORT: Mutex<()> = Mutex::new(());

/// The exit code, the stderr and every settings file the run left, with the run's paths as
/// `$DATADIR` and `$HOME`.
type Outcome = (Option<i32>, String, String);

fn run(binary: &Path, case: &Case, ports: [u16; 2]) -> Outcome {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let datadir = if case.default_datadir {
        home.join(DEFAULT_DATADIRS[usize::from(binary == Path::new(RDASHD))])
    } else {
        tmp.path().join("dd")
    };
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&datadir).unwrap();
    case.write_files(&home, &datadir);
    let mut args = Vec::new();
    if !case.default_datadir {
        args.push(datadir_arg(&datadir));
    }
    args.extend(case.arguments(ports));
    let out = end_of(binary, &home, &args);
    let shown = |text: &str| {
        text.replace(&datadir.display().to_string(), "$DATADIR")
            .replace(&home.display().to_string(), "$HOME")
            .replace(&tmp.path().display().to_string(), "$TMP")
            .replace(&format!("$HOME/{}", DEFAULT_DATADIRS[1]), "$HOME/$DEFAULT")
            .replace(&format!("$HOME/{}", DEFAULT_DATADIRS[0]), "$HOME/$DEFAULT")
            .replace("Dash Core", "rdashd")
    };
    let errors = without_cpp_exception_text(&shown(&stderr(&out)));
    (out.status.code(), errors, shown(&json_files(tmp.path()).concat()))
}

/// Core names the C++ type of an exception that ends init, and adds how to decode its stack, or
/// that the build has no debug information, and an empty line. rdashd prints the message only.
// Core: stacktraces.cpp GetPrettyExceptionStr
fn without_cpp_exception_text(text: &str) -> String {
    let decodes = |l: &str| {
        l.starts_with("No debug information available for stacktrace.")
            || l.starts_with("dashd -printcrashinfo=")
    };
    let kept: String = text
        .lines()
        .filter(|l| !decodes(l))
        .map(|l| match l.split_once(", what=\"") {
            Some((kind, what)) if kind.starts_with("Exception: type=") => {
                what.strip_suffix('"').unwrap_or(what)
            }
            _ => l,
        })
        .flat_map(|l| [l, "\n"])
        .collect();
    match kept.strip_suffix("\n\n") {
        Some(message) if text.lines().any(decodes) => format!("{message}\n"),
        _ => kept,
    }
}

/// Runs every case on both, a few at a time, and returns `(case, dashd's outcome, rdashd's)`.
fn both(dashd: &Path, cases: &[Case]) -> Vec<(String, Outcome, Outcome)> {
    each(cases, |case, ports| (run(dashd, case, ports), run(Path::new(RDASHD), case, ports)))
}

/// `runs` of every case, a few at a time.
fn each<T: Send>(
    cases: &[Case],
    runs: impl Fn(&Case, [u16; 2]) -> (T, T) + Sync,
) -> Vec<(String, T, T)> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(4, usize::from).clamp(4, 12);
    let mut results: Vec<(usize, T, T)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(case) = cases.get(i) else {
                            return done;
                        };
                        let ports = [free_port(), free_port()];
                        let _one_at_a_time = case
                            .names("rpcport")
                            .then(|| OWN_RPC_PORT.lock().unwrap_or_else(PoisonError::into_inner));
                        let (core, ours) = runs(case, ports);
                        done.push((i, core, ours));
                    }
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    results.sort_by_key(|r| r.0);
    results.into_iter().map(|(i, core, ours)| (cases[i].name.clone(), core, ours)).collect()
}

fn assert_same<T: PartialEq + std::fmt::Debug>(results: &[(String, T, T)]) {
    let differ: Vec<String> = results
        .iter()
        .filter(|(_, core, ours)| core != ours)
        .map(|(case, core, ours)| format!("{case}:\n  dashd  {core:?}\n  rdashd {ours:?}"))
        .collect();
    assert!(differ.is_empty(), "{} of {}:\n{}", differ.len(), results.len(), differ.join("\n"));
}

/// Every option of dashd, with its dash.
fn options(dashd: &Path) -> Vec<String> {
    let registry = ArgsManager::new();
    Program::Dashd.setup_args(&registry);
    let options: BTreeSet<String> =
        registry.registered_args().into_iter().map(|arg| arg.name).collect();
    let home = tempfile::tempdir().unwrap();
    let help = command(dashd, home.path(), &["-help-debug"]).output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    let listed: BTreeSet<String> = help
        .lines()
        .filter_map(|l| l.strip_prefix("  -"))
        .map(|l| format!("-{}", l.split(['=', ' ', '[', ',']).next().unwrap()))
        .collect();
    assert!(listed.len() > 240, "{} options", listed.len());
    let missing: Vec<_> = listed.difference(&options).collect();
    assert!(missing.is_empty(), "dashd's options that rdashd does not register: {missing:?}");
    options.into_iter().filter(|o| !LEFT_OUT.contains(&o.as_str())).collect()
}

fn is_chain(option: &str) -> bool {
    ["-regtest", "-testnet", "-devnet", "-chain"].contains(&option)
}

fn on_the_command_line(option: &str, form: String) -> Case {
    let mut args = vec![form.clone()];
    if !is_chain(option) {
        args.insert(0, "-regtest".into());
    }
    Case {
        name: form,
        args,
        files: Vec::new(),
        ..Case::default()
    }
}

fn in_the_file(text: &str) -> Case {
    Case {
        name: text.replace('\n', "|"),
        args: vec!["-regtest".into()],
        files: vec![("dash.conf".into(), text.into())],
        ..Case::default()
    }
}

/// Every option set in the file's default section on regtest. The network-only ones are ignored
/// there with dashd's warning or refused with its error, and the others apply.
#[test]
fn every_option_in_the_default_section_does_what_it_does_on_dashd() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    assert_same(&both(&dashd, &default_section_cases(&dashd)));
}

fn default_section_cases(dashd: &Path) -> Vec<Case> {
    options(dashd).iter().map(|option| in_the_file(&format!("{}=1\n", &option[1..]))).collect()
}

/// Every option in the forms a command line and a file take: about 2,600 configurations. Left out
/// are [`LEFT_OUT`] and the two values named below, whose outcome in Core is a crash or a race.
#[test]
#[ignore = "about 5,000 short runs; run it with --ignored"]
fn every_option_in_every_form_does_what_it_does_on_dashd() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let mut cases = Vec::new();
    for option in options(&dashd) {
        let name = &option[1..];
        for form in [
            option.clone(),
            format!("{option}="),
            format!("{option}=0"),
            format!("{option}=1"),
            format!("{option}=-1"),
            format!("{option}=abc"),
            format!("-no{name}"),
        ] {
            // `-mocktime=-1` fails an assertion in Core, and rdashd reports an init error.
            // `-stopatheight=-1` asks for a shutdown right after the genesis block wakes init,
            // which may or may not see it before it reads `-bind` (init.cpp:2579-2593 at v24.0.7).
            if !["-mocktime=-1", "-stopatheight=-1"].contains(&form.as_str()) {
                cases.push(on_the_command_line(&option, form));
            }
        }
        for line in [format!("{name}=1"), format!("{name}=abc"), format!("no{name}=1")] {
            cases.push(in_the_file(&format!("[regtest]\n{line}\n")));
        }
    }
    assert_same(&both(&dashd, &cases));
}

/// Malformed and unusual files: what stops the node, what it warns about, and what it ignores.
#[test]
fn malformed_files_do_what_they_do_on_dashd() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    assert_same(&both(&dashd, &file_cases()));
}

fn file_cases() -> Vec<Case> {
    // The version string's length counts the product's name, which differs.
    let long = format!("rpcuser={}\nport=0\n", "a".repeat(100_000));
    let files: &[&[u8]] = &[
        b"",
        b"\n\n   \n\t\n",
        b"# only a comment",
        b"server=1 # a comment\r\nlisten=0\r\n",
        b"nono\n",
        b"nolisten\n",
        b"server\n",
        b"server=1\n\nlisten 0\n",
        b"-server=1\n",
        b"=1\n",
        b"=\n",
        b"server=\n",
        b"  server  =  1  \n",
        b"server==1\n",
        b"rpcuser=u\nrpcpassword=some#pass\n",
        b"rpcuser=u\nregtest.rpcpassword=some#pass\n",
        b"rpcuser=u\n[main]\nrpcpassword=some#pass\n",
        b"rpcpassword=p # a comment\n",
        b"conf=other.conf\n",
        b"[regtest]\nconf=other.conf\n",
        b"regtest.conf=other.conf\n",
        b"unknownoption=1\n",
        b"[regtest]\nunknownoption=1\n",
        b"regtest.unknownoption=1\n",
        b"[testnot]\nserver=1\n",
        b"[testnet]\nserver=1\n",
        b"testnot.server=1\n",
        b"regtest.testnet.server=1\n",
        b"[]\nserver=1\n",
        b"[regtest\nserver=1\n",
        b"regtest]\nserver=1\n",
        b"[ regtest ]\nserver=1\n",
        b"[regtest] # a comment\nport=0\n",
        b"[regtest]\n[main]\n[regtest]\nport=0\n",
        b"port=0\n",
        b"regtest.port=0\n",
        b"main.port=0\n",
        b"[regtest]\nport=0\nport=1234\n",
        b"[regtest]\nsporkaddr=nonsense\nsporkaddr=other\n",
        b"[regtest]\nnosporkaddr=1\n",
        b"wallet=foo\n",
        b"addnode=127.0.0.1\nconnect=127.0.0.1\n",
        b"testnet=1\n",
        b"testnet=1\nregtest=1\n",
        b"[regtest]\ntestnet=1\n",
        b"chain=foo\n",
        b"[main]\nchain=foo\n",
        b"datadir=missing\n",
        b"[regtest]\ndatadir=missing\n",
        b"includeconf=missing.conf\n",
        b"[regtest]\nincludeconf=missing.conf\n",
        b"[main]\nincludeconf=missing.conf\n",
        b"includeconf=\n",
        b"includeconf=.\n",
        b"noincludeconf=1\nincludeconf=missing.conf\n",
        b"includeconf=missing.conf\nnoincludeconf=1\n",
        b"includeconf=other.conf\n",
        b"includeconf=nested.conf\n",
        b"includeconf=dash.conf\n",
        b"includeconf=other.conf\nincludeconf=broken.conf\n",
        b"\xef\xbb\xbfserver=1\n",
        b"# caf\xe9\nserver=1 # caf\xe9\n",
        b"server=1\0\n",
        b"\0\n",
        b"uacomment=a\x07b\n",
        b"server=1\rlisten=0\n",
        b"norpcuser=0\n",
        b"nolisten=0\nlisten=0\n",
        b"nodebug=1\ndebug=abc\n",
        b"debug=abc\nnodebug=1\n",
        b"includeconf=a.conf\nincludeconf=a.conf\n",
        b"settings=\n",
        b"nosettings=1\n",
        long.as_bytes(),
    ];
    let mut cases = Vec::new();
    for file in files {
        let text = String::from_utf8_lossy(&file[..file.len().min(80)]);
        cases.push(Case {
            name: format!("{text:?}"),
            args: vec!["-regtest".into()],
            files: vec![
                ("dash.conf".into(), file.to_vec()),
                ("a.conf".into(), b"uacomment=a\n".to_vec()),
                ("other.conf".into(), b"[regtest]\nport=0\n[other]\n".to_vec()),
                ("nested.conf".into(), b"includeconf=other.conf\n".to_vec()),
                ("broken.conf".into(), b"server=1\nnoserver\n".to_vec()),
            ],
            ..Case::default()
        });
    }
    for args in [
        &["-regtest", "-conf=dash.conf"][..],
        &["-regtest", "-conf=missing.conf"],
        &["-regtest", "-conf=."],
        &["-regtest", "-noconf"],
        &["-regtest", "-conf=", "-allowignoredconf"],
        &["-regtest", "-noincludeconf"],
        &["-regtest", "-includeconf=other.conf"],
        &["-conf=regtest.conf"],
        &["-testnet", "-conf=regtest.conf"],
    ] {
        cases.push(Case {
            name: args.join(" "),
            args: args.iter().map(|a| a.to_string()).collect(),
            files: vec![
                ("dash.conf".into(), b"includeconf=missing.conf\n".to_vec()),
                ("regtest.conf".into(), b"regtest=1\n[regtest]\nport=0\n".to_vec()),
            ],
            ..Case::default()
        });
    }
    cases
}

/// `settings.json`: what is read from it, what stops the node, and what is written back.
#[test]
fn settings_files_do_what_they_do_on_dashd() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    assert_same(&both(&dashd, &settings_cases()));
}

fn settings_cases() -> Vec<Case> {
    let contents = [
        "",
        "{}",
        "{ }\n",
        "{",
        "[]",
        "\"port\"",
        "{} {}",
        r#"{"port": 0}"#,
        r#"{"port": "0"}"#,
        r#"{"port": "0", "port": "1"}"#,
        r#"{"port": ["0", "1"]}"#,
        r#"{"port": {"a": 1}}"#,
        r#"{"server": null, "listen": false, "dns": true}"#,
        r#"{"nolisten": true}"#,
        r#"{"-listen": false}"#,
        r#"{"unknown": 1, "a.b": "\u00e9"}"#,
        r#"{"regtest": {"port": "0"}}"#,
        r#"{"addnode": ["127.0.0.1"], "connect": "127.0.0.1"}"#,
        r#"{"debug": "nosuch"}"#,
        r#"{"onlynet": "nosuch"}"#,
        r#"{"sporkaddr": "nonsense"}"#,
        r#"{"sporkaddr": ["nonsense", "other"]}"#,
        r#"{"sporkaddr": false}"#,
        r#"{"sporkaddr": null}"#,
        r#"{"sporkaddr": [5]}"#,
        r#"{"sporkaddr": 5}"#,
        r#"{"sporkaddr": {"a": 1}}"#,
        r#"{"rpcuser": "u", "rpcpassword": "p#q"}"#,
        r#"{"conf": "other.conf", "includeconf": "other.conf", "datadir": "missing"}"#,
    ];
    let case = |args: &[&str], conf: &str, file: &str, content: &str| Case {
        name: format!("{args:?} {conf:?} {content:?}"),
        args: args.iter().map(|a| a.to_string()).collect(),
        files: vec![("dash.conf".into(), conf.into()), (file.into(), content.into())],
        ..Case::default()
    };
    let mut cases = Vec::new();
    for content in contents {
        cases.push(case(&["-regtest"], "", "regtest/settings.json", content));
    }
    let other = r#"{"sporkaddr": "other"}"#;
    cases.push(case(&["-regtest", "-sporkaddr=nonsense"], "", "regtest/settings.json", other));
    cases.push(case(&["-regtest"], "[regtest]\nsporkaddr=x\n", "regtest/settings.json", other));
    let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let valid = params.spork_address;
    let option = format!("-sporkaddr={valid}");
    let setting = format!(r#"{{"sporkaddr": "{valid}"}}"#);
    cases.push(case(&["-regtest", &option], "", "regtest/settings.json", &setting));
    for content in ["{", r#"{"port": "0"}"#] {
        for (args, conf) in [
            (&["-regtest", "-nosettings"][..], ""),
            (&["-regtest"], "nosettings=1\n"),
            (&["-regtest"], "[regtest]\nport=1\n"),
            (&["-regtest", "-port=1"], ""),
            (&["-regtest", "-settings=missing/s.json"], ""),
            (&["-regtest", "-settings=new.json"], ""),
            (&["-regtest", "-settings="], ""),
            (&["-regtest", "-settings=."], ""),
        ] {
            cases.push(case(args, conf, "regtest/settings.json", content));
        }
        cases.push(case(&["-regtest", "-settings=s.json"], "", "regtest/s.json", content));
        cases.push(case(&["-regtest"], "settings=s.json\n", "regtest/s.json", content));
        cases.push(case(&["-testnet"], "", "testnet3/settings.json", content));
    }
    cases
}

/// `bind` and `datadir`, which the other runs give on the command line, from `dash.conf`.
#[test]
fn the_files_bind_and_datadir_do_what_they_do_on_dashd() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    assert_same(&both(&dashd, &bind_and_datadir_cases()));
}

fn bind_and_datadir_cases() -> Vec<Case> {
    let case = |args: &[&str], conf: &str| Case {
        name: format!("{args:?} {conf:?}"),
        args: args.iter().map(|a| a.to_string()).collect(),
        files: vec![
            ("dash.conf".into(), conf.into()),
            ("~/other/regtest/settings.json".into(), r#"{"debug": "net"}"#.into()),
        ],
        ..Case::default()
    };
    let mut cases = Vec::new();
    // Each has an address that dashd can't resolve or bind, so that the node ends there.
    for (args, conf) in [
        (&["-regtest"][..], "[regtest]\nbind=foo\n"),
        (&["-regtest"], "regtest.bind=foo\n"),
        (&["-regtest"], "[regtest]\nbind=\n"),
        (&["-regtest"], "[regtest]\nbind=foo=onion\n"),
        (&["-regtest"], "[regtest]\nbind=1.2.3.4\n"),
        (&["-regtest"], "[regtest]\nbind=1.2.3.4:5\nbind=foo\n"),
        (&["-regtest"], "[regtest]\nbind=bar\nnobind=1\nbind=foo\n"),
        (&["-regtest", "-bind=1.2.3.4"], "[regtest]\nbind=foo\n"),
        (&[], "bind=foo\n"),
        (&[], "[main]\nbind=foo\n"),
    ] {
        cases.push(Case {
            own_bind: true,
            ..case(args, conf)
        });
    }
    for conf in [
        "datadir=missing\n",
        "datadir=other\n",
        "datadir=\n",
        "nodatadir=1\n",
        "[regtest]\ndatadir=other\n",
        "[main]\ndatadir=missing\n",
    ] {
        cases.push(Case {
            default_datadir: true,
            ..case(&["-regtest"], conf)
        });
    }
    cases
}

/// A byte that is not UTF-8 outside a comment: dashd passes it on in the setting, and rdashd
/// refuses the file, since it could only change the value (BL-1291).
#[test]
fn a_setting_that_is_not_utf_8_is_refused() {
    for file in [&b"uacomment=\xff\xfe\n"[..], b"\xff\xfe=1\n", b"\xff\xfe\n"] {
        let case = Case {
            name: String::new(),
            args: vec!["-regtest".into()],
            files: vec![("dash.conf".into(), file.to_vec())],
            ..Case::default()
        };
        let refusal = "Error: Error reading configuration file: parse error on line 1: \
                       the line is not UTF-8\n";
        let ours = run(Path::new(RDASHD), &case, [free_port(), free_port()]);
        assert_eq!((ours.0, ours.1.as_str()), (Some(1), refusal), "{file:?}");
    }
}

/// The files dashmate writes: a local network's node and a testnet evonode's. Both are accepted.
#[test]
fn dashmates_files_are_accepted_as_on_dashd() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let results = both(&dashd, &dashmate_cases());
    for (case, core, _) in &results {
        assert!(core.1.ends_with(ACCEPTED), "{case}: {core:?}");
    }
    assert_same(&results);
}

fn dashmate_cases() -> Vec<Case> {
    let auth = format!("{}${}", "ab".repeat(16), "cd".repeat(32));
    let operator_key = format!("{:064x}", 1);
    [
        ("local", include_str!("../../dashd-node/tests/fixtures/dashmate/local.conf")),
        (
            "testnet evonode",
            include_str!("../../dashd-node/tests/fixtures/dashmate/testnet-evonode.conf"),
        ),
    ]
    .into_iter()
    .map(|(name, text)| {
        // Their ports are fixed, and another run may hold them.
        let (zmq, rpc) = (free_port().to_string(), format!("rpcport={}", free_port()));
        Case {
            name: name.into(),
            args: Vec::new(),
            files: vec![(
                "dash.conf".into(),
                text.replace("@RPCAUTH@", &auth)
                    .replace("@OPERATOR_KEY@", &operator_key)
                    .replace("@TOR_CONTROL@", "control")
                    .replace("rpcport=20002", &rpc)
                    .replace("rpcport=19998", &rpc)
                    .replace("39998", &zmq)
                    .replace("49998", &zmq)
                    .into(),
            )],
            ..Case::default()
        }
    })
    .collect()
}

/// Where a run ended: its exit code and stderr, with its data directories as `$DATADIR`.
type End = (Option<i32>, String);

/// A stopped dashd's base data directory: mainnet, testnet and regtest at their genesis blocks.
fn core_source(dashd: &Path, base: &Path) {
    std::fs::create_dir_all(base).unwrap();
    for chain in ["main", "test", "regtest"] {
        let args = [
            datadir_arg(base),
            format!("-chain={chain}"),
            "-fastprune".into(),
            "-dns=0".into(),
            format!("-port={}", free_port()),
            format!("-rpcport={}", free_port()),
            "-bind=foo".into(),
        ];
        let out = end_of(dashd, base.parent().unwrap(), &args);
        assert!(stderr(&out).ends_with("'foo'\n"), "{chain}: {}", stderr(&out));
    }
}

/// Options of `dash.conf` that an import answers differently on purpose. It refuses the first two,
/// since it keeps the block files in its own data directory and reindexes them itself. It doesn't
/// compare the source's tip with the clock, which `mocktime` sets before the genesis block; the
/// next start does. It refuses a settings file whose name has no `.json`, since each settings write
/// replaces that file. Nor does it quote a line of an included file, as `broken.conf`.
const IMPORT_DIFFERS: [&str; 4] = ["blocksdir", "reindex-chainstate", "mocktime", "settings"];

/// The configurations of a data directory's own files, taken over by `-importcoredatadir`: the
/// importing start ends as dashd does on that directory, and so does the next one, on what the
/// import left there. The runs without `-datadir` stay out, since dashd then has its files
/// elsewhere, and so do those with `-conf` or `-noconf`: an import then leaves the source's
/// `dash.conf` unread.
#[test]
fn an_import_takes_a_configuration_over_as_dashd_reads_it() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let shared = tempfile::tempdir().unwrap();
    let source = shared.path().join("source");
    core_source(&dashd, &source);
    let mut cases: Vec<Case> = [
        default_section_cases(&dashd),
        file_cases(),
        settings_cases(),
        bind_and_datadir_cases(),
        dashmate_cases(),
    ]
    .concat();
    let own_conf =
        |case: &Case| case.args.iter().any(|arg| arg.starts_with("-conf=") || arg == "-noconf");
    let differs = |case: &Case| IMPORT_DIFFERS.iter().any(|name| case.name == format!("{name}=1|"));
    let count = cases.len();
    cases.retain(|case| !differs(case));
    assert_eq!(count - cases.len(), IMPORT_DIFFERS.len());
    cases.retain(|case| !case.default_datadir && !own_conf(case));
    let count = cases.len();
    cases.retain(|case| !case.name.contains("includeconf=broken.conf"));
    assert_eq!(count - cases.len(), 1);
    let results = each(&cases, |case, ports| {
        let ours = imported(case, ports, &source);
        let core = run(&dashd, case, ports);
        (vec![(core.0, core.1); ours.len()], ours)
    });
    assert_same(&results);
}

/// The importing start of `case`'s files in a copy of `source`, and the start after it if the
/// first one took `dash.conf` over; one that refuses the configuration leaves nothing.
fn imported(case: &Case, ports: [u16; 2], source: &Path) -> Vec<End> {
    let tmp = tempfile::tempdir().unwrap();
    let [home, src, dest] = ["home", "src", "dest"].map(|name| tmp.path().join(name));
    for dir in [&home, &dest] {
        std::fs::create_dir_all(dir).unwrap();
    }
    copy_tree(source, &src);
    case.write_files(&home, &src);
    let start = |import: bool| -> End {
        let mut args = vec![datadir_arg(&dest)];
        if import {
            args.push(format!("-importcoredatadir={}", src.display()));
        }
        args.extend(case.arguments(ports));
        let out = end_of(Path::new(RDASHD), &home, &args);
        let mut errors = stderr(&out);
        for (dir, name) in [
            (&src, "$DATADIR"),
            (&dest, "$DATADIR"),
            (&home, "$HOME"),
            (&tmp.path().to_owned(), "$TMP"),
        ] {
            errors = errors.replace(&dir.display().to_string(), name);
        }
        let notice = "Warning: The first start with -importcoredatadir takes over the options";
        let kept = errors.replace("Dash Core", "rdashd");
        let kept: String =
            kept.split_inclusive('\n').filter(|line| !line.starts_with(notice)).collect();
        (out.status.code(), without_cpp_exception_text(&kept))
    };
    let mut ends = vec![start(true)];
    let copied = dest.join("dash.conf").exists();
    if copied {
        // An import that began before the refusal has to be resumed.
        ends.push(start(!ends[0].1.ends_with(ACCEPTED)));
    } else if src.join("dash.conf").is_file() && ends[0].1.ends_with(ACCEPTED) {
        ends.push((None, "dash.conf wasn't copied".into()));
    }
    ends
}

/// The options in effect as `node` logs them at its start, without the runs' own, and what they
/// come to: the user agent's comments, the mempool's size and two fees.
fn in_effect(node: RpcNode, log: &Path) -> (Vec<String>, String) {
    let reply = |method: &str| -> serde_json::Value {
        serde_json::from_str(node.call(method, "[]").result()).unwrap()
    };
    let (network, mempool) = (reply("getnetworkinfo"), reply("getmempoolinfo"));
    let fee = |name: &str| (network[name].as_f64().unwrap() * 1e8).round();
    let agent = network["subversion"].as_str().unwrap();
    let values = format!(
        "{} {} {} {}",
        &agent[agent.find('(').unwrap()..],
        fee("relayfee"),
        fee("incrementalfee"),
        mempool["maxmempool"],
    );
    node.call("stop", "[]").result();
    let out = node.node.wait();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let own = ["_warning_", "datadir", "importcoredatadir", "rpcport"];
    let lines = read(log)
        .lines()
        .filter_map(|line| line.split_once(' ').map(|(_, line)| line))
        .filter(|line| {
            ["Config file arg: ", "Setting file arg: ", "Command-line arg: "].iter().any(|kind| {
                line.strip_prefix(kind).is_some_and(|arg| !own.iter().any(|o| arg.starts_with(o)))
            })
        })
        .map(str::to_owned)
        .collect();
    std::fs::remove_file(log).unwrap();
    (lines, values)
}

/// US-IMP-07: the options a node has after an import are those of a dashd on the same directory:
/// of `dash.conf` with network sections, of the files it includes by relative paths, of
/// `settings.json`, which beats them, and of the command line, which beats all. They are the same
/// at the next start, which reads the copies only.
#[test]
fn an_import_has_the_options_of_a_dashd_on_its_source() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let home = RetainedHome::new("import-options-");
    let [src, dest] = ["src", "dest"].map(|name| home.path().join(name));
    for dir in [&src, &src.join("regtest"), &src.join("conf.d"), &dest] {
        private_dir(dir);
    }
    let files = [
        (
            "dash.conf",
            "uacomment=default\nmaxconnections=20\nmaxmempool=60\nminrelaytxfee=0.00002\n\
             includeconf=more.conf\n[regtest]\nincludeconf=conf.d/section.conf\n\
             includeconf=./conf.d/section.conf\n\
             uacomment=section\nmaxconnections=30\n[main]\nuacomment=mainnet\n",
        ),
        ("more.conf", "uacomment=more\nincrementalrelayfee=0.00004\n[regtest]\nuacomment=both\n"),
        ("conf.d/section.conf", "[regtest]\nuacomment=nested\nmaxmempool=70\n"),
        ("regtest/settings.json", r#"{"maxmempool": 50, "minrelaytxfee": "0.00003"}"#),
    ];
    for (name, text) in files {
        std::fs::write(src.join(name), text).unwrap();
    }
    let run = |binary: &Path, datadir: &Path, extra: &[&str]| {
        let args = [&["-maxmempool=40"], extra].concat();
        let node = RpcNode::start_on(binary, home.path(), datadir, &args);
        in_effect(node, &debug_log(datadir))
    };
    let core = run(&dashd, &src, &[]);
    assert_eq!(core.1, "(section; nested; nested; both; default; more)/ 3000 4000 40000000");
    std::fs::remove_file(src.join("regtest/.cookie")).ok();
    let import = format!("-importcoredatadir={}", src.display());
    assert_eq!(run(Path::new(RDASHD), &dest, &[&import]), core);
    std::fs::rename(&src, home.path().join("gone")).unwrap();
    assert_eq!(run(Path::new(RDASHD), &dest, &[]), core);
}

/// An included file outside the source is not copied, because the copy would be outside the data
/// directory: the start is refused before it writes anything. The data directory's own file is
/// taken instead of the source's.
#[test]
fn an_import_copies_an_include_only_into_its_data_directory() {
    let home = RetainedHome::new("import-include-");
    let [src, dest] = ["src", "new/dest"].map(|name| home.path().join(name));
    private_dir(&src);
    private_dir(&home.path().join("new"));
    private_dir(&dest);
    std::fs::write(src.join("dash.conf"), "includeconf=../more.conf\n").unwrap();
    std::fs::write(home.path().join("more.conf"), "server=1\n").unwrap();
    let args = [
        "-regtest".to_owned(),
        datadir_arg(&dest),
        format!("-importcoredatadir={}", src.display()),
        "-listen=0".to_owned(),
    ];
    let refused = |what: &str| {
        let out = end_of(Path::new(RDASHD), home.path(), &args);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains(what), "{}", stderr(&out));
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
    };
    let outside =
        "dash.conf includes ../more.conf, which can be outside its directory. Copy it to ";
    refused(outside);
    // Refused before a look at it.
    std::fs::remove_file(home.path().join("more.conf")).unwrap();
    std::fs::create_dir(home.path().join("more.conf")).unwrap();
    refused(outside);
    // Its own file, whose fault shows that it is the one read.
    std::fs::write(home.path().join("new/more.conf"), "-server=1\n").unwrap();
    refused("parse error on line 1 of ../more.conf");
}

/// BL-1444: a `dash.conf` of another's directory can include a file that never ends or never
/// comes, or one whose copy would have the place of a file of the node's own. The start is refused
/// before it writes anything.
#[cfg(target_os = "linux")]
#[test]
fn an_import_reads_only_small_regular_includes_and_replaces_nothing() {
    let home = RetainedHome::new("import-include-kinds-");
    let [src, dest] = ["src", "dest"].map(|name| home.path().join(name));
    private_dir(&src);
    private_dir(&dest);
    let _fifo = common::fifo::fifo_at(src.join("fifo"));
    let import = format!("-importcoredatadir={}", src.display());
    let refused = |conf: &str, what: &str| {
        std::fs::write(src.join("dash.conf"), conf).unwrap();
        let args = ["-regtest".to_owned(), datadir_arg(&dest), import.clone()];
        let out = end_of(Path::new(RDASHD), home.path(), &args);
        assert_eq!(out.status.code(), Some(1), "{conf}");
        assert!(stderr(&out).contains(what), "{conf}{}", stderr(&out));
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0, "{conf}");
    };
    let fifo = src.join("fifo");
    for name in [&fifo.display().to_string(), "fifo", "/dev/zero"] {
        refused(&format!("includeconf={name}\n"), ": not a regular file");
    }
    let other = " sets settings to a file that the node may not replace. Copy it to ";
    let copy = dest.join("dash.conf").display().to_string();
    let fifo = fifo.display().to_string();
    let named = [
        &fifo[..],
        "../../src/fifo",
        "/dev/zero",
        &copy,
        "dash.conf",
        "a/b.json",
        "./banlist.json",
        "BanList.json",
        "import-report.json",
        "settings.json.json",
        ".json",
    ];
    for name in named {
        refused(&format!("settings={name}\n"), other);
        refused(&format!("[main]\nsettings={name}\n"), other);
    }
    std::fs::write(src.join("dash.conf"), "[main]\ndatadir=/x\n").unwrap();
    let out = end_of(Path::new(RDASHD), home.path(), &["-regtest".to_owned(), import.clone()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("dash.conf sets datadir. Copy it to "), "{}", stderr(&out));
    // Each passes for a config file: one line with a `=`.
    let own = [
        "regtest/settings.json",
        "regtest/Settings.json",
        "regtest/settings.json.tmp",
        "regtest/import-staging/JOURNAL",
        "regtest/core-import.journal",
        "regtest/core-import-notes.conf",
        "regtest/blocks/a.conf",
        "regtest/store/a.conf",
        "regtest/chainstate",
        "regtest/evodb/a.conf",
        "regtest/llmq/a.conf",
        "regtest/quorumdb",
        "evodb/a.conf",
        "dash.conf.import",
    ];
    for name in own {
        std::fs::create_dir_all(src.join(name).parent().unwrap()).unwrap();
        std::fs::write(src.join(name), r#"{"uacomment": "a=b"}"#).unwrap();
        refused(&format!("includeconf={name}\n"), &format!(" sets includeconf={name}. Copy "));
    }

    // The start itself makes this one before it copies.
    std::fs::write(src.join("regtest/wallets"), "server=1\n").unwrap();
    std::fs::write(src.join("dash.conf"), "includeconf=regtest/wallets\n").unwrap();
    let args = ["-regtest".to_owned(), datadir_arg(&dest), import.clone()];
    let out = end_of(Path::new(RDASHD), home.path(), &args);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("wallets is there already"), "{}", stderr(&out));
}
