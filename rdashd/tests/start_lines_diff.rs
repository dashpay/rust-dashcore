//! The debug-log lines of a start that Core's functional tests look for
//! (`asserted_log_lines.txt`, US-NODE-12): the same starts on a dashd v24 and on an rdashd, and
//! both must log each line.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use bitcoin_hashes::sha256d;
use common::net::{Binary, Record, run_on_both};
use common::*;
use dash_params::{ChainParamsBuilder, Network, Release};

/// One node's data directory, and its starts.
struct Starts<'a> {
    binary: &'a Binary,
    home: tempfile::TempDir,
    datadir: PathBuf,
}

impl<'a> Starts<'a> {
    fn new(binary: &'a Binary) -> Self {
        let (home, datadir) = home_and_datadir();
        Self {
            binary,
            home,
            datadir,
        }
    }

    fn start(&self, extra: &[&str]) -> RpcNode {
        let extra = [&["-disablewallet", "-printtoconsole=0"][..], extra].concat();
        RpcNode::start_on(&self.binary.path, self.home.path(), &self.datadir, &extra)
    }

    fn log(&self) -> String {
        let path = debug_log(&self.datadir);
        if path.exists() {
            read(&path)
        } else {
            String::new()
        }
    }

    /// Starts the node with `extra`, runs `then`, and stops it once its log has each of `lines`.
    /// The log of that start.
    fn run(&self, extra: &[&str], lines: &[&str], then: impl FnOnce(&RpcNode)) -> String {
        let from = self.log().len();
        let node = self.start(extra);
        then(&node);
        for line in lines {
            wait_until(line, || self.log()[from..].contains(line));
        }
        node.node.stop_ok(libc::SIGTERM);
        self.log()[from..].to_owned()
    }

    fn net_file(&self, name: &str) -> PathBuf {
        net(&self.datadir).join(name)
    }
}

/// `log`'s lines with one of `marks`, without their time.
fn marked(log: &str, marks: &[&str]) -> String {
    let lines = log.lines().filter(|l| marks.iter().any(|m| l.contains(m)));
    lines.map(|l| l.split_once(' ').expect("a timed line").1).collect::<Vec<_>>().join("\n")
}

/// feature_settings.py's log lines.
// Core: test/functional/feature_settings.py:32-90
#[test]
fn the_settings_file_is_logged_as_dashd_does() {
    run_on_both("settings", |binary| {
        let node = Starts::new(binary);
        let settings = node.net_file("settings.json");
        let marks = ["rw_settings value", "Setting file arg", "arg: settings=", "settings=false"];
        let mut record = Record::default();
        node.run(&[], &[], |_| {});

        let entries =
            r#"{"string": "string", "num": 5, "bool": true, "null": null, "list": [6, 7]}"#;
        std::fs::write(&settings, entries).unwrap();
        let lines = [
            "Ignoring unknown rw_settings value bool",
            "Ignoring unknown rw_settings value list",
            "Ignoring unknown rw_settings value null",
            "Ignoring unknown rw_settings value num",
            "Ignoring unknown rw_settings value string",
            r#"Setting file arg: string = "string""#,
            "Setting file arg: num = 5",
            "Setting file arg: bool = true",
            "Setting file arg: null = null",
            "Setting file arg: list = [6,7]",
        ];
        record.push("entries", marked(&node.run(&[], &lines, |_| {}), &marks));

        std::fs::write(&settings, "invalid json").unwrap();
        let log = node.run(&["-nosettings"], &["Command-line arg: settings=false"], |_| {});
        record.push("command line", marked(&log, &marks));

        let conf = node.datadir.join("dash.conf");
        std::fs::write(&conf, "[regtest]\nnosettings=1\n").unwrap();
        let log = node.run(&[], &["Config file arg: [regtest] settings=false"], |_| {});
        record.push("config file", marked(&log, &marks));

        let other = node.datadir.join("altsettings.json");
        std::fs::write(&other, r#"{"key": "value"}"#).unwrap();
        let flag = format!("-settings={}", other.display());
        let log = node.run(&[&flag], &[r#"Setting file arg: key = "value""#], |_| {});
        record.push("other file", marked(&log, &["Setting file arg"]));
        record
    });
}

/// feature_init.py's start lines, each thread's start and exit once and in Core's order; the
/// request of a `getblocktemplate` longpoll (mining_getblocktemplate_longpoll.py).
// Core: test/functional/feature_init.py:62-86;
// test/functional/mining_getblocktemplate_longpoll.py:43-51
#[test]
fn a_start_logs_its_steps_and_threads_as_dashd_does() {
    let messages = [
        "init message: Loading P2P addresses…",
        "init message: Loading banlist…",
        "init message: Starting network threads…",
    ];
    // Core's `CConnman::Start` starts these in this order, after its message.
    let network =
        ["net thread start", "addcon thread start", "opencon thread start", "msghand thread start"];
    let others = [
        "i2paccept thread start",
        "loadblk thread start",
        "txindex thread start",
        "block filter index thread start",
        "coinstatsindex thread start",
    ];
    run_on_both("start", |binary| {
        let node = Starts::new(binary);
        let started = network.iter().chain(&others).map(|line| format!("{line}\n"));
        let started: Vec<String> =
            messages.iter().map(|m| (*m).to_owned()).chain(started).collect();
        let started: Vec<&str> = started.iter().map(String::as_str).collect();
        let indexes = ["-txindex=1", "-blockfilterindex=1", "-coinstatsindex=1"];
        // No SAM proxy listens there; the accepting thread runs all the same.
        let i2p = ["-i2psam=127.0.0.1:1", "-i2pacceptincoming=1"];
        let quiet = ["-debug=http", "-dnsseed=0", "-fixedseeds=0"];
        let extra = [&indexes[..], &i2p, &quiet].concat();
        let log = node.run(&extra, &started, |rpc| {
            let template = rpc.call("getblocktemplate", "[]").body;
            let (_, id) = template.split_once(r#""longpollid":""#).expect("a template");
            let id = format!(r#"[{{"longpollid":"{}"}}]"#, id.split('"').next().unwrap());
            let from = node.log().len();
            std::thread::scope(|s| {
                let waiting = s.spawn(|| rpc.call("getblocktemplate", &id).body);
                let request = "Received a POST request for / from";
                wait_until(request, || node.log()[from..].contains(request));
                rpc.call("generatetodescriptor", r#"[1, "raw(51)"]"#).result();
                assert!(waiting.join().unwrap().contains(r#""height":2"#));
            });
        });
        let at = |line: &str| {
            let found: Vec<_> = log.match_indices(line).map(|(at, _)| at).collect();
            assert_eq!(found.len(), 1, "{line}: {log}");
            found[0]
        };
        let order = messages.iter().map(|m| at(m)).collect::<Vec<_>>();
        assert!(order.is_sorted(), "{log}");
        for line in network {
            assert!(at(&format!(" {line}\n")) > order[2], "{line}: {log}");
        }
        for line in network.iter().chain(&others) {
            let start = at(&format!(" {line}\n"));
            let exit = line.replace("thread start", "thread exit");
            assert!(at(&format!(" {exit}\n")) > start, "{exit}: {log}");
        }
        let mut record = Record::default();
        let marks = [&messages[..], &["addcon thread", "opencon thread", "net thread"]].concat();
        let more = [
            "msghand thread",
            "i2paccept thread",
            "dnsseed thread",
            "loadblk thread",
            "index thread",
        ];
        let lines = marked(&log, &[&marks[..], &more, &["DNS seeding", "Fixed seeds"]].concat());
        let mut lines: Vec<&str> = lines.lines().collect();
        lines.sort_unstable();
        record.push("lines", lines.join("\n"));
        record
    });
}

/// `-connect=0` starts no `opencon` thread, and a bind that fails starts no network thread.
// Core: v24.0.7 src/net.cpp:4043-4051, :4111-4131
#[test]
fn threads_that_dashd_does_not_start_are_not_logged() {
    run_on_both("no threads", |binary| {
        let node = Starts::new(binary);
        let mut record = Record::default();
        let marks = ["network threads", " thread start", "DNS seeding"];
        let network = |log: &str| {
            let lines = marked(log, &marks);
            let ours = |l: &&str| {
                ["net", "dnsseed", "addcon", "opencon", "msghand"]
                    .iter()
                    .any(|name| l.ends_with(&format!("{name} thread start")))
                    || !l.contains(" thread start")
            };
            let mut lines: Vec<&str> = lines.lines().filter(ours).collect();
            lines.sort_unstable();
            lines.join("\n")
        };
        let log = node.run(&["-connect=0", "-dnsseed=0"], &["msghand thread start\n"], |_| {});
        assert!(
            !log.contains("opencon thread") && log.contains(" DNS seeding disabled\n"),
            "{log}"
        );
        record.push("connect=0", network(&log));

        let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let bind = format!("-bind={}", taken.local_addr().unwrap());
        let from = node.log().len();
        let args = [&bind, "-listenonion=0", "-disablewallet", "-printtoconsole=0"];
        let out = output(regtest_on(&binary.path, node.home.path(), &node.datadir, &args));
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let log = &node.log()[from..];
        assert!(log.contains("Failed to listen on any port"), "{log}");
        assert_eq!(network(log), "");
        record
    });
}

/// `anchors.dat` with one address, as Core writes it.
// Core: src/addrdb.cpp:35-50, :229-233; src/protocol.h:400-470
fn one_anchor() -> Vec<u8> {
    let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let mut file = regtest.message_start.to_vec();
    file.push(1);
    file.extend((220_000u32 | 1 << 29).to_le_bytes());
    file.extend(1_700_000_000u32.to_le_bytes());
    // NODE_NETWORK, then IPv4 in four bytes and the port.
    file.extend([1, 1, 4, 1, 2, 3, 4]);
    file.extend(8333u16.to_be_bytes());
    let sum = sha256d::Hash::hash(&file);
    file.extend(sum.to_byte_array());
    file
}

/// feature_anchors.py's damaged `anchors.dat`: the node starts without it, and removes it.
// Core: test/functional/feature_anchors.py:79-90
#[test]
fn a_damaged_anchors_dat_is_dropped_as_in_dashd() {
    run_on_both("anchors.dat", |binary| {
        let node = Starts::new(binary);
        let file = node.net_file("anchors.dat");
        let quiet = ["-dnsseed=0", "-fixedseeds=0", "-networkactive=0"];
        node.run(&quiet, &[], |_| {});
        let mut record = Record::default();
        let mut damaged = one_anchor();
        damaged.insert(20, b'1');
        for (label, bytes, anchors) in [("good", one_anchor(), 1), ("damaged", damaged, 0)] {
            std::fs::write(&file, bytes).unwrap();
            let line = format!("{anchors} block-relay-only anchors will be tried for connections.");
            let log = node.run(&quiet, &[&line], |_| assert!(!file.exists(), "{label}"));
            record.push(label, marked(&log, &["anchors will be tried", "Loaded 1 addresses"]));
        }
        record
    });
}

/// feature_addrman.py's `peers.dat` lines.
// Core: test/functional/feature_addrman.py:62-160
#[test]
fn peers_dat_is_logged_as_dashd_does() {
    run_on_both("peers.dat", |binary| {
        let node = Starts::new(binary);
        let peers_dat = node.net_file("peers.dat");
        let quoted = peers_dat.display().to_string();
        let quiet = ["-dnsseed=0", "-fixedseeds=0"];
        let marks = ["peers.dat", "anchors will be tried"];
        let mut record = Record::default();
        let mut step = |label: &str, line: &str| {
            let anchors = "0 block-relay-only anchors will be tried for connections.";
            let log = node.run(&quiet, &[line, anchors], |_| {});
            let lines = marked(&log, &marks).replace(&quoted, "PEERS");
            // How long the load took.
            let lines: Vec<&str> =
                lines.lines().map(|l| l.split("peers.dat  ").next().unwrap()).collect();
            record.push(label, lines.join("\n"));
        };
        step(
            "missing",
            &format!("Creating peers.dat because the file was not found (\"{quoted}\")"),
        );
        step("empty", "Loaded 0 addresses from peers.dat");
        // The byte after the magic and the format: 32 and the lowest format that can read it.
        let mut bytes = std::fs::read(&peers_dat).unwrap();
        bytes[5] = 32 + 111;
        std::fs::write(&peers_dat, bytes).unwrap();
        step(
            "from the future",
            &format!(
                "Creating new peers.dat because the file version was not compatible \
                 (\"{quoted}\"). Original backed up to peers.dat.bak"
            ),
        );
        assert!(Path::new(&format!("{quoted}.bak")).exists());
        record
    });
}

/// rpc_net.py's `-checkaddrman` lines and p2p_dns_seeds.py's waits, which grow with the
/// addresses the node knows.
// Core: test/functional/rpc_net.py:355-378; test/functional/p2p_dns_seeds.py:95-125
#[test]
fn known_addresses_are_checked_and_hold_back_the_dns_seeds_as_in_dashd() {
    run_on_both("addresses", |binary| {
        let node = Starts::new(binary);
        let mut record = Record::default();
        let add = |node: &RpcNode, address: &str, tried: bool| {
            let params = format!(r#"["{address}", 8333, {tried}]"#);
            assert_eq!(node.call("addpeeraddress", &params).result(), r#"{"success":true}"#);
        };
        let one = "CheckAddrman: new 0, tried 1, total 1 started";
        let two = "CheckAddrman: new 1, tried 1, total 2 started";
        let extra = ["-checkaddrman=1", "-debug=addrman", "-dnsseed=0", "-fixedseeds=0"];
        node.run(&extra, &[], |rpc| {
            for (address, tried, line) in [("1.2.3.4", true, one), ("2.0.0.0", false, two)] {
                add(rpc, address, tried);
                // Only the check of this call.
                let from = node.log().len();
                rpc.call("getnodeaddresses", "[0]").result();
                // The threads that dial check too, in their own time.
                let checks = marked(&node.log()[from..], &["CheckAddrman: new"]);
                let mut checks: Vec<&str> = checks.lines().collect();
                checks.dedup();
                assert!(checks.iter().any(|l| l.contains(line)), "{line}: {checks:?}");
                record.push(line, checks.join("\n"));
            }
        });
        let seeds = ["-dnsseed=1", "-fixedseeds=0"];
        let waits = |log: &str| marked(log, &["before querying DNS seeds"]);
        let log = node.run(&seeds, &["Waiting 11 seconds before querying DNS seeds.\n"], |rpc| {
            // Core's `DNSSEEDS_DELAY_PEER_THRESHOLD`; some fall into a taken bucket.
            let known = || rpc.call("getnodeaddresses", "[0]").result().matches("address").count();
            let mut n = 0u32;
            while known() < 1000 {
                assert!(n < 10_000, "{} addresses", known());
                for _ in 0..200 {
                    let address = format!("{}.{}.0.1", 11 + n / 200, n % 200);
                    rpc.call("addpeeraddress", &format!(r#"["{address}", 8333]"#)).result();
                    n += 1;
                }
            }
        });
        record.push("few", waits(&log));
        let log = node.run(&seeds, &["Waiting 300 seconds before querying DNS seeds.\n"], |_| {});
        record.push("many", waits(&log));
        record
    });
}
