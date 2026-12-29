//! DIFF-RPC against dashd v24 for the commands no other test here compares in full: `debug`,
//! `logging`, `uptime`, `getrpcinfo`, `stop`, `getzmqnotifications`, `addconnection`, a
//! `quorum getdata` that sends its request, `quorum getrecsig`, `hasrecsig` and `isconflicting`
//! without a recovered signature, and the refusals of commands whose replies other
//! tests compare. Both nodes get the same calls in the same order; what is each node's own
//! (ports, paths, running times, the package's name) is checked and masked first.
#![cfg(unix)]

mod common;

use std::net::TcpListener;
use std::path::Path;
use std::time::{Duration, Instant};

use common::net::{Json, as_array, as_i64, as_str, field, wait_for};
use common::peer::Peer;
use common::recorded::recorded_run;
use common::{
    RDASHD, Reply, RetainedHome, RpcNode, debug_log, free_port, private_dir, require_dashd, stderr,
};

const NAMES: [&str; 2] = ["dashd", "rdashd"];

/// dashd and rdashd, started with the same options.
struct Both {
    nodes: [RpcNode; 2],
    failures: Vec<String>,
    _home: RetainedHome,
}

impl Both {
    fn start(extra: &[&str]) -> Both {
        Both::start_each([extra, extra])
    }

    fn start_each(extra: [&[&str]; 2]) -> Both {
        let home = RetainedHome::new("control-diff");
        let dashd = require_dashd();
        let nodes = [0, 1].map(|i| {
            let datadir = home.path().join(NAMES[i]);
            private_dir(&datadir);
            let binary = [dashd.as_path(), Path::new(RDASHD)][i];
            let args = [&["-disablewallet"], extra[i]].concat();
            RpcNode::start_on(binary, home.path(), &datadir, &args)
        });
        Both {
            nodes,
            failures: Vec::new(),
            _home: home,
        }
    }

    /// `method` with `params` on both nodes, compared after `mask`. Returns dashd's reply, masked.
    fn masked(
        &mut self,
        method: &str,
        params: &str,
        mask: impl Fn(usize, &Reply) -> String,
    ) -> String {
        let [theirs, mine] = [0, 1].map(|i| {
            let reply = self.nodes[i].call(method, params);
            format!("{} {}", reply.status, mask(i, &reply))
        });
        if theirs != mine {
            self.failures.push(format!("{method} {params}:\n  dashd  {theirs}\n  rdashd {mine}"));
        }
        theirs
    }

    fn same(&mut self, method: &str, params: &str) -> String {
        self.masked(method, params, |_, reply| reply.body.clone())
    }

    fn results(&self, method: &str, params: &str) -> [Json; 2] {
        [0, 1].map(|i| parse(self.nodes[i].call(method, params).result()))
    }

    fn finish(self) {
        for (node, name) in self.nodes.into_iter().zip(NAMES) {
            assert_stopped(node, name, "[]");
        }
        assert!(self.failures.is_empty(), "{}", self.failures.join("\n"));
    }
}

fn parse(text: &str) -> Json {
    Json::read(text.as_bytes()).unwrap_or_else(|| panic!("not JSON: {text}"))
}

/// `stop` with `params` answers with the package's name, and the node exits with code 0.
// Core: rpc/server.cpp:182-206
fn assert_stopped(node: RpcNode, name: &str, params: &str) {
    let package = if name == "dashd" {
        "Dash Core"
    } else {
        "rdashd"
    };
    let reply = node.call("stop", params);
    assert_eq!(reply.status, 200, "{name} stop {params}");
    assert_eq!(
        reply.body,
        format!("{{\"result\":\"{package} stopping\",\"error\":null,\"id\":1}}\n"),
        "{name} stop {params}"
    );
    let out = node.node.wait();
    assert_eq!(out.status.code(), Some(0), "{name}: {}", stderr(&out));
}

/// Each call starts from the categories the calls before it left, so a category one node turned
/// on or off differently shows in every later reply too.
// Core: rpc/node.cpp:52-91, :1010-1095
#[test]
fn logging_and_debug_match_dashd_v24() {
    let mut n = Both::start(&["-debug=0"]);
    let quiet = n.same("logging", "[]");
    assert!(quiet.starts_with("200 ") && !quiet.contains(":true"), "{quiet}");
    let net = n.same("logging", r#"[["net","rpc"]]"#);
    assert!(net.contains(r#""net":true"#) && net.contains(r#""rpc":true"#), "{net}");
    for params in [
        r#"[[],["net"]]"#,
        r#"[["net"],["net"]]"#,
        r#"[["all"],["rpc"]]"#,
        r#"[[],["all"]]"#,
        r#"[["dash"],["llmq","zmq"]]"#,
        r#"[[],["dash"]]"#,
        r#"[["1"]]"#,
        r#"[["none"]]"#,
        r#"[["0"]]"#,
        r#"[[""]]"#,
        r#"[[],[""]]"#,
        r#"{"exclude":["libevent"],"include":["libevent","http"]}"#,
        "[null,null]",
        r#"[null,["http"]]"#,
        "[[],[]]",
        // The categories before a refused one stay changed.
        r#"[["mempool","nosuch","addrman"]]"#,
        r#"[["walletdb"],["mempool","nosuch","walletdb"]]"#,
        r#"[["NET"]]"#,
        r#"[["net "]]"#,
        "[[1]]",
        "[[null]]",
        r#"["net"]"#,
        "[1]",
        r#"[[],"net"]"#,
        "[[],[],[]]",
        r#"{"category":["net"]}"#,
        "[]",
    ] {
        n.same("logging", params);
    }
    let net = n.same("debug", r#"["net+rpc"]"#);
    assert!(net.contains("Debug mode: net, rpc"), "{net}");
    for params in [
        r#"["0"]"#,
        r#"["1"]"#,
        r#"["none"]"#,
        r#"[""]"#,
        r#"["dash"]"#,
        r#"["all"]"#,
        r#"["nosuch"]"#,
        r#"["net+nosuch+rpc"]"#,
        r#"["net+0"]"#,
        r#"["net++rpc"]"#,
        r#"["net rpc"]"#,
        r#"["NET"]"#,
        r#"["net+net"]"#,
        r#"{"category":"mempool"}"#,
        "[]",
        "[null]",
        "[1]",
        r#"[["net"]]"#,
        r#"["net","rpc"]"#,
        r#"{"categories":"net"}"#,
    ] {
        n.same("debug", params);
        // What the call left on, which a refused call must not change.
        n.same("logging", "[]");
    }
    for command in ["logging", "debug"] {
        n.same("help", &format!(r#"["{command}"]"#));
    }
    n.finish();
}

/// `uptime` is each node's own, so it is checked against the test's clock, then under mock time:
/// Core subtracts the wall-clock start from the mocked now.
// Core: rpc/server.cpp:208-225
#[test]
fn uptime_matches_dashd_v24() {
    let before = Instant::now();
    let mut n = Both::start(&[]);
    let least = n.results("uptime", "[]").map(|v| as_i64(&v));
    let most = before.elapsed().as_secs() as i64 + 1;
    assert!(least.iter().all(|v| (0..=most).contains(v)), "{least:?} of {most}");
    wait_for("both uptimes to grow", 30, || {
        let now = n.results("uptime", "[]").map(|v| as_i64(&v));
        now[0] > least[0] && now[1] > least[1]
    });
    let mocked = |n: &Both, time: u64| {
        for reply in n.results("setmocktime", &format!("[{time}]")) {
            assert!(reply.is_null());
        }
        n.results("uptime", "[]").map(|v| as_i64(&v))
    };
    // Both nodes started within `most` seconds of each other.
    let first = mocked(&n, 2_000_000_000);
    assert!((first[0] - first[1]).abs() <= most, "{first:?}");
    assert_eq!(mocked(&n, 2_000_000_100), first.map(|v| v + 100));
    let past = mocked(&n, 1_500_000_000);
    assert_eq!(past, first.map(|v| v - 500_000_000));
    assert!(past[0] < 0, "{past:?}");
    for params in ["[1]", "[null]", r#"{"x":1}"#] {
        n.same("uptime", params);
    }
    n.same("help", r#"["uptime"]"#);
    n.finish();
}

/// `getrpcinfo`'s own entry, then a waiting command's before it: Core lists the active commands
/// in the order they started.
// Core: rpc/server.cpp:227-271
#[test]
fn getrpcinfo_matches_dashd_v24() {
    let mut n = Both::start(&["-rpcthreads=4"]);
    let logs = [0, 1].map(|i| debug_log(&n.nodes[i].datadir).canonicalize().unwrap());
    let mask = |i: usize, reply: &Reply| {
        let info = parse(reply.result());
        let mut commands = Vec::new();
        for entry in as_array(field(&info, "active_commands")) {
            let duration = as_i64(field(entry, "duration"));
            assert!((0..600_000_000).contains(&duration), "{}: {duration}", NAMES[i]);
            commands.push(as_str(field(entry, "method")).to_owned());
        }
        let path = as_str(field(&info, "logpath"));
        assert_eq!(Path::new(path), logs[i], "{}", NAMES[i]);
        // The reply's text with the values just checked masked, so its layout is compared too.
        let mut text = reply.body.replace(path, "<log>");
        for entry in as_array(field(&info, "active_commands")) {
            let duration = field(entry, "duration").write();
            text = text.replacen(&format!(r#""duration":{duration}"#), r#""duration":"<n>""#, 1);
        }
        format!("{commands:?} {text}")
    };
    let alone = n.masked("getrpcinfo", "[]", mask);
    assert!(alone.starts_with(r#"200 ["getrpcinfo"] "#), "{alone}");

    let waiting: Vec<_> = (n.nodes.iter())
        .map(|node| {
            let (port, auth) = (node.port, common::cookie(&node.datadir));
            std::thread::spawn(move || {
                common::rpc(port, &auth, "waitforblockheight", "[1,30000]").status
            })
        })
        .collect();
    wait_for("both nodes to run the waiting command", 30, || {
        n.results("getrpcinfo", "[]")
            .iter()
            .all(|info| as_array(field(info, "active_commands")).len() == 2)
    });
    let two = n.masked("getrpcinfo", "[]", mask);
    assert!(two.starts_with(r#"200 ["waitforblockheight", "getrpcinfo"] "#), "{two}");
    // One block ends the wait on each node, the same block if their clocks agree.
    n.same("setmocktime", "[2000000000]");
    n.same("generatetodescriptor", r#"[1,"raw(51)"]"#);
    for thread in waiting {
        assert_eq!(thread.join().unwrap(), 200);
    }
    for params in ["[1]", "[null]", r#"{"x":1}"#] {
        n.same("getrpcinfo", params);
    }
    n.same("help", r#"["getrpcinfo"]"#);
    n.finish();
}

/// `stop`'s hidden wait and its refusals; every other test here ends with a plain `stop`.
// Core: rpc/server.cpp:182-206
#[test]
fn stop_matches_dashd_v24() {
    let mut n = Both::start(&[]);
    for params in [r#"["x"]"#, "[true]", "[1,2]", r#"{"waits":1}"#] {
        n.same("stop", params);
    }
    // Neither node took a refused call for a stop.
    n.same("getblockcount", "[]");
    assert!(n.failures.is_empty(), "{}", n.failures.join("\n"));
    for (node, name) in n.nodes.into_iter().zip(NAMES) {
        let asked = Instant::now();
        assert_stopped(node, name, "[1000]");
        assert!(asked.elapsed() >= Duration::from_secs(1), "{name} did not wait");
    }
}

/// Core's notifiers in the order it lists them, whatever the options' order, with their high
/// water marks; and none without the options.
// Core: zmq/zmqrpc.cpp:21-57; zmq/zmqnotificationinterface.cpp:43-80
#[test]
fn getzmqnotifications_matches_dashd_v24() {
    let ports = [0, 1].map(|_| [free_port(), free_port()]);
    let args = ports.map(|[a, b]| {
        [
            format!("-zmqpubrawtx=tcp://127.0.0.1:{b}"),
            format!("-zmqpubhashblock=tcp://127.0.0.1:{a}"),
            format!("-zmqpubhashblock=tcp://127.0.0.1:{b}"),
            "-zmqpubhashblockhwm=5".to_owned(),
            format!("-zmqpubrawchainlocksig=tcp://127.0.0.1:{a}"),
            "-zmqpubrawchainlocksighwm=0".to_owned(),
            format!("-zmqpubhashrecoveredsig=tcp://127.0.0.1:{a}"),
            format!("-zmqpubsequence=tcp://127.0.0.1:{b}"),
            "-zmqpubsequencehwm=-7".to_owned(),
        ]
    });
    let args: Vec<Vec<&str>> =
        args.iter().map(|node| node.iter().map(String::as_str).collect()).collect();
    let mut n = Both::start_each([&args[0], &args[1]]);
    let listed = n.masked("getzmqnotifications", "[]", |i, reply| {
        let [a, b] = ports[i].map(|p| format!("127.0.0.1:{p}"));
        reply.body.replace(&a, "<a>").replace(&b, "<b>")
    });
    assert_eq!(listed.matches(r#""type":"#).count(), 6, "{listed}");
    for params in ["[1]", "[null]", r#"{"x":1}"#] {
        n.same("getzmqnotifications", params);
    }
    n.same("help", r#"["getzmqnotifications"]"#);
    n.finish();

    let mut n = Both::start(&[]);
    let none = n.same("getzmqnotifications", "[]");
    assert!(none.starts_with(r#"200 {"result":[],"#), "{none}");
    n.finish();
}

/// An address of its own that accepts every connection, keeps it open and never answers.
fn silent_listener() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || listener.incoming().map_while(Result::ok).collect::<Vec<_>>());
    address
}

/// The connection types to listeners both nodes dial, each limited type's capacity, the limit on
/// all outbound connections, and the refusals. A node opens one connection per address, so each
/// counted connection has its own listener.
// Core: rpc/net.cpp:381-441; net.cpp:2052-2088
#[test]
fn addconnection_matches_dashd_v24() {
    const FULL: &str = "Already at capacity for specified connection type";
    let args = ["-connect=0", "-listen=0", "-dnsseed=0", "-fixedseeds=0", "-peertimeout=999999999"];
    let mut n = Both::start(&[&args[..], &["-v2transport=0"]].concat());
    let add = |address: &str, kind: &str| format!(r#"["{address}","{kind}",false]"#);
    let types = |n: &mut Both| {
        n.masked("getpeerinfo", "[]", |_, reply| {
            let peers = parse(reply.result());
            let mut kinds: Vec<_> = (as_array(&peers).iter())
                .map(|p| as_str(field(p, "connection_type")).to_owned())
                .collect();
            kinds.sort();
            format!("{kinds:?}")
        })
    };
    let target = silent_listener();
    let relay = n.same("addconnection", &add(&target, "block-relay-only"));
    assert!(relay.starts_with(r#"200 {"result":{"address":"#), "{relay}");
    // The address again: the same answer, and no second connection.
    n.same("addconnection", &add(&target, "block-relay-only"));
    assert_eq!(types(&mut n), r#"200 ["block-relay-only"]"#);

    for params in [
        add(&target, "manual"),
        add(&target, "inbound"),
        add(&target, ""),
        add(&target, "Block-Relay-Only"),
        format!(r#"["{target}","feeler",true]"#),
        format!(r#"["{target}","feeler",null]"#),
        format!(r#"["{target}","feeler",0]"#),
        format!(r#"["{target}","feeler"]"#),
        format!(r#"["{target}"]"#),
        "[]".to_owned(),
        format!(r#"["{target}",1,false]"#),
        r#"[1,"feeler",false]"#.to_owned(),
        format!(r#"["{target}","feeler",false,1]"#),
        format!(r#"{{"address":"{target}","type":"feeler","v2transport":false}}"#),
        format!(r#"{{"v2transport":false,"connection_type":"addr-fetch","address":"{target}"}}"#),
        // Core answers with the address it was given, whether or not the dial works.
        r#"["127.0.0.1:1","addr-fetch",false]"#.to_owned(),
    ] {
        n.same("addconnection", &params);
    }
    assert_eq!(types(&mut n), r#"200 ["block-relay-only"]"#);

    // Core's limits: 2 block-relay-only, 8 full-relay (a type is trimmed), 11 in all.
    for (kind, count) in [("block-relay-only", 1), (" outbound-full-relay ", 8), ("addr-fetch", 1)]
    {
        for _ in 0..count {
            let added = n.same("addconnection", &add(&silent_listener(), kind));
            assert!(added.starts_with("200 "), "{kind}: {added}");
        }
        if kind != "addr-fetch" {
            let refused = n.same("addconnection", &add(&silent_listener(), kind));
            assert!(refused.contains(FULL), "{kind}: {refused}");
        }
    }
    let refused = n.same("addconnection", &add(&silent_listener(), "addr-fetch"));
    assert!(refused.contains(FULL), "{refused}");
    let shown = types(&mut n);
    for (kind, count) in [("block-relay-only", 2), ("outbound-full-relay", 8), ("addr-fetch", 1)] {
        assert_eq!(shown.matches(kind).count(), count, "{kind}: {shown}");
    }
    n.same("help", r#"["addconnection"]"#);
    n.finish();
}

/// The refusals of commands whose replies the other DIFF-RPC tests compare, and `help` for each.
#[test]
fn argument_refusals_match_dashd_v24() {
    let mut n = Both::start(&[]);
    let none = &["[1]", "[null]", r#"{"x":1}"#][..];
    let mut accepted = Vec::new();
    for (command, calls) in [
        ("getbestblockhash", none),
        ("getdifficulty", none),
        ("getnetworkinfo", none),
        ("syncwithvalidationinterfacequeue", none),
        ("getchaintips", &[r#"["x"]"#, r#"[1,"x"]"#, "[1,1,1]", r#"{"x":1}"#]),
        ("setnetworkactive", &["[]", "[1]", r#"["true"]"#, "[null]", "[true,1]"]),
        (
            "addpeeraddress",
            &[
                "[]",
                r#"["1.2.3.4"]"#,
                r#"[1,8333]"#,
                r#"["1.2.3.4","8333"]"#,
                r#"["1.2.3.4",65536]"#,
                r#"["1.2.3.4",-1]"#,
                r#"["1.2.3.4",1.5]"#,
                r#"["1.2.3.4",8333,1]"#,
                r#"["1.2.3.4",8333,true,1]"#,
            ],
        ),
        ("spork", &["[]", "[1]", "[null]", r#"["show",1]"#]),
        (
            "gobject",
            &[
                r#"["list",1]"#,
                r#"["list","all",1]"#,
                r#"["list","all","all",1]"#,
                r#"["diff",1]"#,
                r#"["diff","all",1]"#,
                r#"["diff","all","all",1]"#,
            ],
        ),
        ("echojson", &["[0,1,2,3,4,5,6,7,8,9,10]", r#"{"x":1}"#]),
    ] {
        for params in calls {
            if n.same(command, params).starts_with("200 ") {
                accepted.push(format!("{command} {params}"));
            }
        }
        n.same("help", &format!(r#"["{command}"]"#));
    }
    // An unknown name is not refused.
    n.same("spork", r#"["nosuch"]"#);
    n.finish();
    assert!(accepted.is_empty(), "both nodes accepted {accepted:?}");
}

/// The commands about recovered signatures on a node that has none. What they say of one is
/// compared by contrib/node/platform-p1/feature_platform_quorum.py.
#[test]
fn recovered_signature_commands_match_dashd_v24() {
    let mut n = Both::start(&[]);
    let (id, message) = ("11".repeat(32), "22".repeat(32));
    for (command, found) in [("getrecsig", false), ("hasrecsig", true), ("isconflicting", true)] {
        for quorum_type in [100, 106] {
            let params = format!(r#"["{command}",{quorum_type},"{id}","{message}"]"#);
            assert_eq!(n.same("quorum", &params).starts_with("200 "), found, "{params}");
        }
        for params in [
            format!(r#"["{command}",255,"{id}","{message}"]"#),
            format!(r#"["{command}","100","{id}","{message}"]"#),
            format!(r#"["{command}",100,"11","{message}"]"#),
            format!(r#"["{command}",100,"{id}","zz"]"#),
            format!(r#"["{command}",100,"{id}"]"#),
            format!(r#"["{command}",100,"{id}","{message}",1]"#),
        ] {
            let reply = n.same("quorum", &params);
            assert!(!reply.starts_with("200 "), "{params}: {reply}");
        }
    }
    n.finish();
}

/// `quorum getdata` for a quorum the recorded chain mined: false for a peer the node does not
/// have and for one that is not a verified masternode; true once `mnauth` marks it, with the same
/// `qgetdata` sent to it; then false for the same request again. A second quorum's request comes
/// next on the wire, so nothing was sent for a false one before it.
// Core: rpc/quorums.cpp:894-950
#[test]
fn quorum_getdata_sends_what_dashd_v24_sends() {
    const PRO_TX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const KEY: &str = "a131afc4ccbaaf78ee0624129f4325f42288cd82dc538969c63f5507bdb80bb5607492353b33172fe1d96a9c90b791e5";
    let run = recorded_run("feature_llmq_chainlocks");
    let p2p = [free_port(), free_port()];
    let binds = p2p.map(|port| format!("-bind=127.0.0.1:{port}"));
    let recorded = run.args();
    let args = binds.each_ref().map(|bind| {
        [&recorded[..], &["-listen=1", "-listenonion=0", "-connect=0", bind.as_str()]].concat()
    });
    let mut n = Both::start_each([&args[0], &args[1]]);
    for block in &run.blocks {
        for reply in n.results("submitblock", &format!(r#"["{block}"]"#)) {
            assert!(reply.is_null(), "{}", reply.write());
        }
    }
    let tip = n.same("getbestblockhash", "[]");
    assert!(tip.contains(run.hashes.last().unwrap()), "{tip}");
    n.same("quorum", r#"["list"]"#);
    let [quorums, _] = n.results("quorum", r#"["list"]"#);
    let hashes = as_array(field(&quorums, "llmq_test"));
    let [first, second] = [0, 1].map(|i| as_str(&hashes[i]).to_owned());

    let mut peers = p2p.map(Peer::dial);
    let ids = [0, 1].map(|i| {
        let info = parse(n.nodes[i].call("getpeerinfo", "[]").result());
        as_i64(field(&as_array(&info)[0], "id"))
    });
    assert_eq!(ids[0], ids[1], "both nodes gave their first peer the same id");
    let id = ids[0];
    let ask = |hash: &str, mask: u8| format!(r#"["getdata",{id},100,"{hash}",{mask},"{PRO_TX}"]"#);
    let answered = |reply: String, result: bool| {
        assert!(reply.contains(&format!(r#""result":{result},"error":null"#)), "{reply}");
    };
    answered(n.same("quorum", &format!(r#"["getdata",{},100,"{first}",1]"#, id + 1)), false);
    answered(n.same("quorum", &ask(&first, 1)), false);
    answered(n.same("mnauth", &format!(r#"[{id},"{PRO_TX}","{KEY}"]"#)), true);
    for (hash, mask) in [(&first, 3), (&second, 2)] {
        answered(n.same("quorum", &ask(hash, mask)), true);
        let [theirs, mine] = peers.each_mut().map(|peer| peer.expect("qgetdata").payload);
        assert_eq!(theirs, mine, "the request sent for mask {mask}");
        answered(n.same("quorum", &ask(hash, mask)), false);
    }
    drop(peers);
    n.finish();
}
