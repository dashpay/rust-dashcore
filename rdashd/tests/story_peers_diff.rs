//! US-NODE-06: `getpeerinfo`, `getnetworkinfo`'s counts and `disconnectnode` of an rdashd and a
//! dashd v24.0.7 with the same peers, for every kind of connection. The peers are dashd nodes and
//! a listener that never answers. All clocks stand still, so the times are compared too.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::net::TcpListener;
use std::time::Duration;

use common::RetainedHome;
use common::net::{
    Binary, Json, NODE_ADDRESSES, Node, TIME_GENESIS_BLOCK, as_i64, as_str, connect, field,
    wait_for,
};
use serde_json::{Value, json};

/// Measured on the monotonic clock, and by each node for itself.
const MEASURED: [&str; 3] = ["pingtime", "minping", "pingwait"];

fn node(home: &RetainedHome, index: usize, binary: &Binary, time: u64, extra: &[&str]) -> Node {
    let mut node = Node::new(binary, home, index, &[&["-dip3params=2:2"], extra].concat());
    node.blocksonly = false;
    node.start_with(Some(time), &[]);
    node
}

fn call(node: &Node, method: &str, params: Value) -> Json {
    node.call(method, &params.to_string())
}

fn target(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

/// dashd and rdashd under test, and the ports that their peers listen on.
struct Tested {
    nodes: [Node; 2],
    listening: Vec<u16>,
}

impl Tested {
    /// An address without the port, if a node chose it for one connection.
    fn address(&self, node: &Node, address: &str) -> String {
        let (host, port) = address.rsplit_once(':').unwrap();
        match port.parse::<u16>().unwrap() {
            port if port == node.p2p_port => format!("{host}:own"),
            port if self.listening.contains(&port) => address.to_owned(),
            _ => format!("{host}:chosen"),
        }
    }

    /// A node's peers in the order it lists them, a line per field.
    fn peers(&self, node: &Node) -> Vec<Vec<String>> {
        let line = |(key, value): &(String, Json)| {
            let shown = match key.as_str() {
                "addr" | "addrbind" | "addrlocal" => self.address(node, as_str(value)),
                "session_id" => as_str(value).len().to_string(),
                "bytessent" | "bytesrecv" => (as_i64(value) > 0).to_string(),
                "bytessent_per_msg" | "bytesrecv_per_msg" => {
                    let Json::Obj(counts) = value else {
                        panic!("{key}: {}", value.write());
                    };
                    let names: Vec<_> = counts.iter().map(|(name, _)| name.as_str()).collect();
                    names.join(" ")
                }
                _ if MEASURED.contains(&key.as_str()) => format!("{:?}", value.value_type()),
                _ => value.write(),
            };
            format!("{key}: {shown}")
        };
        let lines = |peer: &Json| match peer {
            Json::Obj(fields) => fields.iter().map(line).collect(),
            _ => panic!("{}", peer.write()),
        };
        node.peers().iter().map(lines).collect()
    }

    /// Compares what both nodes say of their `count` peers, once `pinged` of them have answered
    /// a ping and nothing changes any more.
    fn compare(&self, step: &str, count: usize, pinged: usize) -> Vec<Vec<String>> {
        let mut seen = [Vec::new(), Vec::new()];
        wait_for(&format!("{step}: settled peers"), 60, || {
            std::thread::sleep(Duration::from_secs(1));
            let now = self.nodes.each_ref().map(|node| self.peers(node));
            let settled = now == seen
                && now.iter().all(|peers| {
                    let answers = values(peers, "minping").iter().filter(|&&v| v != "none").count();
                    (peers.len(), answers) == (count, pinged)
                });
            seen = now;
            settled
        });
        let [theirs, ours] = seen;
        let mut differences = Vec::new();
        for (theirs, ours) in theirs.iter().zip(&ours) {
            for i in 0..theirs.len().max(ours.len()) {
                let [theirs, ours] = [theirs, ours].map(|lines| lines.get(i));
                if theirs != ours {
                    differences.push(format!("dashd {theirs:?}\nrdashd {ours:?}"));
                }
            }
        }
        assert!(differences.is_empty(), "{step}:\n{}", differences.join("\n"));
        let counts = self.nodes.each_ref().map(|node| {
            let info = node.call("getnetworkinfo", "[]");
            let keys = [
                "connections",
                "connections_in",
                "connections_out",
                "connections_mn",
                "connections_mn_in",
                "connections_mn_out",
            ];
            let mut counts =
                keys.map(|key| format!("{key} {}", field(&info, key).write())).to_vec();
            counts.push(node.call("getconnectioncount", "[]").write());
            counts
        });
        assert_eq!(counts[1], counts[0], "{step}: rdashd's counts, then dashd's");
        theirs
    }

    fn each(&self, mut act: impl FnMut(&Node)) {
        self.nodes.iter().for_each(&mut act);
    }
}

/// The value of `key` for each peer.
fn values<'a>(peers: &'a [Vec<String>], key: &str) -> Vec<&'a str> {
    let prefix = format!("{key}: ");
    let value = |peer: &'a Vec<String>| peer.iter().find_map(|line| line.strip_prefix(&prefix));
    peers.iter().map(|peer| value(peer).unwrap_or("none")).collect()
}

/// A port that accepts every connection, keeps it open and never answers.
fn silent_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || listener.incoming().map_while(Result::ok).collect::<Vec<_>>());
    port
}

#[test]
fn getpeerinfo_is_dashds_for_each_kind_of_connection() {
    let home = RetainedHome::new("story-peers-");
    let start = TIME_GENESIS_BLOCK + 600;

    // A chain with a masternode, whose operator key and service `masternode` then runs with.
    let wallet = ["-disablewallet=0", "-fallbackfee=0.00001", "-whitelist=noban@127.0.0.1"];
    let first = node(&home, 0, &Binary::dashd(), start, &wallet);
    call(&first, "createwallet", json!(["w"]));
    let address = || as_str(&first.call("getnewaddress", "[]")).to_owned();
    let funds = address();
    first.generate_to(10, &funds);
    first.generate_to(100, NODE_ADDRESSES[3]);
    let key = first.call("bls", r#"["generate"]"#);
    let [secret, public] = ["secret", "public"].map(|part| as_str(field(&key, part)).to_owned());
    let mut masternode = node(&home, 1, &Binary::dashd(), start, &[]);
    let registration = json!([
        "register_fund",
        address(),
        [target(masternode.p2p_port)],
        address(),
        public,
        address(),
        0,
        funds,
    ]);
    let registration = as_str(&call(&first, "protx", registration)).to_owned();
    first.generate_to(1, NODE_ADDRESSES[3]);
    let others = [2, 3].map(|index| node(&home, index, &Binary::dashd(), start, &[]));
    for other in others.iter().chain([&masternode]) {
        connect(other, &first);
        wait_for("the chain", 60, || other.block_count() == 111);
    }
    masternode.stop();
    let role = [format!("-masternodeblsprivkey={secret}"), "-externalip=127.0.0.1".to_owned()];
    masternode.start_with(Some(start), &role);
    connect(&masternode, &first);

    let silent = [(); 3].map(|()| silent_listener());
    let peers = [&first, &others[0], &others[1], &masternode].map(|node| node.p2p_port);
    // rdashd asks its peers for masternode lists of its own accord, to check them.
    let options = ["-deprecatedrpc=banscore", "-mnxcheck=0"];
    let tested = Tested {
        nodes: [(4, Binary::dashd(), 1), (5, Binary::rdashd(), 2)]
            .map(|(index, binary, count)| node(&home, index, &binary, start, &options[..count])),
        listening: [&peers[..], &silent].concat(),
    };
    let add = |from: &Node, port: u16, kind: &str, v2: bool| {
        call(from, "addconnection", json!([target(port), kind, v2]));
    };

    tested.each(|node| connect(node, &first));
    tested.each(|node| wait_for("the chain", 60, || node.block_count() == 111));
    first.generate_to(2, NODE_ADDRESSES[3]);
    call(&first, "sendtoaddress", json!([funds, 1]));
    tested.each(|node| {
        wait_for("the new blocks", 60, || node.block_count() == 113);
        wait_for("the payment", 60, || node.call("getrawmempool", "[]").write().len() > 2);
        node.finish_mnsync();
    });
    for other in others.iter().chain([&masternode]) {
        wait_for("the new blocks", 60, || other.block_count() == 113);
    }
    tested.compare("a manual peer that sent blocks and a payment", 1, 1);

    tested.each(|node| connect(&others[0], node));
    tested.compare("an inbound peer", 2, 2);
    tested.each(|node| add(&others[1], node.p2p_port, "block-relay-only", true));
    tested.compare("an inbound peer for blocks only", 3, 3);
    tested.each(|node| add(node, peers[1], "outbound-full-relay", false));
    tested.compare("an outbound peer over the first transport", 4, 4);
    tested.each(|node| add(node, peers[2], "block-relay-only", true));
    tested.compare("an outbound peer for blocks only", 5, 5);

    masternode.finish_mnsync();
    wait_for("the masternode's state", 60, || {
        let status = masternode.call("masternode", r#"["status"]"#);
        as_str(field(&status, "state")) == "READY"
    });
    tested.each(|node| connect(&masternode, node));
    let shown = tested.compare("an inbound masternode", 6, 6);
    let registered = format!("\"{registration}\"");
    assert_eq!(values(&shown, "verified_proregtx_hash")[5], registered);

    tested.each(|node| {
        add(node, silent[0], "feeler", true);
        wait_for("the feeler", 60, || node.peers().len() == 7);
        add(node, silent[1], "addr-fetch", false);
        wait_for("the address fetch", 60, || node.peers().len() == 8);
        call(node, "masternode", json!(["connect", target(silent[2])]));
    });
    let shown = tested.compare("peers that never answer", 9, 6);
    assert_eq!(
        values(&shown, "connection_type"),
        [
            "manual",
            "inbound",
            "inbound",
            "outbound-full-relay",
            "block-relay-only",
            "inbound",
            "feeler",
            "addr-fetch",
            "outbound-full-relay",
        ]
        .map(|kind| format!("\"{kind}\"")),
    );
    assert_eq!(values(&shown, "masternode"), [[&["false"; 8][..], &["true"]].concat()].concat());

    let id: i64 = values(&shown, "id")[5].parse().unwrap();
    tested.each(|node| {
        call(node, "disconnectnode", json!(["", id]));
        wait_for("the masternode to go", 60, || node.peers().len() == 8);
        call(node, "masternode", json!(["connect", target(masternode.p2p_port)]));
    });
    // The connection ends once the masternode has proved its identity, and the time stays known.
    let verified = |node: &Node| {
        let info = call(node, "protx", json!(["info", registration]));
        field(&info, "metaInfo").write()
    };
    let success = format!("\"lastOutboundSuccess\":{start},");
    tested.each(|node| {
        wait_for("the masternode's proof", 60, || verified(node).contains(&success));
    });
    tested.compare("a masternode that was asked for its identity", 8, 5);
    let [theirs, ours] = tested.nodes.each_ref().map(verified);
    assert_eq!(ours, theirs, "rdashd's record of the masternode, then dashd's");

    tested.each(|node| connect(node, &masternode));
    let shown = tested.compare("an outbound masternode", 9, 6);
    assert_eq!(values(&shown, "verified_proregtx_hash")[8], registered);

    tested.each(|node| node.set_network_active(false));
    tested.compare("no network", 0, 0);
    for mut node in tested.nodes {
        node.stop();
    }
}
