//! US-CJS-03: a masternode under a flood of mixing-queue announcements (`dsq`). rdashd and dashd
//! v24.0.7 run with the same operator key on one chain with five masternodes, take the same
//! announcements, and must score and drop the senders alike, keep and announce the same queues,
//! and serve them byte for byte.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::time::Instant;

use common::mine::hex;
use common::net::{
    Binary, NODE_ADDRESSES, Node, TIME_GENESIS_BLOCK, as_str, field, scaled, wait_for,
};
use common::peer::Peer;
use common::{RetainedHome, free_port};
use dash_p2p_core::DsQueue;
use dash_pkc::bls::{BlsScIetf, BlsSecretKey, BlsSigId};
use dash_primitives::TxHash;
use dash_testkit::keys::{BasicBlsKey, derive_basic_bls_key};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;
use serde_json::json;

const MASTERNODES: u32 = 5;
/// `MSG_DSQ`.
const MSG_DSQ: u32 = 32;
/// The smallest denomination's bit.
const DENOM: i32 = 1 << 4;
const CHAIN_ARGS: [&str; 2] = ["-dip3params=2:2", "-testactivationheight=v20@100"];

struct Masternode {
    pro_tx: TxHash,
    key: BasicBlsKey,
}

/// A chain with [`MASTERNODES`] registered masternodes, made by a dashd wallet: its blocks, its
/// time and the masternodes.
fn chain(home: &RetainedHome) -> (Vec<String>, u64, Vec<Masternode>) {
    let time = TIME_GENESIS_BLOCK + 600;
    let args: Vec<&str> = CHAIN_ARGS
        .into_iter()
        .chain(["-disablewallet=0", "-fallbackfee=0.00001", "-keypool=10"])
        .collect();
    let mut core = Node::new(&Binary::dashd(), home, 0, &args);
    core.blocksonly = false;
    core.start_with(Some(time), &[]);
    core.call("createwallet", r#"["w"]"#);
    let address = || as_str(&core.call("getnewaddress", "[]")).to_owned();
    let funds = address();
    core.generate_to(40, &funds);
    core.generate_to(100, NODE_ADDRESSES[3]);
    let masternodes = (0..MASTERNODES)
        .map(|i| {
            let key = derive_basic_bls_key(&[0x33; 32], i);
            let params = json!([
                "register_fund",
                address(),
                [format!("127.0.0.1:{}", 20_001 + i)],
                address(),
                hex(key.pk.as_bytes()),
                address(),
                0,
                funds,
            ]);
            let hash = core.call("protx", &params.to_string());
            core.generate_to(1, NODE_ADDRESSES[3]);
            Masternode {
                pro_tx: TxHash::from_lendian(common::peer::unhex_hash(as_str(&hash))),
                key,
            }
        })
        .collect();
    let blocks =
        (1..=core.block_count()).map(|h| core.raw_block(&core.block_hash(h))).collect::<Vec<_>>();
    let tip = core.call("getblockheader", &format!(r#"["{}"]"#, core.best_hash()));
    let time = u64::try_from(common::net::as_i64(field(&tip, "time"))).unwrap() + 60;
    core.stop();
    (blocks, time, masternodes)
}

struct Side {
    node: Node,
    /// Asked for queue announcements; never dropped.
    observer: Peer,
    announced: Vec<[u8; 32]>,
}

impl Side {
    fn start(
        home: &RetainedHome,
        index: usize,
        binary: &Binary,
        blocks: &[String],
        time: u64,
        key: &BasicBlsKey,
    ) -> Side {
        let friendly = free_port();
        let operator = format!("-masternodeblsprivkey={}", hex(key.sk.as_bytes()));
        let whitebind = format!("-whitebind=noban@127.0.0.1:{friendly}");
        let args: Vec<&str> = CHAIN_ARGS.into_iter().chain([&*operator, &*whitebind]).collect();
        let mut node = Node::new(binary, home, index, &args);
        node.blocksonly = false;
        node.start_with(Some(time), &[]);
        for block in blocks {
            assert_eq!(node.submit(block).write(), "null", "node {index}");
        }
        node.finish_mnsync();
        let mut observer = Peer::dial(friendly);
        observer.send("senddsq", vec![1]);
        observer.sync_with_ping();
        Side {
            node,
            observer,
            announced: Vec::new(),
        }
    }

    /// The queues announced to the observer since the last call, in order.
    fn new_announcements(&mut self) -> Vec<[u8; 32]> {
        // The first ping's answer may leave before the announcement does, the second's cannot.
        let mut new = Vec::new();
        for nonce in [1_u64, 2] {
            let nonce = nonce.to_le_bytes().to_vec();
            self.observer.send("ping", nonce.clone());
            let deadline = Instant::now() + scaled(60);
            let mut answered = false;
            while !answered {
                assert!(Instant::now() < deadline, "no pong");
                self.observer.wire().pump().expect("the node dropped the observer");
                while let Some(message) = self.observer.wire().inbox.pop_front() {
                    match message.command.as_str() {
                        "ping" => self.observer.send("pong", message.payload.clone()),
                        "pong" => answered |= message.payload[..] == nonce,
                        "inv" => new.extend(
                            message.payload[1..]
                                .as_chunks::<36>()
                                .0
                                .iter()
                                .filter(|inv| inv[..4] == MSG_DSQ.to_le_bytes())
                                .map(|inv| <[u8; 32]>::try_from(&inv[4..]).unwrap()),
                        ),
                        _ => {}
                    }
                }
            }
        }
        self.announced.extend(&new);
        new
    }

    /// What `getdata` of every announced queue returns.
    fn served(&mut self) -> Vec<(String, Vec<u8>)> {
        let announced = std::mem::take(&mut self.announced);
        announced
            .iter()
            .map(|hash| {
                let mut request = vec![1];
                request.extend(MSG_DSQ.to_le_bytes());
                request.extend(hash);
                self.observer.send("getdata", request);
                let deadline = Instant::now() + scaled(60);
                loop {
                    assert!(Instant::now() < deadline, "no answer to getdata");
                    self.observer.wire().pump().expect("the node dropped the observer");
                    while let Some(message) = self.observer.wire().inbox.pop_front() {
                        let command = message.command.as_str();
                        if command == "dsq" || command == "notfound" {
                            return (command.to_owned(), message.payload.to_vec());
                        }
                    }
                }
            })
            .collect()
    }

    /// Sends `payloads` as `dsq`s from a new peer: how many it takes until the node drops the
    /// peer (`None` if it never does), and the peer's score after each step that raised it.
    fn flood(&self, payloads: &[Vec<u8>]) -> (Option<usize>, Vec<String>) {
        let mut peer = Peer::connect(&self.node);
        let id = peer.id;
        let from = self.node.log_len();
        let dropped = payloads.iter().position(|payload| {
            peer.wire()
                .send("dsq", payload.clone(), scaled(60))
                .and_then(|()| peer.wire().send("ping", vec![7; 8], scaled(60)))
                .is_err()
                || !answers(&mut peer)
        });
        let gone = || !self.node.peers().iter().any(|p| common::net::as_i64(field(p, "id")) == id);
        if dropped.is_some() {
            wait_for("the dropped peer to leave getpeerinfo", 60, gone);
        } else {
            assert!(!gone(), "the peer left unnoticed");
        }
        let prefix = format!("Misbehaving: peer={id} (");
        let log = self.node.log_since(from);
        let scores = log
            .lines()
            .filter_map(|line| Some(line.split_once(&prefix)?.1.split(')').next()?.to_owned()))
            .collect();
        (dropped.map(|i| i + 1), scores)
    }
}

/// Whether the node answers the ping just sent; `false` once it has closed the connection.
fn answers(peer: &mut Peer) -> bool {
    let deadline = Instant::now() + scaled(60);
    loop {
        assert!(Instant::now() < deadline, "neither a pong nor a close");
        let open = peer.wire().pump().is_ok();
        while let Some(message) = peer.wire().inbox.pop_front() {
            if message.command.as_str() == "pong" {
                return true;
            }
        }
        if !open {
            return false;
        }
    }
}

fn encoded(queue: &DsQueue) -> Vec<u8> {
    let mut out = Vec::new();
    queue.encode(&mut out);
    out
}

/// A `dsq` for `pro_tx` with `signer`'s signature.
fn dsq(denom: i32, pro_tx: TxHash, time: u64, ready: bool, signer: &BasicBlsKey) -> DsQueue {
    let time = i64::try_from(time).unwrap();
    let key = BlsSecretKey::<BlsScIetf>::try_from(signer.sk.clone()).unwrap();
    let unsigned = DsQueue::new(denom, pro_tx, time, ready, Vec::new());
    let sig = key.sign_with(unsigned.signature_hash().as_bytes(), BlsSigId::Basic);
    DsQueue::new(denom, pro_tx, time, ready, sig.to_bytes().to_vec())
}

// Core: v24.0.7 src/coinjoin/server.cpp ProcessDSQUEUE; src/coinjoin/coinjoin.cpp:783
// ValidateDSQueue; src/masternode/meta.cpp:93 IsMixingThresholdExceeded
#[test]
fn a_masternode_answers_a_queue_flood_as_dashd_does() {
    let home = RetainedHome::new("story-dsq-");
    let (blocks, mut time, masternodes) = chain(&home);
    let mut sides = [(1, Binary::dashd()), (2, Binary::rdashd())].map(|(index, binary)| {
        Side::start(&home, index, &binary, &blocks, time, &masternodes[0].key)
    });
    let [mn, other] = [&masternodes[1], &masternodes[2]];

    // Senders of one kind of announcement each: a dozen, all different.
    let dozen = |make: &dyn Fn(u64) -> DsQueue| -> Vec<Vec<u8>> {
        (0..12).map(|i| encoded(&make(i))).collect()
    };
    let unknown = TxHash::from_lendian([0x55; 32]);
    let null = TxHash::from_lendian([0; 32]);
    let truncated: Vec<_> = dozen(&|i| dsq(DENOM, mn.pro_tx, time + i, false, &mn.key))
        .iter()
        .map(|d| d[..40].to_vec())
        .collect();
    let floods = [
        (
            "another key's signature",
            Some(10),
            dozen(&|i| dsq(DENOM, mn.pro_tx, time + i, false, &other.key)),
        ),
        (
            "no masternode of that hash",
            Some(10),
            dozen(&|i| dsq(DENOM, unknown, time + i, false, &mn.key)),
        ),
        (
            "no such denomination",
            Some(10),
            dozen(&|i| dsq(DENOM | 1, mn.pro_tx, time + i, false, &mn.key)),
        ),
        ("a null hash", Some(1), dozen(&|i| dsq(DENOM, null, time + i, false, &mn.key))),
        ("too old", None, dozen(&|i| dsq(DENOM, mn.pro_tx, time - 60 - i, false, &other.key))),
        (
            "too far ahead",
            None,
            dozen(&|i| dsq(DENOM, mn.pro_tx, time + 60 + i, false, &other.key)),
        ),
        ("ready", None, dozen(&|i| dsq(DENOM, mn.pro_tx, time + i, true, &mn.key))),
        ("cut short", None, truncated),
    ];
    for (name, drops_after, payloads) in &floods {
        let [theirs, ours] = sides.each_ref().map(|side| side.flood(payloads));
        assert_eq!(ours, theirs, "{name}: rdashd's, then dashd's");
        assert_eq!(theirs.0, *drops_after, "{name}");
        let [theirs, ours] = sides.each_mut().map(Side::new_announcements);
        assert_eq!(ours, theirs, "{name}: announced");
        assert!(theirs.is_empty(), "{name}: {theirs:?}");
    }

    // Every masternode announces far too often, from two peers that repeat each other. Those
    // that pass are the first of each and then the ones the threshold lets through.
    let mut senders =
        sides.each_ref().map(|side| [Peer::connect(&side.node), Peer::connect(&side.node)]);
    let mut kept = 0;
    let rounds = 60;
    for round in 0..rounds {
        // Rounds move the clock past a queue's life now and then, which makes room for new ones.
        if round % 6 == 5 {
            time += 31;
            for side in &sides {
                side.node.call("setmocktime", &format!("[{time}]"));
                side.node.call("mockscheduler", "[31]");
            }
        }
        for step in 0..masternodes.len() {
            // One masternode in two rounds of three is the one that floods.
            let which = if round % 3 == 0 {
                step
            } else {
                round % masternodes.len()
            };
            let from = &masternodes[which];
            let at = time + (step as u64);
            let payload = encoded(&dsq(1 << (step % 5), from.pro_tx, at, false, &from.key));
            for (side, senders) in sides.iter_mut().zip(&mut senders) {
                for sender in senders.iter_mut() {
                    sender.send("dsq", payload.clone());
                    sender.sync_with_ping();
                }
                side.new_announcements();
            }
            let [theirs, ours] = &sides;
            assert_eq!(ours.announced, theirs.announced, "round {round}, step {step}");
        }
        let [theirs, ours] = sides.each_mut().map(Side::served);
        assert_eq!(ours, theirs, "round {round}: getdata");
        kept += theirs.iter().filter(|(command, _)| command == "dsq").count();
    }
    let sent = rounds * masternodes.len();
    assert!(kept > rounds / 2 && kept < sent, "{kept} of {sent} announcements passed");

    // The flooders are still welcome, and none of them has a score.
    for side in &mut sides {
        let log = side.node.log_since(0);
        assert_eq!(log.matches("Misbehaving: ").count(), 31, "node {}", side.node.index);
        side.node.stop();
    }
}
