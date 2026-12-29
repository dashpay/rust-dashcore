//! What a peer sees of a latched masternode (US-NODE-22). The only member of the quorums runs
//! twice from one datadir, first as it is and then latched, each time without its miner. Both runs
//! are given the same payment and then the same block, which starts a DKG round. The one that signs
//! announces an InstantSend lock, a ChainLock and recovered signatures; the latched one announces
//! none of them. A peer that asks both the same gets the same of everything else: MNAUTH, the
//! round's commitments, and the ChainLock once the latched node has it.
//!
//! The peer is an ordinary inbound one, which only asks. What members of a larger quorum send each
//! other, and locks that come from a peer, are not part of this. The order and batching of
//! announcements are not compared, because they depend on when each thread gets to run. Neither
//! are random nonces.

use std::collections::BTreeSet;
use std::path::Path;

use dash_num::Hash256;
use dash_p2p_core::{GetData, Inv, InvType, Inventory};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;
use serde_json::json;

use super::divergence;
use super::signing::{DKG_INTERVAL, HALTED, Rig};
use crate::common::core_cache::copy_tree;
use crate::common::net::{Node, as_array, as_i64, as_str, field, wait_for};
use crate::common::peer::{Peer, unhex_hash, version_payload};
use crate::common::private_dir;

/// The mock seconds of one step, the same on both runs: relay timers run on them.
const STEP: u64 = 20;

/// A message's type and payload, or one entry of an `inv`.
type Message = (String, Vec<u8>);

fn entry(inv_type: InvType, hash: [u8; 32]) -> Message {
    let mut bytes = Vec::new();
    Inventory::new(inv_type, Hash256::from_lendian(hash)).encode(&mut bytes);
    ("inv".to_owned(), bytes)
}

/// Whether only a masternode that signs sends `message`: an InstantSend lock's or a ChainLock's
/// announcement, or a recovered signature, which its maker sends unasked.
// Core: net_processing.cpp:2668-2681 at v24.0.7
fn is_signed(message: &Message) -> bool {
    message.0 == "qsigrec"
        || [InvType::IsdLock, InvType::ClSig].iter().any(|t| is_entry(message, *t))
}

fn is_entry(message: &Message, inv_type: InvType) -> bool {
    message.0 == "inv" && message.1[..4] == entry(inv_type, [0; 32]).1[..4]
}

/// A `version` without what differs between any two connections: this peer's address and port, the
/// nonce and the MNAUTH challenge.
fn comparable_version(mut payload: Vec<u8>) -> Vec<u8> {
    let end = payload.len();
    for own in [20..46, 72..80, end - 33..end - 1] {
        payload[own].fill(0);
    }
    payload
}

/// A peer that only asks, for MNAUTH and recovered signatures too.
struct Observer {
    peer: Peer,
    seen: Vec<Message>,
    asked: u64,
    answered: Vec<u64>,
}

impl Observer {
    fn dial(node: &Node) -> Observer {
        let mut version = version_payload(node.p2p_port);
        let challenge = version.len() - 33..version.len() - 1;
        version[challenge].fill(1);
        let mut peer = Peer::dial_version(node.p2p_port, true, version);
        peer.send("qsendrecsigs", vec![1]);
        Observer {
            peer,
            seen: Vec::new(),
            asked: 0,
            answered: Vec::new(),
        }
    }

    fn take(&mut self) {
        self.peer.wire().pump().expect("the node keeps the connection");
        while let Some(m) = self.peer.wire().inbox.pop_front() {
            match m.command.as_str() {
                "ping" => {
                    self.seen.push(("ping".to_owned(), Vec::new()));
                    self.peer.send("pong", m.payload);
                }
                "pong" => {
                    self.answered.push(u64::from_le_bytes(m.payload[..8].try_into().unwrap()));
                }
                "inv" => {
                    let inv = Inv::decode(&mut &m.payload[..]).expect("an inv");
                    let entries = inv.inventory().iter();
                    self.seen
                        .extend(entries.map(|i| entry(i.inv_type(), *i.inv_hash().as_bytes())));
                }
                command => self.seen.push((command.to_owned(), m.payload)),
            }
        }
    }

    /// What came up to now, once the node has handled every chain event so far and then served
    /// this peer twice more: what signing makes, and the rest.
    fn drain(&mut self, node: &Node) -> Step {
        node.call("syncwithvalidationinterfacequeue", "[]");
        for _ in 0..2 {
            self.asked += 1;
            self.peer.send("ping", self.asked.to_le_bytes().to_vec());
            wait_for("a pong", 60, || {
                self.take();
                self.answered.len() as u64 == self.asked
            });
            assert_eq!(self.answered.last(), Some(&self.asked), "a pong for each ping");
        }
        let (signed, mut rest): (BTreeSet<_>, Vec<_>) = {
            let (signed, rest): (Vec<_>, Vec<_>) = self.seen.drain(..).partition(is_signed);
            (signed.into_iter().collect(), rest)
        };
        rest.sort();
        Step {
            signed,
            rest,
        }
    }

    fn ask(&mut self, node: &Node, command: &str, payload: Vec<u8>, reply: &str) -> Step {
        self.peer.send(command, payload);
        wait_for(reply, 60, || {
            self.take();
            self.seen.iter().any(|(c, _)| c == reply)
        });
        self.drain(node)
    }

    fn get(&mut self, node: &Node, inv_type: InvType, hash: [u8; 32], reply: &str) -> Step {
        let mut out = Vec::new();
        let want = Inventory::new(inv_type, Hash256::from_lendian(hash));
        GetData::new(vec![want]).encode(&mut out);
        self.ask(node, "getdata", out, reply)
    }
}

#[derive(Debug, PartialEq)]
struct Step {
    signed: BTreeSet<Message>,
    rest: Vec<Message>,
}

/// The payment and block both runs are given, and the ChainLock the first one made.
struct Given {
    payment: String,
    block: String,
    hash: String,
    start: u64,
    lock: Option<String>,
}

/// Runs the masternode on `datadir`; every step's name and what the peer got.
fn run(mn: &mut Node, datadir: &Path, given: &mut Given) -> Vec<(&'static str, Step)> {
    let latched = given.lock.is_some();
    mn.datadir = datadir.to_owned();
    let from = mn.log_len();
    mn.start_with(Some(given.start), &["-deprecatedrpc=banscore".to_owned()]);
    let mn = &*mn;
    let warnings = as_str(field(&mn.call("getblockchaininfo", "[]"), "warnings")).to_owned();
    assert_eq!(warnings.contains(HALTED), latched, "{warnings}");
    wait_for("the masternode sync", 60, || {
        as_str(&mn.call("mnsync", r#"["next"]"#)) == "sync updated to MASTERNODE_SYNC_FINISHED"
    });
    wait_for("the masternode to be ready", 60, || {
        as_str(field(&mn.call("masternode", r#"["status"]"#), "state")) == "READY"
    });
    let time = |step: u64, second: u64| {
        let time = given.start + step * STEP + second.min(STEP - 1);
        mn.call("setmocktime", &format!("[{time}]"));
    };
    // Moves the clock within step `n` until `done`, then to the step's end.
    let until = |n: u64, what: &str, done: &dyn Fn() -> bool| {
        let mut second = 0;
        wait_for(what, 60, || {
            second += 1;
            time(n, second);
            done()
        });
        time(n + 1, 0);
    };

    let mut peer = Observer::dial(mn);
    let mut greeting = std::mem::take(&mut peer.peer.greeting);
    for (command, payload) in &mut greeting {
        match command.as_str() {
            "version" => *payload = comparable_version(std::mem::take(payload)),
            "ping" => payload.clear(),
            _ => {}
        }
    }
    peer.seen.extend(greeting);
    let mut steps = vec![("the greeting", peer.drain(mn))];
    assert!(steps[0].1.rest.iter().any(|m| m.0 == "mnauth"), "no MNAUTH: {steps:?}");

    let txid =
        as_str(&mn.call("sendrawtransaction", &json!([given.payment]).to_string())).to_owned();
    let vote = format!("TrySignInputLocks -- txid={txid}: trying to vote on input");
    until(0, "the InstantSend signer", &|| {
        let tx = mn.call("getrawtransaction", &json!([txid, true]).to_string());
        let locked = field(&tx, "instantlock_internal").get_bool() == Ok(true);
        if latched {
            mn.log_since(from).contains(&vote)
        } else {
            locked
        }
    });
    steps.push(("the payment", peer.drain(mn)));

    assert!(mn.call("submitblock", &json!([given.block]).to_string()).is_null());
    let sign = format!("TrySignChainTip -- trying to sign {}", given.hash);
    // A node has no best ChainLock from before its start.
    let locked = || {
        let best = mn.try_call("getbestchainlock", "[]");
        best.is_ok_and(|best| as_str(field(&best, "blockhash")) == given.hash)
    };
    // A round with one member makes its commitment at once.
    let committed = || {
        let log = mn.log_since(from);
        ["llmq_test", "llmq_test_instantsend"].iter().all(|t| {
            log.contains(&format!(
                "WaitForNextPhase -- {t} qi[0] - starting, curPhase=1, nextPhase=2"
            ))
        })
    };
    until(1, "the ChainLock signer and the DKG round", &|| {
        let signer = if latched {
            mn.log_since(from).contains(&sign)
        } else {
            locked()
        };
        signer && committed()
    });
    let block = peer.drain(mn);
    let commitments: Vec<[u8; 32]> = (block.rest.iter())
        .filter(|m| is_entry(m, InvType::QuorumFinalCommitment))
        .map(|m| m.1[4..].try_into().expect("a hash"))
        .collect();
    assert_eq!(commitments.len(), 2, "both quorums' commitments: {block:?}");
    steps.push(("the block", block));
    let height = mn.block_count();

    let genesis = unhex_hash(as_str(&mn.call("getblockhash", "[0]")));
    let tip = unhex_hash(&given.hash);
    let headers = [&70_230i32.to_le_bytes()[..], &[1], &genesis, &[0; 32]].concat();
    steps.push(("getdata of the payment", peer.get(mn, InvType::Tx, unhex_hash(&txid), "tx")));
    steps.push(("getdata of the block", peer.get(mn, InvType::Block, tip, "block")));
    for hash in commitments {
        let reply = peer.get(mn, InvType::QuorumFinalCommitment, hash, "qfcommit");
        steps.push(("getdata of a commitment", reply));
    }
    steps.push(("getheaders", peer.ask(mn, "getheaders", headers, "headers")));
    let diff = [genesis, tip].concat();
    steps.push(("getmnlistd", peer.ask(mn, "getmnlistd", diff, "mnlistdiff")));
    steps.push(("getsporks", peer.ask(mn, "getsporks", Vec::new(), "spork")));
    time(3, 0);
    steps.push(("later", peer.drain(mn)));

    if let Some(signature) = &given.lock {
        assert!(!locked(), "a ChainLock from the latched node");
        mn.call("submitchainlock", &json!([given.hash, signature, height]).to_string());
        wait_for("the ChainLock", 60, locked);
        time(4, 0);
        steps.push(("the ChainLock", peer.drain(mn)));
    } else {
        let made = as_str(field(&mn.call("getbestchainlock", "[]"), "signature")).to_owned();
        time(4, 0);
        let mut relayed = peer.drain(mn);
        let before = steps.iter().flat_map(|(_, step)| step.signed.clone());
        relayed.signed.extend(before.filter(|m| is_entry(m, InvType::ClSig)));
        steps.push(("the ChainLock", relayed));
        given.lock = Some(made);
    }
    let [(_, clsig)] = &steps.last().unwrap().1.signed.iter().collect::<Vec<_>>()[..] else {
        panic!("not one ChainLock: {:?}", steps.last());
    };
    let hash = clsig[4..].try_into().expect("a hash");
    steps.push(("getdata of the ChainLock", peer.get(mn, InvType::ClSig, hash, "clsig")));

    time(5, 0);
    steps.push(("the end", peer.drain(mn)));

    let info = mn.call("getpeerinfo", "[]");
    let scores: Vec<_> = as_array(&info).iter().map(|p| as_i64(field(p, "banscore"))).collect();
    assert_eq!(scores, [0], "the connection stays, with no score: {}", info.write());
    steps
}

#[test]
fn a_peer_misses_only_the_signatures_of_a_latched_masternode() {
    let mut rig = Rig::start();
    for _ in 1..DKG_INTERVAL {
        rig.advance(1);
        rig.mine(1);
    }
    rig.lock_tip();
    rig.mn.stop();
    let latched = rig.home.path().join("latched");
    copy_tree(&rig.mn.datadir, &latched);
    let dir = divergence(&latched);
    private_dir(&dir);
    std::fs::write(dir.join("latch-0-T1.json"), "").unwrap();

    let payment = rig.signed_payment();
    let hash = rig.miner.generate_to(1, &rig.address).pop().expect("a block");
    let block = as_str(&rig.miner.call("getblock", &json!([hash, 0]).to_string())).to_owned();
    let mut given = Given {
        payment,
        block,
        hash,
        start: rig.time.get(),
        lock: None,
    };
    let datadir = rig.mn.datadir.clone();
    let clean = run(&mut rig.mn, &datadir, &mut given);
    rig.mn.stop();
    let latched = run(&mut rig.mn, &latched, &mut given);
    rig.mn.stop();
    rig.miner.stop();

    let made: Vec<&Message> = clean.iter().flat_map(|(_, step)| &step.signed).collect();
    assert!(made.iter().any(|m| m.0 == "qsigrec"), "no recovered signature: {made:?}");
    for lock in [InvType::IsdLock, InvType::ClSig] {
        assert!(made.iter().any(|m| is_entry(m, lock)), "no {lock:?}: {made:?}");
    }
    assert_eq!(clean.len(), latched.len());
    for ((name, clean), (_, latched)) in clean.iter().zip(&latched) {
        let short = |step: &Step| -> Vec<(String, usize)> {
            step.rest.iter().map(|(command, payload)| (command.clone(), payload.len())).collect()
        };
        let same = clean.rest == latched.rest;
        assert!(same, "{name}: {:?} and {:?}", short(clean), short(latched));
        if *name == "the ChainLock" {
            assert_eq!(clean.signed, latched.signed, "{name}");
        } else {
            assert!(latched.signed.is_empty(), "{name}: {:?}", latched.signed);
        }
    }
}
