//! A latched masternode proposes no superblock and casts no automatic governance vote until the
//! operator acts (US-NODE-22). An rdashd and a dashd v24.0.7 masternode follow one chain through
//! two superblock cycles with one funded proposal; a dashd with a wallet mines and votes on the
//! proposal for both. In the first cycle rdashd is latched from a marker at its start
//! (`tripwire/signing.rs` trips one for real) and the dashd masternode proposes and votes alone;
//! in the second, the marker acknowledged, both vote.
#![cfg(unix)]

mod common;

use std::cell::Cell;

use common::mine::hex;
use common::net::{
    Binary, Json, Node, TIME_GENESIS_BLOCK, as_str, connect, field, try_field, wait_for,
};
use common::{RetainedHome, private_dir};
use dash_testkit::keys::derive_basic_bls_key;
use serde_json::json;

/// Regtest's superblock cycle, and the blocks before a superblock in which masternodes propose it.
const CYCLE: i64 = 20;
const WINDOW: i64 = 10;
const HALTED: &str = "casts no automatic governance vote until you acknowledge it";
const YES: &str = "yes";

/// A trigger: its superblock's height, the masternode that made it, and each vote's masternode
/// and outcome.
#[derive(Debug, PartialEq)]
struct Trigger {
    superblock: i64,
    by: String,
    votes: Vec<(String, String)>,
}

struct Rig {
    /// The miner and wallet, the rdashd masternode, the dashd masternode.
    nodes: [Node; 3],
    address: String,
    time: Cell<u64>,
    _home: RetainedHome,
}

impl Rig {
    /// Both masternodes READY on one chain.
    fn start() -> Rig {
        let home = RetainedHome::new("tripwire-governance-");
        let common = ["-whitelist=noban@127.0.0.1", "-dip3params=2:2", "-budgetparams=10:10:10"];
        let keys = [0, 1].map(|n| derive_basic_bls_key(&[0x4e; 32], n));
        let own = [
            "-disablewallet=0".to_owned(),
            format!("-masternodeblsprivkey={}", hex(keys[0].sk.as_bytes())),
            format!("-masternodeblsprivkey={}", hex(keys[1].sk.as_bytes())),
        ];
        let binaries = [Binary::dashd(), Binary::rdashd(), Binary::dashd()];
        let nodes = [0, 1, 2].map(|i| {
            let options: Vec<&str> = common.into_iter().chain([own[i].as_str()]).collect();
            let mut node = Node::new(&binaries[i], &home, i, &options);
            node.blocksonly = false;
            node.start_with(Some(TIME_GENESIS_BLOCK), &[]);
            node
        });
        nodes[0].call("createwallet", r#"["w"]"#);
        let address = as_str(&nodes[0].call("getnewaddress", "[]")).to_owned();
        let rig = Rig {
            nodes,
            address,
            time: Cell::new(TIME_GENESIS_BLOCK),
            _home: home,
        };
        rig.join(1);
        rig.join(2);
        rig.advance(601);
        rig.mine(110);
        for (node, key) in rig.nodes[1..].iter().zip(&keys) {
            let [collateral, owner, voting, payout] = [(); 4].map(|()| rig.new_address());
            let service = format!("127.0.0.1:{}", node.p2p_port);
            let operator = key.pk.to_string();
            let params = json!([
                "register_fund",
                collateral,
                service,
                owner,
                operator,
                voting,
                0,
                payout,
                rig.address
            ]);
            rig.nodes[0].call("protx", &params.to_string());
        }
        rig.advance(601);
        rig.mine(1);
        rig.ready();
        rig
    }

    fn join(&self, index: usize) {
        connect(&self.nodes[index], &self.nodes[0]);
        for node in [&self.nodes[0], &self.nodes[index]] {
            wait_for("the masternode sync", 60, || {
                as_str(&node.call("mnsync", r#"["next"]"#))
                    == "sync updated to MASTERNODE_SYNC_FINISHED"
            });
        }
    }

    fn ready(&self) {
        for node in &self.nodes[1..] {
            self.wait("the masternode to be ready", || {
                as_str(field(&node.call("masternode", r#"["status"]"#), "state")) == "READY"
            });
        }
    }

    fn advance(&self, secs: u64) {
        self.time.set(self.time.get() + secs);
        for node in &self.nodes {
            node.call("setmocktime", &format!("[{}]", self.time.get()));
        }
    }

    /// Waits for `done`, moving the clock: relay timers run on it.
    fn wait(&self, what: &str, mut done: impl FnMut() -> bool) {
        wait_for(what, 60, || {
            self.advance(1);
            done()
        });
    }

    /// `count` new blocks; every node has connected them and run its own work at the last tip.
    fn mine(&self, count: u32) {
        let tip = self.nodes[0].generate_to(count, &self.address).pop().expect("a block");
        for node in &self.nodes {
            wait_for("the block", 60, || node.best_hash() == tip);
            node.call("syncwithvalidationinterfacequeue", "[]");
        }
    }

    fn mine_to(&self, height: i64) {
        while self.nodes[0].block_count() < height {
            self.advance(1);
            self.mine(1);
        }
    }

    fn new_address(&self) -> String {
        as_str(&self.nodes[0].call("getnewaddress", "[]")).to_owned()
    }

    fn outpoint(&self, index: usize) -> String {
        let status = self.nodes[index].call("masternode", r#"["status"]"#);
        as_str(field(&status, "outpoint")).to_owned()
    }

    /// The votes on `object` that node `index` has, if it has the object.
    fn votes(&self, index: usize, object: &str) -> Vec<(String, String)> {
        let node = &self.nodes[index];
        if try_field(&node.call("gobject", r#"["list"]"#), object).is_none() {
            return Vec::new();
        }
        let Json::Obj(votes) =
            node.call("gobject", &json!(["getcurrentvotes", object]).to_string())
        else {
            panic!("getcurrentvotes: not an object");
        };
        let mut votes: Vec<_> = votes
            .iter()
            .map(|(_, vote)| {
                let parts: Vec<&str> = as_str(vote).split(':').collect();
                (parts[0].to_owned(), parts[2].to_owned())
            })
            .collect();
        votes.sort();
        votes
    }

    /// The triggers for `superblock` that node `index` has.
    fn triggers(&self, index: usize, superblock: i64) -> Vec<Trigger> {
        let Json::Obj(triggers) =
            self.nodes[index].call("gobject", r#"["list","valid","triggers"]"#)
        else {
            panic!("gobject list: not an object");
        };
        triggers
            .iter()
            .map(|(hash, trigger)| {
                let data: serde_json::Value =
                    serde_json::from_str(as_str(field(trigger, "DataString"))).expect("JSON");
                Trigger {
                    superblock: data["event_block_height"].as_i64().expect("a height"),
                    by: as_str(field(trigger, "SigningMasternode")).to_owned(),
                    votes: self.votes(index, hash),
                }
            })
            .filter(|trigger| trigger.superblock == superblock)
            .collect()
    }

    /// Mines the window before `superblock`, every node at each block with every trigger and vote
    /// the masternodes made there; the triggers at its end. The first payee makes the trigger, and
    /// each masternode votes on it.
    fn propose(&self, superblock: i64) -> Vec<Trigger> {
        for height in superblock - WINDOW..superblock {
            self.mine_to(height);
            self.wait("the same triggers and votes", || {
                let [a, b, c] = [0, 1, 2].map(|i| self.triggers(i, superblock));
                a == b && b == c
            });
        }
        self.triggers(0, superblock)
    }

    /// A proposal both masternodes fund by the wallet's order, known to every node.
    fn fund_a_proposal(&self) {
        let now = self.time.get();
        let proposal = json!({
            "type": 1,
            "name": "p",
            "start_epoch": now,
            "end_epoch": now + 86_400,
            "payment_amount": 1.1,
            "payment_address": self.new_address(),
            "url": "https://dash.org",
        });
        let data = hex(proposal.to_string().as_bytes());
        let wallet = &self.nodes[0];
        let collateral = wallet.call("gobject", &json!(["prepare", "0", 1, now, data]).to_string());
        self.advance(6);
        self.mine(6);
        let submit = json!(["submit", "0", 1, now, data, as_str(&collateral)]);
        let hash = as_str(&wallet.call("gobject", &submit.to_string())).to_owned();
        wallet.call("gobject", &json!(["vote-many", hash, "funding", YES]).to_string());
        for index in 0..3 {
            self.wait("both masternodes' votes on the proposal", || {
                self.votes(index, &hash).len() == 2
            });
        }
    }
}

#[test]
fn a_latched_masternode_proposes_and_votes_for_no_superblock_until_the_operator_acknowledges() {
    let mut rig = Rig::start();
    let [ours, theirs] = [1, 2].map(|i| rig.outpoint(i));
    let vote = |mn: &str| (mn.to_owned(), YES.to_owned());

    rig.nodes[1].stop();
    let dir = rig.nodes[1].datadir.join("regtest/divergence");
    private_dir(&dir);
    std::fs::write(dir.join("latch-0-T1.json"), "").unwrap();
    rig.nodes[1].start_with(Some(rig.time.get()), &[]);
    let info = rig.nodes[1].call("getblockchaininfo", "[]");
    assert!(as_str(field(&info, "warnings")).contains(HALTED), "{}", info.write());
    rig.join(1);
    rig.ready();
    // Funded right after a superblock, so that no window goes by before `propose` waits in it: a
    // trigger still on its way at its superblock would split the chain.
    let superblock = (rig.nodes[0].block_count() / CYCLE + 2) * CYCLE;
    rig.mine_to(superblock - CYCLE);
    rig.fund_a_proposal();
    assert!(rig.nodes[0].block_count() < superblock - WINDOW);
    let alone = Trigger {
        superblock,
        by: theirs.clone(),
        votes: vec![vote(&theirs)],
    };
    assert_eq!(rig.propose(superblock), [alone]);

    rig.nodes[1].stop();
    std::fs::write(dir.join("latch-0-T1.ack"), "").unwrap();
    rig.nodes[1].start_with(Some(rig.time.get()), &[]);
    rig.join(1);
    rig.ready();
    let triggers = rig.propose(superblock + CYCLE);
    let mut both = [vote(&ours), vote(&theirs)];
    both.sort();
    assert!(triggers.iter().any(|t| t.votes == both), "{triggers:?}");
    for node in &mut rig.nodes {
        node.stop();
    }
}
