//! A latched masternode signs for no quorum until the operator acts (US-NODE-22). One rdashd
//! masternode is the only member of its quorums, so its share alone makes a ChainLock, an
//! InstantSend lock or a `quorum sign` signature. A second rdashd with a wallet mines, pays and
//! takes the locks over P2P.
//!
//! The masternode first locks block h. A copy of its datadir from before h then runs with the
//! plant that rejects h, and is given that ChainLock.

use std::cell::Cell;
use std::path::PathBuf;

use dash_testkit::keys::derive_basic_bls_key;
use serde_json::{Value, json};

use super::{PLANT, PLANT_HEIGHT, SPORK_KEY, TRIP, divergence, entries};
use crate::common::RetainedHome;
use crate::common::core_cache::copy_tree;
use crate::common::mine::hex;
use crate::common::net::{
    Binary, Json, Node, RpcError, TIME_GENESIS_BLOCK, as_array, as_i64, as_str, connect, field,
    try_field, wait_for,
};

const LLMQ_TEST: u8 = 100;
/// `llmq_test`'s DKG interval.
pub(super) const DKG_INTERVAL: i64 = 24;
/// A share this node made (`CreateSigShareForSingleMember`).
const SHARE: &str = "created sigShare";
const LOGGED: &str = "ChainLock divergence: this masternode signs for no quorum";
pub(super) const HALTED: &str = "this masternode signs for no quorum";

pub(super) struct Rig {
    pub(super) miner: Node,
    pub(super) mn: Node,
    pub(super) address: String,
    pub(super) time: Cell<u64>,
    requests: Cell<u32>,
    pub(super) home: RetainedHome,
}

impl Rig {
    /// Both nodes on a chain with one active quorum, its spork set on, the tip ChainLocked.
    pub(super) fn start() -> Rig {
        let home = RetainedHome::new("tripwire-signing-");
        let options = [
            "-whitelist=noban@127.0.0.1",
            "-dip3params=2:2",
            "-llmqtestparams=1:1",
            "-llmqtestinstantsendparams=1:1",
            "-llmqtestinstantsenddip0024=llmq_test_instantsend",
        ];
        let node = |index, own: &[String]| {
            let options: Vec<&str> =
                options.into_iter().chain(own.iter().map(String::as_str)).collect();
            let mut node = Node::new(&Binary::rdashd(), &home, index, &options);
            node.blocksonly = false;
            node.start_with(Some(TIME_GENESIS_BLOCK), &[]);
            node
        };
        let wallet = ["-disablewallet=0", "-fallbackfee=0.00001"].map(str::to_owned);
        let miner = node(0, &[wallet.as_slice(), &[format!("-sporkkey={SPORK_KEY}")]].concat());
        let operator = derive_basic_bls_key(&[0x4d; 32], 0);
        let mn = node(1, &[format!("-masternodeblsprivkey={}", hex(operator.sk.as_bytes()))]);
        miner.call("createwallet", r#"["w"]"#);
        let address = as_str(&miner.call("getnewaddress", "[]")).to_owned();
        let rig = Rig {
            miner,
            mn,
            address,
            time: Cell::new(TIME_GENESIS_BLOCK),
            requests: Cell::new(0),
            home,
        };
        rig.join();
        rig.advance(601);
        rig.mine(110);
        let [collateral, owner, voting, payout] = [(); 4].map(|()| rig.new_address());
        let service = format!("127.0.0.1:{}", rig.mn.p2p_port);
        let public = operator.pk.to_string();
        rig.send(
            "protx",
            json!([
                "register_fund",
                collateral,
                service,
                owner,
                public,
                voting,
                0,
                payout,
                rig.address
            ]),
        );
        rig.advance(601);
        rig.mine(1);
        for spork in [
            "SPORK_17_QUORUM_DKG_ENABLED",
            "SPORK_2_INSTANTSEND_ENABLED",
            "SPORK_19_CHAINLOCKS_ENABLED",
        ] {
            rig.miner.call("sporkupdate", &json!([spork, 0]).to_string());
        }
        rig.wait("the masternode to be ready", || {
            as_str(field(&rig.mn.call("masternode", r#"["status"]"#), "state")) == "READY"
        });
        rig.mine((DKG_INTERVAL - rig.miner.block_count() % DKG_INTERVAL) as u32);
        // A DKG thread looks at the phase every 100 ms and can miss one of these short ones.
        let formed = (0..5).any(|_| {
            for _ in 0..DKG_INTERVAL {
                rig.advance(1);
                rig.mine(1);
            }
            rig.has_quorums()
        });
        assert!(formed, "no quorums in five DKG cycles");
        rig.lock_tip();
        rig
    }

    /// The masternode dials the miner and both finish their masternode sync.
    fn join(&self) {
        connect(&self.mn, &self.miner);
        self.wait("the same tip", || self.mn.best_hash() == self.miner.best_hash());
        self.sync();
    }

    fn sync(&self) {
        for node in [&self.miner, &self.mn] {
            wait_for("the masternode sync", 60, || {
                as_str(&node.call("mnsync", r#"["next"]"#))
                    == "sync updated to MASTERNODE_SYNC_FINISHED"
            });
        }
    }

    /// Starts the stopped masternode, with the plant at `plant`'s height.
    fn restart_mn(&mut self, plant: Option<i64>) {
        self.mn.envs = plant
            .map(|height| {
                vec![
                    (PLANT.to_owned(), "RejectConnectAtHeight".to_owned()),
                    (PLANT_HEIGHT.to_owned(), height.to_string()),
                ]
            })
            .unwrap_or_default();
        self.mn.start_with(Some(self.time.get()), &[]);
    }

    pub(super) fn advance(&self, secs: u64) {
        self.time.set(self.time.get() + secs);
        for node in [&self.miner, &self.mn] {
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

    /// The miner's `count` new blocks, connected by both nodes; the last one's hash.
    pub(super) fn mine(&self, count: u32) -> String {
        let tip = self.miner.generate_to(count, &self.address).pop().expect("a block");
        wait_for("the masternode to connect the block", 60, || self.mn.best_hash() == tip);
        for node in [&self.miner, &self.mn] {
            node.call("syncwithvalidationinterfacequeue", "[]");
        }
        tip
    }

    fn new_address(&self) -> String {
        as_str(&self.miner.call("getnewaddress", "[]")).to_owned()
    }

    /// The miner's `method` sends a transaction; its txid once both mempools have it.
    fn send(&self, method: &str, params: Value) -> String {
        let txid = as_str(&self.miner.call(method, &params.to_string())).to_owned();
        self.wait("the masternode's mempool to have the transaction", || {
            self.mn.call("getrawmempool", "[]").write().contains(&txid)
        });
        txid
    }

    fn payment(&self) -> String {
        self.send("sendrawtransaction", json!([self.signed_payment()]))
    }

    /// A payment without a lock time, not sent: `sendtoaddress` would set the miner's height, above
    /// the planted masternode's.
    pub(super) fn signed_payment(&self) -> String {
        let hex = |answer: &Json| as_str(field(answer, "hex")).to_owned();
        let outputs = json!([{ self.new_address(): 1 }]);
        let raw = self.miner.call("createrawtransaction", &json!([[], outputs]).to_string());
        let funded = self.miner.call("fundrawtransaction", &json!([as_str(&raw)]).to_string());
        let signed =
            self.miner.call("signrawtransactionwithwallet", &json!([hex(&funded)]).to_string());
        hex(&signed)
    }

    /// The masternode has a quorum for ChainLocks and one for InstantSend.
    fn has_quorums(&self) -> bool {
        let list = self.mn.call("quorum", r#"["list"]"#);
        ["llmq_test", "llmq_test_instantsend"]
            .iter()
            .all(|t| try_field(&list, t).is_some_and(|quorums| !as_array(quorums).is_empty()))
    }

    /// Waits for the tip's ChainLock.
    pub(super) fn lock_tip(&self) {
        self.wait("the tip's ChainLock", || self.miner_locked_tip());
    }

    fn miner_locked_tip(&self) -> bool {
        let best = self.miner.call("getbestchainlock", "[]");
        as_str(field(&best, "blockhash")) == self.miner.best_hash()
    }

    fn islocked(&self, txid: &str) -> bool {
        let tx = self.mn.call("getrawtransaction", &json!([txid, true]).to_string());
        field(&tx, "instantlock_internal").get_bool() == Ok(true)
    }

    /// `quorum sign` of a new request on the masternode: its answer, and the request.
    fn quorum_sign(&self) -> (Json, String) {
        self.requests.set(self.requests.get() + 1);
        let id = format!("{:064x}", self.requests.get());
        let msg = format!("{:064x}", 0x1000 + self.requests.get());
        let answer = self.mn.call("quorum", &json!(["sign", LLMQ_TEST, id, msg]).to_string());
        (answer, json!(["hasrecsig", LLMQ_TEST, id, msg]).to_string())
    }

    fn signs(&self) {
        let (answer, request) = self.quorum_sign();
        assert_eq!(answer.get_bool(), Ok(true), "quorum sign");
        self.wait("the recovered signature", || {
            self.mn.call("quorum", &request).get_bool() == Ok(true)
        });
    }

    /// `quorum sign` refuses, with and without submitting the share, and a new payment gets no
    /// vote and no lock. The masternode made no share since its log was `from` bytes long.
    fn signs_nothing(&self, from: u64) {
        let (answer, request) = self.quorum_sign();
        assert_eq!(answer.get_bool(), Ok(false), "quorum sign");
        let unsubmitted = json!(["sign", LLMQ_TEST, "01".repeat(32), "02".repeat(32), "", false]);
        let refusal = RpcError {
            code: -8,
            message: "failed to create sigShare".to_owned(),
        };
        assert_eq!(self.mn.try_call("quorum", &unsubmitted.to_string()), Err(refusal));
        let txid = self.payment();
        let vote = format!("TrySignInputLocks -- txid={txid}: trying to vote on input");
        let voted = format!("TrySignInputLocks -- txid={txid}: voted on input");
        self.wait("the InstantSend signer", || self.mn.log_since(from).contains(&vote));
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(!self.islocked(&txid), "{txid} is locked");
        assert_eq!(self.mn.call("quorum", &request).get_bool(), Ok(false), "a recovered signature");
        let log = self.mn.log_since(from);
        assert!(!log.contains(SHARE) && !log.contains(&voted), "{log}");
        assert_eq!(log.matches(LOGGED).count(), 1, "{log}");
    }

    fn warns(&self) {
        let info = self.mn.call("getblockchaininfo", "[]");
        let warnings = as_str(field(&info, "warnings"));
        assert!(warnings.starts_with(TRIP) && warnings.contains(HALTED), "{warnings}");
    }

    fn stop(mut self) {
        self.mn.stop();
        self.miner.stop();
    }
}

#[test]
fn a_latched_masternode_signs_nothing_until_the_operator_acknowledges() {
    let mut rig = Rig::start();
    rig.signs();
    let paid = rig.payment();
    rig.wait("the InstantSend lock", || rig.islocked(&paid));

    // Block h and its ChainLock, by the masternode itself; `before` has neither.
    rig.mn.stop();
    let before: PathBuf = rig.home.path().join("before");
    copy_tree(&rig.mn.datadir, &before);
    rig.restart_mn(None);
    rig.join();
    let h = rig.miner.block_count() + 1;
    let hash = rig.mine(1);
    rig.wait("block h's ChainLock", || rig.miner_locked_tip());
    let lock = rig.miner.call("getbestchainlock", "[]");
    rig.mn.stop();

    rig.mn.datadir = before;
    rig.restart_mn(Some(h));
    let from = rig.mn.log_len();
    connect(&rig.mn, &rig.miner);
    rig.wait("block h's rejection", || rig.mn.log_since(from).contains("bad-planted"));
    assert_eq!(rig.mn.block_count(), h - 1);
    rig.sync();
    rig.signs();

    let from = rig.mn.log_len();
    let signature = as_str(field(&lock, "signature"));
    rig.mn.call("submitchainlock", &json!([hash, signature, h]).to_string());
    let dir = divergence(&rig.mn.datadir);
    let marker = format!("latch-0-T1-{h}-{}", &hash[..12]);
    wait_for("the marker", 60, || entries(&dir).contains(&format!("{marker}.json")));
    rig.warns();
    rig.signs_nothing(from);
    rig.mn.stop();

    // Latched from the marker alone: without the plant the node follows the ChainLocked chain,
    // and its ChainLock signer reaches the new tip.
    let from = rig.mn.log_len();
    rig.restart_mn(None);
    rig.mn.reconsider(&hash);
    rig.join();
    rig.advance(1);
    let tip = rig.mine(1);
    let attempt = format!("TrySignChainTip -- trying to sign {tip}");
    rig.wait("the ChainLock signer", || rig.mn.log_since(from).contains(&attempt));
    rig.warns();
    rig.signs_nothing(from);
    let best = rig.miner.call("getbestchainlock", "[]");
    assert_eq!(as_i64(field(&best, "height")), h, "a ChainLock after the trip");
    rig.mn.stop();

    std::fs::write(dir.join(format!("{marker}.ack")), "").unwrap();
    rig.restart_mn(None);
    let info = rig.mn.call("getblockchaininfo", "[]");
    assert!(!as_str(field(&info, "warnings")).contains(TRIP), "{}", info.write());
    rig.join();
    rig.signs();
    let paid = rig.payment();
    rig.wait("the InstantSend lock", || rig.islocked(&paid));
    rig.mine(1);
    rig.wait("the tip's ChainLock", || rig.miner_locked_tip());
    rig.stop();
}
