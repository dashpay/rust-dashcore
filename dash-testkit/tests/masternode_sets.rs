//! One regtest network with its four masternodes on dashd v24, on rdashd, or on both, beside a
//! dashd v24 controller with the wallet and the spork key.
//!
//! - US-GOV-07, US-MN-15: the same proposals and votes give the same trigger and the same
//!   superblock whichever node the masternodes run.
//! - US-GOV-10: a node that syncs from dashd and rdashd masternodes has dashd's governance objects
//!   and votes, and takes the superblock they allow.
//! - US-GOV-03, US-GOV-04, US-GOV-08: an rdashd wallet pays for a proposal, still lists it after a
//!   restart, submits it, and votes with voting keys it imported; dashd counts every vote.
//! - US-MN-19: V24 activates through the signal of a quorum whose members mostly run rdashd.
//! - US-NODE-12: a dashd and an rdashd masternode that go through the same states log them alike.
//!
//! Needs setup-dashd's environment, `RDASHD_PATH`, and dashd v24 at `ST2_DASHD` or in
//! setup-dashd's cache. `SKIP_DASHD_TESTS` skips.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use dash_testkit::{
    DashCoreConfig, DashCoreNode, MasternodeSetup, MasternodeTestContext, NodeImpl, TestDir,
    find_available_port,
};
use dashcore::{Address, Network};
use serde_json::{Value, json};
use tokio::sync::{Mutex, MutexGuard};

const DEADLINE: Duration = Duration::from_secs(180);
const POLL: Duration = Duration::from_millis(500);
/// Superblocks from height 420 on, every 20 blocks; the generated chain ends before 410.
const BUDGET_PARAMS: &str = "-budgetparams=240:410:420";
const SUPERBLOCK: u64 = 440;
const MATURITY_WINDOW: u64 = 10;
const V24_BIT: u64 = 13;
/// V24 with a period of 24 blocks, a threshold from 18 down to 12, and a masternode signal.
const V24_PARAMS: &str = "-vbparams=v24:0:999999999999:0:24:18:12:5:1";
/// The same, activated by the miners' signals alone.
const V24_BY_MINERS: &str = "-vbparams=v24:0:999999999999:0:24:18:12:5:0";
/// `LLMQ_TEST`, which signs the signals on regtest: three members, two of them sign.
const LLMQ_TEST: u64 = 100;

/// One network at a time: each has five nodes or more.
async fn one_network() -> MutexGuard<'static, ()> {
    static ONE_NETWORK: Mutex<()> = Mutex::const_new(());
    ONE_NETWORK.lock().await
}

fn dashd_v24() -> PathBuf {
    let path = std::env::var_os("ST2_DASHD").filter(|p| !p.is_empty()).map(PathBuf::from);
    let path = path.unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").expect("HOME"))
            .join(".rust-dashcore-test/dashcore-24.0.7/bin/dashd")
    });
    let out = std::process::Command::new(&path).arg("-version").output();
    let out = out.unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("Dash Core version v24."), "{}: {text}", path.display());
    path
}

struct Net {
    ctx: MasternodeTestContext,
    /// Nodes that joined after the network started.
    late: Vec<(&'static str, DashCoreNode)>,
}

impl Net {
    async fn start(rdashd: &[usize], extra: &[&str], governance: bool) -> Option<Self> {
        let ctx = MasternodeTestContext::with_setup(MasternodeSetup {
            dashd: std::env::var_os("SKIP_DASHD_TESTS").is_none().then(dashd_v24),
            rdashd: rdashd.to_vec(),
            extra_args: extra.iter().map(|arg| (*arg).to_owned()).collect(),
            governance,
        })
        .await?;
        Some(Net {
            ctx,
            late: Vec::new(),
        })
    }

    fn nodes(&self) -> impl Iterator<Item = (String, &DashCoreNode)> {
        let masternodes = self.ctx.masternodes.iter().enumerate();
        std::iter::once(("the controller".to_owned(), &self.ctx.controller))
            .chain(masternodes.map(|(i, node)| (format!("masternode {i}"), node)))
            .chain(self.late.iter().map(|(name, node)| ((*name).to_owned(), node)))
    }

    fn call(&self, method: &str, params: Value) -> Value {
        self.ctx.controller.rpc_call(method, params.as_array().expect("params"))
    }

    fn height(&self) -> u64 {
        self.call("getblockcount", json!([])).as_u64().expect("a height")
    }

    fn bump(&mut self, seconds: u64) {
        self.ctx.bump_mocktime(seconds);
        for (_, node) in &self.late {
            node.rpc_call("setmocktime", &[self.ctx.mocktime().into()]);
            node.rpc_call("mockscheduler", &[seconds.into()]);
        }
    }

    fn wait_until<T: Debug>(&mut self, what: &str, mut probe: impl FnMut(&Self) -> (bool, T)) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let (done, state) = probe(self);
            if done {
                return;
            }
            assert!(Instant::now() < deadline, "never {what}: {state:?}");
            self.bump(1);
            std::thread::sleep(POLL);
        }
    }

    /// Waits until every node gives `method`'s reply as the controller does, and returns it.
    fn agree(&mut self, method: &str, params: Value) -> Value {
        let list = params.as_array().expect("params").clone();
        self.wait_until(&format!("the same {method} {params} on every node"), |net| {
            let theirs = net.ctx.controller.try_rpc_call(method, &list);
            let differ = net.nodes().find_map(|(name, node)| {
                let ours = node.try_rpc_call(method, &list);
                (theirs.is_none() || ours != theirs).then_some((name, ours))
            });
            (differ.is_none(), (theirs, differ))
        });
        self.call(method, params)
    }

    fn mine_to(&mut self, height: u64) {
        let height_now = self.height();
        assert!(height_now <= height, "already at {height_now}, wanted {height}");
        while self.height() < height {
            self.ctx.move_blocks(1);
        }
        self.agree("getbestblockhash", json!([]));
    }

    /// A node with an empty datadir whose only peers are the masternodes.
    async fn join(&mut self, name: &'static str, node_impl: NodeImpl, dir: &TestDir) {
        let binary = match node_impl {
            NodeImpl::Dashd => dashd_v24(),
            NodeImpl::Rdashd => node_impl.binary().unwrap_or_else(|missing| panic!("{missing}")),
        };
        let mut args = self.ctx.metadata.dashd_extra_args.clone();
        args.extend([BUDGET_PARAMS.to_owned(), "-txindex=1".to_owned()]);
        args.push(format!("-mocktime={}", self.ctx.mocktime()));
        for node in &self.ctx.masternodes {
            args.push(format!("-connect=127.0.0.1:{}", node.p2p_port()));
        }
        let (p2p, rpc) = (find_available_port(), find_available_port());
        let mut config =
            DashCoreConfig::new(binary, dir.subdir(name).expect("a data directory"), p2p, rpc);
        config.node_impl = node_impl;
        let mut node = DashCoreNode::with_config(config.with_extra_args(args));
        node.start().await;
        self.late.push((name, node));
    }
}

/// What a set of masternodes made of the same proposals and votes.
#[derive(Debug, PartialEq, Eq)]
struct Superblock {
    /// The trigger's data. Its hash is what masternodes compare to tell equal triggers.
    trigger: String,
    /// The superblock's payments, as (script, duffs), in the coinbase's order.
    payments: Vec<(String, i64)>,
}

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

fn payout(i: usize) -> Address {
    Address::dummy(Network::Regtest, 100 + i)
}

/// The data of the proposal `i`, which asks for `amount`.
fn proposal(i: usize, time: i64, amount: f64) -> String {
    let data = json!({
        "type": 1,
        "name": format!("proposal-{i}"),
        "start_epoch": time,
        "end_epoch": time + 24 * 3600,
        "payment_amount": amount,
        "payment_address": payout(i).to_string(),
        "url": "https://dash.org",
    });
    hex(&data.to_string())
}

/// `gobject prepare` and, six blocks later, `submit` for two proposals that share the superblock's
/// budget; the controller submits the first and masternode 0 the second. Returns their hashes.
fn propose(net: &mut Net, time: i64) -> Vec<String> {
    let budget = net.agree("getsuperblockbudget", json!([SUPERBLOCK]));
    let budget = budget.as_f64().expect("a budget");
    assert!(budget > 1.0, "the superblock's budget: {budget}");
    let prepared: Vec<(String, Value)> = [4.0, 2.0]
        .into_iter()
        .enumerate()
        .map(|(i, share)| {
            let data = proposal(i, time, (budget / share).floor());
            let collateral = net.call("gobject", json!(["prepare", "0", 1, time, data]));
            (data, collateral)
        })
        .collect();
    // Miners leave an unlocked transaction out for ten minutes.
    net.bump(601);
    net.mine_to(net.height() + 6);
    let hashes: Vec<String> = prepared
        .into_iter()
        .enumerate()
        .map(|(i, (data, collateral))| {
            let node = [&net.ctx.controller, &net.ctx.masternodes[0]][i];
            let params = json!(["submit", "0", 1, time, data, collateral]);
            let hash = node.rpc_call("gobject", params.as_array().unwrap());
            hash.as_str().expect("an object hash").to_owned()
        })
        .collect();
    net.wait_until("every node holds the proposals", |net| {
        let missing: Vec<String> = net
            .nodes()
            .filter(|(_, node)| {
                let holds = |h: &String| node.try_rpc_call("gobject", &["get".into(), json!(h)]);
                !hashes.iter().all(|h| holds(h).is_some())
            })
            .map(|(name, _)| name)
            .collect();
        (missing.is_empty(), missing)
    });
    hashes
}

/// Every governance object and every vote on it, as each node of the network has them.
fn governance(net: &mut Net) -> BTreeMap<String, (Value, Value)> {
    let objects = net.agree("gobject", json!(["list", "all", "all"]));
    let objects = objects.as_object().expect("the objects").clone();
    objects
        .into_iter()
        .map(|(hash, object)| {
            let votes = net.agree("gobject", json!(["getcurrentvotes", hash]));
            (hash, (object, votes))
        })
        .collect()
}

/// The coinbase outputs of the block `hash` on `node`, as (script, duffs).
fn coinbase(node: &DashCoreNode, hash: &str) -> Vec<(String, i64)> {
    let block = node.rpc_call("getblock", &[hash.into(), 2.into()]);
    let outputs = block["tx"][0]["vout"].as_array().expect("the coinbase outputs");
    let output = |o: &Value| {
        let script = o["scriptPubKey"]["hex"].as_str().expect("a script").to_owned();
        (script, o["valueSat"].as_i64().expect("a value"))
    };
    outputs.iter().map(output).collect()
}

/// Funds the proposals, lets the masternodes `rdashd` and their dashd peers make the trigger and
/// vote for it, and has masternode 0 mine the superblock. With `late`, an empty dashd and an empty
/// rdashd sync the governance state from the masternodes before the superblock.
async fn superblock_of(rdashd: &[usize], time: &mut Option<i64>, late: bool) -> Option<Superblock> {
    let dir = TestDir::new("masternode-sets").expect("a directory for the late nodes");
    let mut net = Net::start(rdashd, &[BUDGET_PARAMS], true).await?;
    let count = net.ctx.masternodes.len();
    net.mine_to(SUPERBLOCK - 19);
    // One time for every network: the proposals' hashes are in the trigger's data.
    let time = *time.get_or_insert(net.ctx.mocktime() as i64);
    let proposals = propose(&mut net, time);
    let votes = [(0, 0, "yes"), (0, 1, "yes"), (0, 2, "no"), (0, 3, "abstain"), (1, 1, "yes")];
    for (proposal, masternode, outcome) in votes {
        let voter = &net.ctx.metadata.masternodes[masternode].pro_tx_hash;
        let params = json!(["vote-alias", proposals[proposal], "funding", outcome, voter]);
        let voted = net.call("gobject", params);
        let overall = voted["overall"].as_str().unwrap_or_default();
        assert!(overall.starts_with("Voted successfully 1 time(s) and failed 0"), "{voted}");
    }
    assert!(net.height() < SUPERBLOCK - MATURITY_WINDOW, "voted at {}", net.height());
    for (proposal, cast) in proposals.iter().zip([4, 1]) {
        net.wait_until("every node counts the funding votes", |net| {
            let params = ["getcurrentvotes".into(), json!(proposal)];
            let counts: Vec<_> = net
                .nodes()
                .map(|(_, node)| Some(node.try_rpc_call("gobject", &params)?.as_object()?.len()))
                .collect();
            (counts.iter().all(|c| *c == Some(cast)), counts)
        });
    }

    net.mine_to(SUPERBLOCK - MATURITY_WINDOW);
    let triggers = json!(["list", "valid", "triggers"]);
    net.wait_until("the payee's trigger", |net| {
        let list = net.call("gobject", triggers.clone());
        (list.as_object().is_some_and(|l| l.len() == 1), list)
    });
    net.agree("gobject", triggers.clone());
    net.mine_to(net.height() + 1);
    net.wait_until("every masternode's vote for the trigger", |net| {
        let list = net.call("gobject", triggers.clone());
        let yes = list.as_object().and_then(|l| l.values().next()).map(|t| t["YesCount"].clone());
        (yes == Some(json!(count)), list)
    });
    let list = net.call("gobject", triggers);
    let list = list.as_object().expect("the triggers");
    assert_eq!(list.len(), 1, "one trigger: {list:?}");
    let trigger = list.values().next().unwrap();
    assert_eq!(trigger["NoCount"], json!(0), "{trigger}");
    let trigger = trigger["DataHex"].as_str().expect("DataHex").to_owned();

    let state = governance(&mut net);
    assert_eq!(state.len(), proposals.len() + 1, "{state:?}");
    if late {
        net.join("late-dashd", NodeImpl::Dashd, &dir).await;
        net.join("late-rdashd", NodeImpl::Rdashd, &dir).await;
        net.agree("getbestblockhash", json!([]));
        late_synced(&mut net);
        assert_eq!(governance(&mut net), state, "the state the late nodes synced");
    }

    net.mine_to(SUPERBLOCK - 1);
    net.bump(1);
    let miner = Address::dummy(Network::Regtest, 0);
    let mined = net.ctx.masternodes[0].generate_blocks(1, &miner)[0].to_string();
    assert_eq!(net.agree("getbestblockhash", json!([])), json!(mined), "the superblock");
    assert_eq!(net.height(), SUPERBLOCK);
    let outputs = coinbase(&net.ctx.controller, &mined);
    for (name, node) in net.nodes() {
        assert_eq!(coinbase(node, &mined), outputs, "{name}'s superblock");
    }
    let mut paid: Vec<String> =
        (0..proposals.len()).map(|i| payout(i).script_pubkey().to_hex_string()).collect();
    let payments = outputs[outputs.len() - paid.len()..].to_vec();
    let mut scripts: Vec<String> = payments.iter().map(|(script, _)| script.clone()).collect();
    paid.sort();
    scripts.sort();
    assert_eq!(scripts, paid, "the superblock pays both proposals: {outputs:?}");
    net.mine_to(SUPERBLOCK + 2);
    Some(Superblock {
        trigger,
        payments,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn every_set_of_masternodes_makes_the_same_trigger_and_superblock() {
    let _one = one_network().await;
    let mut time = None;
    let Some(dashd) = superblock_of(&[], &mut time, false).await else {
        return;
    };
    eprintln!("dashd masternodes: {dashd:?}");
    let rdashd = superblock_of(&[0, 1, 2, 3], &mut time, false).await;
    assert_eq!(rdashd.as_ref(), Some(&dashd), "rdashd masternodes against dashd's");
    let mixed = superblock_of(&[0, 2], &mut time, true).await;
    assert_eq!(mixed.as_ref(), Some(&dashd), "a mixed set against dashd's");
}

/// Waits until the masternode sync of every node that joined late has finished.
fn late_synced(net: &mut Net) {
    net.wait_until("the late nodes' masternode sync finishes", |net| {
        let status = |node: &DashCoreNode| node.rpc_call("mnsync", &["status".into()]);
        let late: Vec<Value> = net.late.iter().map(|(_, node)| status(node)).collect();
        (late.iter().all(|s| s["IsSynced"] == json!(true)), late)
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn an_rdashd_wallet_proposes_and_votes_among_dashd() {
    let _one = one_network().await;
    let dir = TestDir::new("masternode-sets").expect("a directory for the wallet's node");
    let Some(mut net) = Net::start(&[], &[BUDGET_PARAMS], true).await else {
        return;
    };
    net.mine_to(SUPERBLOCK - 19);
    net.join("rdashd-wallet", NodeImpl::Rdashd, &dir).await;
    net.agree("getbestblockhash", json!([]));
    late_synced(&mut net);
    // By the plain path, which finds the one loaded wallet.
    let wallet = |net: &Net, method: &str, params: Value| {
        let reply = net.late[0].1.try_rpc_call(method, params.as_array().expect("params"));
        reply.unwrap_or_else(|| panic!("{method} {params}"))
    };
    wallet(&net, "createwallet", json!(["w", false, false, "", false, true, true]));
    let funds = wallet(&net, "getnewaddress", json!([]));
    net.call("sendtoaddress", json!([funds, 10]));
    // Miners leave an unlocked transaction out for ten minutes.
    net.bump(601);
    net.mine_to(net.height() + 1);
    net.wait_until("the wallet has its coins", |net| {
        let balance = wallet(net, "getbalance", json!([]));
        (balance == json!(10.0), balance)
    });

    let time = net.ctx.mocktime() as i64;
    let data = proposal(0, time, 5.0);
    let fee = wallet(&net, "gobject", json!(["prepare", "0", 1, time, data]));
    let listed = wallet(&net, "gobject", json!(["list-prepared"]));
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
    assert_eq!(listed[0]["collateralHash"], fee, "{listed}");
    let object = listed[0]["objectHash"].clone();
    net.wait_until("dashd has the proposal's fee", |net| {
        let pool = net.call("getrawmempool", json!([]));
        (pool.as_array().is_some_and(|pool| pool.contains(&fee)), pool)
    });

    net.late[0].1.restart().await;
    net.bump(1);
    assert_eq!(wallet(&net, "gobject", json!(["list-prepared"])), listed, "after a restart");
    late_synced(&mut net);
    net.bump(601);
    net.mine_to(net.height() + 6);
    let submitted = wallet(&net, "gobject", json!(["submit", "0", 1, time, data, fee]));
    assert_eq!(submitted, object);
    net.wait_until("dashd lists the proposal", |net| {
        let list = net.call("gobject", json!(["list", "all", "proposals"]));
        (list.as_object().is_some_and(|l| l.contains_key(object.as_str().unwrap())), list)
    });

    // The masternodes and their keys belong to the controller's wallet.
    let import = |net: &Net, masternode: usize| {
        let voter = &net.ctx.metadata.masternodes[masternode].voting_address;
        let key = net.call("dumpprivkey", json!([voter]));
        let desc = format!("pkh({})", key.as_str().expect("a key"));
        let info = wallet(net, "getdescriptorinfo", json!([desc]));
        let desc = format!("{desc}#{}", info["checksum"].as_str().expect("a checksum"));
        let request = json!([[{"desc": desc, "timestamp": "now"}]]);
        let imported = wallet(net, "importdescriptors", request);
        assert_eq!(imported[0]["success"], json!(true), "voting key {masternode}");
    };
    let voted = |net: &Net, params: Value, times: usize, failed: usize| {
        let reply = wallet(net, "gobject", params);
        let overall = format!("Voted successfully {times} time(s) and failed {failed} time(s).");
        assert_eq!(reply["overall"], json!(overall), "{reply}");
    };
    let alias = |net: &Net, signal: &str, outcome: &str, masternode: usize| {
        let voter = &net.ctx.metadata.masternodes[masternode].pro_tx_hash;
        json!(["vote-alias", object, signal, outcome, voter])
    };
    (0..3).for_each(|masternode| import(&net, masternode));
    voted(&net, json!(["vote-many", object, "funding", "yes"]), 3, 0);
    // Only a proposal's funding takes the voting key; the other signals want the operator's.
    // Core: governance/object.cpp v24.0.7:459-462; governance/vote.cpp v24.0.7:239-243
    for signal in ["valid", "delete", "endorsed"] {
        voted(&net, alias(&net, signal, "yes", 0), 0, 1);
    }
    let foreign = alias(&net, "funding", "no", 3);
    let refused = net.late[0].1.try_rpc_call("gobject", foreign.as_array().unwrap());
    assert_eq!(refused, None, "a vote without the voting key");
    import(&net, 3);
    voted(&net, foreign, 1, 0);

    net.wait_until("dashd counts every vote", |net| {
        let votes = net.call("gobject", json!(["getcurrentvotes", object]));
        (votes.as_object().is_some_and(|votes| votes.len() == 4), votes)
    });
    let state = governance(&mut net);
    let (tally, _) = &state[object.as_str().unwrap()];
    for (count, votes) in [("YesCount", 3), ("NoCount", 1), ("AbstainCount", 0)] {
        assert_eq!(tally[count], json!(votes), "{tally}");
    }
    let result = net.agree("gobject", json!(["get", object]));
    eprintln!("dashd's tally: {result}");
}

/// The hash of the quorum that signed V24's signal in a block from `from` to the tip.
fn v24_signal(net: &Net, from: u64) -> Option<String> {
    (from..=net.height()).find_map(|height| {
        let hash = net.call("getblockhash", json!([height]));
        let block = net.call("getblock", json!([hash, 2]));
        block["tx"].as_array().expect("the transactions").iter().find_map(|tx| {
            let signal = &tx["mnhfTx"]["signal"];
            (signal["versionBit"] == json!(V24_BIT))
                .then(|| signal["quorumHash"].as_str().expect("a quorum hash").to_owned())
        })
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quorum_of_mostly_rdashd_members_activates_v24() {
    let _one = one_network().await;
    let rdashd = [0, 1, 2];
    // The rdashd nodes have no share of the older quorums. Their data recovery would ask for them
    // all through a DKG, and it closes the connection to each member it has asked, as Core's does
    // (llmq/net_quorum.cpp v24.0.7:619-628). A DKG message is announced once, so a member could
    // miss one.
    let extra = [V24_PARAMS, "-llmq-data-recovery=0"];
    let Some(mut net) = Net::start(&rdashd, &extra, false).await else {
        return;
    };
    let v24 =
        |net: &mut Net| net.agree("getdeploymentinfo", json!([]))["deployments"]["v24"].clone();
    let status = |v24: &Value| v24["bip9"]["status"].as_str().expect("a status").to_owned();
    let before = v24(&mut net);
    assert_eq!(status(&before), "defined", "{before}");
    let from = net.height();

    // dashd v24 drops the network's `sporks.dat`, which v23.1 wrote, and with it the DKG's spork.
    // A later time than the spork's last signature, or the masternodes ignore it.
    net.bump(1);
    net.call("sporkupdate", json!(["SPORK_17_QUORUM_DKG_ENABLED", 0]));
    net.agree("spork", json!(["show"]));

    // The signal needs a quorum formed since the start: rdashd has no share of the older ones, and
    // the only dashd member can't sign alone. Core signs with one of the last two quorums.
    // The network may start at a cycle's first block, which came before the masternodes' sync ended,
    // and so without a session: each cycle starts at a block mined here.
    let interval = u64::from(net.ctx.metadata.dkg_interval);
    let quorum = (0..4).find_map(|_| {
        net.mine_to((net.height() / interval + 1) * interval);
        net.ctx.mine_dkg_cycle().unwrap_or_else(|e| panic!("a DKG cycle: {e}"));
        v24_signal(&net, from)
    });
    let quorum = quorum.expect("V24's signal in a block");
    let info = net.call("quorum", json!(["info", LLMQ_TEST, quorum]));
    let ours: Vec<&str> =
        rdashd.iter().map(|i| net.ctx.metadata.masternodes[*i].pro_tx_hash.as_str()).collect();
    let members = info["members"].as_array().expect("the quorum's members");
    let rust = members.iter().filter(|m| ours.iter().any(|p| m["proTxHash"] == *p)).count();
    assert!(2 * rust > members.len(), "{rust} rdashd members: {info}");

    let mut seen = vec![status(&v24(&mut net))];
    while seen.last().is_none_or(|s| s != "active") {
        assert!(net.height() < from + 300, "V24 went through {seen:?} only");
        net.ctx.move_blocks(1);
        let now = status(&v24(&mut net));
        if seen.last() != Some(&now) {
            seen.push(now);
        }
    }
    net.ctx.move_blocks(2);
    assert_eq!(v24(&mut net)["active"], json!(true));
    let tip = net.agree("getbestblockhash", json!([]));
    eprintln!("{rust} of {} members rdashd; V24 went through {seen:?}; tip {tip}", members.len());
}

/// What masternode `index` logged as `CActiveMasternodeManager`, without the time, with the empty
/// line after a record, and with the values named that are its own (`own`: value and name) or
/// depend on the block it was paid in. Also those blocks' heights.
fn own_log(net: &Net, index: usize, own: &[(String, String)]) -> (Vec<String>, Vec<u64>) {
    let path = net.ctx.masternodes[index].datadir().join("regtest/debug.log");
    let log = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let log = String::from_utf8_lossy(&log);
    // Without a line that is still being written.
    let log = &log[..log.rfind('\n').map_or(0, |at| at + 1)];
    let mut paid = Vec::new();
    let mut following = log.lines().skip(1);
    let lines = log.lines().filter_map(|line| {
        let next = following.next();
        let at = line.find("CActiveMasternodeManager::").or_else(|| line.find("  blsPubKey"));
        let mut text = own.iter().fold(line[at?..].to_owned(), |text, (value, name)| {
            text.replace(value.as_str(), &format!("<{name}>"))
        });
        if let Some(at) = text.find("nLastPaidHeight=") {
            let from = at + "nLastPaidHeight=".len();
            let len = text[from..].find(',').expect("the next field");
            paid.push(text[from..from + len].parse().expect("a height"));
            text.replace_range(from..from + len, "<paid>");
        }
        if next == Some("") {
            text.push('\n');
        }
        Some(text)
    });
    (lines.collect(), paid)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_masternode_logs_its_states_as_dashd_does() {
    const DASHD: usize = 0;
    const RDASHD: usize = 1;
    let _one = one_network().await;
    let Some(mut net) = Net::start(&[RDASHD], &[V24_BY_MINERS], false).await else {
        return;
    };
    let both = [DASHD, RDASHD];
    let protx = |net: &Net, params: Value| net.call("protx", params);
    let mut own = both.map(|i| {
        let mn = &net.ctx.metadata.masternodes[i];
        let info = protx(&net, json!(["info", mn.pro_tx_hash]));
        let legacy = net.call("bls", json!(["fromsecret", mn.bls_private_key, true]));
        let text = |v: &Value| v.as_str().expect("a text").to_owned();
        let collateral = format!("{}-{}", text(&info["collateralHash"]), info["collateralIndex"]);
        let registered = format!("nRegisteredHeight={}", info["state"]["registeredHeight"]);
        vec![
            (collateral, "collateral".to_owned()),
            (registered, "registered".to_owned()),
            (mn.pro_tx_hash.clone(), "proTxHash".to_owned()),
            (mn.bls_public_key.clone(), "operator key".to_owned()),
            (text(&legacy["public"]), "legacy operator key".to_owned()),
            (text(&info["state"]["ownerAddress"]), "owner".to_owned()),
            (text(&info["state"]["votingAddress"]), "voting".to_owned()),
            (text(&info["state"]["payoutAddress"]), "payout".to_owned()),
        ]
    });
    let ports = both.map(|i| [net.ctx.masternodes[i].p2p_port(), find_available_port()]);
    let payouts = both.map(|_| [0; 2].map(|_| net.ctx.controller.get_new_address().to_string()));
    for i in both {
        let [first, second] = payouts[i].clone();
        own[i].extend([(first, "payout 1".to_owned()), (second, "payout 2".to_owned())]);
        // Last, as an address can hold a port's digits.
        let [port, spare] = ports[i].map(|port| port.to_string());
        own[i].extend([(port, "port".to_owned()), (spare, "spare port".to_owned())]);
    }

    let status = |net: &Net| {
        both.map(|i| {
            let status = net.ctx.masternodes[i].rpc_call("masternode", &["status".into()]);
            (status["state"].clone(), status["status"].clone())
        })
    };
    // Each log is compared from the last time its node found its masternode at the start: before
    // that it holds what the network's stored data and its set-up left there.
    net.wait_until("both masternodes READY", |net| {
        let status = status(net);
        (status.iter().all(|(state, _)| state == "READY"), status)
    });
    let init = "CActiveMasternodeManager::Init -- proTxHash=";
    let logs = both.map(|i| own_log(&net, i, &own[i]).0);
    let from = logs.each_ref().map(|log| {
        log.iter().rposition(|line| line.starts_with(init)).expect("the masternode is known")
    });
    // rdashd's log holds this start alone.
    let keys = logs.each_ref().map(|log| {
        let keys = log.iter().filter(|line| line.starts_with("  blsPubKeyOperator"));
        keys.map(String::as_str).collect::<Vec<_>>()
    });
    let key_lines = [
        "  blsPubKeyOperator legacy: <legacy operator key>",
        "  blsPubKeyOperator basic: <operator key>",
    ];
    assert_eq!(keys[RDASHD], key_lines);
    assert!(keys[DASHD].ends_with(&key_lines), "{keys:?}");
    let paid = |net: &Net, i: usize| own_log(net, i, &own[i]).1;
    let own_log = |net: &Net, i: usize| own_log(net, i, &own[i]).0.split_off(from[i]);

    // Mines the transactions of both masternodes in one block, and waits until both are in
    // `state` and logged the same.
    let reach = |net: &mut Net, state: &str| {
        // Miners leave an unlocked transaction out for ten minutes.
        net.bump(601);
        let known = both.map(|i| paid(net, i).len());
        net.mine_to(net.height() + 1);
        net.wait_until(&format!("both masternodes {state} with the same log"), |net| {
            let status = status(net);
            let logs = both.map(|i| own_log(net, i));
            let done = status[0].0 == state && status[0] == status[1] && logs[0] == logs[1];
            (done, (status, logs))
        });
        // Whatever was logged since was logged at the block just mined.
        for i in both {
            let info = protx(net, json!(["info", net.ctx.metadata.masternodes[i].pro_tx_hash]));
            for height in &paid(net, i)[known[i]..] {
                assert_eq!(json!(height), info["state"]["lastPaidHeight"], "masternode {i}");
            }
        }
    };
    // The new payout addresses have no coins for the fee; the registered one has.
    let fees_from = own.each_ref().map(|own| {
        let (address, _) = own.iter().find(|(_, name)| name == "payout").expect("the payout");
        address.clone()
    });
    let update = |net: &Net, i: usize, addresses: Value| {
        let mn = &net.ctx.metadata.masternodes[i];
        let key = &mn.bls_private_key;
        protx(net, json!(["update_service", mn.pro_tx_hash, addresses, key, "", fees_from[i]]));
    };
    let at = |i: usize, which: usize| format!("127.0.0.1:{}", ports[i][which]);

    reach(&mut net, "READY");
    both.iter().for_each(|&i| update(&net, i, json!(at(i, 1))));
    reach(&mut net, "ERROR");
    both.iter().for_each(|&i| update(&net, i, json!(at(i, 0))));
    reach(&mut net, "READY");
    for i in both {
        let mn = &net.ctx.metadata.masternodes[i];
        protx(&net, json!(["revoke", mn.pro_tx_hash, mn.bls_private_key, 1]));
    }
    reach(&mut net, "REMOVED");
    for i in both {
        let mn = &net.ctx.metadata.masternodes[i];
        protx(&net, json!(["update_registrar", mn.pro_tx_hash, mn.bls_public_key, "", ""]));
    }
    reach(&mut net, "POSE_BANNED");
    both.iter().for_each(|&i| update(&net, i, json!(at(i, 0))));
    reach(&mut net, "READY");

    // With V24, a list of payouts and of addresses.
    while net.call("getdeploymentinfo", json!([]))["deployments"]["v24"]["active"] != json!(true) {
        assert!(net.height() < 1000, "V24 never active");
        net.ctx.move_blocks(8);
    }
    for i in both {
        let mn = &net.ctx.metadata.masternodes[i];
        let [first, second] = &payouts[i];
        let payouts =
            json!([{"address": first, "reward": 7500}, {"address": second, "reward": 2500}]);
        protx(&net, json!(["update_registrar", mn.pro_tx_hash, "", "", payouts, fees_from[i]]));
    }
    reach(&mut net, "READY");
    both.iter()
        .for_each(|&i| update(&net, i, json!([at(i, 1), format!("127.0.0.2:{}", ports[i][0])])));
    reach(&mut net, "ERROR");

    let log = own_log(&net, RDASHD);
    for text in [
        "Checking inbound connection to '127.0.0.1:<port>'",
        "Init -- ERROR: Local address does not match the address from ProTx",
        "payouts=<payout>:10000",
        "payouts=<payout 1>:7500,<payout 2>:2500",
        "netInfo=MnNetInfo(NetInfo(purpose=core_p2p, [CService(addr=127.0.0.1, port=<port>)]))",
        "netInfo=ExtNetInfo(NetInfo(purpose=core_p2p, [CService(addr=127.0.0.1, port=<spare port>), CService(addr=127.0.0.2, port=<port>)]))",
    ] {
        assert!(log.iter().any(|line| line.contains(text)), "no {text:?} in {log:#?}");
    }
}
