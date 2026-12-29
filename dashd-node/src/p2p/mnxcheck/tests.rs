//! mnxcheck over the recorded `feature_llmq_rotation.py` chain (V20 at 300, non-rotated type 100
//! quorums and rotated type 103 ones), its requests answered by the node's own serving code: every
//! comparison is Equal, and each planted difference is a mismatch. The message route and the
//! choice of peers run in the processor's sim, and two nodes run the whole path over a socket.

use std::net::TcpListener;
use std::path::Path;

use dash_consensus::Block;
use dash_dml::ProTxHash;
use dash_p2p::{ConnectionType, Permissions};
use dash_p2p_core::{Headers, ProtocolVersion};
use dash_params::{ChainOption, ChainParamsBuilder, Release};
use dash_pkc::bls::BlsCtx;
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::seams::EvoServe as _;
use dashd_p2p::processing::serve_mnlistdiff::{EvoServe as _, NoEvoServe};
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimChain, SimPeer};
use dashd_p2p::{ProcessorOptions, Seams};

use super::*;
use crate::node::Node;
use crate::p2p::amb::{self, PATIENCE, Peer};
use crate::p2p::chain::NodeChain;
use crate::p2p::evo_serve::{NodeEvoServe, NodeQrInfoServe};
use crate::p2p::{PlatformBanHandler, node_registry};
use crate::test_log::logged;

const VERSION: ProtocolVersion = ProtocolVersion::V24_0;
const TEST: u8 = 100;
const ROTATED: u8 = 103;
/// The run's last block, and the last one that mnxcheck compares.
const TIP: usize = 452;
const LAST: u32 = 448;

/// The run's settings and blocks, genesis first.
fn recording() -> (Vec<String>, Vec<Arc<Block>>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/statedigest/regtest-v24/feature_llmq_rotation/node0");
    let extract = std::fs::File::open(dir.join("extract.json")).unwrap();
    let extract: serde_json::Value = serde_json::from_reader(extract).unwrap();
    let args = extract["chain_args"].as_array().unwrap().iter();
    let mut args: Vec<String> = args.map(|a| a.as_str().unwrap().to_owned()).collect();
    // The run is older than the clock, and a node in initial sync asks for nothing.
    args.extend(["-maxtipage=9999999999", "-assumevalid=0"].map(String::from));
    args.extend(["-dnsseed=0", "-fixedseeds=0"].map(String::from));
    let raw = zstd::decode_all(std::fs::File::open(dir.join("blocks.dat.zst")).unwrap()).unwrap();
    let (mut rest, mut blocks) = (raw.as_slice(), Vec::new());
    while let Some((record, tail)) = rest.split_at_checked(8) {
        let size = u32::from_le_bytes(record[4..].try_into().unwrap());
        let (mut block, tail) = tail.split_at(size.try_into().unwrap());
        let block = dash_consensus::primitives::decode_block(&mut block).unwrap();
        blocks.push(Arc::new(block.into_value()));
        rest = tail;
    }
    assert_eq!(blocks.len(), TIP + 1);
    (args, blocks)
}

fn node(dir: &Path, args: &[String], more: &[&str]) -> Node {
    let argv: Vec<&str> = args.iter().map(String::as_str).chain(more.iter().copied()).collect();
    amb::node(dir, &argv)
}

fn handle(node: &Node) -> ChainHandle {
    node.chain().expect("V runs").handle().clone()
}

fn connect(v: &ChainHandle, blocks: &[Arc<Block>]) {
    for b in blocks {
        let r = v.process_block(Arc::clone(b), true, None, true).recv().expect("V serves");
        assert!(r.accepted && r.state.is_valid(), "{}: {}", b.hash(), r.state);
    }
    let tip = v.view_handle().view().snap.tip.tip_hash;
    assert_eq!(Some(tip), blocks.last().map(|b| b.hash()));
}

/// Peers that take every request and answer when the test says so.
#[derive(Default)]
struct FakePeers {
    ids: Mutex<Vec<PeerId>>,
    /// Those that take no `getqrinfo`.
    blocks_only: Mutex<Vec<PeerId>>,
    sent: Mutex<Vec<(PeerId, OutMsg)>>,
}

impl CheckPeers for Arc<FakePeers> {
    fn usable(&self, _: &BlockRef) -> Vec<PeerId> {
        lock(&self.ids).clone()
    }

    fn takes_qrinfo(&self, id: PeerId) -> bool {
        !lock(&self.blocks_only).contains(&id)
    }

    fn connected(&self, id: PeerId) -> bool {
        lock(&self.ids).contains(&id)
    }

    fn push(&self, id: PeerId, msg: OutMsg) -> bool {
        lock(&self.sent).push((id, msg));
        true
    }
}

/// A checker stepped by hand over a node that holds the run up to some block.
struct Rig {
    // Before `node`, whose V they use.
    checker: Checker,
    diffs: NodeEvoServe,
    qrinfos: NodeQrInfoServe,
    peers: Arc<FakePeers>,
    blocks: Vec<Arc<Block>>,
    v: ChainHandle,
    now: Instant,
    node: Node,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new(tip: usize) -> Rig {
        let (args, blocks) = recording();
        let dir = tempfile::tempdir().unwrap();
        let mut node = node(dir.path(), &args, &["-connect=0", "-nomnxcheck"]);
        node.stop_net();
        let v = handle(&node);
        connect(&v, &blocks[1..=tip]);
        let files = node.take_test_block_files();
        let chain = Arc::new(NodeChain::new(v.clone(), files));
        let peers = Arc::new(FakePeers::default());
        *lock(&peers.ids) = vec![1, 2, 3];
        let params = Arc::new(node.params().chain.clone());
        let mut built =
            MnXCheck::over(&v, &params, Box::new(Arc::clone(&peers)), false).expect("types");
        let (mut checker, _) = built.parts.take().expect("not started");
        // Dropping `built` stops the route.
        checker.route = Route::new().0;
        checker.timing.settle = Duration::ZERO;
        Rig {
            checker,
            diffs: NodeEvoServe::new(v.clone(), Arc::clone(&chain)),
            qrinfos: NodeQrInfoServe::new(v.clone(), chain),
            peers,
            blocks,
            v,
            now: Instant::now(),
            node,
            _dir: dir,
        }
    }

    fn tick(&mut self) {
        self.checker.tick(self.now).expect("no fault");
    }

    fn sent(&self) -> Vec<(PeerId, OutMsg)> {
        std::mem::take(&mut lock(&self.peers.sent))
    }

    /// Ticks until the checker asks for something.
    fn asked(&mut self) -> (PeerId, OutMsg) {
        for _ in 0..3 {
            self.tick();
            if let Some(sent) = self.sent().pop() {
                return sent;
            }
        }
        panic!("nothing was asked for");
    }

    /// The node's own reply to `msg`.
    fn reply_to(&mut self, (from, msg): &(PeerId, OutMsg)) -> Reply {
        let mut request = msg.payload.as_slice();
        let payload = match msg.command {
            CommandString::GETMNLISTD => {
                let r = GetMnListDiff::decode(&mut request).unwrap();
                let (base, block) = (r.base_block_hash(), r.block_hash());
                let diff = self.diffs.mnlistdiff(base, block, VERSION.get());
                diff.ok().flatten().expect("a diff")
            }
            _ => {
                let r = GetQrInfo::decode(&mut request).unwrap();
                let qrinfo = self.qrinfos.qrinfo(&r, VERSION, false);
                qrinfo.ok().flatten().expect("a qrinfo")
            }
        };
        assert!(request.is_empty());
        self.reply(*from, payload)
    }

    fn reply(&self, from: PeerId, payload: Vec<u8>) -> Reply {
        Reply {
            from,
            payload,
            ctx: PeerCtx::new(VERSION, BlsCtx::BASIC),
        }
    }

    /// What the message thread and the checker do with `reply`.
    fn deliver(&mut self, reply: &Reply) {
        let owed = lock(&self.checker.route.owed).remove(&reply.from);
        assert!(owed.is_some(), "a peer that was asked");
        self.checker.reply(reply).expect("no fault");
    }

    /// Answers every request until the checker has nothing left to do at this tip; the peers
    /// that got a `getqrinfo`.
    fn finish(&mut self) -> Vec<PeerId> {
        let mut qrinfos = Vec::new();
        for _ in 0..20 {
            self.tick();
            for sent in self.sent() {
                if sent.1.command == CommandString::GETQRINFO {
                    qrinfos.push(sent.0);
                }
                let reply = self.reply_to(&sent);
                self.deliver(&reply);
            }
        }
        assert!(self.checker.target.as_ref().is_some_and(|t| !t.open), "compared");
        assert!(self.checker.out.is_empty());
        qrinfos
    }

    fn counts(&self) -> Counts {
        *lock(&self.checker.counts)
    }

    /// The comparisons of the finished target made again with `plant`: the counts they add, and
    /// the lines that start with `mnxcheck`.
    fn again(&mut self, plant: Plant) -> (Counts, Vec<String>) {
        *lock(&self.checker.counts) = Counts::default();
        self.checker.plant = plant;
        let at = self.checker.target.as_ref().expect("a target").at;
        let (compared, lines) = logged(|| self.checker.compare(at));
        compared.expect("no fault");
        self.checker.plant = Plant::default();
        let lines = lines.into_iter().map(|(_, line)| line);
        (self.counts(), lines.filter(|l| l.starts_with("mnxcheck")).collect())
    }

    /// The finished target's comparisons with each of the node's rosters changed: the counts, and
    /// how many mismatches there were of type 100 rosters and of rotated ones: each is a
    /// comparison that ran.
    fn changed_rosters(&mut self) -> (Counts, [usize; 2]) {
        let at = self.checker.target.as_ref().expect("a target").at;
        let (found, lines) = self.again(Plant {
            roster: Some(|roster| {
                if let NodeRoster::Known(members) = roster {
                    members[1].pro_reg_tx_hash = ProTxHash::from([7; 32]);
                }
            }),
            ..Plant::default()
        });
        let of = |llmq_type: u8| {
            let head = format!(
                "mnxcheck: block {} height {}: member 1 of quorum {llmq_type}:",
                at.hash, at.height
            );
            let is = |l: &&String| l.starts_with(&head) && l.contains(" differs: node Some(");
            lines.iter().filter(is).count()
        };
        let rosters = [of(TEST), of(ROTATED)];
        assert_eq!(lines.len(), rosters[0] + rosters[1], "{lines:?}");
        (found, rosters)
    }
}

fn counts(equal: u64, mismatch: u64, not_comparable: u64, failed: u64) -> Counts {
    Counts {
        equal,
        mismatch,
        not_comparable,
        failed,
    }
}

/// Following the run block by block, every 16th block is compared, nothing differs, and the
/// rosters compared at the end include rotated quorums'.
#[test]
fn the_recorded_rotation_chain_is_equal_at_every_checked_block() {
    let mut rig = Rig::new(15);
    rig.tick();
    assert!(rig.checker.target.is_none(), "no block to check yet");
    let (mut qrinfos, mut before) = (0, Counts::default());
    for tip in (16..=TIP).step_by(16) {
        let blocks: Vec<_> = rig.blocks[tip.saturating_sub(15)..=tip].to_vec();
        connect(&rig.v, &blocks);
        qrinfos += rig.finish().len();
        let now = rig.counts();
        assert_eq!((now.mismatch, now.failed), (0, 0), "at {tip}");
        assert!(now.equal > before.equal, "the lists at {tip}");
        assert!(tip < 300 || now.equal > before.equal + 1, "the quorum sets at {tip}");
        before = now;
    }
    assert_eq!(rig.checker.target.as_ref().map(|t| t.at.height), Some(LAST));
    eprintln!("{before:?}, {qrinfos} getqrinfos");
    let (_, [test, rotated]) = rig.changed_rosters();
    assert!(test > 0 && rotated > 0, "type 100: {test}, rotated: {rotated}");
}

/// At one block of the run: each part the node's side changes is a mismatch with a line of its
/// own, naming the block, the part and both values; and no change is none.
#[test]
fn planted_differences_are_mismatches() {
    let mut rig = Rig::new(TIP);
    rig.finish();
    let (clean, lines) = rig.again(Plant::default());
    assert_eq!((clean.mismatch, clean.failed), (0, 0));
    assert!(clean.equal > 2, "a list, a set and rosters: {clean:?}");
    assert_eq!(lines, [""; 0]);
    let at = format!("mnxcheck: block {} height {LAST}: ", rig.blocks[LAST as usize].hash());

    let list = |list: &mut SmlList| {
        let mut first = list.entries()[0].clone();
        first.is_valid = false;
        list.upsert(first);
    };
    let (found, lines) = rig.again(Plant {
        list: Some(list),
        ..Plant::default()
    });
    assert_eq!(found, counts(clean.equal - 1, 1, clean.not_comparable, 0));
    let [line] = &lines[..] else {
        panic!("{lines:?}");
    };
    assert!(line.starts_with(&format!("{at}masternode list root differs: node ")), "{line}");
    assert!(line.contains("; peers ") && line.contains("is_valid: false"), "{line}");

    let missing = |quorums: &mut BTreeSet<QuorumKey>| {
        let first = quorums.iter().find(|q| q.0 == TEST).copied();
        assert!(quorums.remove(&first.expect("a type 100 quorum")));
    };
    let (found, lines) = rig.again(Plant {
        quorums: Some(missing),
        ..Plant::default()
    });
    assert_eq!(found.mismatch, 1);
    let [line] = &lines[..] else {
        panic!("{lines:?}");
    };
    let want = format!("{at}quorum set differs: node only []; peers only [{TEST}:");
    assert!(line.starts_with(&want), "{line}");

    let (found, [test, rotated]) = rig.changed_rosters();
    let rosters = clean.equal - 2;
    assert_eq!(found, counts(2, rosters, clean.not_comparable, 0));
    assert_eq!((test + rotated) as u64, rosters, "each roster that was Equal");
    assert!(test > 0 && rotated > 0, "type 100: {test}, rotated: {rotated}");
}

/// A roster the node cannot compute from its own blocks is a failure of the check when it has
/// pruned none of them, and not comparable when it has.
#[test]
fn an_unreadable_block_is_a_failure_unless_pruned() {
    let pruned = || MembersObservation::NotComparable(NotComparable::PrunedWorkBlock);
    assert!(matches!(NodeRoster::of(pruned(), true), NodeRoster::Unknown));
    assert!(matches!(NodeRoster::of(pruned(), false), NodeRoster::Unreadable));

    let mut rig = Rig::new(TIP);
    rig.finish();
    let (clean, _) = rig.again(Plant::default());
    let rosters = clean.equal - 2;
    let unreadable: fn(&mut NodeRoster) = |roster| *roster = NodeRoster::Unreadable;
    let unknown: fn(&mut NodeRoster) = |roster| *roster = NodeRoster::Unknown;
    for (plant, want) in [
        (unreadable, counts(2, 0, clean.not_comparable, rosters)),
        (unknown, counts(2, 0, clean.not_comparable + rosters, 0)),
    ] {
        let (found, lines) = rig.again(Plant {
            roster: Some(plant),
            ..Plant::default()
        });
        assert_eq!(found, want);
        assert_eq!(lines, [""; 0], "no mismatch");
    }
}

/// A store fault ends the checker; an answer the node does not have is `None`.
#[test]
fn only_a_store_fault_ends_the_checker() {
    let missing = StoreError::NotBuilt("a list");
    assert!(matches!(node_answer::<()>(Err(missing)), Ok(None)));
    let fault = StoreError::read("a read".to_owned());
    assert!(matches!(node_answer::<()>(Err(fault)), Err(Ended::Fault(_))));
}

/// The target leaves the chain while its list is on the way, and again between the reply and the
/// comparison: not comparable each time, with no mismatch and no fault; the block that is checked
/// next is on the new chain.
#[test]
fn a_reorg_between_the_request_and_the_reply_is_not_comparable() {
    let mut rig = Rig::new(170);
    let asked = rig.asked();
    let reply = rig.reply_to(&asked);
    let gone = rig.blocks[160].hash();
    rig.v.invalidate_block(gone).recv().expect("V").expect("known");
    rig.tick();
    assert_eq!(rig.counts(), counts(0, 0, 2, 0));
    rig.deliver(&reply);
    assert_eq!(rig.counts(), counts(0, 0, 2, 0));
    rig.finish();
    assert_eq!(rig.checker.target.as_ref().map(|t| t.at.height), Some(144));
    let before = rig.counts();
    assert_eq!((before.equal, before.mismatch), (2, 0), "the list and the quorum set");

    let at = rig.checker.target.as_ref().map(|t| t.at).expect("a target");
    let below = rig.blocks[140].hash();
    rig.v.invalidate_block(below).recv().expect("V").expect("known");
    rig.checker.compare(at).expect("no fault");
    let after = counts(before.equal, 0, before.not_comparable + 2, before.failed);
    assert_eq!(rig.counts(), after);
}

/// A peer that goes and one that does not answer in time cost the check of that block and no
/// more: the request is not made again, and the silent one may still answer late.
#[test]
fn a_lost_request_is_given_up_and_not_repeated() {
    let mut rig = Rig::new(150);
    let (peer, _) = rig.asked();
    lock(&rig.peers.ids).retain(|id| *id != peer);
    for _ in 0..3 {
        rig.tick();
    }
    assert!(rig.checker.out.is_empty() && lock(&rig.checker.route.owed).is_empty());
    assert!(rig.sent().is_empty(), "asked once");

    let more = rig.blocks[151..=160].to_vec();
    connect(&rig.v, &more);
    let asked = rig.asked();
    let late = rig.reply_to(&asked);
    rig.now += Duration::from_secs(61);
    for _ in 0..3 {
        rig.tick();
    }
    assert!(!rig.checker.waiting());
    assert!(rig.sent().is_empty(), "asked once");
    rig.deliver(&late);
    assert!(rig.checker.out.is_empty());
    assert_eq!(rig.counts(), counts(0, 0, 4, 0), "nothing to compare");

    let more = rig.blocks[161..=176].to_vec();
    connect(&rig.v, &more);
    rig.finish();
    let found = rig.counts();
    assert_eq!((found.equal, found.mismatch), (2, 0), "the next block is checked");
}

/// The only peer leaves one request unanswered, as Core does with one it cannot serve. It is not
/// asked again while a late reply may still come, and is asked for the next block after that.
#[test]
fn a_silent_peer_is_asked_again_later() {
    let mut rig = Rig::new(150);
    *lock(&rig.peers.ids) = vec![1];
    rig.asked();
    let wait = rig.checker.timing.forget;
    let start = rig.now;
    let more = rig.blocks[151..=160].to_vec();
    connect(&rig.v, &more);
    for now in [start + Duration::from_secs(61), start + wait - Duration::from_secs(1)] {
        rig.now = now;
        for _ in 0..3 {
            rig.tick();
        }
        assert!(rig.sent().is_empty());
        assert_eq!(rig.counts(), counts(0, 0, 2, 0), "the first block");
    }
    rig.now = start + wait;
    let asked = rig.asked();
    let reply = rig.reply_to(&asked);
    rig.deliver(&reply);
    rig.finish();
    assert_eq!((rig.counts().equal, rig.counts().mismatch), (2, 0));
}

/// A reply that does not verify, one for another block and one that does not decode each cost the
/// check of that block.
#[test]
fn a_reply_that_does_not_verify_is_not_compared() {
    let mut rig = Rig::new(150);
    let asked = rig.asked();
    let mut bad = rig.reply_to(&asked);
    let mut data = bad.payload.as_slice();
    let ctx = PeerCtx::new(VERSION, BlsCtx::BASIC);
    let Ok(diff) = policy::read::<P2pMnListDiff>(&mut data, &ctx) else {
        panic!("a diff");
    };
    // The first new entry's proTxHash.
    let hash = *diff.mn_list().first().expect("an entry").pro_reg_tx_hash().as_bytes();
    let at = bad.payload.windows(32).position(|w| w == hash).expect("in the reply");
    bad.payload[at] ^= 1;
    rig.deliver(&bad);
    for _ in 0..3 {
        rig.tick();
    }
    assert!(rig.sent().is_empty());
    assert_eq!(rig.counts(), counts(0, 0, 2, 0));

    let mut last = 150;
    for (tip, garbage) in [(160, false), (176, true)] {
        let more = rig.blocks[last + 1..=tip].to_vec();
        connect(&rig.v, &more);
        last = tip;
        let (peer, _) = rig.asked();
        let payload = if garbage {
            vec![0xff; 40]
        } else {
            let genesis = rig.blocks[0].hash();
            let other = rig.blocks[100].hash();
            let diff = rig.diffs.mnlistdiff(genesis, other, VERSION.get());
            diff.ok().flatten().expect("a diff")
        };
        let before = rig.counts().not_comparable;
        let reply = rig.reply(peer, payload);
        rig.deliver(&reply);
        for _ in 0..3 {
            rig.tick();
        }
        assert!(rig.sent().is_empty());
        assert_eq!(rig.counts(), counts(0, 0, before + 2, 0));
    }
}

/// Under `-blocksonly` no `getqrinfo` is asked, whose reply would end the connection. A peer
/// under it gets none either, and when every peer is, the check goes on without.
#[test]
fn blocks_only_asks_for_no_qrinfo() {
    for (ours, peers, asked) in
        [(true, &[][..], None), (false, &[1, 2, 3], None), (false, &[1, 3], Some(2))]
    {
        let mut rig = Rig::new(TIP);
        rig.checker.blocks_only = ours;
        *lock(&rig.peers.blocks_only) = peers.to_vec();
        let qrinfos = rig.finish();
        assert_eq!(qrinfos.first().copied(), asked);
        assert!(qrinfos.iter().all(|id| Some(*id) == asked), "{qrinfos:?}");
        let found = rig.counts();
        assert_eq!(found.mismatch, 0);
        assert!(found.equal > 1, "the list and the quorum set: {found:?}");
    }
}

/// The thread ends at once with a request out: its timeout is a minute, and this one an hour.
#[test]
fn a_stop_does_not_wait_for_a_reply() {
    let rig = Rig::new(150);
    let params = Arc::new(rig.node.params().chain.clone());
    let peers = Box::new(Arc::clone(&rig.peers));
    let mut check = MnXCheck::over(&rig.v, &params, peers, false).expect("types");
    let (checker, _) = check.parts.as_mut().expect("not started");
    checker.timing = Timing {
        tick: Duration::from_millis(1),
        settle: Duration::ZERO,
        timeout: Duration::from_secs(3600),
        ..Timing::default()
    };
    let abort: Arc<dyn AbortSink> = Arc::<dashd_chainstate::chain::RecordingAbort>::default();
    check.start(GlobalFailStop::new(), abort).expect("a thread");
    let deadline = Instant::now() + PATIENCE;
    while rig.sent().is_empty() {
        assert!(Instant::now() < deadline, "nothing was asked for");
        std::thread::sleep(Duration::from_millis(1));
    }
    let stopped = Instant::now();
    drop(check);
    assert!(stopped.elapsed() < Duration::from_secs(3600));
}

fn encoded(m: &impl dash_types::codec::BaseCodec) -> Vec<u8> {
    let mut out = Vec::new();
    m.encode(&mut out);
    out
}

/// The node's registry over the sim's chain, with the handler when there is a route, and one
/// outbound peer.
fn sim_with(route: Option<&Arc<Route>>) -> (Sim, SimPeer) {
    let mut registry = node_registry(Box::new(NoEvoServe), PlatformBanHandler::default(), None);
    if let Some(route) = route {
        registry.register(Box::new(MnXCheckHandler(Arc::clone(route))));
    }
    let p = Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let id = local_identity(&p, &IdentityOptions::new()).unwrap();
    let mut sim = Sim::with(p, id, ProcessorOptions::default(), registry, Seams::default(), |_| {});
    sim.chain.set_ibd(false);
    let peer = peer(&mut sim, 1, ConnectionType::OutboundFullRelay);
    (sim, peer)
}

fn peer(sim: &mut Sim, n: u8, conn_type: ConnectionType) -> SimPeer {
    let p = sim.connect(n, conn_type, Permissions::NONE);
    sim.handshake(&p, PeerVersionMsg::v24(SIM_START));
    settle(sim);
    p
}

fn settle(sim: &mut Sim) {
    while sim.pass() {}
    sim.pass();
}

fn score(sim: &Sim, p: &SimPeer) -> i32 {
    sim.shared.misbehavior(p.handle.id()).unwrap().0
}

/// The handler passes on the one reply a peer owes; the wrong command, a second reply and one
/// from a peer that owes none score 100 as they do with the check off, with Core's reasons.
// Core: v24.0.7 src/net_processing.cpp:5684-5686, :5769-5771
#[test]
fn only_an_owed_reply_reaches_the_checker() {
    let replies = [(CommandString::MNLISTDIFF, "mnlistdiff"), (CommandString::QRINFO, "qrinfo")];
    let reasons = ["not-requested mnlistdiff", "not-requested quorumrotationinfo"];
    for ((cmd, name), reason) in replies.into_iter().zip(reasons) {
        for on in [false, true] {
            let (route, _events) = Route::new();
            let (mut sim, a) = sim_with(on.then_some(&route));
            sim.deliver(&a, &[(name, vec![1, 2, 3])]);
            let ((), lines) = logged(|| settle(&mut sim));
            assert_eq!(score(&sim, &a), 100, "{name}, the check on: {on}");
            let want = format!("received {reason}. peer={}", a.handle.id());
            assert!(lines.iter().any(|(_, l)| l.contains(&want)), "{lines:?}");
        }

        let (route, events) = Route::new();
        let (mut sim, a) = sim_with(Some(&route));
        lock(&route.owed).insert(a.handle.id(), cmd);
        sim.deliver(&a, &[(name, vec![1, 2, 3])]);
        settle(&mut sim);
        assert_eq!(score(&sim, &a), 0);
        let Ok(Event::Reply(reply)) = events.try_recv() else {
            panic!("no reply");
        };
        assert_eq!((reply.from, reply.payload), (a.handle.id(), vec![1, 2, 3]));
        sim.deliver(&a, &[(name, vec![1, 2, 3])]);
        settle(&mut sim);
        assert_eq!(score(&sim, &a), 100, "a second reply");
        assert!(events.try_recv().is_err());

        let (route, events) = Route::new();
        let (mut sim, a) = sim_with(Some(&route));
        let other = replies.into_iter().find(|r| r.0 != cmd).expect("two commands");
        lock(&route.owed).insert(a.handle.id(), other.0);
        sim.deliver(&a, &[(name, vec![1, 2, 3])]);
        settle(&mut sim);
        assert_eq!(score(&sim, &a), 100, "{name} for {}", other.1);
        assert!(events.try_recv().is_err());
    }
}

/// Only manual and full-relay outbound peers that announced the block's chain are asked, and only
/// one that wants transactions gets a `getqrinfo`.
#[test]
fn the_peers_that_may_be_asked() {
    let (mut sim, full) = sim_with(None);
    let manual = sim.connect(2, ConnectionType::Manual, Permissions::NONE);
    let version = PeerVersionMsg {
        relay: false,
        ..PeerVersionMsg::v24(SIM_START)
    };
    sim.handshake(&manual, version);
    let probe = sim.connect_probe(5);
    sim.handshake(&probe, PeerVersionMsg::v24(SIM_START));
    settle(&mut sim);
    let others = [
        peer(&mut sim, 3, ConnectionType::Inbound),
        peer(&mut sim, 4, ConnectionType::BlockRelay),
        probe,
    ];
    let genesis = sim.chain.genesis();
    let headers = SimChain::build(&genesis, 20, 150, 1);
    let at = sim.chain.add(&headers[..16]);
    let tip = sim.chain.add(&headers[16..]);
    sim.chain.set_tip(tip.id);
    let at = BlockRef {
        id: at.id,
        hash: at.hash,
        height: at.height,
    };
    let peers = NodePeers {
        core: Arc::clone(&sim.core),
        shared: Arc::clone(&sim.shared),
        chain: Arc::clone(&sim.chain) as _,
    };
    assert_eq!(peers.usable(&at), [0; 0], "none has announced it");

    let announce = |sim: &mut Sim, p: &SimPeer, upto: usize| {
        let msg = Headers::new(headers[..upto].to_vec());
        sim.deliver(p, &[("headers", encoded(&msg))]);
        settle(sim);
    };
    announce(&mut sim, &full, 15);
    assert_eq!(peers.usable(&at), [0; 0], "one block short");
    announce(&mut sim, &full, 16);
    let connected = others.iter().filter(|p| !p.handle.disconnect_requested());
    for p in connected.chain([&manual]) {
        announce(&mut sim, p, 20);
    }
    let mut usable = peers.usable(&at);
    usable.sort_unstable();
    assert_eq!(usable, [full.handle.id(), manual.handle.id()]);
    assert!(peers.takes_qrinfo(full.handle.id()));
    assert!(!peers.takes_qrinfo(manual.handle.id()));
}

#[test]
fn on_by_default_except_on_mainnet() {
    for network in [Network::Main, Network::Testnet3, Network::Devnet, Network::Regtest] {
        let mut builder = ChainParamsBuilder::new(network, Release::V24_0);
        if network == Network::Devnet {
            builder = builder.arg(ChainOption::Devnet, "x");
        }
        let chain = builder.build().unwrap();
        for (argv, want) in [
            (&["rdashd"][..], network != Network::Main),
            (&["rdashd", "-mnxcheck"], true),
            (&["rdashd", "-nomnxcheck"], false),
        ] {
            let args = ArgsManager::new();
            crate::init::setup_server_args(&args);
            args.parse_parameters(argv).unwrap();
            assert_eq!(enabled(&args, &chain).ok(), Some(want), "{network:?} {argv:?}");
        }
    }
}

/// A node that syncs the run from another over a socket checks it with that peer's replies, and
/// with the check off asks for nothing.
#[test]
fn a_node_checks_itself_against_its_peer() {
    let (args, blocks) = recording();
    let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let port = node_test_ports::free_port();
    let (listen, bind) = ("-listen=1", format!("-bind=127.0.0.1:{port}"));
    let more = [listen, &bind, "-connect=0", "-discover=0", "-listenonion=0"];
    let serving = node(dirs[0].path(), &args, &more);
    connect(&handle(&serving), &blocks[1..]);

    let dial = format!("-connect=127.0.0.1:{port}");
    let checked = node(dirs[1].path(), &args, &[&dial]);
    let off = node(dirs[2].path(), &args, &[&dial, "-nomnxcheck"]);
    assert!(off.net().unwrap().mnxcheck().is_none());
    let deadline = Instant::now() + PATIENCE;
    loop {
        let found = checked.net().unwrap().mnxcheck().expect("on by default").counts();
        assert_eq!((found.mismatch, found.failed), (0, 0));
        if found.equal > 2 {
            break;
        }
        assert!(Instant::now() < deadline, "{found:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A node with a request out to a silent peer shuts its network down without waiting for the
/// reply.
#[test]
fn a_node_stops_with_a_request_out() {
    let (args, blocks) = recording();
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dial = format!("-connect={}", listener.local_addr().unwrap());
    let mut node = node(dir.path(), &args, &[&dial, "-v2transport=0"]);
    let params = Arc::new(node.params().chain.clone());
    let time = i64::try_from(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    )
    .unwrap();
    let mut silent = Peer::dialled(&listener, &params, 20, time);
    connect(&handle(&node), &blocks[1..=20]);
    silent.send("headers", &amb::headers_msg(&blocks[1..=20]));
    let deadline = Instant::now() + PATIENCE;
    while !silent.poll().iter().any(|(cmd, _)| *cmd == CommandString::GETMNLISTD) {
        assert!(Instant::now() < deadline, "nothing was asked for");
    }
    let stopped = Instant::now();
    node.stop_net();
    assert!(stopped.elapsed() < Timing::default().timeout, "{:?}", stopped.elapsed());
}
