//! P3 S6a's runtime proofs of silence (DEC-204, DEC-280) for the negative asserted-log rows its
//! network composition brought into rdashd's build. rdashd dials a scripted peer (`-connect`),
//! which plays the closest scenario rdashd reaches to the Core functional test asserting a line
//! stays out of the log, in which Core is silent too; the test reads rdashd's real debug.log. Each
//! scenario ends with a control that must log: a `Misbehaving` line whose score starts at 0 (so the
//! silent step scored nothing), or the very line, from Core's own next step. The node then stops
//! cleanly, so the log is complete when it is read. P3-notes D115/D116 say what each scenario
//! keeps of Core's, and why rows 161 and 167 stay linked. P4b adds, in the same harness, the
//! runtime proof of one expected line its serving brought in (row 220), and BL-327 the other
//! direction: the scripted peer dials the listening node. BL-327's `-maxconnections` tests run
//! the same peers against dashd v24.0.7 too (skipped with `SKIP_DASHD_TESTS`). The last
//! test is the runtime proof of two expected rows: `-blocksonly` (P5a D23).

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime};

use common::recorded::recorded_run;
use common::wire::Wire;
use common::{
    RDASHD, RpcNode, Running, cookie, debug_log, find_dashd, free_port, home_and_datadir, read,
    rpc, start,
};
use dash_consensus::header::HeaderParams;
use dash_consensus::pow::check_proof_of_work;
use dash_consensus::primitives::{Header, Tx};
use dash_consensus::{Block, core_serialize};
use dash_num::CompactTarget;
use dash_p2p_core::{GetData, Headers, InvType, PlatformBan};
use dash_p2p_transport::cipher::{ELLSWIFT_KEY_LEN, GARBAGE_TERMINATOR_LEN};
use dash_p2p_transport::{
    CommandString, MAX_GARBAGE_LEN, Magic, NetMessage, OutMsg, ProtocolVersion, Transport,
    TransportKind,
};
use dash_params::{ChainParamsBuilder, ChainSetup, Network, Release};
use dash_primitives::{
    BlockHash, BlockHeader, OutPoint, QuorumHash, Transaction, TxHash, TxIn, TxOut, TxType,
};
use dash_types::Hashable as _;
use dash_types::codec::BaseCodec as _;
use socket2::{Domain, Socket, Type};

/// How long one step may take on a box at load 50–190.
const PATIENCE: Duration = Duration::from_secs(300);
const REGTEST_BITS: u32 = 0x207f_ffff;
/// `NODE_NETWORK | NODE_BLOOM | NODE_NETWORK_LIMITED`: no `NODE_HEADERS_COMPRESSED`, so the node
/// asks with `getheaders` and takes `headers`.
const PEER_SERVICES: u64 = 0x1 | 0x4 | 0x400;
/// Core's `MAX_BLOOM_FILTER_SIZE` (test_framework/messages.py).
const MAX_BLOOM_FILTER_SIZE: usize = 36_000;
/// p2p_ibd_txrelay.py's transaction from tx_valid.json: well-formed, spending an output no chain
/// here has.
const IBD_TXRELAY_TX: &str = "0100000001b14bdcbc3e01bdaad36cc08e81e69c82e1060bc14e518db2b49aa43ad90ba260000000004a01ff47304402203f16c6f40162ab686621ef3000b04e75418a0c0cb2d8aebeac894ae360ac1e780220ddc15ecdfc3507ac48e1681a33eb60996631bf6bf5bc0a0682c4db743ce7ca2b01ffffffff0140420f00000000001976a914660d4ef3a743e3e696ad990364e555c271ad504b88ac00000000";
/// feature_llmq_dkg_intake.py's `FAKE_PUBKEY` and `INVALID_NONZERO_BLS_PUBKEY`.
const VALID_BLS_PUBKEY: &str = "8e7afdb849e5e2a085b035b62e21c0940c753f2d4501325743894c37162f287bccaffbedd60c36581dabbf127a22e43f";
const INVALID_NONZERO_BLS_PUBKEY: [u8; 48] = [0xff; 48];
/// Core's `Consensus::LLMQType::LLMQ_TEST`.
const LLMQ_TEST: u8 = 100;
/// The protocol version the scripted peer speaks (v24's `PROTOCOL_VERSION`).
const PROTOCOL_VERSION: i32 = 70242;

fn regtest() -> ChainSetup {
    ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().expect("regtest")
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).expect("now").as_secs()
}

/// Core's `CScript() << height`.
fn height_push(n: u32) -> Vec<u8> {
    match n {
        1..=16 => vec![0x50 + n as u8],
        _ => {
            let mut num = n.to_le_bytes().to_vec();
            while num.last() == Some(&0) {
                num.pop();
            }
            if num.last().is_some_and(|b| b & 0x80 != 0) {
                num.push(0);
            }
            [vec![num.len() as u8], num].concat()
        }
    }
}

/// The coinbase at `height`: a null prevout with the BIP34 push, one `OP_TRUE` output.
fn coinbase(height: u32) -> Arc<Tx> {
    let mut raw = 1i32.to_le_bytes().to_vec();
    raw.push(1);
    raw.extend([0u8; 32]);
    raw.extend(u32::MAX.to_le_bytes());
    let script_sig = [height_push(height), vec![1, 0x5a]].concat();
    raw.push(script_sig.len() as u8);
    raw.extend(script_sig);
    raw.extend(u32::MAX.to_le_bytes());
    raw.push(1);
    raw.extend(0i64.to_le_bytes());
    raw.extend([1, 0x51]);
    raw.extend(0u32.to_le_bytes());
    Arc::new(Tx::new(Transaction::decode(&mut raw.as_slice()).expect("a transaction")))
}

/// `n` regtest blocks on genesis, 150 s apart and ending now, so the last one takes the node out
/// of initial block download.
fn chain(p: &ChainSetup, n: u32) -> Vec<Arc<Block>> {
    let first = unix_now() as u32 - 150 * n;
    let mut prev = Header::new(dash_consensus::params::genesis_block(p).header());
    (1..=n)
        .map(|h| {
            let block = block_on(p, &prev, first + 150 * h, vec![coinbase(h)]);
            prev = *block.header();
            block
        })
        .collect()
}

/// The regtest block of `txs` on `prev`, at `time`.
fn block_on(p: &ChainSetup, prev: &Header, time: u32, txs: Vec<Arc<Tx>>) -> Arc<Block> {
    let pow = *HeaderParams::from_chain_params(p).expect("regtest").pow();
    let mut raw = {
        let base = BlockHeader::default();
        BlockHeader::new(
            0x2000_0000,
            prev.hash(),
            base.merkle_root(),
            time,
            REGTEST_BITS,
            base.nonce(),
        )
    };
    raw.set_merkle_root(Block::new(Header::new(raw), txs.clone()).merkle().0);
    let header = (0..)
        .map(|nonce| {
            Header::new(BlockHeader::new(
                raw.version(),
                raw.prev_hash(),
                raw.merkle_root(),
                raw.time(),
                raw.bits(),
                nonce,
            ))
        })
        .find(|h| check_proof_of_work(h.hash().as_bytes(), CompactTarget::new(REGTEST_BITS), &pow))
        .expect("a nonce");
    Arc::new(Block::new(header, txs))
}

fn headers(blocks: &[Arc<Block>]) -> Vec<u8> {
    let mut out = Vec::new();
    Headers::new(blocks.iter().map(|b| *b.header().raw()).collect()).encode(&mut out);
    out
}

/// Our `version` in the layout of Core's `PushNodeVersion`, with Dash's MNAUTH challenge
/// (zero) and masternode flag (false).
fn version_payload(start_height: i32) -> Vec<u8> {
    let mut out = PROTOCOL_VERSION.to_le_bytes().to_vec();
    out.extend(PEER_SERVICES.to_le_bytes());
    out.extend((unix_now() as i64).to_le_bytes());
    for _ in 0..2 {
        out.extend(PEER_SERVICES.to_le_bytes());
        out.extend([0; 18]);
    }
    out.extend(0x5eed_5eed_5eed_5eed_u64.to_le_bytes());
    let ua = b"/p3-silence:0.1/";
    out.push(ua.len() as u8);
    out.extend(ua);
    out.extend(start_height.to_le_bytes());
    out.push(1);
    out.extend([0; 32]);
    out.push(0);
    out
}

/// The node's next connection to `listener`, by `deadline`.
fn next_connection(listener: &TcpListener, deadline: Instant) -> TcpStream {
    listener.set_nonblocking(true).expect("nonblocking");
    let sock = loop {
        match listener.accept() {
            Ok((sock, _)) => break sock,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "the node never dialled");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    sock.set_nonblocking(false).expect("blocking");
    sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
    sock.set_nodelay(true).expect("nodelay");
    sock
}

/// The scripted peer's end of the connection the node dialled.
struct Peer {
    wire: Wire,
    /// The blocks it serves on `getdata`; its `version` starts at the last.
    blocks: Vec<Arc<Block>>,
}

impl Peer {
    /// The peer on `sock`, a V2 responder (which also takes V1) if `v2`, else V1.
    fn new(sock: TcpStream, v2: bool, blocks: &[Arc<Block>]) -> Peer {
        let magic = Magic::from_bytes(regtest().message_start);
        let wire = if v2 {
            Wire::v2(sock, magic)
        } else {
            Wire::v1(sock, magic)
        };
        Peer {
            wire,
            blocks: blocks.to_vec(),
        }
    }

    fn send(&mut self, command: &str, payload: Vec<u8>) {
        self.wire.send(command, payload, PATIENCE).expect("the connection");
    }

    /// The next message of type `command`, answering `ping`s and serving `getdata` meanwhile;
    /// any other message is dropped.
    fn expect(&mut self, command: &str) -> NetMessage {
        let deadline = Instant::now() + PATIENCE;
        loop {
            while let Some(m) = self.wire.inbox.pop_front() {
                if m.command.as_str() == command {
                    return m;
                }
                self.reply(m);
            }
            self.wire.pump().expect("the connection");
            assert!(Instant::now() < deadline, "no {command} from the node");
        }
    }

    /// Answers what has arrived.
    fn answer(&mut self) {
        self.wire.pump().expect("the connection");
        while let Some(m) = self.wire.inbox.pop_front() {
            self.reply(m);
        }
    }

    /// A `pong` per `ping`, the blocks a `getdata` asks for.
    fn reply(&mut self, m: NetMessage) {
        match m.command.as_str() {
            "ping" => self.send("pong", m.payload),
            "getdata" => {
                let gd = GetData::decode(&mut &m.payload[..]).expect("a getdata");
                for inv in gd.inventory().iter().filter(|i| i.inv_type() == InvType::Block) {
                    let found = self
                        .blocks
                        .iter()
                        .find(|b| b.hash().as_bytes() == inv.inv_hash().as_bytes());
                    if let Some(block) = found.map(|b| core_serialize(&**b)) {
                        self.send("block", block);
                    }
                }
            }
            _ => {}
        }
    }

    /// The `version`/`verack` exchange: the node dialled, so it speaks first. The common version
    /// then gates V2's short IDs, as in Core. Returns the node's `version` payload.
    fn handshake(&mut self) -> Vec<u8> {
        let theirs = self.expect("version");
        let version = i32::from_le_bytes(theirs.payload[..4].try_into().expect("4 bytes"));
        self.wire.t.set_peer_version(ProtocolVersion::new(version.min(PROTOCOL_VERSION)));
        self.send("version", version_payload(self.blocks.len() as i32));
        self.send("verack", Vec::new());
        self.expect("verack");
        theirs.payload
    }

    /// The exchange when the peer dialled: it speaks first, then takes the node's `version` and
    /// `verack`.
    fn handshake_inbound(&mut self) {
        self.send("version", version_payload(0));
        let theirs = self.expect("version");
        let version = i32::from_le_bytes(theirs.payload[..4].try_into().expect("4 bytes"));
        self.wire.t.set_peer_version(ProtocolVersion::new(version.min(PROTOCOL_VERSION)));
        self.expect("verack");
        self.send("verack", Vec::new());
    }

    /// Syncs the peer's blocks (serving the node's `getdata`s) until the node's tip is the last.
    fn sync(&mut self, datadir: &Path) {
        self.expect("getheaders");
        self.serve_to_tip(datadir);
    }

    /// [`Peer::sync`] once the node's `getheaders` has been taken.
    fn serve_to_tip(&mut self, datadir: &Path) {
        self.send("headers", headers(&self.blocks));
        let tip = format!(" height={} ", self.blocks.len());
        let deadline = Instant::now() + PATIENCE;
        while !whole_log(datadir)
            .lines()
            .any(|l| l.contains("UpdateTip: new best=") && l.contains(&tip))
        {
            assert!(
                Instant::now() < deadline,
                "the tip never reached {tip}: {}",
                whole_log(datadir)
            );
            self.answer();
        }
    }

    /// Core's `send_and_ping`: the message, then a `ping` whose `pong` shows the node has
    /// processed it (a peer's messages are processed in order).
    fn send_and_ping(&mut self, command: &str, payload: Vec<u8>) {
        self.send(command, payload);
        let nonce = 0x0123_4567_89ab_cdef_u64.to_le_bytes().to_vec();
        self.send("ping", nonce.clone());
        assert_eq!(self.expect("pong").payload, nonce);
    }
}

fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").expect("bind")
}

/// rdashd on regtest, dialling only `listener`, with `[net]` lines in its log; V1 unless `v2`.
fn dialling(home: &Path, datadir: &Path, listener: &TcpListener, v2: bool) -> Running {
    dialling_with(home, datadir, listener, v2, &[])
}

/// [`dialling`] with `extra` arguments.
fn dialling_with(
    home: &Path,
    datadir: &Path,
    listener: &TcpListener,
    v2: bool,
    extra: &[&str],
) -> Running {
    let connect = format!("-connect={}", listener.local_addr().expect("addr"));
    let mut args = vec![connect.as_str(), "-listen=0", "-dnsseed=0", "-fixedseeds=0", "-debug=net"];
    if !v2 {
        args.push("-v2transport=0");
    }
    args.extend(extra);
    start(home, datadir, &args)
}

/// rdashd dialling a peer that serves `blocks`, after the handshake and, if there are blocks, the
/// sync to the last of them.
fn connected(home: &Path, datadir: &Path, blocks: &[Arc<Block>], v2: bool) -> (Running, Peer) {
    connected_with(home, datadir, blocks, v2, &[])
}

fn connected_with(
    home: &Path,
    datadir: &Path,
    blocks: &[Arc<Block>],
    v2: bool,
    extra: &[&str],
) -> (Running, Peer) {
    let listener = listen();
    let node = dialling_with(home, datadir, &listener, v2, extra);
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), v2, blocks);
    peer.handshake();
    if !blocks.is_empty() {
        peer.sync(datadir);
    }
    (node, peer)
}

fn whole_log(datadir: &Path) -> String {
    read(&debug_log(datadir))
}

/// Where the next step's lines start in the log.
fn mark(datadir: &Path) -> usize {
    whole_log(datadir).len()
}

/// Waits until the log, from `from`, holds `needle`.
fn wait_log(datadir: &Path, from: usize, needle: &str) {
    let deadline = Instant::now() + PATIENCE;
    while !whole_log(datadir).get(from..).is_some_and(|l| l.contains(needle)) {
        assert!(Instant::now() < deadline, "no {needle:?} in the log: {}", whole_log(datadir));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Stops the node cleanly and returns everything it logged from `from`.
fn stop(node: Running, datadir: &Path, from: usize) -> String {
    node.stop_ok(libc::SIGTERM);
    whole_log(datadir).get(from..).expect("the log from the mark").to_owned()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn txid_of(raw: &[u8]) -> TxHash {
    Tx::new(Transaction::decode(&mut &raw[..]).expect("a transaction")).txid()
}

/// [`IBD_TXRELAY_TX`] spending output 0 of `parent` instead.
fn child_of(parent: TxHash) -> Vec<u8> {
    let mut child = unhex(IBD_TXRELAY_TX);
    child[5..37].copy_from_slice(parent.as_bytes());
    child
}

fn lines<'a>(log: &'a str, fragment: &str) -> Vec<&'a str> {
    log.lines().filter(|l| l.contains(fragment)).collect()
}

/// The log's only `Misbehaving` line.
fn only_misbehaving(log: &str) -> &str {
    let misbehaving = lines(log, "Misbehaving");
    assert_eq!(misbehaving.len(), 1, "{log}");
    misbehaving[0]
}

/// The control after a silent step: an unrequested `mnlistdiff` scores 100 at once (Core:
/// net_processing.cpp:5654-5658). Its line must be the only `Misbehaving` since `from`, starting
/// at 0. The node then stops.
fn end_with_mnlistdiff_control(node: Running, datadir: &Path, peer: &mut Peer, from: usize) {
    peer.send("mnlistdiff", Vec::new());
    wait_log(datadir, from, "received not-requested mnlistdiff");
    let log = stop(node, datadir, from);
    assert!(
        only_misbehaving(&log).contains(
            "(0 -> 100) DISCOURAGE THRESHOLD EXCEEDED: received not-requested mnlistdiff"
        ),
        "{log}"
    );
}

/// Rows 262 (`Misbehaving`) and 263 (`non-continuous headers sequence`), p2p_invalid_messages.py
/// `test_noncontinuous_headers_msg` (:202): the node has ten blocks; a peer sends their ten
/// headers, continuous, and neither line appears. Core's next step is the control: one header
/// deleted from the middle logs both, scoring 20 from 0.
#[test]
fn continuous_headers_are_not_misbehaviour() {
    let (home, datadir) = home_and_datadir();
    let blocks = chain(&regtest(), 10);
    let (node, mut peer) = connected(home.path(), &datadir, &blocks, false);

    let from = mark(&datadir);
    peer.send_and_ping("headers", headers(&blocks));
    let mut gapped = blocks.clone();
    gapped.remove(5);
    peer.send_and_ping("headers", headers(&gapped));
    let log = stop(node, &datadir, from);
    assert!(only_misbehaving(&log).contains("(0 -> 20): non-continuous headers sequence"), "{log}");
    assert_eq!(lines(&log, "non-continuous headers sequence").len(), 1, "{log}");
}

/// Row 237 (`Misbehaving`), p2p_filter.py `test_size_limits` (:117): a `filterload` of exactly
/// `MAX_BLOOM_FILTER_SIZE` bytes is not misbehaviour. rdashd offers `NODE_BLOOM` as Core does
/// (`DEFAULT_PEERBLOOMFILTERS`), so Core's branch is the one taken (net_processing.cpp:5529-5556).
/// The filter itself is P4's (P2a §3.11): rdashd keeps none yet, so Core's previous step (one byte
/// over scores 100) cannot be the control; an unrequested `mnlistdiff` is.
#[test]
fn a_max_size_filterload_is_not_misbehaviour() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected(home.path(), &datadir, &[], false);
    let from = mark(&datadir);
    // Core's `msg_filterload(data=b'\xbb' * MAX_BLOOM_FILTER_SIZE)`: vData, nHashFuncs 0,
    // nTweak 0, nFlags 0.
    let mut filter = vec![0xfd];
    filter.extend((MAX_BLOOM_FILTER_SIZE as u16).to_le_bytes());
    filter.extend([0xbb; MAX_BLOOM_FILTER_SIZE]);
    filter.extend([0; 9]);
    peer.send_and_ping("filterload", filter);
    end_with_mnlistdiff_control(node, &datadir, &mut peer, from);
}

/// The node's next connection that opens with a V1 `version` header, read as a V1-only node
/// reads it, and how many came before it: those (the node's V2 key) are dropped unread, as such a
/// node drops them.
fn next_v1_connection(listener: &TcpListener) -> (Peer, usize) {
    let prefix = [&regtest().message_start[..], b"version\0\0\0\0\0"].concat();
    let deadline = Instant::now() + PATIENCE;
    for dropped in 0.. {
        let sock = next_connection(listener, deadline);
        let mut head = [0u8; 16];
        let v1 = loop {
            match sock.peek(&mut head) {
                Ok(n) if n >= head.len() => break head[..] == prefix[..],
                Ok(0) => break false,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(_) => break false,
            }
            assert!(Instant::now() < deadline, "the node never dialled over V1");
            std::thread::sleep(Duration::from_millis(10));
        };
        if v1 {
            return (Peer::new(sock, false, &[]), dropped);
        }
    }
    unreachable!()
}

/// Rows 318 (`retrying with v1 transport protocol for peer`, p2p_v2_transport.py:45) and 317
/// (`start sending v2 handshake to peer`, :44): a V2 node dials a V2 peer, logs the handshake's
/// start once, syncs five blocks, and never falls back. The control is Core's own (:132): a
/// V1-only peer the node dials over V2 makes it log the line once and retry over V1, once.
#[test]
fn a_v2_dial_to_a_v2_peer_does_not_fall_back_to_v1() {
    let (home, datadir) = home_and_datadir();
    let (node, peer) = connected(home.path(), &datadir, &chain(&regtest(), 5), true);
    assert_eq!(peer.wire.t.info().kind, TransportKind::V2);
    let log = stop(node, &datadir, 0);
    assert!(lines(&log, "retrying with v1 transport protocol for peer").is_empty(), "{log}");
    assert_eq!(lines(&log, "start sending v2 handshake to peer=").len(), 1, "{log}");

    let (home, datadir) = home_and_datadir();
    let listener = listen();
    let node = dialling(home.path(), &datadir, &listener, true);
    let (mut peer, dropped) = next_v1_connection(&listener);
    peer.handshake();
    let log = stop(node, &datadir, 0);
    assert_eq!(dropped, 1, "{log}");
    assert_eq!(lines(&log, "retrying with v1 transport protocol for peer").len(), 1, "{log}");
}

/// Row 319 (`p2p_v2_transport.py:69`): a V1 dial never emits Core's V2 handshake-start line.
#[test]
fn a_v1_dial_never_logs_v2_handshake_start() {
    let (home, datadir) = home_and_datadir();
    let (node, peer) = connected(home.path(), &datadir, &[], false);
    assert_eq!(peer.wire.t.info().kind, TransportKind::V1);
    let log = stop(node, &datadir, 0);
    assert!(lines(&log, "start sending v2 handshake to peer=").is_empty(), "{log}");
}

/// Row 161 (`malformed DKG message`), feature_llmq_dkg_intake.py
/// `test_malformed_bls_pubkey_rejected_by_worker` (:273): a QCONTRIB whose verification vector
/// holds a nonzero invalid BLS key is not a malformed DKG message. Core's scenario is a verified
/// masternode peer whose requested contribution reaches the DKG worker. rdashd has no masternode
/// role, so the same payload meets Core's `NetDKGStub` (llmq/net_dkg.cpp:938-944), where Core is
/// silent too and scores 10 with no text: that line is the control. The worker branch is not
/// reachable, so the row stays linked until DK1 (BL-264, DEC-282); this stand-in stays as a
/// regression test.
#[test]
fn a_qcontrib_with_an_invalid_bls_key_is_not_a_malformed_dkg_message() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected(home.path(), &datadir, &[], false);
    let from = mark(&datadir);
    // feature_llmq_dkg_intake.py `qcontrib_payload(blob_count=2, vvec_pubkey=INVALID_...)`.
    let valid: Vec<u8> = (0..VALID_BLS_PUBKEY.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&VALID_BLS_PUBKEY[i..i + 2], 16).expect("hex"))
        .collect();
    let mut qcontrib = vec![LLMQ_TEST];
    qcontrib.extend([0x5a; 32]);
    qcontrib.extend([0; 32]);
    qcontrib.push(2);
    qcontrib.extend(INVALID_NONZERO_BLS_PUBKEY);
    qcontrib.extend(&valid);
    qcontrib.extend(&valid);
    qcontrib.extend([0; 32]);
    qcontrib.push(2);
    for _ in 0..2 {
        qcontrib.push(32);
        qcontrib.extend([0; 32]);
    }
    qcontrib.extend([0; 96]);
    peer.send_and_ping("qcontrib", qcontrib);
    let log = stop(node, &datadir, from);
    assert!(only_misbehaving(&log).ends_with("(0 -> 10)"), "{log}");
    assert!(lines(&log, "malformed DKG message").is_empty(), "{log}");
    assert!(lines(&log, "unrequested DKG message").is_empty(), "{log}");
}

/// Rows 248 (unexpected) and 249 (expected), p2p_ibd_txrelay.py (:64, :73): in initial block
/// download a peer sends the test's well-formed transaction, which is received (`received: tx`)
/// and dropped before the pool sees it, so no `was not accepted` (net_processing.cpp:4883); once
/// the node has left IBD, the same transaction is refused for its missing input and `mempoolrej`
/// logs Core's line (:5059). The pong after each send shows the node processed it.
#[test]
fn transactions_during_and_after_ibd_follow_cores_relay_rules() {
    let (home, datadir) = home_and_datadir();
    let blocks = chain(&regtest(), 10);
    let listener = listen();
    let node = dialling_with(home.path(), &datadir, &listener, false, &["-debug=mempoolrej"]);
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &blocks);
    peer.handshake();
    peer.expect("getheaders");

    let tx = unhex(IBD_TXRELAY_TX);
    let from = mark(&datadir);
    peer.send_and_ping("tx", tx.clone());
    let in_ibd = whole_log(&datadir)[from..].to_owned();
    assert_eq!(lines(&in_ibd, "received: tx").len(), 1, "{in_ibd}");
    assert!(lines(&in_ibd, "Leaving InitialBlockDownload").is_empty(), "{in_ibd}");
    assert!(lines(&in_ibd, "was not accepted").is_empty(), "{in_ibd}");

    peer.serve_to_tip(&datadir);
    wait_log(&datadir, from, "Leaving InitialBlockDownload (latching to false)");
    let after_ibd = mark(&datadir);
    peer.send_and_ping("tx", tx.clone());
    let refused = format!("[mempoolrej] {} from peer=0 was not accepted: ", txid_of(&tx));
    wait_log(&datadir, after_ibd, &refused);
    let log = stop(node, &datadir, from);
    assert_eq!(lines(&log, "received: tx").len(), 2, "{log}");
    assert_eq!(lines(&log, "was not accepted").len(), 1, "{log}");
}

/// Row 281, p2p_invalid_tx.py (:212): a parent in the recent rejects makes a child spending it
/// not kept as an orphan, and `mempool` logs Core's line with the child's hash
/// (net_processing.cpp:5026 logs `tx.GetHash()` of the orphan, which the Python test names
/// `rejected_parent`). Core's parent enters the recent rejects when it is retried as an orphan and
/// refused (:3423); here the pool refuses it directly for having no outputs (:5034).
#[test]
fn an_orphan_with_a_rejected_parent_logs_cores_line() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected_with(
        home.path(),
        &datadir,
        &chain(&regtest(), 10),
        false,
        &["-debug=mempool", "-debug=mempoolrej"],
    );
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");

    let parent = Tx::new(Transaction::new(
        1,
        TxType::Spend,
        vec![TxIn::new(OutPoint::new(TxHash::from([0x5a; 32]), 0), Vec::new().into(), u32::MAX)],
        Vec::new(),
        0,
        Vec::new(),
    ));
    let child = child_of(parent.txid());
    let line = format!("[mempool] not keeping orphan with rejected parents {}", txid_of(&child));

    let from = mark(&datadir);
    peer.send_and_ping("tx", core_serialize(&parent));
    let refused =
        format!("[mempoolrej] {} from peer=0 was not accepted: bad-txns-vout-empty", parent.txid());
    wait_log(&datadir, from, &refused);
    peer.send_and_ping("tx", child);
    wait_log(&datadir, from, &line);
    let log = stop(node, &datadir, from);
    assert_eq!(lines(&log, "not keeping orphan with rejected parents").len(), 1, "{log}");
    assert_eq!(lines(&log, &line).len(), 1, "{log}");
}

/// p2p_invalid_tx.py's spend: output `index` of `parent`, to `outputs` worthless outputs paying
/// its `SCRIPT_PUB_KEY_OP_TRUE`.
fn spend_of(parent: TxHash, index: u32, outputs: u8) -> Arc<Tx> {
    let mut raw = 1i32.to_le_bytes().to_vec();
    raw.push(1);
    raw.extend(parent.as_bytes());
    raw.extend(index.to_le_bytes());
    raw.push(0);
    raw.extend(u32::MAX.to_le_bytes());
    raw.push(outputs);
    for _ in 0..outputs {
        raw.extend(0i64.to_le_bytes());
        raw.push(31);
        raw.extend([0x51, 0x75].repeat(15));
        raw.push(0x51);
    }
    raw.extend(0u32.to_le_bytes());
    Arc::new(Tx::new(Transaction::decode(&mut raw.as_slice()).expect("a transaction")))
}

/// Rows 280, 282 and 283 (p2p_invalid_tx.py:197, :219 and :248): 225 orphans of 4451 bytes pass
/// `-maxorphantxsize=1` by one, the peer's disconnection erases the other 224, and a block that
/// brings an orphan's parent and the orphan itself erases that one.
#[test]
fn the_orphanage_logs_what_it_removes() {
    let (home, datadir) = home_and_datadir();
    let p = regtest();
    let mut blocks = chain(&p, 102);
    let listener = listen();
    let node = dialling_with(
        home.path(),
        &datadir,
        &listener,
        false,
        &["-debug=mempool", "-maxorphantxsize=1", "-acceptnonstdtxn=1"],
    );
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &blocks);
    peer.handshake();
    peer.sync(&datadir);
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");

    let from = mark(&datadir);
    for n in 0..225 {
        let orphan = spend_of(TxHash::from([0x5a; 32]), n, 110);
        assert_eq!(orphan.size(), 4451);
        peer.send_and_ping("tx", core_serialize(&*orphan));
    }
    wait_log(&datadir, from, "[mempool] orphanage overflow, removed 1 tx");
    drop(peer);
    wait_log(&datadir, from, "[mempool] Erased 224 orphan tx from peer=0");

    let parent = spend_of(blocks[0].txs()[0].txid(), 0, 1);
    let orphan = spend_of(parent.txid(), 0, 1);
    let last = *blocks[101].header();
    let time = last.raw().time() + 1;
    blocks.push(block_on(&p, &last, time, vec![coinbase(103), parent, Arc::clone(&orphan)]));
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &blocks);
    peer.handshake();
    peer.expect("getheaders");
    peer.send_and_ping("tx", core_serialize(&*orphan));
    wait_log(
        &datadir,
        from,
        &format!("[mempool] stored orphan tx {} (mapsz 1 outsz 1)", orphan.txid()),
    );
    peer.serve_to_tip(&datadir);
    wait_log(&datadir, from, "[mempool] Erased 1 orphan tx included or conflicted by block");
    let log = stop(node, &datadir, from);
    for (line, n) in [("orphanage overflow", 1), ("orphan tx from peer=", 1), ("by block", 1)] {
        assert_eq!(lines(&log, line).len(), n, "{line}: {log}");
    }
}

/// feature_asset_locks.py `create_assetunlock`: nVersion 3, nType 9, no inputs, one P2PK output,
/// a CAssetUnlockTx payload (`version`, index 101, fee, `requested_height`, quorumHash, a zero
/// quorumSig). From payload version 2 the txid leaves out the height and signature, so instances
/// differing only there share it (`IsAssetUnlockWithStableTxid`).
fn asset_unlock(version: u8, requested_height: u32) -> Vec<u8> {
    let mut unlock = (3u32 | (9 << 16)).to_le_bytes().to_vec();
    unlock.extend([0, 1]);
    unlock.extend((100_000_000i64 - 1_000).to_le_bytes());
    unlock.extend([35, 33, 0x02]);
    unlock.extend([0x11; 32]);
    unlock.push(0xac);
    unlock.extend(0u32.to_le_bytes());
    let mut payload = vec![version];
    payload.extend(101u64.to_le_bytes());
    payload.extend(1_000u32.to_le_bytes());
    payload.extend(requested_height.to_le_bytes());
    payload.extend([0x5a; 32]);
    payload.extend([0; 96]);
    unlock.push(payload.len() as u8);
    unlock.extend(payload);
    unlock
}

/// Row 54 (`{parent_txid} from peer=`), feature_asset_locks.py (:1251), and row 55 (unexpected,
/// :1256): the pool refuses an instance of a version 2 asset unlock the node does not hold, and
/// logs `[mempoolrej] {stable txid} from peer=0 was not accepted:` (net_processing.cpp:5058-5061).
/// A child spending its stable txid is kept as an orphan, not logged as `not keeping orphan with
/// rejected parents`: the refused instance enters the recent rejects by its instance hash
/// (net_processing.cpp:5033-5034, `relay_hash`), so the shared txid is not a rejected parent
/// (:4995-5000). Core's tampered instance fails validation (its quorum signature) after V24,
/// while rdashd's is refused because DIP3 is inactive at the ten-block tip. The node then asks
/// the peer for the parent (`Requesting dstx`, :5010-5012), which shows the child took the
/// orphan branch. The control: a version 1 instance is rejected by its txid, so a child of it
/// does log Core's line, with the child's hash.
#[test]
fn a_child_of_a_rejected_asset_unlock_instance_is_kept_as_an_orphan() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected_with(
        home.path(),
        &datadir,
        &chain(&regtest(), 10),
        false,
        &["-debug=mempool", "-debug=mempoolrej"],
    );
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");

    let instance = asset_unlock(2, 1);
    let stable = Tx::new(Transaction::decode(&mut &instance[..]).expect("an unlock"));
    assert_eq!(stable.txid(), txid_of(&asset_unlock(2, 2)));
    assert_ne!(stable.txid(), stable.instance_hash());
    let from = mark(&datadir);
    peer.send_and_ping("tx", instance);
    wait_log(
        &datadir,
        from,
        &format!("[mempoolrej] {} from peer=0 was not accepted: ", stable.txid()),
    );
    let child = child_of(stable.txid());
    peer.send_and_ping("tx", child.clone());
    wait_log(
        &datadir,
        from,
        &format!("[mempoolrej] {} from peer=0 was not accepted: ", txid_of(&child)),
    );
    wait_log(&datadir, from, &format!("Requesting dstx {} peer=0", stable.txid()));
    let kept = whole_log(&datadir)[from..].to_owned();
    assert!(lines(&kept, "not keeping orphan with rejected parents").is_empty(), "{kept}");

    let v1 = asset_unlock(1, 1);
    let v1_child = child_of(txid_of(&v1));
    let control =
        format!("[mempool] not keeping orphan with rejected parents {}", txid_of(&v1_child));
    peer.send_and_ping("tx", v1);
    peer.send_and_ping("tx", v1_child);
    wait_log(&datadir, from, &control);
    let log = stop(node, &datadir, from);
    assert_eq!(lines(&log, "not keeping orphan with rejected parents").len(), 1, "{log}");
    assert_eq!(lines(&log, &control).len(), 1, "{log}");
}

/// A node on dashd v24's recorded `feature_asset_locks` run up to the block before `height`,
/// out of initial block download (`-mocktime` just after that tip), its peer, and the
/// quorum-signed asset unlock of `index` mined at `height`, which nobody has relayed yet.
struct UnlockRun {
    _home: tempfile::TempDir,
    datadir: std::path::PathBuf,
    rpcport: u16,
    node: Running,
    peer: Peer,
    raw: Vec<u8>,
}

impl UnlockRun {
    fn before(height: usize, index: u64) -> UnlockRun {
        let run = recorded_run("feature_asset_locks");
        let (_, _, hex) = run
            .asset_unlocks()
            .into_iter()
            .find(|(i, h, _)| *h == height && *i == index)
            .expect("the recorded run's unlock");
        let blocks: Vec<Arc<Block>> = run.blocks[..height - 1]
            .iter()
            .map(|b| {
                let raw = unhex(b);
                let decoded = dash_consensus::primitives::decode_block(&mut raw.as_slice());
                Arc::new(decoded.expect("a block").into_value())
            })
            .collect();
        let tip_time = blocks.last().expect("a tip").header().raw().time();
        let (home, datadir) = home_and_datadir();
        let rpcport = free_port();
        let mocktime = format!("-mocktime={}", tip_time + 1);
        let rpcport_arg = format!("-rpcport={rpcport}");
        let mut args = run.args();
        args.extend([mocktime.as_str(), &rpcport_arg, "-debug=mempool", "-debug=mempoolrej"]);
        let (node, peer) = connected_with(home.path(), &datadir, &blocks, false, &args);
        wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");
        UnlockRun {
            _home: home,
            datadir,
            rpcport,
            node,
            peer,
            raw: unhex(&hex),
        }
    }
}

/// An [`UnlockRun`] whose pool holds the unlock, relayed unchanged by the peer.
struct HeldUnlock {
    _home: tempfile::TempDir,
    datadir: std::path::PathBuf,
    rpcport: u16,
    node: Running,
    peer: Peer,
    from: usize,
    raw: Vec<u8>,
    txid: TxHash,
}

impl HeldUnlock {
    fn relayed(height: usize, index: u64) -> HeldUnlock {
        let UnlockRun {
            _home,
            datadir,
            rpcport,
            node,
            mut peer,
            raw,
        } = UnlockRun::before(height, index);
        let txid = txid_of(&raw);
        let from = mark(&datadir);
        peer.send_and_ping("tx", raw.clone());
        wait_log(&datadir, from, &format!("AcceptToMemoryPool: peer=0: accepted {txid}"));
        let held = HeldUnlock {
            _home,
            datadir,
            rpcport,
            node,
            peer,
            from,
            raw,
            txid,
        };
        assert!(held.mempool().contains(&held.txid.to_string()), "{}", held.mempool());
        held
    }

    fn mempool(&self) -> String {
        rpc(self.rpcport, &cookie(&self.datadir), "getrawmempool", "[]").result().to_owned()
    }

    /// The pooled transaction under `txid`, as hex.
    fn pooled(&self, txid: TxHash) -> String {
        let params = format!("[\"{txid}\", false]");
        rpc(self.rpcport, &cookie(&self.datadir), "getrawtransaction", &params).result().to_owned()
    }

    /// Relays `stale` and waits for its refusal as `assetunlock-stale-instance`, logged once with
    /// its reason line. Returns the log since the held instance's relay, the pooled transaction
    /// under the held txid and the pool's txids, read before the node stops.
    fn refuse(mut self, stale: Vec<u8>) -> (String, String, String) {
        let stale_txid = txid_of(&stale);
        self.peer.send_and_ping("tx", stale);
        let refused = format!(
            "[mempoolrej] {stale_txid} from peer=0 was not accepted: assetunlock-stale-instance"
        );
        wait_log(&self.datadir, self.from, &refused);
        let pooled = self.pooled(self.txid);
        let pool = self.mempool();
        let log = stop(self.node, &self.datadir, self.from);
        assert_eq!(lines(&log, &refused).len(), 1, "{log}");
        let reason = format!("AcceptToMemoryPool: {stale_txid} assetunlock-stale-instance");
        assert_eq!(lines(&log, &reason).len(), 1, "{log}");
        assert_eq!(
            lines(&log, "assetunlock-stale-instance"),
            [lines(&log, &reason), lines(&log, &refused)].concat(),
            "{log}"
        );
        (log, pooled, pool)
    }
}

/// The offset of a `CAssetUnlockPayload` (the transaction's last 145 bytes: version, index, fee,
/// requestedHeight, quorumHash, quorumSig) and its requestedHeight.
fn requested_height(unlock: &[u8]) -> (usize, u32) {
    let payload = unlock.len() - 145;
    let at = payload + 13;
    (payload, u32::from_le_bytes(unlock[at..at + 4].try_into().expect("4")))
}

fn with_requested_height(unlock: &[u8], height: u32) -> Vec<u8> {
    let (payload, _) = requested_height(unlock);
    let mut copy = unlock.to_vec();
    copy[payload + 13..payload + 17].copy_from_slice(&height.to_le_bytes());
    copy
}

/// Row 57 (`assetunlock-stale-instance`), feature_asset_locks.py (:1290): the pool holds a version
/// 2 asset unlock, and a peer relays an older instance of it, one with the same stable txid
/// (version 2 zeroes the quorum signing info, requestedHeight, quorumHash and quorumSig, in it;
/// transaction.cpp v24.0.2:82-88) and a lower requestedHeight. Core refuses it in
/// `TryAssetUnlockRefresh` before any signature work (validation.cpp v24.0.2:1399-1405) and logs
/// `[mempoolrej] {txid} from peer=0 was not accepted: assetunlock-stale-instance`; the held
/// instance stays. The chain is dashd v24's recorded `feature_asset_locks` run up to the block
/// before its unlock of index 806 (version 2, requestedHeight 973, mined at 976), which the peer
/// relays unchanged and the pool admits; the older instance requests 972. The line also has row
/// 56's `{retry_lock_txid} from peer=`, and rows 50 (`{stable_txid} from peer=`) and 51 (`was not
/// accepted`), feature_asset_locks.py (:1142). There the instance in the pool is locked by
/// InstantSend, which neither Core's check nor its line looks at.
#[test]
fn an_older_instance_of_a_held_asset_unlock_is_refused_as_stale() {
    let held = HeldUnlock::relayed(976, 806);
    let (payload, requested) = requested_height(&held.raw);
    assert_eq!(held.raw[payload], 2, "a stable-txid unlock");
    assert_eq!(requested, 973);
    let older = with_requested_height(&held.raw, requested - 1);
    assert_eq!(txid_of(&older), held.txid);
    let held_hex: String = held.raw.iter().map(|b| format!("{b:02x}")).collect();
    let older_hex: String = older.iter().map(|b| format!("{b:02x}")).collect();
    let (_, pooled, pool) = held.refuse(older);
    assert!(pooled.contains(&held_hex), "{pooled}");
    assert!(!pooled.contains(&older_hex), "{pooled}");
    assert_eq!(pool.matches("\"").count(), 2, "{pool}");
}

/// The pool holds an asset unlock, and a peer relays an instance of the same withdrawal index
/// under another txid, requesting a height no later than the held one's. PreChecks refuses it as
/// stale before its quorum signature is checked (validation.cpp v24.0.2:963-969, the loop over
/// the pool's unlocks by index). This is the sibling of row 57's emitter: Core's :1290 relays a
/// same-txid instance, which `TryAssetUnlockRefresh` refuses instead. The held unlock is the
/// recorded run's version 1 unlock at 189 (index 101, requestedHeight 187), whose txid covers the
/// height, so the instance requesting 186 has another txid.
#[test]
fn a_stale_asset_unlock_instance_is_refused_while_the_pool_holds_one() {
    let held = HeldUnlock::relayed(189, 101);
    let (payload, requested) = requested_height(&held.raw);
    assert_eq!(held.raw[payload], 1, "the PreChecks-loop case needs a non-stable txid");
    let stale = with_requested_height(&held.raw, requested - 1);
    let (held_txid, stale_txid) = (held.txid, txid_of(&stale));
    assert_ne!(stale_txid, held_txid);
    let (log, _, pool) = held.refuse(stale);
    assert!(pool.contains(&held_txid.to_string()), "{pool}");
    assert!(!pool.contains(&stale_txid.to_string()), "{pool}");
    assert!(lines(&log, &format!("{held_txid} from peer=0 was not accepted")).is_empty(), "{log}");
}

/// Rows 45 (`bad-assetunlock-too-late`), feature_asset_locks.py (:539), and 47
/// (`bad-assetunlock-not-verified`, :1063): the pool refuses two asset unlocks a peer relays, in
/// `VerifyAssetUnlockSig` (evo/assetlocktx.cpp v24.0.7:131-159). The first is the recorded run's
/// at 189 (version 1, index 101, requestedHeight 187), unchanged and so with its valid quorum
/// signature, at the first tip outside its height window. That is `TX_BAD_SPECIAL`, since an
/// honest peer a block behind relays it, so it is not misbehaviour, as Core's test also asserts.
/// The second is a copy inside the window but of another withdrawal index, so its signature is
/// over other data, which is `TX_CONSENSUS` and scores 100 from 0: rows 48 (`Misbehaving: peer=`)
/// and 49 (`(0 -> 100)`), :1063.
#[test]
fn an_asset_unlock_out_of_its_window_or_with_a_false_signature_logs_cores_reason() {
    /// `HEIGHT_DIFF_EXPIRING`.
    const WINDOW: u32 = 48;
    let UnlockRun {
        _home,
        datadir,
        rpcport,
        node,
        mut peer,
        raw: late,
    } = UnlockRun::before(189, 101);
    let (payload, requested) = requested_height(&late);
    let tip = requested + WINDOW;
    let mine = format!(r#"[{}, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#, tip - 188);
    let mined = rpc(rpcport, &cookie(&datadir), "generatetoaddress", &mine);
    assert_eq!(mined.result().matches(',').count() as u32 + 1, tip - 188);
    let mut forged = with_requested_height(&late, tip);
    forged[payload + 1..payload + 9].copy_from_slice(&102u64.to_le_bytes());

    let refused = |tx: &[u8], reason: &str| {
        format!("[mempoolrej] {} from peer=0 was not accepted: {reason}", txid_of(tx))
    };
    let from = mark(&datadir);
    let late_line = refused(&late, "bad-assetunlock-too-late");
    peer.send_and_ping("tx", late);
    wait_log(&datadir, from, &late_line);
    let log = &whole_log(&datadir)[from..];
    assert!(lines(log, "Misbehaving").is_empty(), "{log}");

    let forged_line = refused(&forged, "bad-assetunlock-not-verified");
    peer.send("tx", forged);
    wait_log(&datadir, from, &forged_line);
    wait_log(&datadir, from, "Misbehaving");
    let log = stop(node, &datadir, from);
    assert_eq!(lines(&log, &late_line).len(), 1, "{log}");
    assert_eq!(lines(&log, &forged_line).len(), 1, "{log}");
    assert!(only_misbehaving(&log).contains("Misbehaving: peer=0 (0 -> 100)"), "{log}");
}

/// Row 46 (`Misbehaving`), feature_asset_locks.py (:535): out of initial block download, a peer
/// relays an asset unlock the mempool refuses, and it is not misbehaviour. Core's test refuses it
/// as `bad-assetunlock-too-late`; at this ten-block regtest tip DIP3 is inactive, so Core refuses
/// this one as `bad-tx-type-dip3-inactive` (`TX_BAD_SPECIAL`, which `MaybePunishNodeForTx` does
/// not punish, net_processing.cpp:2041): dashd v24.0.0-rc.3's `testmempoolaccept` gives that
/// reason for these bytes at this tip (D116). rdashd's pool refuses it without scoring the peer,
/// so no `Misbehaving` line follows; an unrequested `mnlistdiff` is the control.
#[test]
fn an_asset_unlock_relayed_out_of_ibd_is_not_misbehaviour() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected(home.path(), &datadir, &chain(&regtest(), 10), false);
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");

    let from = mark(&datadir);
    let unlock = asset_unlock(1, 1);
    peer.send_and_ping("tx", unlock);
    end_with_mnlistdiff_control(node, &datadir, &mut peer, from);
}

/// A synced node checks the unknown proTxHash on each delivery (Core v24.0.2
/// net_processing.cpp:3864-3876).
#[test]
fn an_unknown_masternodes_platform_ban_is_scored_on_each_delivery() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let node = RpcNode::start(
        home.path(),
        &datadir,
        &[
            &bind,
            "-listenonion=0",
            "-connect=0",
            "-dnsseed=0",
            "-fixedseeds=0",
            "-debug=net",
            "-debug=llmq",
        ],
    );
    node.call("generatetoaddress", r#"[10, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#).result();
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");
    finish_mnsync(&node);
    let mut peer = dial(port);
    let ban =
        PlatformBan::new(TxHash::from([0x11; 32]), 0, QuorumHash::from([0x22; 32]), [0; 96].into());
    let mut payload = Vec::new();
    ban.encode(&mut payload);
    let needle = format!(
        "PLATFORMBAN -- hash: {} protx_hash: {} height: 0 peer=0",
        ban.hash(),
        ban.pro_tx_hash()
    );
    for points in 0..2 {
        let from = mark(&datadir);
        peer.send_and_ping("platformban", payload.clone());
        let log = &whole_log(&datadir)[from..];
        assert_eq!(lines(log, &needle).len(), 1, "{log}");
        assert!(
            only_misbehaving(log).contains(&format!("peer=0 ({points} -> {})", points + 1)),
            "{log}"
        );
    }
    stop(node.node, &datadir, 0);
}

/// Row 220 (`getblocktxn with out-of-bounds tx indices`), p2p_compactblocks.py
/// `test_getblocktxn_handler` (:645), an expected line (P4b): the node has ten blocks; a peer
/// asks `getblocktxn` for indexes 0 and 1 of the tip, which has one transaction, and Core's
/// `SendBlockTransactions` scores 100 with the line (net_processing.cpp:3113-3124).
#[test]
fn an_out_of_bounds_getblocktxn_is_misbehaviour() {
    let (home, datadir) = home_and_datadir();
    let blocks = chain(&regtest(), 10);
    let (node, mut peer) = connected(home.path(), &datadir, &blocks, false);

    let from = mark(&datadir);
    // BIP152's differential indexes: a count of 2, then 0 and 0 (indexes 0 and 1).
    let mut request = blocks[9].hash().as_bytes().to_vec();
    request.extend([2, 0, 0]);
    peer.send("getblocktxn", request);
    wait_log(&datadir, from, "getblocktxn with out-of-bounds tx indices");
    let log = stop(node, &datadir, from);
    assert!(
        only_misbehaving(&log).contains(
            "(0 -> 100) DISCOURAGE THRESHOLD EXCEEDED: getblocktxn with out-of-bounds tx indices"
        ),
        "{log}"
    );
}

/// p2p_dstx.py's DSTX (`make_dstx`): three inputs whose prevouts carry `nonce`, three P2PKH
/// outputs of the smallest denomination, masternode proTxHash 1 and a dummy signature.
fn dstx(nonce: u64, first_output_extra: i64) -> (Vec<u8>, TxHash) {
    wrapped_in_dstx(mixing_tx(nonce, 3, first_output_extra))
}

/// p2p_dstx.py's `make_dstx(promotion=True)`: nine inputs more than [`dstx`]'s.
fn promotion_dstx(nonce: u64) -> (Vec<u8>, TxHash) {
    wrapped_in_dstx(mixing_tx(nonce, 12, 0))
}

/// `inputs` inputs and three outputs of the smallest denomination.
fn mixing_tx(nonce: u64, inputs: u64, first_output_extra: i64) -> Transaction {
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend([1; 20]);
    p2pkh.extend([0x88, 0xac]);
    let prevout = |i: u64| {
        let mut hash = [0; 32];
        hash[..8].copy_from_slice(&((nonce << 8) | (i + 1)).to_le_bytes());
        OutPoint::new(TxHash::from(hash), 0)
    };
    let inputs = (0..inputs).map(|i| TxIn::new(prevout(i), Vec::new().into(), u32::MAX)).collect();
    let outputs = (0..3)
        .map(|n| {
            let extra = if n == 0 {
                first_output_extra
            } else {
                0
            };
            TxOut::from_duffs(100_000 + 1 + extra, p2pkh.clone().into())
        })
        .collect();
    Transaction::new(1, TxType::Spend, inputs, outputs, 0, Vec::new())
}

/// `tx` in p2p_dstx.py's DSTX wrapper (masternode proTxHash 1, a dummy signature), and its txid.
fn wrapped_in_dstx(tx: Transaction) -> (Vec<u8>, TxHash) {
    let txid = Tx::new(tx.clone()).txid();
    let mut pro = [0; 32];
    pro[0] = 1;
    let sig_time = i64::try_from(unix_now()).expect("a time");
    let mut payload = Vec::new();
    dash_p2p_core::DsTx::new(tx, TxHash::from(pro), vec![1; 96], sig_time).encode(&mut payload);
    (payload, txid)
}

/// Rows 229 (`Can't find masternode`), 230 (`Misbehaving`), 231 (`(0 -> 1)`), 232
/// (`invalid dstx`) and 233 (`Invalid DSTX structure`), p2p_dstx.py (:101, :113), row 234
/// (`(0 -> 10)` from a fresh peer, :113) and rows 52 and 53 (feature_asset_locks.py :1208):
/// out of initial block download, a peer sends the test's DSTX naming a masternode the list
/// does not have, a fresh peer sends one whose first output is no denomination, then the first
/// peer sends a version 2 asset unlock in the DSTX wrapper. rdashd logs Core's `ValidateDSTX`
/// lines (net_processing.cpp:3661, :3696 at v24.0.2), with Core's null `masternodeOutpoint`, and
/// each `Misbehaving` line names `invalid dstx` (:4935), scoring 1, then 10 from 0, then 10
/// again on the first peer.
#[test]
fn a_dstx_from_an_unknown_masternode_or_of_a_bad_structure_logs_cores_line() {
    let (home, datadir) = home_and_datadir();
    let listener = listen();
    let port = free_port();
    let connect = format!("-connect={}", listener.local_addr().expect("addr"));
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        connect.as_str(),
        bind.as_str(),
        "-listenonion=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-v2transport=0",
        "-debug=net",
        "-debug=coinjoin",
    ];
    let node = start(home.path(), &datadir, &args);
    let blocks = chain(&regtest(), 10);
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &blocks);
    peer.handshake();
    peer.sync(&datadir);
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");

    let from = mark(&datadir);
    let (unknown, unknown_txid) = dstx(1, 0);
    peer.send_and_ping("dstx", unknown);
    let null = "0000000000000000000000000000000000000000000000000000000000000000-4294967295";
    let unknown_line = format!("DSTX -- Can't find masternode {null} to verify {unknown_txid}");
    wait_log(&datadir, from, &unknown_line);
    let mut fresh = dial(port);
    let (bad, bad_txid) = dstx(2, 1);
    fresh.send_and_ping("dstx", bad);
    let bad_line = format!("DSTX -- Invalid DSTX structure: {bad_txid}");
    wait_log(&datadir, from, &bad_line);
    let unlock = Transaction::decode(&mut &asset_unlock(2, 1)[..]).expect("an unlock");
    let (wrapped, wrapped_txid) = wrapped_in_dstx(unlock);
    peer.send_and_ping("dstx", wrapped);
    wait_log(&datadir, from, &format!("DSTX -- Invalid DSTX structure: {wrapped_txid}"));
    let log = stop(node, &datadir, from);
    let scores: Vec<&str> = lines(&log, "Misbehaving");
    assert_eq!(scores.len(), 3, "{log}");
    assert!(scores.iter().all(|l| l.contains("[net] Misbehaving: ")), "{log}");
    assert!(scores[0].contains("[net] Misbehaving: peer=0 (0 -> 1): invalid dstx"), "{log}");
    assert!(scores[1].contains("[net] Misbehaving: peer=1 (0 -> 10): invalid dstx"), "{log}");
    assert!(scores[2].contains("[net] Misbehaving: peer=0 (1 -> 11): invalid dstx"), "{log}");
    assert_eq!(lines(&log, "Can't find masternode").len(), 1, "{log}");
    assert_eq!(lines(&log, "Invalid DSTX structure").len(), 2, "{log}");
}

/// p2p_dstx.py's penalties across the V24 activation (:113-160): a promotion (12 inputs, 3
/// outputs) far from it costs the peer 10; at the last block before it 1, since a masternode one
/// block ahead may send it; once V24 is active at the tip the structure is valid, and the unknown
/// masternode costs 1.
// Core: net_processing.cpp:3606-3700, :4935
#[test]
fn a_promotion_dstx_costs_less_at_the_v24_boundary() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-debug=net",
        "-debug=coinjoin",
        "-vbparams=v24:0:999999999999:100:10:8:6:5:0",
    ];
    let node = RpcNode::start(home.path(), &datadir, &args);
    let mine = |blocks: u32| {
        let params = format!(r#"[{blocks}, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#);
        node.call("generatetoaddress", &params).result();
    };
    // The first `active` after `v24` is its own: its `bip9` object has none.
    let v24_active = || {
        let info = node.call("getdeploymentinfo", "[]");
        let v24 = info.result().split_once("\"v24\":").expect("v24").1;
        v24.split_once("\"active\":").expect("active").1.starts_with("true")
    };
    mine(1);
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");
    let from = mark(&datadir);
    let send = |nonce: u64, line: &str| {
        let (payload, txid) = promotion_dstx(nonce);
        dial(port).send_and_ping("dstx", payload);
        wait_log(&datadir, from, &line.replace("{}", &txid.to_string()));
    };
    send(1, "DSTX -- Invalid DSTX structure: {}");
    let mut blocks = 1;
    while !v24_active() {
        mine(1);
        blocks += 1;
        assert!(blocks < 200, "v24 never became active");
    }
    send(2, "DSTX -- Invalid DSTX structure: {}");
    mine(1);
    send(3, "to verify {}");
    let log = stop(node.node, &datadir, from);
    let scores: Vec<&str> = lines(&log, "Misbehaving");
    assert_eq!(scores.len(), 3, "{log}");
    assert!(scores[0].contains("[net] Misbehaving: peer=0 (0 -> 10): invalid dstx"), "{log}");
    assert!(scores[1].contains("[net] Misbehaving: peer=1 (0 -> 1): invalid dstx"), "{log}");
    assert!(scores[2].contains("[net] Misbehaving: peer=2 (0 -> 1): invalid dstx"), "{log}");
    assert_eq!(lines(&log, "Can't find masternode").len(), 1, "{log}");
}

/// Row 236 (`DISCOURAGE THRESHOLD EXCEEDED`), p2p_dstx.py (:174): out of initial block
/// download, one inbound peer sends 100 distinct unknown-masternode DSTXs. Each scores 1
/// (`UNKNOWN_MASTERNODE`, net_processing.cpp:3606, :3696, :4935 at v24.0.2), so the hundredth
/// crosses the threshold once (`(99 -> 100) DISCOURAGE THRESHOLD EXCEEDED`, :1950-1958) and the
/// peer is disconnected.
#[test]
fn a_flood_of_unknown_masternode_dstxs_is_discouraged() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-debug=net",
        "-debug=coinjoin",
    ];
    let node = RpcNode::start(home.path(), &datadir, &args);
    node.call("generatetoaddress", r#"[10, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#).result();
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");

    let mut peer = dial(port);
    let from = mark(&datadir);
    for nonce in 0..100u64 {
        let (payload, _) = dstx(1000 + nonce, 0);
        if peer.wire.send("dstx", payload, PATIENCE).is_err() {
            break;
        }
    }
    wait_log(&datadir, from, "DISCOURAGE THRESHOLD EXCEEDED");
    wait_disconnect(&mut peer);
    let log = stop(node.node, &datadir, from);
    let hits = lines(&log, "DISCOURAGE THRESHOLD EXCEEDED");
    assert_eq!(hits.len(), 1, "{log}");
    let line = "[net] Misbehaving: peer=0 (99 -> 100) DISCOURAGE THRESHOLD EXCEEDED: invalid dstx";
    assert!(hits[0].contains(line), "{log}");
}

/// `mnsync next` until `IsSynced`, Core's finished masternode sync. Call it only after initial
/// block download: an earlier switch is reset when the tip is still in IBD.
fn finish_mnsync(node: &RpcNode) {
    for _ in 0..4 {
        let status = node.call("mnsync", r#"["status"]"#);
        let status = status.result();
        if status.contains("\"IsSynced\":true") {
            return;
        }
        let next = node.call("mnsync", r#"["next"]"#);
        let next = next.result();
        assert!(next.contains("sync updated"), "{status} / {next}");
    }
    let status = node.call("mnsync", r#"["status"]"#);
    panic!("mnsync never finished: {}", status.result());
}

/// A `govsync` whose `vData` count is `0x02000000` and whose bytes are omitted: 32-byte `nProp`,
/// then CompactSize(`0x02000000`).
fn oversized_govsync() -> Vec<u8> {
    let mut payload = vec![0u8; 32];
    payload.push(0xfe);
    payload.extend(0x0200_0000u32.to_le_bytes());
    payload
}

/// Row 240 (`Misbehaving`), p2p_govsync_bloom.py (:76): after the masternode sync has finished,
/// a `govsync` declaring a bloom-filter `vData` length of `0x02000000` with no bytes is refused
/// before those bytes are read. The handler scores 100 (`misformatted govsync bloom filter`,
/// governance/net_governance.cpp:95-100 at v24.0.2), which crosses the discouragement threshold
/// (net_processing.cpp:1950-1958), and the peer is disconnected (:5833-5870).
#[test]
fn an_oversized_govsync_bloom_length_is_misbehaviour() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-debug=net",
    ];
    let node = RpcNode::start(home.path(), &datadir, &args);
    node.call("generatetoaddress", r#"[10, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#).result();
    wait_log(&datadir, 0, "Leaving InitialBlockDownload (latching to false)");
    finish_mnsync(&node);

    let mut peer = dial(port);
    let from = mark(&datadir);
    peer.send("govsync", oversized_govsync());
    wait_log(&datadir, from, "Misbehaving");
    wait_disconnect(&mut peer);
    let log = stop(node.node, &datadir, from);
    let hits = lines(&log, "Misbehaving");
    assert_eq!(hits.len(), 1, "{log}");
    assert!(
        hits[0].contains("[net] Misbehaving: peer=0 (0 -> 100) DISCOURAGE THRESHOLD EXCEEDED")
            && hits[0].contains("misformatted govsync bloom filter")
            && hits[0].contains("Vector length limit exceeded"),
        "{log}"
    );
}

/// The scripted V1 peer's connection to the node listening on 127.0.0.1:`port`, after the
/// handshake.
fn dial(port: u16) -> Peer {
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("the node listens");
    sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
    sock.set_nodelay(true).expect("nodelay");
    let mut peer = Peer::new(sock, false, &[]);
    peer.handshake_inbound();
    peer
}

/// A scripted V2 initiator's connection to the node listening on 127.0.0.1:`port`; its
/// transport holds its key and garbage, unsent.
fn dial_v2(port: u16) -> Wire {
    let sock = TcpStream::connect(("127.0.0.1", port)).expect("the node listens");
    sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
    sock.set_nodelay(true).expect("nodelay");
    Wire {
        sock,
        t: Transport::v2(Magic::from_bytes(regtest().message_start), true).expect("rng"),
        inbox: std::collections::VecDeque::new(),
    }
}

/// Reads (and drops) what the node sends until it closes the connection.
fn wait_closed(sock: &mut TcpStream) {
    let deadline = Instant::now() + PATIENCE;
    let mut buf = [0u8; 65536];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
        assert!(Instant::now() < deadline, "the node kept the connection");
    }
}

/// Row 37 (`feature_anchors.py:107`): a block-relay-only outbound peer is dumped at shutdown
/// with Core's unconditional `DumpAnchors` timer lines, `started`, then `completed` with the
/// seconds to two decimals (addrdb.cpp:233-237, logging/timer.h:23-79).
#[test]
fn block_relay_anchor_dump_logs_cores_timer_lines() {
    let (home, datadir) = home_and_datadir();
    let listener = listen();
    let target = listener.local_addr().expect("listener address").to_string();
    let node = RpcNode::start(
        home.path(),
        &datadir,
        &["-listen=0", "-dnsseed=0", "-fixedseeds=0", "-debug=net"],
    );
    assert!(
        node.call("addconnection", &format!(r#"["{target}","block-relay-only",false]"#))
            .result()
            .contains("block-relay-only")
    );
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &[]);
    peer.handshake();
    wait_log(&datadir, 0, "Added connection peer=0");
    node.stop();
    let log = whole_log(&datadir);
    let title = "DumpAnchors: Flush 1 outbound block-relay-only peer addresses to anchors.dat";
    let dumps = lines(&log, "DumpAnchors: ");
    assert_eq!(dumps.len(), 2, "{log}");
    assert!(dumps[0].ends_with(&format!("{title} started")), "{log}");
    let secs = (dumps[1].split_once(&format!("{title} completed (")))
        .and_then(|(_, rest)| rest.strip_suffix("s)"))
        .and_then(|secs| secs.split_once('.'))
        .unwrap_or_else(|| panic!("no completed line in seconds: {log}"));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    assert!(digits(secs.0) && secs.1.len() == 2 && digits(secs.1), "{log}");
}

/// Rows 313 to 315 (`p2p_v2_misbehaving.py:149`, `:171`): Core's misbehaving V2 inbound peers
/// that log, in its order, so each gets its peer id. Peer 0 sends its key in two parts, the first
/// the network magic (the node answers only after the second), then garbage and no terminator:
/// the handshake times out. Peer 1 sends garbage past the maximum: refused at 4111 bytes after
/// the key, with Core's peer suffix (net.cpp:1287-1291). Peer 2 sends a wrong garbage
/// terminator and its version packet once it has the node's key: the handshake times out
/// (net.cpp:2308-2347). `-peertimeout=3`, as in Core's test, so a loaded host's stall can't move
/// a peer's line to another timeout.
#[test]
fn v2_misbehaving_inbound_peers_log_cores_lines() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let node = start(
        home.path(),
        &datadir,
        &[bind.as_str(), "-listenonion=0", "-connect=0", "-peertimeout=3", "-debug=net"],
    );

    let mut early = dial_v2(port);
    let mut handshake = early.t.bytes_to_send(false).data.to_vec();
    handshake[..4].copy_from_slice(&regtest().message_start);
    early.sock.write_all(&handshake[..4]).expect("the magic");
    std::thread::sleep(Duration::from_millis(300));
    let quiet = early.sock.read(&mut [0u8; 1]);
    assert!(
        quiet
            .as_ref()
            .is_err_and(|e| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
        "the node answered the network magic: {quiet:?}"
    );
    early.sock.write_all(&handshake[4..]).expect("the key's rest and garbage");
    wait_log(&datadir, 0, "V2 handshake timeout peer=0");
    wait_closed(&mut early.sock);

    let mut excess = dial_v2(port);
    let key = &excess.t.bytes_to_send(false).data[..ELLSWIFT_KEY_LEN];
    let garbage = vec![0; MAX_GARBAGE_LEN + GARBAGE_TERMINATOR_LEN];
    excess.sock.write_all(&[key, &garbage].concat()).expect("the key and excess garbage");
    wait_log(&datadir, 0, "V2 transport error: missing garbage terminator, peer=1");
    wait_closed(&mut excess.sock);

    let mut wrong = dial_v2(port);
    let sent = wrong.t.bytes_to_send(false).data.len();
    let key = wrong.t.bytes_to_send(false).data[..ELLSWIFT_KEY_LEN].to_vec();
    wrong.sock.write_all(&[&key[..], &[0x5a; 32]].concat()).expect("the key and garbage");
    wrong.t.mark_bytes_sent(sent);
    let deadline = Instant::now() + PATIENCE;
    while wrong.t.bytes_to_send(false).data.is_empty() {
        wrong.pump().expect("the node's key");
        assert!(Instant::now() < deadline, "no key from the node");
    }
    let mut rest = wrong.t.bytes_to_send(false).data.to_vec();
    rest[0] ^= 1;
    wrong.sock.write_all(&rest).expect("a wrong terminator and the version packet");
    wait_log(&datadir, 0, "V2 handshake timeout peer=2");
    wait_closed(&mut wrong.sock);

    let log = stop(node, &datadir, 0);
    for line in [
        "V2 handshake timeout peer=0",
        "V2 transport error: missing garbage terminator, peer=1",
        "V2 handshake timeout peer=2",
    ] {
        assert_eq!(lines(&log, line).len(), 1, "{line}: {log}");
    }
    assert_eq!(lines(&log, "V2 handshake timeout").len(), 2, "{log}");
    assert_eq!(lines(&log, "V2 transport error").len(), 1, "{log}");
}

/// BL-327: `-bind` turns listening on despite `-connect=0` (`-bind` is read first), the node
/// binds the address (a `LogPrintf` line, without a category), skips `Discover` (it binds on no
/// wildcard), and a peer that dials it gets the responder's handshake and its pings answered.
// Core: init.cpp:1004-1007, :1013-1019, :2641-2651, :2708-2709, net.cpp:3823 BindListenPort
#[test]
fn a_peer_dials_the_listening_node() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [bind.as_str(), "-listenonion=0", "-connect=0", "-dnsseed=0", "-debug=net"];
    let node = start(home.path(), &datadir, &args);
    let mut peer = dial(port);
    let from = mark(&datadir);
    peer.send_and_ping("sendheaders", Vec::new());
    let log = stop(node, &datadir, 0);
    for line in [
        "InitParameterInteraction: parameter interaction: -bind set -> setting -listen=1\n".into(),
        format!("Bound to 127.0.0.1:{port}\n"),
    ] {
        assert!(log.contains(&line), "no {line:?}: {log}");
    }
    assert!(!log.contains("-connect or -maxconnections=0 set -> setting -listen=0"), "{log}");
    assert!(!log.contains("[net:info] Bound to") && !log.contains("Discover: "), "{log}");
    assert!(log[from..].contains("received: sendheaders"), "{log}");
}

/// The `permissions` `getpeerinfo` lists for a peer dialling `binary` (rdashd or dashd) on
/// 127.0.0.1, which listens on `-whitebind` if `whitebind` (with `listen` as its permissions)
/// or else on `-bind`, with `-blocksonly` set to `blocks_only` and `extra`. A `-whitebind` alone
/// gets Core's default onion target (127.0.0.1 on the chain's onion port, fixed), so it is given
/// an onion bind of its own.
fn permissions_of(
    binary: &Path,
    blocks_only: bool,
    whitebind: Option<&str>,
    extra: &[&str],
) -> String {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let (listen, onion) = match whitebind {
        Some(perms) => (
            format!("-whitebind={perms}127.0.0.1:{port}"),
            format!("-bind=127.0.0.1:{}=onion", free_port()),
        ),
        None => (format!("-bind=127.0.0.1:{port}"), "-listenonion=0".to_owned()),
    };
    let blocks_only = format!("-blocksonly={}", u8::from(blocks_only));
    let args =
        [&[&*listen, &*onion, "-listenonion=0", "-connect=0", &*blocks_only], extra].concat();
    let node = RpcNode::start_on(binary, home.path(), &datadir, &args);
    let mut peer = try_dial(port).expect("a slot");
    peer.send_and_ping("sendheaders", Vec::new());
    let info = node.call("getpeerinfo", "[]").result().to_owned();
    node.node.stop_ok(libc::SIGTERM);
    let from = info.find(r#""permissions":"#).unwrap_or_else(|| panic!("{info}"));
    info[from..=from + info[from..].find(']').unwrap()].to_owned()
}

/// BL-327 D24: `-whitelist` and `-whitebind` reach the inbound peer's permissions as dashd
/// gives them. An entry without permissions is implicit: `mempool` and `noban` (which implies
/// `download`), `relay` under `-whitelistrelay` (on by default) and `forcerelay` under
/// `-whitelistforcerelay`, which turns `-whitelistrelay` on. `getpeerinfo` lists them in
/// `ToStrings` order. An entry with permissions takes neither flag. The cases run with Core's
/// default `-blocksonly=0` but the last two, which run under `-blocksonly=1` (P5a D23): it turns
/// `-whitelistrelay` off first, so `-whitelistforcerelay` cannot turn it on, and `forcerelay`
/// alone still lists `relay` (its flag includes `Relay`'s).
// Core: init.cpp:1058-1061, :1068-1071, :2708-2712, net.cpp:1880-1891,
// net_permissions.cpp:24-124, net_permissions.h:26
#[test]
fn whitelisted_peers_have_dashd_s_permissions() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let cases: [(bool, Option<&str>, &[&str], &str); 8] = [
        (false, None, &["-whitelist=noban,relay@127.0.0.1"], r#"["noban","relay","download"]"#),
        (false, None, &["-whitelist=127.0.0.1"], r#"["noban","relay","mempool","download"]"#),
        (
            false,
            None,
            &["-whitelist=127.0.0.1", "-whitelistrelay=0"],
            r#"["noban","mempool","download"]"#,
        ),
        (
            false,
            None,
            &["-whitelist=127.0.0.1", "-whitelistforcerelay=1"],
            r#"["noban","forcerelay","relay","mempool","download"]"#,
        ),
        (false, Some(""), &[], r#"["noban","relay","mempool","download"]"#),
        // An explicit entry takes neither flag.
        (false, Some("bloomfilter@"), &["-whitelistforcerelay=1"], r#"["bloomfilter"]"#),
        (true, None, &["-whitelist=127.0.0.1"], r#"["noban","mempool","download"]"#),
        (
            true,
            None,
            &["-whitelist=127.0.0.1", "-whitelistforcerelay=1"],
            r#"["noban","forcerelay","relay","mempool","download"]"#,
        ),
    ];
    for (blocks_only, whitebind, extra, want) in cases {
        let want = format!(r#""permissions":{want}"#);
        let case = format!("-blocksonly={} {whitebind:?} {extra:?}", u8::from(blocks_only));
        assert_eq!(permissions_of(&dashd, blocks_only, whitebind, extra), want, "dashd {case}");
        let rdashd = permissions_of(Path::new(RDASHD), blocks_only, whitebind, extra);
        assert_eq!(rdashd, want, "rdashd {case}");
    }
}

/// The mock time of the `-maxconnections` runs. Core's eviction sorts on connection time in whole
/// seconds; frozen, every peer ties, so both daemons break the ties by the sort alone.
const LIMIT_MOCKTIME: &str = "-mocktime=1700000000";

/// What a node did with peers dialling it one at a time: whether each still has its connection,
/// the ids `getpeerinfo` lists, and the node's limit lines (eviction, drop, disconnect, removal)
/// without their timestamps.
#[derive(Debug, PartialEq)]
struct LimitRun {
    connected: Vec<bool>,
    ids: Vec<u64>,
    lines: Vec<String>,
}

/// The V1 handshake with the node on 127.0.0.1:`port`, or `None` when the node closes the
/// connection first (it dropped the peer).
fn try_dial(port: u16) -> Option<Peer> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("a socket");
    socket.connect(&addr.into()).expect("the node listens");
    let sock = TcpStream::from(socket);
    sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
    let mut peer = Peer::new(sock, false, &[]);
    let version = OutMsg::new(CommandString::from_static("version"), version_payload(0));
    assert!(peer.wire.t.set_message_to_send(version).is_ok());
    let deadline = Instant::now() + PATIENCE;
    let (mut version, mut verack) = (false, false);
    while !(version && verack) {
        peer.wire.pump().ok()?;
        while let Some(m) = peer.wire.inbox.pop_front() {
            match m.command.as_str() {
                "version" => version = true,
                "verack" => verack = true,
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "no handshake and no close");
    }
    peer.send("verack", Vec::new());
    Some(peer)
}

/// Whether the node has closed `peer`'s connection: reads (and drops) what is pending until the
/// end of the stream, or until nothing more arrives.
fn closed(peer: &mut Peer) -> bool {
    for _ in 0..5 {
        if peer.wire.pump().is_err() {
            return true;
        }
        peer.wire.inbox.clear();
    }
    false
}

/// The `id`s of a `getpeerinfo` result (Core puts `id` first in each peer's object).
fn peer_ids(info: &str) -> Vec<u64> {
    let mut ids: Vec<u64> = info
        .split(r#"{"id":"#)
        .skip(1)
        .map(|p| p[..p.find(|c: char| !c.is_ascii_digit()).unwrap()].parse().unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

/// `binary` (rdashd or dashd) with `-maxconnections=max`, dialled by `peers` peers in turn; each
/// dial ends with the handshake or the node closing the connection. The node's limit lines are
/// read once `getpeerinfo` is within the limit, before it stops. dashd's "removing node" line
/// has an `nRefCount`, which rdashd has no counterpart for (BL-327 D14); it is cut.
// Core: net.cpp:1830-1846, :1881-1883, :1948-1961, :2150-2154
fn limit_run(binary: &Path, max: u32, peers: usize) -> LimitRun {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let maxconn = format!("-maxconnections={max}");
    let args = [
        &*bind,
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-debug=net",
        &*maxconn,
        LIMIT_MOCKTIME,
    ];
    let node = RpcNode::start_on(binary, home.path(), &datadir, &args);
    let from = mark(&datadir);
    let mut dialled: Vec<Option<Peer>> = (0..peers).map(|_| try_dial(port)).collect();
    // An evicted peer leaves the table after the new one is in it.
    let deadline = Instant::now() + PATIENCE;
    let ids = loop {
        let ids = peer_ids(node.call("getpeerinfo", "[]").result());
        let log = whole_log(&datadir);
        if !log[from..].contains("for eviction") || log[from..].contains("removing node: peer=") {
            break ids;
        }
        assert!(Instant::now() < deadline, "the evicted peer was never removed: {log}");
        std::thread::sleep(Duration::from_millis(50));
    };
    let connected = dialled.iter_mut().map(|p| p.as_mut().is_some_and(|p| !closed(p))).collect();
    let log = whole_log(&datadir)[from..].to_owned();
    node.node.stop_ok(libc::SIGTERM);
    LimitRun {
        connected,
        ids,
        lines: limit_lines(&log),
    }
}

/// The limit lines (eviction, drop, disconnect, removal) of `log`, without their timestamps
/// and without dashd's `nRefCount` (BL-327 D14).
fn limit_lines(log: &str) -> Vec<String> {
    let limit = ["connection dropped", "for eviction", "disconnecting peer=", "removing node:"];
    log.lines()
        .filter(|l| limit.iter().any(|k| l.contains(k)))
        .map(|l| {
            let line = l.split_once(") ").map_or(l, |(_, rest)| rest);
            line.split(' ').filter(|w| !w.starts_with("nRefCount=")).collect::<Vec<_>>().join(" ")
        })
        .collect()
}

/// What a node with two listening sockets did with peers dialling both at once: how many
/// still have their connection, the ids `getpeerinfo` lists at the end, the most it ever
/// listed while the peers dialled, how many "connection accepted" lines it logged, and its
/// limit lines.
#[derive(Debug, PartialEq)]
struct BurstRun {
    connected: usize,
    ids: Vec<u64>,
    most_listed: usize,
    accepted: usize,
    lines: Vec<String>,
}

/// `binary` (rdashd or dashd) with `-maxconnections=max`, bound on two 127.0.0.1 ports, and
/// `per_port` peers dialling each port, all released together. rdashd accepts on each
/// listening socket in its own task; dashd's one socket thread takes both sockets in turn.
// Core: net.cpp:1881-1883, :1948-1961, :2009-2012, :2579-2589
fn burst_run(binary: &Path, max: u32, per_port: usize) -> BurstRun {
    let (home, datadir) = home_and_datadir();
    let ports = [free_port(), free_port()];
    let binds = ports.map(|p| format!("-bind=127.0.0.1:{p}"));
    let maxconn = format!("-maxconnections={max}");
    let args = [
        &*binds[0],
        &*binds[1],
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-debug=net",
        &*maxconn,
        LIMIT_MOCKTIME,
    ];
    let node = RpcNode::start_on(binary, home.path(), &datadir, &args);
    let from = mark(&datadir);
    let dials = 2 * per_port;
    let go = Barrier::new(dials);
    let done = AtomicBool::new(false);
    let (mut dialled, most_listed) = std::thread::scope(|s| {
        // Polls without pause, to catch a second peer however briefly it is listed. Its last
        // call starts after every dial is decided: a node logs "connection accepted" before it
        // lists the peer, so a call in flight then can miss the kept one (BL-366).
        let sampler = s.spawn(|| {
            let mut most = 0;
            loop {
                let last = done.load(Ordering::SeqCst);
                most = most.max(peer_ids(node.call("getpeerinfo", "[]").result()).len());
                if last {
                    break;
                }
            }
            most
        });
        let dialers: Vec<_> = (0..dials)
            .map(|i| {
                let (go, port) = (&go, ports[i % 2]);
                s.spawn(move || {
                    go.wait();
                    try_dial(port)
                })
            })
            .collect();
        let dialled: Vec<Option<Peer>> = dialers.into_iter().map(|d| d.join().unwrap()).collect();
        // Every dial ends in one accept or one drop line.
        let deadline = Instant::now() + PATIENCE;
        loop {
            let log = whole_log(&datadir);
            let decided = log[from..]
                .lines()
                .filter(|l| l.contains("connection accepted") || l.contains("connection dropped"))
                .count();
            if decided >= dials {
                break;
            }
            assert!(Instant::now() < deadline, "{decided} of {dials} dials decided: {log}");
            std::thread::sleep(Duration::from_millis(50));
        }
        done.store(true, Ordering::SeqCst);
        (dialled, sampler.join().unwrap())
    });
    let ids = peer_ids(node.call("getpeerinfo", "[]").result());
    let connected = dialled.iter_mut().flatten().map(|p| !closed(p)).filter(|&c| c).count();
    let log = whole_log(&datadir)[from..].to_owned();
    node.node.stop_ok(libc::SIGTERM);
    BurstRun {
        connected,
        ids,
        most_listed,
        accepted: log.lines().filter(|l| l.contains("connection accepted")).count(),
        lines: limit_lines(&log),
    }
}

/// BL-327 D16: one inbound slot (`-maxconnections=12` less Core's 8 full-relay, 2 block-relay
/// and 1 feeler outbound slots). The first peer takes it. With one candidate, Core's eviction
/// protects it (four by netgroup), so each later peer is dropped, as dashd drops it.
// Core: net.cpp:1881-1883, :1948-1961, node/eviction.cpp:178-208
#[test]
fn the_inbound_limit_drops_a_peer_as_dashd_does() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let want = LimitRun {
        connected: vec![true, false, false],
        ids: vec![0],
        lines: vec![
            "[net|netconn] failed to find an eviction candidate - connection dropped (full)"
                .into();
            2
        ],
    };
    assert_eq!(limit_run(&dashd, 12, 3), want, "dashd");
    assert_eq!(limit_run(Path::new(RDASHD), 12, 3), want, "rdashd");
}

/// BL-327 D16: 21 inbound slots (`-maxconnections=32`), filled; the 22nd peer is accepted after
/// one inbound peer is evicted. Of 21 candidates, 20 are protected outright (4 by netgroup, 8 by
/// ping, 4 by transaction and 4 by block time), and the ratio step protects half of the one
/// left, none. At frozen mock time every key ties, so which peer is left is the sort's (Core's
/// `std::sort`, which dash-p2p ports). dashd evicts the 14th peer (id 13), and so does rdashd.
// Core: net.cpp:1830-1846, :1948-1961, :2150-2154, node/eviction.cpp:178-239
#[test]
fn the_inbound_limit_evicts_a_peer_as_dashd_does() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let want = LimitRun {
        connected: (0..22).map(|i| i != 13).collect(),
        ids: (0..22).filter(|&i| i != 13).collect(),
        lines: vec![
            "[net|netconn] selected inbound connection for eviction peer=13; disconnecting".into(),
            "ThreadSocketHandler -- removing node: peer=13 fInbound=1 m_masternode_connection=0 \
             m_masternode_iqr_connection=0"
                .into(),
            "[net] disconnecting peer=13".into(),
        ],
    };
    assert_eq!(limit_run(&dashd, 32, 22), want, "dashd");
    assert_eq!(limit_run(Path::new(RDASHD), 32, 22), want, "rdashd");
}

/// BL-327 D20: one inbound slot, two listening sockets, and four peers dialling each socket at
/// once. dashd decides the eight on its one socket thread; rdashd in an accept task per
/// socket, under the admission lock. Each keeps one peer and drops seven, never listing more
/// than one. Which dial wins is timing (the kernel's and the scheduler's), so the test compares
/// counts, the final ids (the kept peer is the first created, id 0) and the lines, not which
/// socket stayed open.
// Core: net.cpp:1881-1883, :1948-1961, :2579-2589
#[test]
fn simultaneous_dials_on_two_sockets_take_one_slot_as_dashd_does() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    let want = BurstRun {
        connected: 1,
        ids: vec![0],
        most_listed: 1,
        accepted: 1,
        lines: vec![
            "[net|netconn] failed to find an eviction candidate - connection dropped (full)"
                .into();
            7
        ],
    };
    assert_eq!(burst_run(&dashd, 12, 4), want, "dashd");
    assert_eq!(burst_run(Path::new(RDASHD), 12, 4), want, "rdashd");
}

/// What the node of `binary` (rdashd or dashd) has read from a peer that writes `ping`s and
/// never reads, once it has stopped reading (`getpeerinfo`'s `bytesrecv`, so the kernel's
/// buffers do not count), and the `pong` bytes it has sent by then: two readings taken 5 s of
/// stalled writes apart agree. A reading is an RPC the node answers, so a node that merely did
/// not run for 5 s under load (BL-366) is read again after it resumes. The node's `pong`s fill
/// the peer's receive window and then the node's send buffer, past `-maxsendbuffer`
/// (`fPauseSend`), so it stops processing the peer's messages; their queue passes
/// `-maxreceivebuffer` (`fPauseRecv`), so it stops reading.
///
/// The peer keeps the kernel's receive buffer (BL-545). With a 4 KiB `SO_RCVBUF` its receive
/// memory could pass the locked buffer and stay there, as it never reads; it then dropped every
/// segment from the node, the ACKs answering its zero-window probes among them. So when a slow
/// node's queue reached the limit before its send buffer filled, the peer never saw the node's
/// window reopen, and its writes stalled while the node read on an empty socket below the limit.
// Core: net.cpp:507, :1765-1769, :4900-4903, net_processing.cpp ProcessMessages (fPauseSend)
fn read_before_paused(binary: &Path, extra: &[&str]) -> Paused {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [&[&*bind, "-listenonion=0", "-connect=0", "-dnsseed=0"], extra].concat();
    let node = RpcNode::start_on(binary, home.path(), &datadir, &args);
    let mut peer = try_dial(port).expect("a slot");
    let mut pings = Vec::new();
    for n in 0..1000u64 {
        let msg = OutMsg::new(CommandString::from_static("ping"), n.to_le_bytes().to_vec());
        assert!(peer.wire.t.set_message_to_send(msg).is_ok());
        loop {
            let data = peer.wire.t.bytes_to_send(false).data.to_vec();
            if data.is_empty() {
                break;
            }
            peer.wire.t.mark_bytes_sent(data.len());
            pings.extend(data);
        }
    }
    peer.wire.sock.set_nonblocking(true).expect("nonblocking");
    let mut at = 0;
    let mut read = None;
    let info = loop {
        let mut progress = Instant::now();
        while progress.elapsed() < Duration::from_secs(5) {
            match peer.wire.sock.write(&pings[at..]) {
                Ok(n) => {
                    at = (at + n) % pings.len();
                    progress = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("the node closed the connection: {e}"),
            }
        }
        let info = node.call("getpeerinfo", "[]").result().to_owned();
        let now = number(&info, r#""bytesrecv":"#);
        if read == Some(now) {
            break info;
        }
        read = Some(now);
    };
    let sent = &info[info.find(r#""bytessent_per_msg":"#).expect("bytessent_per_msg")..];
    let paused = Paused {
        read: read.unwrap(),
        pongs: number(sent, r#""pong":"#),
    };
    node.node.stop_ok(libc::SIGTERM);
    paused
}

/// [`read_before_paused`]'s reading.
#[derive(Clone, Copy, Debug)]
struct Paused {
    /// `bytesrecv`.
    read: u64,
    /// `bytessent_per_msg`'s `pong` in the same reply: what the kernel took of the node's
    /// answers.
    pongs: u64,
}

impl Paused {
    /// What the node read and has not answered into the kernel: the pings it holds unprocessed
    /// (its receive queue) and those whose `pong`s wait in its send queue, which
    /// `-maxsendbuffer` bounds the same at either receive limit. A `ping` and its `pong` take
    /// the same bytes on the wire. How much the kernel takes varies by node and load, so this
    /// leaves it out.
    fn held(self) -> u64 {
        self.read.saturating_sub(self.pongs)
    }
}

/// The digits after the first `key` in `json`.
fn number(json: &str, key: &str) -> u64 {
    let field = json.split(key).nth(1).unwrap_or_else(|| panic!("no {key} in {json}"));
    field[..field.find(|c: char| !c.is_ascii_digit()).unwrap()].parse().unwrap()
}

/// BL-327 D15: `-maxreceivebuffer=100` pauses the reader of a peer whose messages wait, as in
/// dashd: it holds 4.9 MB less than at the default 5,000, Core's `(5000 - 100) * 1000`, give or
/// take its 64 KiB reads. (`-maxsendbuffer`'s pause is the unit test's and D15's: Core's handler
/// polls it every 100 ms, so how fast a paused peer drains differs, not the limit.)
// Core: init.cpp:2617-2618, net.cpp:4806-4850 PollMessage
#[test]
fn the_receive_limit_pauses_a_reader_as_dashd_does() {
    let Some(dashd) = find_dashd() else {
        return;
    };
    for binary in [dashd.as_path(), Path::new(RDASHD)] {
        let default = read_before_paused(binary, &[]);
        let limited = read_before_paused(binary, &["-maxreceivebuffer=100"]);
        let (held, at_100) = (default.held(), limited.held());
        let less = held.saturating_sub(at_100);
        let found = format!(
            "{}: holds {held} bytes ({default:?}) at the default, {at_100} ({limited:?}) at \
             -maxreceivebuffer=100, {less} less",
            binary.display()
        );
        eprintln!("{found}");
        assert!((4_400_000..=5_400_000).contains(&less), "{found}");
    }
}

/// Rows 218 and 214 (p2p_blocksonly.py :119, :36): under `-blocksonly` (P5a D23) rdashd's
/// `version` carries relay 0; a peer that sends a `tx` is disconnected with Core's line
/// (np:4381-4386), and so is one that sends an `inv` of a transaction (np:4547-4551). Core's test uses inbound peers; rdashd dials, and
/// `-connect` dials the same address again after each disconnect.
#[test]
fn blocks_only_a_tx_or_tx_inv_disconnects_the_peer_with_cores_lines() {
    let (home, datadir) = home_and_datadir();
    let listener = listen();
    let node = dialling_with(home.path(), &datadir, &listener, false, &["-blocksonly"]);
    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &[]);
    let version = peer.handshake();
    // `fRelay`, then `mnauth_challenge` and `fMasternode` (Core: net_processing.cpp:1582-1590).
    assert_eq!(version[version.len() - 34], 0, "relay");
    peer.send("tx", Vec::new());
    let tx_line = "tx sent in violation of protocol peer=0";
    wait_log(&datadir, 0, tx_line);

    let mut peer = Peer::new(next_connection(&listener, Instant::now() + PATIENCE), false, &[]);
    peer.handshake();
    // `p2p_blocksonly.py`'s announcement: one `MSG_TX` entry for hash 0x1234.
    let mut inv = vec![1];
    inv.extend(1u32.to_le_bytes());
    inv.extend(0x1234u16.to_le_bytes());
    inv.extend([0; 30]);
    peer.send("inv", inv);
    let line = "tx (0000000000000000000000000000000000000000000000000000000000001234) inv sent in violation of protocol, disconnecting peer=1";
    wait_log(&datadir, 0, line);
    let log = stop(node, &datadir, 0);
    for line in [tx_line, line] {
        assert_eq!(
            log.lines().filter(|l| l.ends_with(&format!("[net] {line}"))).count(),
            1,
            "{log}"
        );
    }
}

/// Row 216 (`p2p_blocksonly.py:45`): a `getdata` message logs its first item in Core's
/// `CInv::ToString` form (`<command> <hash>`), not `Display`'s colon-separated form.
// Core: v24.0.2 src/net_processing.cpp:4642-4644, src/protocol.cpp:281-328
#[test]
fn getdata_logs_cores_inv_format() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected(home.path(), &datadir, &[], false);
    let from = mark(&datadir);
    let mut getdata = vec![1];
    getdata.extend(1u32.to_le_bytes());
    getdata.extend(0x1234u16.to_le_bytes());
    getdata.extend([0; 30]);
    peer.send("getdata", getdata);
    let expected = "received getdata for: tx 0000000000000000000000000000000000000000000000000000000000001234 peer=0";
    wait_log(&datadir, from, expected);
    let log = stop(node, &datadir, from);
    assert_eq!(
        log.lines().filter(|l| l.ends_with(&format!("[net] {expected}"))).count(),
        1,
        "{log}"
    );
}

/// Rows 303-305 (`p2p_timeouts.py:52,54,56`): `Added connection peer=<id>` is logged on the
/// `net` category once per connection, inbound and outbound (Core: v24.0.2 src/net.cpp:4789-4793;
/// `fLogIPs = false` form per D29).
#[test]
fn added_connection_logs_once_per_peer_inbound_and_outbound() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-debug=net",
    ];
    let node = start(home.path(), &datadir, &args);
    let _p0 = dial(port);
    let _p1 = dial(port);
    let _p2 = dial(port);
    for expected in
        ["Added connection peer=0", "Added connection peer=1", "Added connection peer=2"]
    {
        wait_log(&datadir, 0, expected);
    }
    let log = stop(node, &datadir, 0);
    for expected in
        ["Added connection peer=0", "Added connection peer=1", "Added connection peer=2"]
    {
        assert_eq!(
            log.lines().filter(|l| l.ends_with(&format!("[net] {expected}"))).count(),
            1,
            "missing or duplicate {expected:?}:\n{log}"
        );
    }
    assert_eq!(log.lines().filter(|l| l.contains("Added connection")).count(), 3, "{log}");

    let (home_out, datadir_out) = home_and_datadir();
    let (node_out, _peer_out) = connected(home_out.path(), &datadir_out, &[], false);
    wait_log(&datadir_out, 0, "Added connection peer=0");
    let log_out = stop(node_out, &datadir_out, 0);
    assert_eq!(
        log_out.lines().filter(|l| l.ends_with("[net] Added connection peer=0")).count(),
        1,
        "{log_out}"
    );
    assert_eq!(log_out.lines().filter(|l| l.contains("Added connection")).count(), 1, "{log_out}");
}

/// Row 333 (`rpc_setban.py:38`, `trying v1 connection`): every outbound dial logs Core's
/// `trying {v1|v2} connection lastseen={:.1}hrs` line on `net` (`src/net.cpp:390-399`, `fLogIPs =
/// false` form per D29), on a plain V1 dial and on a V2 dial that falls back to V1.
#[test]
fn trying_connection_logs_on_plain_and_v1_retry_dials() {
    let (home, datadir) = home_and_datadir();
    let (node, _peer) = connected(home.path(), &datadir, &[], false);
    wait_log(&datadir, 0, "trying v1 connection lastseen=0.0hrs");
    let log = stop(node, &datadir, 0);
    assert_eq!(
        log.lines().filter(|l| l.ends_with("[net] trying v1 connection lastseen=0.0hrs")).count(),
        1,
        "{log}"
    );
    assert!(lines(&log, "trying v2 connection").is_empty(), "{log}");

    let (home_v2, datadir_v2) = home_and_datadir();
    let listener = listen();
    let node_v2 = dialling(home_v2.path(), &datadir_v2, &listener, true);
    let (mut peer_v1, dropped) = next_v1_connection(&listener);
    peer_v1.handshake();
    wait_log(&datadir_v2, 0, "trying v1 connection lastseen=0.0hrs");
    let log_v2 = stop(node_v2, &datadir_v2, 0);
    assert_eq!(dropped, 1, "{log_v2}");
    let v2_pos = log_v2
        .lines()
        .position(|l| l.ends_with("[net] trying v2 connection lastseen=0.0hrs"))
        .unwrap_or_else(|| panic!("no trying v2 connection:\n{log_v2}"));
    let v1_pos = log_v2
        .lines()
        .position(|l| l.ends_with("[net] trying v1 connection lastseen=0.0hrs"))
        .unwrap_or_else(|| panic!("no trying v1 connection after v2 fallback:\n{log_v2}"));
    assert!(v2_pos < v1_pos, "v2 retry order wrong:\n{log_v2}");
    assert_eq!(
        log_v2
            .lines()
            .filter(|l| l.ends_with("[net] trying v2 connection lastseen=0.0hrs"))
            .count(),
        1,
        "{log_v2}"
    );
    assert_eq!(
        log_v2
            .lines()
            .filter(|l| l.ends_with("[net] trying v1 connection lastseen=0.0hrs"))
            .count(),
        1,
        "{log_v2}"
    );
}

/// Row 332 (`rpc_setban.py:34`, `dropped (banned)\n`): an inbound connection from a banned
/// address loaded from `banlist.json` is refused and logs Core's `connection dropped (banned)`
/// line on `net|netconn` (`dash-p2p/src/inbound.rs:351`).
#[test]
fn a_banned_inbound_peer_is_dropped_with_cores_line() {
    let (home, datadir) = home_and_datadir();
    let regtest_dir = datadir.join("regtest");
    std::fs::create_dir_all(&regtest_dir).expect("create regtest dir");
    std::fs::write(
        regtest_dir.join("banlist.json"),
        r#"{
    "banned_nets": [
        {
            "version": 1,
            "ban_created": 1700000000,
            "banned_until": 4102444800,
            "address": "127.0.0.1/32"
        }
    ]
}
"#,
    )
    .expect("write banlist.json");

    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-debug=net",
    ];
    let node = start(home.path(), &datadir, &args);
    let _sock = TcpStream::connect(("127.0.0.1", port)).expect("connect to listening node");
    wait_log(&datadir, 0, "connection dropped (banned)");
    let log = stop(node, &datadir, 0);
    assert!(log.contains("[net|netconn] connection dropped (banned)\n"), "{log}");
    assert_eq!(
        log.lines().filter(|l| l.ends_with("[net|netconn] connection dropped (banned)")).count(),
        1,
        "{log}"
    );
}

/// Rows 259 and 263 (`p2p_invalid_messages.py:118`, `:158`): a V1 frame with a wrong checksum
/// or an invalid message type is dropped without disconnecting the peer and logs Core's
/// `Header error:` line (`src/net.cpp:811-822`).
#[test]
fn v1_bad_checksum_and_invalid_type_log_cores_lines() {
    let (home, datadir) = home_and_datadir();
    let (node, mut peer) = connected(home.path(), &datadir, &[], false);
    let from = mark(&datadir);
    let magic = regtest().message_start;

    // `msg_unrecognized(str_data="d")`: command `b"badmsg\x01"`, payload `ser_string(b"d")`.
    let payload = [0x01u8, b'd'];
    let checksum = dash_p2p_transport::checksum(&payload);
    assert_eq!(checksum, [0x78, 0xdf, 0x0a, 0x04]);

    let build_unrecognized = |cmd: [u8; 12], csum: [u8; 4]| {
        let mut frame = Vec::with_capacity(24 + payload.len());
        frame.extend_from_slice(&magic);
        frame.extend_from_slice(&cmd);
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&csum);
        frame.extend_from_slice(&payload);
        frame
    };

    // Core `test_checksum` (:118-125): `badmsg\x01` with checksum overwritten to `ffffffff`.
    let mut bad_cmd = [0u8; 12];
    bad_cmd[..7].copy_from_slice(b"badmsg\x01");
    let bad_checksum_frame = build_unrecognized(bad_cmd, [0xff; 4]);
    peer.wire.flush().expect("flush");
    peer.wire.sock.write_all(&bad_checksum_frame).expect("write bad checksum frame");
    let nonce1 = 0x1111_2222_3333_4444_u64.to_le_bytes().to_vec();
    peer.send("ping", nonce1.clone());
    assert_eq!(peer.expect("pong").payload, nonce1);
    let checksum_line =
        "Header error: Wrong checksum (badmsg, 2 bytes), expected 78df0a04 was ffffffff";
    wait_log(&datadir, from, &format!("{checksum_line}, peer=0"));

    // Core `test_msgtype` (:158-164): byte 7 (index 3 of command) overwritten to NUL, valid
    // checksum.
    let mut invalid_type_frame = build_unrecognized(bad_cmd, checksum);
    invalid_type_frame[7] = 0;
    peer.wire.flush().expect("flush");
    peer.wire.sock.write_all(&invalid_type_frame).expect("write invalid type frame");
    let nonce2 = 0x5555_6666_7777_8888_u64.to_le_bytes().to_vec();
    peer.send("ping", nonce2.clone());
    assert_eq!(peer.expect("pong").payload, nonce2);
    let invalid_type_line = "Header error: Invalid message type (bad, 2 bytes)";
    wait_log(&datadir, from, &format!("{invalid_type_line}, peer=0"));

    let log = stop(node, &datadir, from);
    assert!(log.contains(checksum_line), "{log}");
    assert!(log.contains("Header error: Invalid message type"), "{log}");
    for expected in
        [format!("[net] {checksum_line}, peer=0"), format!("[net] {invalid_type_line}, peer=0")]
    {
        assert_eq!(
            log.lines().filter(|l| l.ends_with(&expected)).count(),
            1,
            "missing or duplicate {expected:?}:\n{log}"
        );
    }
}

/// Waits until the node closes `peer`'s connection.
fn wait_disconnect(peer: &mut Peer) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match peer.wire.pump() {
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                ) =>
            {
                return;
            }
            Err(e) => panic!("transport error while awaiting disconnect: {e}"),
            Ok(()) => peer.wire.inbox.clear(),
        }
        assert!(Instant::now() < deadline, "peer was not disconnected");
    }
}

/// Rows 211, 212 and 213 (`p2p_blockfilters.py:234`, `:281`): with `-blockfilterindex=basic` and
/// `-peerblockfilters`, each bad compact-filter request disconnects the peer and logs Core's
/// `[net]` line (`net_processing.cpp:3445-3476` at v24.0.2). Also exercises row 214's `start >
/// stop` case.
#[test]
fn bad_compact_filter_requests_disconnect_and_log_cores_lines() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-blockfilterindex=basic",
        "-peerblockfilters",
        "-debug=net",
    ];
    let node = RpcNode::start(home.path(), &datadir, &args);
    for _ in 0..10 {
        node.call("generatetoaddress", r#"[200, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#).result();
    }
    let hash_at = |height: u32| -> BlockHash {
        let hex = node.call("getblockhash", &format!("[{height}]")).result().to_owned();
        hex.trim_matches('"').parse().expect("a block hash")
    };
    let block_999 = hash_at(999);
    let block_1000 = hash_at(1000);
    let block_2000 = hash_at(2000);
    let mut raw_unknown = [0u8; 32];
    raw_unknown[..8].copy_from_slice(&123_456_789u64.to_le_bytes());
    let unknown_hash = BlockHash::from(raw_unknown);

    let request = |filter_type: u8, start: Option<u32>, stop: BlockHash| -> Vec<u8> {
        let mut payload = vec![filter_type];
        if let Some(start) = start {
            payload.extend(start.to_le_bytes());
        }
        payload.extend_from_slice(stop.as_bytes());
        payload
    };

    let cases = [
        (
            "getcfilters",
            request(0, Some(0), block_1000),
            "requested too many cfilters/cfheaders: 1001 / 1000",
        ),
        (
            "getcfheaders",
            request(0, Some(0), block_2000),
            "requested too many cfilters/cfheaders: 2001 / 2000",
        ),
        (
            "getcfcheckpt",
            request(255, None, block_1000),
            "requested unsupported block filter type: 255",
        ),
        (
            "getcfcheckpt",
            request(0, None, unknown_hash),
            "requested invalid block hash: \
             00000000000000000000000000000000000000000000000000000000075bcd15",
        ),
        (
            "getcfheaders",
            request(0, Some(1000), block_999),
            "sent invalid getcfilters/getcfheaders with start height 1000 and stop height 999",
        ),
    ];

    for (id, (cmd, payload, expected)) in cases.into_iter().enumerate() {
        let from = mark(&datadir);
        let mut peer = dial(port);
        peer.send(cmd, payload);
        wait_disconnect(&mut peer);
        wait_log(&datadir, from, &format!("disconnecting peer={id}"));
        let line = format!("[net] peer {id} {expected}");
        let gained = whole_log(&datadir)[from..].to_owned();
        assert_eq!(
            gained.lines().filter(|l| l.ends_with(&line)).count(),
            1,
            "missing or duplicate {line:?}:\n{gained}"
        );
    }
    node.node.stop_ok(libc::SIGTERM);
}

/// Rows `Misbehaving` and `malformed getqrinfo received` (feature_llmq_rotation.py:349,
/// `test_getqrinfo_base_block_hashes_limit` :347-350): a `getqrinfo` with one base hash more than
/// `MAX_BASE_BLOCK_HASHES` fails to decode, which scores 100 at once, and the peer is
/// disconnected. The peer dials the node, as the test's `add_p2p_connection` does. The count is
/// checked before any element is read: a second peer's payload of only the count (:351-353) gets
/// the same lines and the disconnect.
// Core: v24.0.2 net_processing.cpp:5678-5687, llmq/snapshot.h:100
#[test]
fn a_getqrinfo_over_the_base_hash_limit_is_malformed_and_disconnects() {
    const MAX_BASE_BLOCK_HASHES: u16 = 4096;
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-debug=net",
    ];
    let node = RpcNode::start(home.path(), &datadir, &args);
    let mut peer = dial(port);

    let from = mark(&datadir);
    let mut payload = vec![0xfd];
    payload.extend((MAX_BASE_BLOCK_HASHES + 1).to_le_bytes());
    for _ in 0..=MAX_BASE_BLOCK_HASHES {
        payload.extend_from_slice(&[0x11; 32]);
    }
    payload.extend_from_slice(&[0x22; 32]);
    payload.push(0);
    peer.send("getqrinfo", payload);
    wait_disconnect(&mut peer);
    let count_only = mark(&datadir);
    let first = whole_log(&datadir)[from..count_only].to_owned();

    let mut peer = dial(port);
    let mut payload = vec![0xfd];
    payload.extend((MAX_BASE_BLOCK_HASHES + 1).to_le_bytes());
    assert_eq!(payload, [0xfd, 0x01, 0x10]);
    peer.send("getqrinfo", payload);
    wait_disconnect(&mut peer);
    let second = stop(node.node, &datadir, count_only);
    for log in [first, second] {
        assert!(
            only_misbehaving(&log)
                .contains("(0 -> 100) DISCOURAGE THRESHOLD EXCEEDED: malformed getqrinfo received"),
            "{log}"
        );
        assert_eq!(lines(&log, "malformed getqrinfo received").len(), 1, "{log}");
    }
}

/// Row `Misbehaving`, unexpected (feature_llmq_rotation.py:344,
/// `test_getqrinfo_base_block_hashes_limit` :342-346): on the test's own rotation chain
/// (`data/p6b2-rotation`, imported with `-importcoredatadir`), a `getqrinfo` for the tip with
/// `MAX_BASE_BLOCK_HASHES` copies of the H-C base, sent by a peer that dialled the node and
/// followed by a `ping`, is answered with `qrinfo` before the `pong`, and nothing is scored.
// Core: v24.0.2 net_processing.cpp:5678-5705, llmq/snapshot.h:100
#[cfg(target_os = "linux")]
#[test]
fn a_getqrinfo_at_the_base_hash_limit_is_answered_without_misbehaving() {
    use common::datadir_import::{call, import, rotation, source_copy};
    use common::peer::unhex_hash;

    const MAX_BASE_BLOCK_HASHES: u16 = 4096;
    let fx = rotation();
    let (home, datadir) = home_and_datadir();
    let src = source_copy(fx, home.path());
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let node = import(home.path(), &datadir, &src, fx, &[bind.as_str(), "-debug=net"], &[]);
    let count = call(&node, "getblockcount", "[]").as_u64().expect("a height");
    let hmc = call(&node, "getblockhash", &format!("[{}]", count - count % 24 - 24 - 8));
    let base = unhex_hash(hmc.as_str().expect("a hash"));
    let tip = unhex_hash(&fx.tip);
    let mut peer = dial(port);

    let from = mark(&datadir);
    let mut payload = vec![0xfd];
    payload.extend(MAX_BASE_BLOCK_HASHES.to_le_bytes());
    for _ in 0..MAX_BASE_BLOCK_HASHES {
        payload.extend_from_slice(&base);
    }
    payload.extend_from_slice(&tip);
    payload.push(0);
    peer.send("getqrinfo", payload);
    let nonce = 0x0123_4567_89ab_cdef_u64.to_le_bytes().to_vec();
    peer.send("ping", nonce.clone());
    assert!(!peer.expect("qrinfo").payload.is_empty(), "a qrinfo reply");
    assert_eq!(peer.expect("pong").payload, nonce);
    let log = stop(node.node, &datadir, from);
    assert_eq!(lines(&log, "received: getqrinfo").len(), 1, "{log}");
    assert!(lines(&log, "Misbehaving").is_empty(), "{log}");
}

/// Parses a `msgs_{recv,sent}.dat` file in Core's `-capturemessages` record layout: 8-byte LE
/// microsecond timestamp, 12-byte NUL-padded ASCII command, 4-byte LE payload length, payload.
// Core: v24.0.2 net.cpp:5049-5078, contrib/message-capture/message-capture-parser.py
fn parse_capture_file(path: &Path) -> Vec<(i64, String, Vec<u8>)> {
    const HEADER_SIZE: usize = 8 + 12 + 4;
    let raw = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        raw.len() >= HEADER_SIZE,
        "{}: empty or truncated ({} bytes)",
        path.display(),
        raw.len()
    );
    let mut records = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        assert!(
            raw.len() - at >= HEADER_SIZE,
            "{}: trailing {} header bytes",
            path.display(),
            raw.len() - at
        );
        let time_us = i64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
        assert!(time_us > 0, "{}: non-positive timestamp {time_us}", path.display());
        let cmd_raw = &raw[at + 8..at + 20];
        let end = cmd_raw.iter().position(|&b| b == 0).unwrap_or(cmd_raw.len());
        assert!(end > 0, "{}: empty command", path.display());
        assert!(
            cmd_raw[end..].iter().all(|&b| b == 0),
            "{}: non-NUL padding in {cmd_raw:?}",
            path.display()
        );
        let cmd = std::str::from_utf8(&cmd_raw[..end]).expect("ASCII command").to_owned();
        assert!(
            cmd.bytes().all(|b| b.is_ascii_graphic()),
            "{}: non-printable {cmd:?}",
            path.display()
        );
        let len = u32::from_le_bytes(raw[at + 20..at + 24].try_into().unwrap()) as usize;
        at += HEADER_SIZE;
        assert!(
            raw.len() - at >= len,
            "{}: truncated payload for {cmd} (want {len}, have {})",
            path.display(),
            raw.len() - at
        );
        let payload = raw[at..at + len].to_vec();
        at += len;
        records.push((time_us, cmd, payload));
    }
    records
}

/// P4-4: `-capturemessages` writes Core's `message_capture/<addr_port>/msgs_{recv,sent}.dat`
/// files under `<datadir>/<net>` for an inbound peer doing only the version handshake and
/// ping/pong (DEC-2096).
// Core: v24.0.2 init.cpp:819; net.cpp:4885-4887, :5049-5084; net_processing.cpp:5939-5941
#[test]
fn capturemessages_records_inbound_handshake_and_ping_pong() {
    let (home, datadir) = home_and_datadir();
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let args = [
        bind.as_str(),
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-capturemessages",
    ];
    let node = start(home.path(), &datadir, &args);
    let mut peer = dial(port);
    let peer_addr = peer.wire.sock.local_addr().expect("peer local addr");
    let nonce = 0x0123_4567_89ab_cdef_u64.to_le_bytes().to_vec();
    peer.send("ping", nonce.clone());
    assert_eq!(peer.expect("pong").payload, nonce);
    drop(peer);
    node.stop_ok(libc::SIGTERM);

    let capture_root = common::net(&datadir).join("message_capture");
    let mut dirs: Vec<String> = std::fs::read_dir(&capture_root)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", capture_root.display()))
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    let expected_dir = format!("127.0.0.1_{}", peer_addr.port());
    assert_eq!(dirs, vec![expected_dir.clone()]);

    let peer_dir = capture_root.join(&expected_dir);
    let recv = parse_capture_file(&peer_dir.join("msgs_recv.dat"));
    let sent = parse_capture_file(&peer_dir.join("msgs_sent.dat"));

    let pos = |records: &[(i64, String, Vec<u8>)], cmd: &str, payload: Option<&[u8]>| {
        records
            .iter()
            .position(|(_, c, p)| c == cmd && payload.is_none_or(|want| p.as_slice() == want))
            .unwrap_or_else(|| panic!("missing {cmd} in {records:?}"))
    };
    let recv_ver = pos(&recv, "version", None);
    let recv_verack = pos(&recv, "verack", Some(&[]));
    let recv_ping = pos(&recv, "ping", Some(&nonce));
    assert!(recv_ver < recv_verack && recv_verack < recv_ping, "{recv:?}");

    let sent_ver = pos(&sent, "version", None);
    let sent_verack = pos(&sent, "verack", Some(&[]));
    let sent_pong = pos(&sent, "pong", Some(&nonce));
    assert!(sent_ver < sent_verack && sent_verack < sent_pong, "{sent:?}");
}
