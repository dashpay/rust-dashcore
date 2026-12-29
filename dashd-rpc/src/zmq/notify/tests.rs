//! ZQ1-9b: `Create()`, each topic's body against Dash Core v24.0.3's own frames, the per-event and
//! cross-event order, the sequence numbers, the bounded queue and the drain.

use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dash_consensus::primitives::{decode_block, decode_tx};
use dash_evo::bls_ctx_for_block;
use dash_evo::locks::{ClSig, ClsigHashSchemes, clsig_bytes};
use dash_params::{ChainParamsBuilder, ChainSetup, Network, Release};
use dash_types::codec::BaseCodec as _;

use super::*;
use crate::UniValue;
use crate::descriptor::hex;
use crate::request::{JsonRpcRequest, find_value, parse_hex};
use crate::server::RpcServer;
use crate::testutil::{FakeControl, test_args};
use crate::zmq::register_zmq_commands;

/// Dash Core v24.0.3's frames on the lock topics (`dash-evo/tests/data/locks/PROVENANCE.md`).
const LOCKS: &[u8] =
    include_bytes!("../../../../dash-evo/tests/data/locks/zmq-interface_zmq_dash.json");

/// The first `hashgovernanceobject`/`rawgovernanceobject` and `hashgovernancevote`/
/// `rawgovernancevote` frames of Dash Core v24.0.3's publisher in ZQ1-8a's capture
/// `dash-consensus/tests/data/governance/zmq-interface_zmq_dash.json` (8c34c63862), as received.
const GOV_OBJECT: [&str; 2] = [
    "e155f3000d44d458722bf694d784c106006cbec4e53f1aa055068c6d14d2b7eb",
    concat!(
        "0000000000000000000000000000000000000000000000000000000000000000010000009df30f6b00000000dc9f",
        "37a68115753027034c517027d2e6cd318228e1961836405709e3e266ff97b87b2274797065223a20312c20226e",
        "616d65223a202254657374222c202273746172745f65706f6368223a20313739363230373531372c2022656e64",
        "5f65706f6368223a20313739363230373537372c20227061796d656e745f616d6f756e74223a20352c20227061",
        "796d656e745f61646472657373223a202279584858394854484c53797744744c39725a596d59664b7a58447846",
        "764e3748666b222c202275726c223a202268747470733a2f2f646173682e6f7267227d01000000000000000000",
        "0000000000000000000000000000000000000000000000000000ffffffff00"
    ),
];
const GOV_VOTE: [&str; 2] = [
    "495098e7da8f30669b7fbb0ebe62be1cb313d1a30500297279bbe62d1fe2306b",
    concat!(
        "1ecd59fd4667412fafd8f5f823b64deab08d67bc468b5f1fa012a3b1cca1bae001000000ebb7d2146d8c0655a0",
        "1a3fe5c4be6c0006c184d794f62b7258d4440d00f355e101000000010000000997805400000000411f260fa9db",
        "6a306e104f13a1d6bc84ee1579dcaf23592167f483ca04431ab8b228410b36f68737253201935f3e4cf8e3893f",
        "5342037c5cd03726f0cd910f5b899f"
    ),
];

fn unhex(text: &str) -> Vec<u8> {
    parse_hex(text).expect("hex")
}

fn field<'a>(value: &'a UniValue, key: &str) -> &'a UniValue {
    match value {
        UniValue::Obj(entries) => find_value(entries, key),
        _ => panic!("{key}: not an object"),
    }
}

fn text<'a>(value: &'a UniValue, key: &str) -> &'a str {
    field(value, key).get_str().expect(key)
}

fn capture() -> &'static UniValue {
    static CAPTURE: OnceLock<UniValue> = OnceLock::new();
    CAPTURE.get_or_init(|| UniValue::read(LOCKS).expect("the capture"))
}

/// Each captured frame on `topic`, as `(body, seq)`.
fn frames(topic: &str) -> Vec<(Vec<u8>, i64)> {
    let all = field(capture(), "frames").get_values().expect("frames");
    all.into_iter()
        .filter(|f| text(f, "topic") == topic)
        .map(|f| (unhex(text(f, "body")), field(f, "seq").get_int64().expect("seq")))
        .collect()
}

fn one_frame(topic: &str) -> Vec<u8> {
    let mut found = frames(topic);
    assert_eq!(found.len(), 1, "{topic}");
    found.remove(0).0
}

fn locked_tx() -> TxRef {
    let bytes = unhex(text(field(capture(), "islock"), "tx_hex"));
    Arc::new(decode_tx(&mut &bytes[..]).expect("Core's transaction").into_value())
}

fn locked_block_bytes() -> Vec<u8> {
    unhex(text(field(capture(), "chainlock"), "block_hex"))
}

/// The captured block, or a copy whose nonce's first byte is `n`, with its stored bytes.
fn block(n: Option<u8>) -> (Arc<Block>, Vec<u8>) {
    let mut bytes = locked_block_bytes();
    if let Some(n) = n {
        bytes[76] = n;
    }
    let block = decode_block(&mut &bytes[..]).expect("Core's block").into_value();
    (Arc::new(block), bytes)
}

fn params(network: Network) -> ChainSetup {
    ChainParamsBuilder::new(network, Release::V24_0).build().expect("params")
}

/// The chain lock bytes bound as the node binds them: `clsig_bytes` with both schemes the one at
/// the locked block's height.
fn clsig_rule(network: Network) -> ClsigBytes {
    let params = params(network);
    Arc::new(move |sig: &ChainLockSig| {
        let bls = bls_ctx_for_block(&params, u32::try_from(sig.height).expect("a height"));
        clsig_bytes(&sig.to_wire(bls), ClsigHashSchemes::both(bls)).expect("readable")
    })
}

fn port(notifier: &Notifier) -> u16 {
    notifier.socket.lock().unwrap().as_ref().unwrap().local_addr().unwrap().port()
}

#[derive(Default)]
struct Index(HashMap<BlockId, BlockHash>);

impl BlockIndex for Index {
    fn block_hash(&self, id: BlockId) -> Option<BlockHash> {
        self.0.get(&id).copied()
    }
}

#[derive(Default)]
struct Blocks {
    stored: HashMap<BlockHash, Vec<u8>>,
    reads: Mutex<Vec<BlockHash>>,
}

impl Blocks {
    fn with(blocks: &[&(Arc<Block>, Vec<u8>)]) -> Self {
        Blocks {
            stored: blocks.iter().map(|(block, bytes)| (block.hash(), bytes.clone())).collect(),
            reads: Mutex::default(),
        }
    }
}

impl BlockBytes for Blocks {
    fn read_block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, BlockReadError> {
        self.reads.lock().unwrap().push(*hash);
        self.stored.get(hash).cloned().ok_or(BlockReadError::NotOnDisk)
    }
}

/// A sent message: topic, address, body and sequence number.
type Sent = (&'static str, String, Vec<u8>, u32);

#[derive(Default)]
struct Recorder<'a> {
    sent: Mutex<Vec<Sent>>,
    /// Answer [`Publish::Dropped`] for the first this many messages.
    drop_first: usize,
    /// Where a released socket share goes.
    ctx: Option<&'a PubContext>,
    released: Mutex<Vec<Option<std::net::SocketAddr>>>,
}

impl Sink for Recorder<'_> {
    fn send(&self, notifier: &Notifier, body: &[u8], sequence: u32) -> Publish {
        let mut sent = self.sent.lock().unwrap();
        sent.push((notifier.kind.topic(), notifier.address.clone(), body.to_vec(), sequence));
        if sent.len() <= self.drop_first {
            Publish::Dropped
        } else {
            Publish::Accepted
        }
    }

    fn release(&self, socket: PubSocket) {
        self.released.lock().unwrap().push(socket.local_addr());
        if let Some(ctx) = self.ctx {
            ctx.release(socket);
        }
    }
}

struct Fixture {
    ctx: PubContext,
    zmq: NotificationInterface,
}

const ADDR: &str = "tcp://127.0.0.1:0";

fn fixture_with(argv: &[&str], index: Index, clsig: ClsigBytes) -> Fixture {
    let args = test_args(argv);
    let ctx = PubContext::start().unwrap();
    let zmq = NotificationInterface::create(&args.args, &ctx, Arc::new(index), clsig)
        .unwrap()
        .expect("notifiers");
    Fixture {
        ctx,
        zmq,
    }
}

/// Every topic in `topics` on one shared address.
fn fixture(topics: &[Kind], index: Index) -> Fixture {
    let argv: Vec<String> = topics.iter().map(|k| format!("-zmqpub{}={ADDR}", k.topic())).collect();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    fixture_with(&argv, index, clsig_rule(Network::Regtest))
}

impl Fixture {
    /// What the drain sends for everything queued so far, as `(topic, body, sequence)`.
    fn drain(&self, blocks: &Blocks) -> Vec<(&'static str, Vec<u8>, u32)> {
        let sink = Recorder::default();
        self.zmq.stop();
        self.zmq.run(&sink, blocks);
        sink.sent.into_inner().unwrap().into_iter().map(|(t, _, b, s)| (t, b, s)).collect()
    }

    fn topics(&self, blocks: &Blocks) -> Vec<&'static str> {
        self.drain(blocks).into_iter().map(|(topic, _, _)| topic).collect()
    }
}

fn reversed_txid(tx: &Tx) -> Vec<u8> {
    reversed(tx.txid().as_bytes())
}

#[test]
fn the_nineteen_types_are_in_cores_map_order() {
    let topics: Vec<_> = Kind::ALL.iter().map(|k| k.topic()).collect();
    let mut sorted = topics.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(topics, sorted);
    assert_eq!(topics.len(), 19);
    let args = dash_args::ArgsManager::new();
    dash_args::Program::Dashd.setup_args(&args);
    for topic in topics {
        let (address, hwm) = (format!("-zmqpub{topic}=x"), format!("-zmqpub{topic}hwm=1"));
        args.parse_parameters(&["dashd", address.as_str(), hwm.as_str()])
            .unwrap_or_else(|e| panic!("-zmqpub{topic}: {e}"));
    }
}

#[test]
fn create_lists_by_type_then_argument_order_sharing_an_address() {
    let a = "tcp://127.0.0.1:*";
    let b = "tcp://localhost:0";
    let argv = [
        format!("-zmqpubsequence={a}"),
        format!("-zmqpubrawblock={ADDR}"),
        format!("-zmqpubhashtx={ADDR}"),
        format!("-zmqpubhashtx={b}"),
        format!("-zmqpubhashblock={a}"),
    ];
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let f = fixture_with(&argv, Index::default(), clsig_rule(Network::Regtest));
    let listed: Vec<_> =
        f.zmq.notifiers().iter().map(|n| (n.kind().topic(), n.address())).collect();
    assert_eq!(
        listed,
        [("hashblock", a), ("hashtx", ADDR), ("hashtx", b), ("rawblock", ADDR), ("sequence", a)]
    );
    let port = |i: usize| port(f.zmq.notifiers()[i]);
    assert_eq!(port(1), port(3));
    assert_eq!(port(0), port(4));
    assert!(port(0) != port(1) && port(1) != port(2) && port(0) != port(2));
}

#[test]
fn hwm_defaults_to_1000_and_a_negative_value_keeps_it() {
    let argv = [
        format!("-zmqpubhashtx={ADDR}"),
        format!("-zmqpubrawtx={ADDR}"),
        "-zmqpubrawtxhwm=-5".to_owned(),
        format!("-zmqpubhashblock={ADDR}"),
        "-zmqpubhashblockhwm=7".to_owned(),
        format!("-zmqpubrawblock={ADDR}"),
        "-zmqpubrawblockhwm=0".to_owned(),
    ];
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let f = fixture_with(&argv, Index::default(), clsig_rule(Network::Regtest));
    let hwms: Vec<_> = f.zmq.notifiers().iter().map(|n| (n.kind().topic(), n.hwm())).collect();
    assert_eq!(hwms, [("hashblock", 7), ("hashtx", 1000), ("rawblock", 0), ("rawtx", 1000)]);
    assert_eq!(f.zmq.notifiers()[0].socket.lock().unwrap().as_ref().unwrap().hwm(), 7);
}

#[cfg(unix)]
#[test]
fn a_unix_prefix_is_written_as_ipc() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pub.sock");
    let arg = format!("-zmqpubhashblock=unix:{}", path.display());
    let f = fixture_with(&[&arg], Index::default(), clsig_rule(Network::Regtest));
    assert_eq!(f.zmq.notifiers()[0].address(), format!("ipc://{}", path.display()));
    assert!(path.exists());
}

fn getzmqnotifications(active: Arc<OnceLock<Arc<NotificationInterface>>>) -> String {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    register_zmq_commands(&server, active);
    server.start();
    server.set_warmup_finished();
    let request = JsonRpcRequest {
        method: "getzmqnotifications".into(),
        params: UniValue::new_array(),
        ..Default::default()
    };
    server.execute(&request).unwrap().write()
}

/// `interface_zmq.py:185-186`: an invalid address takes no notifier up, and the one already
/// bound is released.
#[test]
fn a_bad_address_gives_no_notifiers() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let good = format!("-zmqpubhashtx=tcp://127.0.0.1:{port}");
    let args = test_args(&[&good, "-zmqpubrawtx=foo"]);
    let ctx = PubContext::start().unwrap();
    let created = NotificationInterface::create(
        &args.args,
        &ctx,
        Arc::new(Index::default()),
        clsig_rule(Network::Regtest),
    );
    assert!(created.unwrap().is_none());
    std::net::TcpListener::bind(("127.0.0.1", port)).expect("released");
    let none = NotificationInterface::create(
        &test_args(&[]).args,
        &ctx,
        Arc::new(Index::default()),
        clsig_rule(Network::Regtest),
    );
    assert!(none.unwrap().is_none());
    assert_eq!(getzmqnotifications(Arc::default()), "[]");
}

#[test]
fn getzmqnotifications_lists_type_address_and_hwm_in_list_order() {
    let argv = [
        format!("-zmqpubrawtx={ADDR}"),
        format!("-zmqpubhashblock={ADDR}"),
        "-zmqpubrawtxhwm=5".into(),
    ];
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let f = fixture_with(&argv, Index::default(), clsig_rule(Network::Regtest));
    let active = Arc::new(OnceLock::new());
    assert!(active.set(Arc::new(f.zmq)).is_ok());
    assert_eq!(
        getzmqnotifications(active),
        format!(
            r#"[{{"type":"pubhashblock","address":"{ADDR}","hwm":1000}},{{"type":"pubrawtx","address":"{ADDR}","hwm":5}}]"#
        )
    );
}

/// `rawchainlocksig` is the stored block, then the clsig under the scheme at the locked block's
/// height (basic: V19 is buried at height 1 in the capture); `rawchainlock` is the block and
/// `hashchainlock` its hash, reversed.
#[test]
fn chainlock_bodies_are_cores_frames() {
    let raw_frame = one_frame("rawchainlocksig");
    let mut rest = &raw_frame[..];
    let block = decode_block(&mut rest).expect("Core's block").into_value();
    let stored = raw_frame[..raw_frame.len() - rest.len()].to_vec();
    assert_eq!(stored, locked_block_bytes());
    let clsig = ClSig::decode(&mut rest).expect("Core's clsig");
    let height = u32::try_from(clsig.height()).unwrap();
    let read = bls_ctx_for_block(&params(Network::Regtest), height);
    let sig = Arc::new(ChainLockSig::from_wire(&clsig, read).unwrap());
    let kinds = [Kind::HashChainLock, Kind::RawChainLock, Kind::RawChainLockSig];
    let f = fixture(&kinds, Index::default());
    f.zmq.notify_chain_lock(BlockId(7), &sig);
    let sent = f.drain(&Blocks::with(&[&(Arc::new(block), stored.clone())]));
    assert_eq!(
        sent,
        [
            ("hashchainlock", one_frame("hashchainlock"), 0),
            ("rawchainlock", stored, 0),
            ("rawchainlocksig", raw_frame, 0),
        ]
    );
}

/// Below V19's height the clsig is written in the legacy encoding; a signature with no encoding
/// is written as zeros.
#[test]
fn the_clsig_takes_the_scheme_at_its_height() {
    let raw_frame = one_frame("rawchainlocksig");
    let mut rest = &raw_frame[..];
    decode_block(&mut rest).unwrap();
    let clsig = ClSig::decode(&mut rest).unwrap();
    let height = u32::try_from(clsig.height()).unwrap();
    let basic = bls_ctx_for_block(&params(Network::Regtest), height);
    let legacy = bls_ctx_for_block(&params(Network::Main), height);
    let sig = ChainLockSig::from_wire(&clsig, basic).unwrap();
    assert_ne!(sig.sig_bytes(legacy), sig.sig_bytes(basic));
    let invalid = ChainLockSig {
        sig: ChainLockSig::null().sig,
        ..sig.clone()
    };
    let (block, stored) = block(None);
    let blocks = Blocks::with(&[&(Arc::clone(&block), stored.clone())]);
    let arg = format!("-zmqpubrawchainlocksig={ADDR}");
    let f = fixture_with(&[&arg], Index::default(), clsig_rule(Network::Main));
    f.zmq.notify_chain_lock(BlockId(0), &Arc::new(sig.clone()));
    f.zmq.notify_chain_lock(BlockId(0), &Arc::new(invalid));
    let sent = f.drain(&blocks);
    assert_eq!(sent[0].1, [&stored[..], &sig.serialize(legacy)].concat());
    assert_eq!(sent[0].1[stored.len() + 36..], sig.sig_bytes(legacy));
    assert_eq!(sent[1].1[stored.len() + 36..], [0; 96]);
}

/// `rawtxlocksig` is the transaction, then the isdlock; `rawtxlock` the transaction and
/// `hashtxlock` its txid, reversed.
#[test]
fn tx_lock_bodies_are_cores_frames() {
    let raw_frame = one_frame("rawtxlocksig");
    let mut rest = &raw_frame[..];
    let tx: TxRef = Arc::new(decode_tx(&mut rest).expect("Core's tx").into_value());
    let tx_bytes = raw_frame[..raw_frame.len() - rest.len()].to_vec();
    let islock = Arc::new(IsdLock::decode(&mut rest).expect("Core's isdlock"));
    let f = fixture(&[Kind::HashTxLock, Kind::RawTxLock, Kind::RawTxLockSig], Index::default());
    f.zmq.notify_transaction_lock(&tx, &islock);
    assert_eq!(
        f.drain(&Blocks::default()),
        [
            ("hashtxlock", one_frame("hashtxlock"), 0),
            ("rawtxlock", tx_bytes, 0),
            ("rawtxlocksig", raw_frame, 0),
        ]
    );
}

/// `rawrecoveredsig` is the recovered sig and `hashrecoveredsig` its msgHash, reversed, for
/// every captured pair, with Core's sequence numbers from the publisher's first.
#[test]
fn recovered_sig_bodies_are_cores_frames() {
    let raws = frames("rawrecoveredsig");
    let hashes = frames("hashrecoveredsig");
    let f = fixture(&[Kind::HashRecoveredSig, Kind::RawRecoveredSig], Index::default());
    for (raw, _) in &raws {
        let sig = RecoveredSig::decode(&mut &raw[..]).expect("Core's recovered sig");
        f.zmq.notify_recovered_sig(&Arc::new(sig));
    }
    let first = raws[0].1;
    let mut expected = Vec::new();
    for ((hash, hash_seq), (raw, raw_seq)) in hashes.into_iter().zip(raws) {
        expected.push(("hashrecoveredsig", hash, u32::try_from(hash_seq - first).unwrap()));
        expected.push(("rawrecoveredsig", raw, u32::try_from(raw_seq - first).unwrap()));
    }
    assert_eq!(expected.len(), 8);
    assert_eq!(f.drain(&Blocks::default()), expected);
}

/// The governance bodies are the event's bytes, and the hash topics its hash, reversed.
#[test]
fn governance_bodies_are_cores_frames() {
    let kinds = [
        Kind::HashGovernanceObject,
        Kind::HashGovernanceVote,
        Kind::RawGovernanceObject,
        Kind::RawGovernanceVote,
    ];
    let f = fixture(&kinds, Index::default());
    let id = |hash: &str| -> [u8; 32] { reversed(&unhex(hash)).try_into().unwrap() };
    let object: Arc<[u8]> = unhex(GOV_OBJECT[1]).into();
    let vote: Arc<[u8]> = unhex(GOV_VOTE[1]).into();
    f.zmq.notify_governance_object(&id(GOV_OBJECT[0]), &object);
    f.zmq.notify_governance_vote(&id(GOV_VOTE[0]), &vote);
    assert_eq!(
        f.drain(&Blocks::default()),
        [
            ("hashgovernanceobject", unhex(GOV_OBJECT[0]), 0),
            ("rawgovernanceobject", unhex(GOV_OBJECT[1]), 0),
            ("hashgovernancevote", unhex(GOV_VOTE[0]), 0),
            ("rawgovernancevote", unhex(GOV_VOTE[1]), 0),
        ]
    );
}

/// `hashblock` is the new tip's hash, reversed, and `rawblock` its stored bytes; neither in IBD
/// nor when the tip only moved back.
#[test]
fn tip_bodies_are_the_hash_and_the_stored_block() {
    let (block, stored) = block(None);
    let index = Index(HashMap::from([(BlockId(3), block.hash())]));
    let f = fixture(&[Kind::HashBlock, Kind::RawBlock], index);
    f.zmq.updated_block_tip(BlockId(3), Some(BlockId(3)), false);
    f.zmq.updated_block_tip(BlockId(3), None, true);
    f.zmq.updated_block_tip(BlockId(3), Some(BlockId(2)), false);
    let hash = one_frame("hashchainlock");
    assert_eq!(hash, reversed(block.hash().as_bytes()));
    let blocks = Blocks::with(&[&(Arc::clone(&block), stored.clone())]);
    assert_eq!(f.drain(&blocks), [("hashblock", hash, 0), ("rawblock", stored, 0)]);
}

/// `hashtx` and `rawtx` are the txid reversed and the transaction; `sequence` is 41 bytes for a
/// mempool acceptance or removal and 33 for a block connect or disconnect.
#[test]
fn tx_and_sequence_bodies() {
    let tx = locked_tx();
    let raw = unhex(text(field(capture(), "islock"), "tx_hex"));
    let txid = one_frame("hashtxlock");
    assert_eq!(reversed_txid(&tx), txid);
    let (block, _) = block(None);
    let hash = reversed(block.hash().as_bytes());
    let f = fixture(&[Kind::HashTx, Kind::RawTx, Kind::Sequence], Index::default());
    f.zmq.transaction_added_to_mempool(&tx, 0, 0x0102_0304_0506_0708);
    f.zmq.transaction_removed_from_mempool(&tx, RemovalReason::Expiry, 9);
    let empty = Arc::new(Block::new(*block.header(), Vec::new()));
    let _ = f.zmq.block_connected(&empty, BlockId(0));
    f.zmq.block_disconnected(&empty, BlockId(0));
    let seq = |label: u8, sequence: u64| [&txid[..], &[label], &sequence.to_le_bytes()].concat();
    let sent = f.drain(&Blocks::default());
    assert_eq!(
        sent,
        [
            ("hashtx", txid.clone(), 0),
            ("rawtx", raw, 0),
            ("sequence", seq(b'A', 0x0102_0304_0506_0708), 0),
            ("sequence", seq(b'R', 9), 1),
            ("sequence", [&hash[..], b"C"].concat(), 2),
            ("sequence", [&hash[..], b"D"].concat(), 3),
        ]
    );
    assert_eq!((sent[2].1.len(), sent[4].1.len()), (41, 33));
    assert_eq!(sent[2].1[33..], [8, 7, 6, 5, 4, 3, 2, 1]);
}

/// Each double-spend topic sends the attempted transaction, then the locked one
/// (`interface_zmq_dash.py:322-335`).
#[test]
fn double_spend_sends_two_messages_each() {
    let current = locked_tx();
    let previous = Arc::clone(&block(None).0.txs()[0]);
    let kinds = [Kind::HashInstantSendDoubleSpend, Kind::RawInstantSendDoubleSpend];
    let f = fixture(&kinds, Index::default());
    f.zmq.notify_instant_send_double_spend_attempt(&current, &previous);
    assert_eq!(
        f.drain(&Blocks::default()),
        [
            ("hashinstantsenddoublespend", reversed_txid(&current), 0),
            ("hashinstantsenddoublespend", reversed_txid(&previous), 1),
            ("rawinstantsenddoublespend", current.core_serialize(), 0),
            ("rawinstantsenddoublespend", previous.core_serialize(), 1),
        ]
    );
}

/// One block connect: `hashtx` and `rawtx` per transaction in `vtx` order, then `sequence` C.
#[test]
fn a_block_connect_sends_each_tx_then_its_sequence() {
    let (template, _) = block(None);
    let coinbase = Arc::clone(&template.txs()[0]);
    let block = Arc::new(Block::new(*template.header(), vec![Arc::clone(&coinbase), locked_tx()]));
    let f = fixture(&[Kind::Sequence, Kind::RawTx, Kind::HashTx], Index::default());
    let _ = f.zmq.block_connected(&block, BlockId(0));
    let sent = f.drain(&Blocks::default());
    let txids: Vec<_> = sent.iter().map(|(t, b, _)| (*t, b.len())).collect();
    assert_eq!(
        txids,
        [
            ("hashtx", 32),
            ("rawtx", coinbase.core_serialize().len()),
            ("hashtx", 32),
            ("rawtx", locked_tx().core_serialize().len()),
            ("sequence", 33),
        ]
    );
    assert_eq!(sent[2].1, reversed_txid(&locked_tx()));
}

/// A reorg's events in Core's queue order: the disconnected block's txs and D, the re-added
/// tx's A, the connected block's txs and C, then the new tip.
#[test]
fn a_reorg_comes_out_in_cores_order() {
    let old = block(Some(1));
    let new = block(Some(2));
    let index = Index(HashMap::from([(BlockId(9), new.0.hash())]));
    let kinds = [Kind::HashBlock, Kind::HashTx, Kind::RawBlock, Kind::Sequence];
    let f = fixture(&kinds, index);
    let readded = locked_tx();
    f.zmq.block_disconnected(&old.0, BlockId(8));
    f.zmq.transaction_added_to_mempool(&readded, 0, 4);
    let _ = f.zmq.block_connected(&new.0, BlockId(9));
    f.zmq.updated_block_tip(BlockId(9), Some(BlockId(7)), false);
    let sent = f.drain(&Blocks::with(&[&old, &new]));
    let coinbase = reversed_txid(&old.0.txs()[0]);
    let label = |sent: &(&'static str, Vec<u8>, u32)| (sent.0, sent.1.get(32).copied());
    assert_eq!(
        sent.iter().map(label).collect::<Vec<_>>(),
        [
            ("hashtx", None),
            ("sequence", Some(b'D')),
            ("hashtx", None),
            ("sequence", Some(b'A')),
            ("hashtx", None),
            ("sequence", Some(b'C')),
            ("hashblock", None),
            ("rawblock", Some(new.1[32])),
        ]
    );
    assert_eq!((&sent[0].1, &sent[4].1), (&coinbase, &coinbase));
    assert_eq!(sent[1].1[..32], reversed(old.0.hash().as_bytes()));
    assert_eq!(sent[5].1[..32], reversed(new.0.hash().as_bytes()));
    assert_eq!(sent[7].1, new.1);
    let seqs: Vec<_> = sent.iter().map(|s| s.2).collect();
    assert_eq!(seqs, [0, 0, 1, 1, 2, 2, 0, 0]);
}

/// Within one event, topics on one address follow the list order, as `interface_zmq_dash.py`
/// reads them from one SUB socket (`:254-273`, `:300-318`, `:322-335`).
#[test]
fn one_event_follows_the_list_order_on_a_shared_address() {
    let f = fixture(&Kind::ALL, Index::default());
    let raw_frame = one_frame("rawtxlocksig");
    let mut rest = &raw_frame[..];
    let tx: TxRef = Arc::new(decode_tx(&mut rest).unwrap().into_value());
    let islock = Arc::new(IsdLock::decode(&mut rest).unwrap());
    f.zmq.notify_transaction_lock(&tx, &islock);
    let previous = Arc::clone(&block(None).0.txs()[0]);
    f.zmq.notify_instant_send_double_spend_attempt(&tx, &previous);
    let (block, stored) = block(None);
    let clsig = ClSig::new(237, block.hash(), [0; 96].into());
    let sig =
        ChainLockSig::from_wire(&clsig, bls_ctx_for_block(&params(Network::Regtest), 237)).unwrap();
    f.zmq.notify_chain_lock(BlockId(0), &Arc::new(sig));
    let topics = f.topics(&Blocks::with(&[&(block, stored)]));
    assert_eq!(
        topics,
        [
            "hashtxlock",
            "rawtxlock",
            "rawtxlocksig",
            "hashinstantsenddoublespend",
            "hashinstantsenddoublespend",
            "rawinstantsenddoublespend",
            "rawinstantsenddoublespend",
            "hashchainlock",
            "rawchainlock",
            "rawchainlocksig",
        ]
    );
}

/// Each notifier counts from 0 on its own, and a message the socket drops still takes its
/// number.
#[test]
fn each_notifier_counts_from_zero_and_a_drop_takes_a_number() {
    let other = "tcp://127.0.0.1:*";
    let argv = [
        format!("-zmqpubhashtx={ADDR}"),
        format!("-zmqpubhashtx={other}"),
        format!("-zmqpubsequence={ADDR}"),
    ];
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let f = fixture_with(&argv, Index::default(), clsig_rule(Network::Regtest));
    let tx = locked_tx();
    for sequence in 1..=2 {
        f.zmq.transaction_added_to_mempool(&tx, 0, sequence);
    }
    let sink = Recorder {
        drop_first: 2,
        ..Recorder::default()
    };
    f.zmq.stop();
    f.zmq.run(&sink, &Blocks::default());
    let sent: Vec<_> =
        sink.sent.into_inner().unwrap().into_iter().map(|(t, a, _, s)| (t, a == ADDR, s)).collect();
    assert_eq!(
        sent,
        [
            ("hashtx", true, 0),
            ("hashtx", false, 0),
            ("sequence", true, 0),
            ("hashtx", true, 1),
            ("hashtx", false, 1),
            ("sequence", true, 1),
        ]
    );
    f.ctx.stop();
    f.zmq.transaction_added_to_mempool(&tx, 0, 3);
    let dropped = Recorder::default();
    f.zmq.run(&dropped, &Blocks::default());
    assert_eq!(dropped.sent.lock().unwrap()[0].3, 2);
    assert_eq!(f.ctx.send(f.zmq.notifiers()[0], b"", 3), Publish::Dropped);
}

/// DEC-2249 (4): with no drain running the listener's calls return, the backlog stops at its
/// bound, and what does not fit is counted and still numbered.
#[test]
fn a_full_queue_drops_and_counts_without_waiting() {
    let f = fixture(&[Kind::HashTx], Index::default());
    let tx = locked_tx();
    for sequence in 0..=MAX_JOBS as u64 {
        f.zmq.transaction_added_to_mempool(&tx, 0, sequence);
    }
    assert_eq!(
        f.zmq.backlog(),
        Backlog {
            jobs: MAX_JOBS,
            bytes: 32 * MAX_JOBS,
            dropped: 1,
        }
    );
    let sent = f.drain(&Blocks::default());
    assert_eq!(sent.len(), MAX_JOBS);
    assert_eq!(sent.last().unwrap().2, MAX_JOBS as u32 - 1);
    f.zmq.transaction_added_to_mempool(&tx, 0, 0);
    assert_eq!(f.drain(&Blocks::default())[0].2, MAX_JOBS as u32 + 1);
    assert_eq!(f.zmq.backlog().bytes, 0);
}

/// A block read the drain does not finish never holds the listener: its calls return and the
/// backlog is counted while the drain waits.
#[test]
fn a_stuck_drain_never_holds_the_listener() {
    struct Gated(Mutex<mpsc::Receiver<()>>, Blocks);
    impl BlockBytes for Gated {
        fn read_block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, BlockReadError> {
            self.0.lock().unwrap().recv().unwrap();
            self.1.read_block_bytes(hash)
        }
    }
    let (block, stored) = block(None);
    let index = Index(HashMap::from([(BlockId(1), block.hash())]));
    let f = Arc::new(fixture(&[Kind::HashTx, Kind::RawBlock], index));
    let (open, gate) = mpsc::channel();
    let gated = Gated(Mutex::new(gate), Blocks::with(&[&(block, stored)]));
    let sink = Arc::new(Recorder::default());
    let drain = {
        let (f, sink) = (Arc::clone(&f), Arc::clone(&sink));
        std::thread::spawn(move || f.zmq.run(&*sink, &gated))
    };
    f.zmq.updated_block_tip(BlockId(1), None, false);
    let deadline = Instant::now() + Duration::from_secs(30);
    while f.zmq.backlog().jobs != 0 {
        assert!(Instant::now() < deadline, "the drain never took the block");
        std::thread::yield_now();
    }
    let tx = locked_tx();
    for sequence in 0..100 {
        f.zmq.transaction_added_to_mempool(&tx, 0, sequence);
    }
    assert_eq!(f.zmq.backlog().jobs, 100);
    assert!(sink.sent.lock().unwrap().is_empty());
    open.send(()).unwrap();
    f.zmq.stop();
    drain.join().unwrap();
    let sent = sink.sent.lock().unwrap();
    assert_eq!(sent.len(), 101);
    assert_eq!(sent[0].0, "rawblock");
}

/// Block bodies are read when the drain reaches them, between the messages queued around them.
#[test]
fn block_reads_happen_in_place() {
    let (block, stored) = block(None);
    let index = Index(HashMap::from([(BlockId(1), block.hash())]));
    let f = fixture(&[Kind::HashTx, Kind::RawBlock], index);
    let tx = locked_tx();
    f.zmq.transaction_added_to_mempool(&tx, 0, 1);
    f.zmq.updated_block_tip(BlockId(1), None, false);
    f.zmq.transaction_added_to_mempool(&tx, 0, 2);
    let blocks = Blocks::with(&[&(Arc::clone(&block), stored.clone())]);
    assert_eq!(f.topics(&blocks), ["hashtx", "rawblock", "hashtx"]);
    assert_eq!(*blocks.reads.lock().unwrap(), [block.hash()]);
    assert_eq!(f.zmq.backlog(), Backlog::default());
}

/// A block that is not read sends nothing and removes its notifier, as Core's notifier returns
/// false and `TryForEachAndRemoveFailed` removes it (`zmqpublishnotifier.cpp:333-337`,
/// `zmqnotificationinterface.cpp:146-157`): it leaves the list, its queued messages are not sent,
/// and its socket share is released. The notifier sharing its address keeps publishing on a socket
/// that stays open; the one alone on its address has its socket closed.
#[test]
fn a_failed_block_read_removes_its_notifier() {
    let (missing, _) = block(Some(5));
    let (block, stored) = block(None);
    let index = Index(HashMap::from([(BlockId(1), missing.hash()), (BlockId(2), block.hash())]));
    let other = "tcp://127.0.0.1:*";
    let argv = [
        format!("-zmqpubhashblock={ADDR}"),
        format!("-zmqpubrawblock={ADDR}"),
        format!("-zmqpubrawblock={other}"),
    ];
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let f = fixture_with(&argv, index, clsig_rule(Network::Regtest));
    let ports: Vec<u16> = f.zmq.notifiers().into_iter().map(port).collect();
    f.zmq.updated_block_tip(BlockId(1), None, false);
    f.zmq.updated_block_tip(BlockId(2), None, false);
    let sink = Recorder {
        ctx: Some(&f.ctx),
        ..Recorder::default()
    };
    f.zmq.stop();
    let ((), lines) =
        zmq_lines(|| f.zmq.run(&sink, &Blocks::with(&[&(Arc::clone(&block), stored)])));
    assert_eq!(lines, ["Error: Can't read block from disk, msg: NotOnDisk"; 2], "each rawblock");
    let sent: Vec<_> = sink
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|(t, a, b, s)| (*t, a.clone(), b.clone(), *s))
        .collect();
    assert_eq!(
        sent,
        [
            ("hashblock", ADDR.to_owned(), reversed(missing.hash().as_bytes()), 0),
            ("hashblock", ADDR.to_owned(), reversed(block.hash().as_bytes()), 1),
        ]
    );
    let released: Vec<_> =
        sink.released.lock().unwrap().iter().map(|a| a.unwrap().port()).collect();
    assert_eq!(released, [ports[1], ports[2]]);
    let listed: Vec<_> =
        f.zmq.notifiers().iter().map(|n| (n.kind().topic(), n.address())).collect();
    assert_eq!(listed, [("hashblock", ADDR)]);
    TcpStream::connect(("127.0.0.1", ports[0])).expect("the shared socket stays open");
    assert!(TcpStream::connect(("127.0.0.1", ports[2])).is_err());
    f.zmq.updated_block_tip(BlockId(2), None, false);
    assert_eq!(f.zmq.backlog().jobs, 1);
    let active = Arc::new(OnceLock::new());
    assert!(active.set(Arc::new(f.zmq)).is_ok());
    assert_eq!(
        getzmqnotifications(active),
        format!(r#"[{{"type":"pubhashblock","address":"{ADDR}","hwm":1000}}]"#)
    );
}

/// The `zmq` category's debug lines `f` logs on this thread.
fn zmq_lines<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    crate::testutil::logged(|m| m.target() == "zmq" && *m.level() == tracing::Level::DEBUG, f)
}

#[test]
fn bodies_hex_reads_as_rpc_hashes() {
    let tx = locked_tx();
    assert_eq!(hex(&reversed_txid(&tx)), text(field(capture(), "islock"), "txid"));
}
