//! MP1a-11: `getrawmempool` and `getmempoolinfo` through the node's command table, over the
//! node's live pool.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future as _;
use std::sync::mpsc;
use std::time::Duration;

use dash_consensus::TxRef;
use dashd_mempool::types::MempoolAcceptResultType;
use dashd_rpc::UniValue;
use dashd_rpc::mempool::MempoolView as _;

use super::mp1a9::{COIN, FEE, PAID, assert_valid, live, mature, pool, spend_to};
use super::*;

fn call(sut: &NodeSut, method: &str, params: &str) -> String {
    sut.rpc(method, params).expect("V runs").unwrap_or_else(|e| panic!("{method}: {e:?}"))
}

fn parse(json: &str) -> Vec<(String, UniValue)> {
    match UniValue::read(json.as_bytes()).expect("JSON") {
        UniValue::Obj(kv) => kv,
        v => panic!("not an object: {}", v.write()),
    }
}

fn txids(json: &str) -> BTreeSet<String> {
    match UniValue::read(json.as_bytes()).expect("JSON") {
        UniValue::Arr(a) => a.iter().map(|v| v.get_str().unwrap().to_owned()).collect(),
        v => panic!("not an array: {}", v.write()),
    }
}

/// A parent and its child in the live pool: the verbose entries carry the pool's sizes, times,
/// heights and package statistics, `depends` and `spentby` link the two, `unbroadcast` follows
/// the pool's set; both shapes list the same txids; `mempool_sequence` moves by one per
/// admission; `getmempoolinfo` reports the pool's figures.
// Core: rpc/mempool.cpp:268-406, :657-704, txmempool.cpp:1984-1988 at v24.0.0
#[test]
fn the_mempool_commands_read_the_live_pool() {
    let dir = tempfile::tempdir().unwrap();
    let (mut sut, _) = live(dir.path(), &[]);
    imported(&mut sut);
    let blocks = mature(&sut, 101);
    let s0 = pool(&sut).read().sequence();
    let empty = format!("{{\"txids\":[],\"mempool_sequence\":{s0}}}");
    assert_eq!(call(&sut, "getrawmempool", "[false, true]"), empty);
    assert_eq!(call(&sut, "getrawmempool", "[true]"), "{}");

    // The parent's first output is a lone `OP_TRUE`, which the child spends with a clean stack.
    let coinbase = TxIn::new(OutPoint::new(blocks[0].txs()[0].txid(), 0), Vec::new().into(), !0);
    let parent = tx(vec![coinbase], &[(PAID - FEE - COIN, &[0x51]), (COIN, &[0x51; 40])]);
    let input = TxIn::new(OutPoint::new(parent.txid(), 0), Vec::new().into(), u32::MAX);
    let child = tx(vec![input], &[(PAID - 2 * FEE - COIN, &[0x51; 40])]);
    let handle = sut.steps.mempool().unwrap().handle();
    assert_valid(&handle.accept(parent.clone(), false).unwrap());
    let s1 = format!("\"mempool_sequence\":{}}}", s0 + 1);
    assert!(call(&sut, "getrawmempool", "[false, true]").ends_with(&s1));
    assert_valid(&handle.accept(child.clone(), false).unwrap());
    pool(&sut).add_unbroadcast_tx(parent.txid());

    let (p, c) = (parent.txid().to_string(), child.txid().to_string());
    let state = pool(&sut);
    let state = state.read();
    assert_eq!(state.sequence(), s0 + 2);
    let entry = |txid| state.entries().get(txid).expect("resident");
    let (pe, ce) = (entry(&parent.txid()), entry(&child.txid()));
    let (vp, vc) = (pe.vsize(), ce.vsize());
    let shared = |e: &dashd_mempool::pool::PoolEntry| {
        format!(
            "{{\"vsize\":{},\"time\":{},\"height\":{}",
            e.vsize(),
            e.metadata().time,
            e.metadata().height
        )
    };
    let want_parent = format!(
        "{},\"descendantcount\":2,\"descendantsize\":{},\"ancestorcount\":1,\"ancestorsize\":{vp},\
         \"fees\":{{\"base\":0.00010000,\"modified\":0.00010000,\"ancestor\":0.00010000,\
         \"descendant\":0.00020000}},\"depends\":[],\"spentby\":[\"{c}\"],\
         \"instantlock\":\"false\",\"unbroadcast\":true}}",
        shared(pe),
        vp + vc
    );
    let want_child = format!(
        "{},\"descendantcount\":1,\"descendantsize\":{vc},\"ancestorcount\":2,\"ancestorsize\":{},\
         \"fees\":{{\"base\":0.00010000,\"modified\":0.00010000,\"ancestor\":0.00020000,\
         \"descendant\":0.00010000}},\"depends\":[\"{p}\"],\"spentby\":[],\
         \"instantlock\":\"false\",\"unbroadcast\":false}}",
        shared(ce),
        vp + vc
    );
    let (usage, max) = (state.dynamic_memory_usage(), state.options().max_size_bytes);
    drop(state);

    let verbose = parse(&call(&sut, "getrawmempool", "[true]"));
    let by_txid: BTreeMap<_, _> = verbose.iter().map(|(k, v)| (k.clone(), v.write())).collect();
    assert_eq!(by_txid.get(&p), Some(&want_parent));
    assert_eq!(by_txid.get(&c), Some(&want_child));
    let listed = txids(&call(&sut, "getrawmempool", "[]"));
    assert_eq!(listed, BTreeSet::from([p.clone(), c.clone()]));
    assert_eq!(by_txid.keys().cloned().collect::<BTreeSet<_>>(), listed);
    let with_sequence = parse(&call(&sut, "getrawmempool", "[false, true]"));
    assert_eq!(txids(&with_sequence[0].1.write()), listed);
    assert_eq!(with_sequence[1].1.write(), (s0 + 2).to_string());

    let info = format!(
        "{{\"loaded\":true,\"size\":2,\"bytes\":{},\"usage\":{usage},\"total_fee\":0.00020000,\
         \"maxmempool\":{max},\"mempoolminfee\":0.00001000,\"minrelaytxfee\":0.00001000,\
         \"instantsendminfee\":0.00001000,\"instantsendlocks\":0,\"unbroadcastcount\":1,\
         \"pendingassetunlocks\":0.00000000}}",
        vp + vc
    );
    assert_eq!(call(&sut, "getmempoolinfo", "[]"), info);
}

/// `loaded` is the pool's load-tried flag: false on the pool step 7 attaches, before the import
/// reaches `LoadMempool`, and true once it has. Without a pool the slot reads a fresh one.
// Core: rpc/mempool.cpp:664, txmempool.cpp:2166-2170, validation.cpp:4995-5000 at v24.0.0
#[test]
fn loaded_turns_true_when_the_import_ends() {
    let dir = tempfile::tempdir().unwrap();
    let (mut sut, _) = live(dir.path(), &[]);
    let fresh = crate::rpc::ChainSlot::default();
    let info = fresh.info();
    assert!(!info.loaded);
    assert_eq!((info.size, fresh.txids_and_sequence()), (0, (Vec::new(), 1)));
    let (send, seen) = mpsc::channel();
    sut.next_before_pool_attach = Some(Box::new(move |pool, _| {
        let slot = crate::rpc::ChainSlot::default();
        slot.attach_mempool(Arc::clone(pool));
        send.send(slot.info().loaded).expect("the test");
    }));
    assert_eq!(sut.restart(Teardown::Clean), 2);
    assert_eq!(seen.try_recv(), Ok(false), "before LoadMempool");
    imported(&mut sut);
    assert!(call(&sut, "getmempoolinfo", "[]").starts_with("{\"loaded\":true,\"size\":0,"));
}

/// Polls `peer` (moving `node`'s mock clock a second a round, for the request and trickle
/// timers) until `done` holds or a frame matches `seen`, which it returns; panics after a minute.
pub(super) fn pump_until(
    node: &crate::node::Node,
    peer: &mut crate::p2p::amb::Peer,
    what: &str,
    mut seen: impl FnMut(&str, &[u8]) -> bool,
    done: impl Fn() -> bool,
) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if peer.poll().iter().any(|(cmd, payload)| seen(cmd.as_str(), payload)) {
            return true;
        }
        if done() {
            return false;
        }
        assert!(std::time::Instant::now() < deadline, "{what}");
        node.clock.set_mocktime(node.clock.mocktime() + 1);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// MP1a-11 1c: P2P runs over the node's pool. Right after startup an announced transaction is
/// requested (`AlreadyHave` is false for one the pool lacks), the `tx` is admitted, and a
/// `cmpctblock` holding it is rebuilt from the pool (`InitData`'s mempool pass) and connected,
/// with no `getblocktxn`. Over P2P's empty pool (`NoTxPool`) the inv is requested too, but the
/// `tx` is dropped unadmitted (`enabled()` is false).
// Core: net_processing.cpp:1990-2011, :4575-4594, :4879-4960, :5162-5270;
// blockencodings.cpp:107-139; init.cpp:2194-2199 at v24.0.0
#[test]
fn a_relayed_tx_is_requested_admitted_and_fills_a_compact_block() {
    use dash_consensus::CoreSerialize as _;
    use dash_num::Hash256;
    use dash_p2p_core::{GetData, Inv, InvType, Inventory};
    use dash_types::Numeric as _;
    use dash_types::codec::BaseCodec as _;
    use dashd_p2p::processing::compact::CompactBlock;

    let p = crate::p2p::amb::regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&p);
    let t0 = genesis.header().time();
    let mut blocks: Vec<Arc<dash_consensus::Block>> = vec![genesis];
    for h in 1..=101 {
        let prev = blocks.last().unwrap().header();
        blocks.push(mine(&p, prev, h, t0 + h, &[(PAID, &[0x51])], vec![]));
    }
    let now = i64::from(t0) + 200;
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let connect = format!("-connect={}", listener.local_addr().unwrap());
    let mocktime = format!("-mocktime={now}");
    let argv = ["-acceptnonstdtxn=1", "-dnsseed=0", "-fixedseeds=0", "-v2transport=0"];
    let node = crate::p2p::amb::node(dir.path(), &[&argv[..], &[&*connect, &*mocktime]].concat());
    let mut peer = crate::p2p::amb::Peer::dialled(&listener, &p, 0, now);
    let v = node.chain().expect("V runs").handle().clone();
    for block in &blocks[1..] {
        let r = v.process_block(Arc::clone(block), true, None, true).recv();
        assert!(r.expect("V replied").state.is_valid());
    }

    let tx = spend_to(&blocks[1], &[0x51; 40]);
    let inv = |txid: TxHash| Inventory::new(InvType::Tx, Hash256::from_lendian(txid.to_lendian()));
    let mut msg = Vec::new();
    Inv::new(vec![inv(tx.txid())]).encode(&mut msg);
    peer.send("inv", &msg);
    let asks = |cmd: &str, payload: &[u8]| {
        cmd == "getdata"
            && GetData::decode(&mut &payload[..])
                .expect("a getdata")
                .inventory()
                .contains(&inv(tx.txid()))
    };
    assert!(pump_until(&node, &mut peer, "the tx was never requested", asks, || false));
    peer.send("tx", &tx.core_serialize());
    let pool = Arc::clone(node.mempool().expect("step 7 built it").pool());
    let admitted = || pool.read().exists(&tx.txid());
    pump_until(&node, &mut peer, "the tx was not admitted", |_, _| false, admitted);

    let tip = blocks.last().unwrap();
    let block = mine(&p, tip.header(), 102, t0 + 102, &[(PAID, &[0x51])], vec![tx.clone()]);
    peer.send("cmpctblock", &CompactBlock::from_block(&block, 7).wire_bytes());
    let connected = || v.tip_watch().get() == Some(block.hash());
    let fetched = |cmd: &str, _: &[u8]| cmd == "getblocktxn";
    assert!(!pump_until(&node, &mut peer, "the block did not connect", fetched, connected));
    assert!(!pool.read().exists(&tx.txid()), "the block removed it");
}

/// MP1a-11 1c, P3's check 4: P2P's adapter over the node's real pool once its admission worker
/// has stopped. The reads answer from the pool as it was, an admission is `no-mempool` and
/// closes the adapter; nothing hangs.
// Core: net_processing.cpp:4959; validation.cpp:4920-4932 at v24.0.0
#[test]
fn p2p_reads_and_admissions_after_the_worker_stops() {
    use dash_consensus::TxValidationResult;
    use dashd_p2p::processing::seams::TxPool as _;

    use crate::p2p::txpool::NodeTxPool;

    let dir = tempfile::tempdir().unwrap();
    let (mut sut, _) = live(dir.path(), &[]);
    imported(&mut sut);
    let blocks = mature(&sut, 102);
    let mempool = Arc::clone(sut.steps.mempool().unwrap());
    let a = spend_to(&blocks[0], &[0x51; 40]);
    assert_valid(&mempool.handle().accept(a.clone(), false).unwrap());
    let p2p = NodeTxPool::new(mempool.handle());
    sut.steps.shutdown();

    assert!(p2p.enabled() && p2p.exists(&a.txid()));
    assert_eq!((p2p.size(), p2p.info_all().len()), (1, 1));
    assert_eq!(p2p.info(&a.txid()).map(|i| i.tx.txid()), Some(a.txid()));
    let b = spend_to(&blocks[1], &[0x51; 40]);
    let mut wait = p2p.accept(b, Some(1));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let std::task::Poll::Ready(result) = std::pin::Pin::new(&mut wait).poll(&mut cx) else {
        panic!("a stopped pool's admission is answered at once");
    };
    assert_eq!(result.validation_result, TxValidationResult::NoMempool);
    assert!(!p2p.enabled(), "closed for good");
}

/// [`live`]'s chain at height 102: block 102 spends the first coinbase to one [`COIN`] for each of
/// `scripts`. Returns those outputs.
fn funded(dir: &Path, scripts: &[Vec<u8>]) -> (NodeSut, Vec<OutPoint>) {
    let (mut sut, _) = live(dir, &[]);
    imported(&mut sut);
    let blocks = mature(&sut, 101);
    let coinbase = TxIn::new(OutPoint::new(blocks[0].txs()[0].txid(), 0), Vec::new().into(), !0);
    let outputs: Vec<_> = scripts.iter().map(|script| (COIN, &script[..])).collect();
    let fund = tx(vec![coinbase], &outputs);
    let (p, tip) = (sut.params.chain.clone(), blocks.last().unwrap().header());
    submit(&sut, &mine(&p, tip, 102, tip.time() + 1, &[(PAID, &[0x51])], vec![fund.clone()]));
    let outputs = (0..scripts.len()).map(|n| OutPoint::new(fund.txid(), n as u32)).collect();
    (sut, outputs)
}

/// How [`Signer::spend`] signs.
#[derive(Clone, Copy, PartialEq)]
enum Signed {
    Low,
    High,
    /// Over another hash.
    Wrong,
}

struct Signer {
    secret: secp256k1::SecretKey,
    pubkey: Vec<u8>,
    hybrid: Vec<u8>,
}

impl Signer {
    fn new() -> Self {
        let secret = secp256k1::SecretKey::from_secret_bytes([0x21; 32]).unwrap();
        let public = secp256k1::PublicKey::from_secret_key(&secret);
        let mut hybrid = public.serialize_uncompressed().to_vec();
        hybrid[0] = 6 + (hybrid[64] & 1);
        Self {
            secret,
            pubkey: public.serialize().to_vec(),
            hybrid,
        }
    }

    /// Spends `coins` (an output, its script and the key to push) to `output`, less [`FEE`]. The
    /// lock time `tag` tells the transaction apart. Returns it and its signatures' cache entries.
    fn spend(
        &self,
        sut: &NodeSut,
        tag: u32,
        coins: &[(OutPoint, Vec<u8>, &[u8])],
        output: &[u8],
        (signed, hash_type): (Signed, u8),
    ) -> (TxRef, Vec<dashd_chainstate::sigcache::CacheEntry>) {
        let build = |script_sigs: &[Vec<u8>]| {
            let inputs = coins.iter().zip(script_sigs);
            Transaction::new(
                1,
                TxType::new(0),
                inputs.map(|(c, s)| TxIn::new(c.0, s.clone().into(), u32::MAX)).collect(),
                vec![TxOut::from_duffs(COIN - FEE * i64::from(tag), output.to_vec().into())],
                tag,
                Vec::new(),
            )
        };
        let unsigned = build(&vec![Vec::new(); coins.len()]);
        let cache = &sut.steps.script_caches().unwrap().sig;
        let (script_sigs, entries): (Vec<_>, Vec<_>) = coins
            .iter()
            .enumerate()
            .map(|(n_in, (_, script, key))| {
                use dash_consensus::script::{push_data, signature_hash};
                let sighash = signature_hash(script, &unsigned, n_in, i32::from(hash_type));
                let mut message = sighash;
                message[0] ^= u8::from(signed == Signed::Wrong);
                let message = secp256k1::Message::from_digest(message);
                let sig = secp256k1::ecdsa::sign(message, &self.secret);
                let mut sig = sig.serialize_der().to_vec();
                if signed == Signed::High {
                    sig = high_s(&sig);
                }
                let entry = cache.entry(&sighash, key, &sig);
                sig.push(hash_type);
                let mut script_sig = Vec::new();
                push_data(&mut script_sig, &sig);
                push_data(&mut script_sig, key);
                (script_sig, entry)
            })
            .unzip();
        (Arc::new(Tx::new(build(&script_sigs))), entries)
    }
}

/// `sig` with the group order less its `s`.
fn high_s(sig: &[u8]) -> Vec<u8> {
    let compact = dash_consensus::script::parse_der_lax(sig).unwrap();
    let s = secp256k1::SecretKey::from_secret_bytes(compact[32..].try_into().unwrap()).unwrap();
    let int = |bytes: &[u8]| {
        let sign = if bytes[0] >= 0x80 {
            vec![0]
        } else {
            Vec::new()
        };
        [vec![2, (bytes.len() + sign.len()) as u8], sign, bytes.to_vec()].concat()
    };
    let body = [int(&compact[..32]), int(&s.negate().to_secret_bytes())].concat();
    [vec![0x30, body.len() as u8], body].concat()
}

fn p2pkh(key: &[u8]) -> Vec<u8> {
    [&[0x76, 0xa9, 20], &dash_consensus::hash::hash160(key)[..], &[0x88, 0xac]].concat()
}

/// The admission reads the list it is given: with a wrong signature's entry in it the transaction
/// is accepted, and without it, or in the next admission, a wrong signature is refused.
#[test]
fn an_admission_reads_its_own_verified_list_only() {
    let signer = Signer::new();
    let script = p2pkh(&signer.pubkey);
    let dir = tempfile::tempdir().unwrap();
    let (sut, coins) = funded(dir.path(), &vec![script.clone(); 2]);
    let handle = sut.steps.mempool().unwrap().handle();
    let spend = |n: usize, tag| {
        let coin = (coins[n], script.clone(), &signer.pubkey[..]);
        signer.spend(&sut, tag, &[coin], &[0x51; 40], (Signed::Wrong, 1))
    };
    let (first, entries) = spend(0, 1);
    let refused = |tx: &TxRef| {
        let result = handle.accept_async(Arc::clone(tx), None).recv().unwrap();
        assert_eq!(result.result_type, MempoolAcceptResultType::Invalid);
        assert!(result.reason.contains("script-verify-flag"), "{result:?}");
    };
    refused(&first);
    let list = dashd_chainstate::sigcache::VerifiedSigs::of(entries);
    let result = handle.accept_verified_async(Arc::clone(&first), None, list).recv().unwrap();
    assert_eq!(result.result_type, MempoolAcceptResultType::Valid, "{result:?}");
    let second = spend(1, 2).0;
    refused(&second);
    let has = |tx: &TxRef| {
        (0..1_000).find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            handle.try_exists(&tx.txid())
        })
    };
    assert_eq!([has(&first), has(&second)], [Some(true), Some(false)]);
}

/// What a run of the series below leaves behind.
#[derive(Debug, PartialEq)]
struct Left {
    results: Vec<(u32, dashd_p2p::processing::seams::AcceptResult)>,
    sent: Vec<(String, Vec<u8>)>,
    relayed: BTreeSet<TxHash>,
    pool: Vec<TxHash>,
    sequence: u64,
    orphans: usize,
    rejected: Vec<bool>,
    cached: Vec<(u32, bool)>,
    score: i32,
    disconnected: bool,
}

/// One peer's burst through the P2P processor and the node's pool, with the look-ahead and
/// without: valid spends, a conflict, encodings only policy refuses, another script, an orphan
/// and its parent, a wrong signature that ends the connection and a transaction behind it. The
/// answers, the messages, the pool, the filters and the signature cache end the same.
#[test]
fn a_burst_ends_the_same_with_and_without_the_look_ahead() {
    use dash_consensus::CoreSerialize as _;
    use dash_num::Hash256;
    use dash_p2p::{ConnectionType, Permissions};
    use dash_p2p_core::{Inv, InvType, Inventory};
    use dash_types::Numeric as _;
    use dash_types::codec::BaseCodec as _;
    use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
    use dashd_p2p::sim::txpool::{Did, LookAheadPool};
    use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimPeer};
    use dashd_p2p::{ProcessorOptions, Registry, Seams};

    use crate::p2p::txpool::NodeTxPool;

    let signer = Signer::new();
    let own = p2pkh(&signer.pubkey);
    let hybrid = p2pkh(&signer.hybrid);
    let other = [&[0x75, 33], &signer.pubkey[..], &[0xac]].concat();
    let mut scripts = vec![own.clone(); 16];
    scripts.extend([hybrid.clone(), other.clone()]);
    let run = |look_ahead: bool| {
        let dir = tempfile::tempdir().unwrap();
        let (sut, coins) = funded(dir.path(), &scripts);
        let mempool = Arc::clone(sut.steps.mempool().unwrap());
        let coin = |n: usize| {
            let key = if n == 16 {
                &signer.hybrid
            } else {
                &signer.pubkey
            };
            (coins[n], scripts[n].clone(), &key[..])
        };
        let plain = [0x51; 40];
        let spend = |tag, n, how| signer.spend(&sut, tag, &[coin(n)], &plain, how);
        let ok = (Signed::Low, 0x01);
        let parent = signer.spend(&sut, 14, &[coin(11)], &own, ok);
        let child = (OutPoint::new(parent.0.txid(), 0), own.clone(), &signer.pubkey[..]);
        let series = [
            spend(1, 0, ok),
            spend(2, 1, ok),
            signer.spend(&sut, 3, &[coin(2), coin(3)], &plain, ok),
            spend(4, 17, ok),
            spend(5, 0, ok),
            spend(6, 4, (Signed::Low, 0x81)),
            spend(7, 5, ok),
            spend(8, 6, (Signed::High, 0x01)),
            spend(9, 7, ok),
            spend(10, 8, ok),
            spend(11, 16, ok),
            spend(12, 9, ok),
            spend(13, 10, ok),
            signer.spend(&sut, 15, &[child], &plain, ok),
            parent,
            spend(16, 12, ok),
            spend(17, 13, ok),
            spend(18, 14, (Signed::Wrong, 0x01)),
            spend(19, 15, ok),
        ];
        let pool = NodeTxPool::new(mempool.handle());
        let caches = sut.steps.script_caches().cloned();
        let ahead = LookAheadPool::new(
            Arc::new(if look_ahead {
                pool.with_look_ahead(caches.clone())
            } else {
                pool
            }),
            None,
        );
        let params = Arc::new(sut.params.chain.clone());
        let id = local_identity(&params, &IdentityOptions::new()).unwrap();
        let seams = Seams {
            txpool: Arc::new(ahead.clone()),
            ..Seams::default()
        };
        let options = ProcessorOptions::default();
        let mut sim = Sim::with(params, id, options, Registry::new(), seams, |_| {});
        sim.chain.set_ibd(false);
        ahead.bind(&sim.shared);
        let peers = [1, 2].map(|n| {
            let p = sim.connect(n, ConnectionType::OutboundFullRelay, Permissions::NONE);
            sim.handshake(&p, PeerVersionMsg::v24(SIM_START));
            p
        });
        let settle = |sim: &mut Sim| assert!((0..200).any(|_| !sim.pass()), "the loop settles");
        let inventory =
            |t: &TxRef| Inventory::new(InvType::Tx, Hash256::from_lendian(t.txid().to_lendian()));
        let mut raw = Vec::new();
        Inv::new(series.iter().map(|(t, _)| inventory(t)).collect()).encode(&mut raw);
        sim.admitted(&peers[0], "inv", raw).unwrap();
        sim.clock.advance(Duration::from_secs(3));
        sim.pass();
        let frames: Vec<_> = series.iter().map(|(t, _)| ("tx", t.core_serialize())).collect();
        sim.deliver(&peers[0], &frames);
        settle(&mut sim);
        sim.clock.advance(Duration::from_secs(60));
        settle(&mut sim);
        let sent = |p: &SimPeer| sim.sent(p).into_iter().map(|(c, b)| (c.as_str().to_owned(), b));
        let relayed = sent(&peers[1])
            .filter(|(cmd, _)| cmd == "inv")
            .flat_map(|(_, b)| Inv::decode(&mut &b[..]).unwrap().inventory().to_vec())
            .map(|inv| TxHash::from_lendian(inv.inv_hash().to_lendian()))
            .collect();
        let logic = sim.lp.logic();
        let cache = caches.unwrap();
        let left = Left {
            results: ahead.results(),
            sent: sent(&peers[0]).filter(|(cmd, _)| cmd != "ping").collect(),
            relayed,
            pool: mempool.pool().read().entries().keys().copied().collect(),
            sequence: mempool.pool().read().sequence(),
            orphans: logic.tx_orphans.size(),
            rejected: series
                .iter()
                .map(|(t, _)| logic.recent_rejects.contains(&t.txid().to_lendian()))
                .collect(),
            cached: series
                .iter()
                .flat_map(|(t, entries)| entries.iter().map(|entry| (t.lock_time(), *entry)))
                .map(|(tag, entry)| (tag, cache.sig.cache().contains(entry, false)))
                .collect(),
            score: sim
                .shared
                .with_state(peers[0].handle.id(), |s| s.misbehavior().0)
                .unwrap_or_default(),
            disconnected: peers[0].handle.disconnect_requested(),
        };
        (left, ahead.take_did())
    };
    let ((without, plain), (with, looked)) = (run(false), run(true));
    assert_eq!(with, without);
    let order: Vec<_> = with.results.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(order, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 14, 15, 16, 17, 18]);
    let refused: Vec<_> = with
        .results
        .iter()
        .filter(|(_, r)| r.result_type != dashd_p2p::processing::seams::AcceptResultType::Valid)
        .map(|(tag, r)| (*tag, r.reason.split(' ').next().unwrap()))
        .collect();
    let want = [
        (5, "txn-mempool-conflict"),
        (8, "non-mandatory-script-verify-flag"),
        (11, "non-mandatory-script-verify-flag"),
        (15, "bad-txns-inputs-missingorspent"),
        (18, "mandatory-script-verify-flag-failed"),
    ];
    assert_eq!(refused, want);
    assert!(with.disconnected);
    assert_eq!(with.relayed.len(), 14);
    let uncached: Vec<_> =
        with.cached.iter().filter(|(_, hit)| !hit).map(|(tag, _)| *tag).collect();
    assert_eq!(uncached, [5, 18, 19], "the mandatory check caches what only policy refuses");

    assert!(plain.iter().all(|did| matches!(did, Did::Accept(_))), "{plain:?}");
    let ahead: Vec<_> = looked
        .iter()
        .filter_map(|did| match did {
            Did::AcceptAhead(tag, steps) => Some((*tag, *steps)),
            _ => None,
        })
        .collect();
    let want = [3, 4, 5, 6, 8, 9, 11, 12, 15, 14, 17, 18].map(|tag| {
        let inputs = if tag == 3 {
            2
        } else {
            1
        };
        (tag, inputs)
    });
    assert_eq!(ahead, want);
    assert_eq!(looked.last(), Some(&Did::Step(19)));
}

/// `savemempool` through the SUT's command table writes the SUT's own network file.
// Core: v24.0.2 src/rpc/mempool.cpp:735-743, src/node/mempool_persist_args.cpp:18-21
#[test]
fn savemempool_writes_the_suts_network_file() {
    let dir = tempfile::tempdir().unwrap();
    let (mut sut, _) = live(dir.path(), &[]);
    imported(&mut sut);
    let path = dir.path().join("regtest").join("mempool.dat");
    let reply: serde_json::Value = serde_json::from_str(&call(&sut, "savemempool", "[]")).unwrap();
    assert_eq!(reply, serde_json::json!({ "filename": path.to_str().unwrap() }));
    assert!(path.is_file());
}
