//! O15-4's forced divergence (US-NODE-22). rdashd built with `planted-bugs` takes the recorded
//! `feature_llmq_chainlocks` run by `submitblock` with a height plant at a block the run
//! ChainLocks: `RejectConnectAtHeight` fails it in ConnectBlock, `RejectAcceptAtHeight` in
//! AcceptBlock. The run's own ChainLock on that block, as a later coinbase carries it, then comes
//! over the scripted P2P peer (inv, the node's getdata, clsig) once a signed spork 19 has turned
//! ChainLocks on. The node trips once: the concise `getblockchaininfo.warnings`, one
//! `-alertnotify` line, the marker and the first bundle, whose block data follows the stage.
//! Restarted, it is latched from the marker before any ChainLock; the ChainLock redelivered
//! gives exactly one more alert, with no new marker and no new bundle. The same run unplanted
//! takes the block and the ChainLock and stays clean.
//!
//! Step 5, offline: the O15 shadow compares Core's own StateDigest recording of the run
//! (`feature_llmq_chainlocks` node0's final chain, as O15-1's test (a) reads it, with its goldens
//! as the recorded peer's enrichment) with the run's `-statedigestlog`, settled by the ChainLock at
//! h, rdashd's status taken after the trip.
#![cfg(unix)]

mod common;
#[path = "tripwire/peers.rs"]
mod peers;
#[path = "tripwire/signing.rs"]
mod signing;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::mine::parse_hex;
use common::peer::Peer;
use common::recorded::{RecordedRun, recorded_run};
use common::*;
use dash_conformance::digest::store::Records;
use dash_conformance::shadow::alarm::{Class, Crit};
use dash_conformance::shadow::settle::ChainLock;
use dash_conformance::shadow::{Config, NodeStatus, PeerStatus, RecordedPeer, Shadow};
use dash_evo::BlsCtx;
use dash_evo::locks::{ClsigHashSchemes, clsig_hash};
use dash_evo::spork::{SigForm, SporkId, core_bytes, sign};
use dash_num::Hash256;
use dash_p2p_core::{ClSig, Inv, InvType, Inventory};
use dash_pkc::bls::BlsSigBytes;
use dash_pkc::ecdsa::EcdsaSkBytes;
use dash_statedigest::Record;
use dash_statedigest::compare::Projector;
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;
use serde_json::Value as Json;

const RUN: &str = "feature_llmq_chainlocks";
const PLANT: &str = "RDASHD_ST3B_PLANT";
const PLANT_HEIGHT: &str = "RDASHD_ST3B_PLANT_HEIGHT";
/// Core's functional-test key, regtest's spork signer (`dashd-node/src/sut.rs`).
const SPORK_KEY: &str = "cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";
const TRIP: &str = "Warning: This node disagrees with the ChainLocked chain at height ";

/// The run's last CbTx ChainLock: the locked height and the `clsig` for it.
struct Lock {
    height: usize,
    clsig: ClSig,
}

/// The run, with the mock time just after its last block and its last CbTx ChainLock.
struct Chain {
    run: RecordedRun,
    mocktime: i64,
    lock: Lock,
}

impl Chain {
    fn open() -> Chain {
        let run = recorded_run(RUN);
        let blocks: Vec<_> = run
            .blocks
            .iter()
            .map(|b| {
                let bytes = parse_hex(b);
                dash_consensus::primitives::decode_block(&mut &bytes[..])
                    .expect("a block")
                    .into_value()
            })
            .collect();
        let mocktime = i64::from(blocks.last().expect("blocks").header().raw().time()) + 60;
        // CbTx v3: version, height, two merkle roots, the height diff, the signature.
        let lock = (1..=blocks.len())
            .rev()
            .find_map(|at| {
                let payload = blocks[at - 1].txs()[0].to_mutable().extra_payload().clone();
                if payload.len() < 167 || u16::from_le_bytes([payload[0], payload[1]]) < 3 {
                    return None;
                }
                let sig: [u8; 96] = payload[71..167].try_into().expect("96 bytes");
                let height = at - 1 - usize::from(payload[70]);
                (sig != [0; 96]).then(|| Lock {
                    height,
                    clsig: ClSig::new(
                        i32::try_from(height).unwrap(),
                        blocks[height - 1].hash(),
                        BlsSigBytes::from(sig),
                    ),
                })
            })
            .expect("a CbTx ChainLock");
        Chain {
            run,
            mocktime,
            lock,
        }
    }

    fn hash(&self) -> &str {
        self.run.hash(self.lock.height)
    }
}

/// rdashd on the run's chain arguments, listening for the scripted peer.
struct Rdashd {
    rpc: RpcNode,
    p2p: u16,
}

impl Rdashd {
    fn start(home: &Path, datadir: &Path, chain: &Chain, plant: Option<&str>) -> Rdashd {
        let mocktime = format!("-mocktime={}", chain.mocktime);
        let alert = format!("-alertnotify=echo %s >> {}", sh_quote(&alerts(home)));
        let height = chain.lock.height.to_string();
        let (mut before, mut lost) = (|_| {}, |_: &Running| {});
        let race = P2pRace {
            package: "rdashd",
            before: &mut before,
            lost: &mut lost,
        };
        let started = try_start_on_free_ports(
            datadir,
            free_port,
            |rpc, p2p| {
                let rpcport = format!("-rpcport={rpc}");
                let bind = format!("-bind=127.0.0.1:{}", p2p.expect("a P2P port"));
                let mut args = chain.run.args();
                args.extend([
                    "-printtoconsole=0",
                    "-assumevalid=0",
                    "-connect=0",
                    "-listen=1",
                    "-discover=0",
                    "-dnsseed=0",
                    "-fixedseeds=0",
                    "-listenonion=0",
                    "-upnp=0",
                    "-natpmp=0",
                    "-v2transport=0",
                    "-statedigestlog=digest.jsonl",
                    &mocktime,
                    &alert,
                    &bind,
                    &rpcport,
                ]);
                let mut cmd = regtest(home, datadir, &args);
                cmd.env_remove(PLANT).env_remove(PLANT_HEIGHT);
                if let Some(plant) = plant {
                    cmd.env(PLANT, plant).env(PLANT_HEIGHT, &height);
                }
                cmd
            },
            Some(race),
        );
        let (node, port, p2p) = started.unwrap_or_else(|(port, out)| {
            panic!("the node exited ({}) during init on port {port}: {}", out.status, stderr(&out))
        });
        Rdashd {
            rpc: RpcNode {
                node,
                port,
                datadir: datadir.to_owned(),
            },
            p2p: p2p.expect("a P2P port"),
        }
    }

    fn json(&self, method: &str, params: &str) -> Json {
        serde_json::from_str(self.rpc.call(method, params).result()).expect("JSON")
    }

    fn submit(&self, chain: &Chain, height: usize) -> String {
        let block = &chain.run.blocks[height - 1];
        self.rpc.call("submitblock", &format!(r#"["{block}"]"#)).result().to_owned()
    }

    fn warnings(&self) -> String {
        self.json("getblockchaininfo", "[]")["warnings"].as_str().expect("warnings").to_owned()
    }

    /// Spork 19 signed by the regtest spork key at the mock time, over `peer`, until `spork show`
    /// reads it.
    fn chainlocks_on(&self, peer: &mut Peer, chain: &Chain) {
        let (sk, _) = EcdsaSkBytes::from_wif(SPORK_KEY).expect("the spork key's WIF");
        let key = secp256k1::SecretKey::from_secret_bytes(*sk.to_bytes()).expect("a key");
        // Regtest signs the message form (spork.cpp:287-312 at v24.0.2).
        let id = SporkId::SPORK_19_CHAINLOCKS_ENABLED;
        let spork = sign(id, 0, chain.mocktime, &key, sk.is_compressed(), SigForm::Message);
        peer.send("spork", core_bytes(&spork));
        wait_until("spork 19 on", || {
            peer.answer();
            self.json("spork", r#"["show"]"#)["SPORK_19_CHAINLOCKS_ENABLED"] == 0
        });
    }

    /// The lock announced by `inv`, sent on the node's `getdata` (an unrequested `clsig` is
    /// refused), then a ping barrier.
    fn deliver(&self, peer: &mut Peer, lock: &Lock) {
        let hash = clsig_hash(&lock.clsig, ClsigHashSchemes::both(BlsCtx::BASIC)).expect("a hash");
        let asked = |p: &Peer| {
            p.requests.iter().filter(|r| r.inv_type == InvType::ClSig && r.hash == hash).count()
        };
        let before = asked(peer);
        let inv = Inventory::new(InvType::ClSig, Hash256::from_lendian(hash));
        let mut buf = Vec::new();
        Inv::new(vec![inv]).encode(&mut buf);
        peer.send("inv", buf);
        peer.answer_until("the clsig's getdata", 60, |p| asked(p) > before);
        let mut buf = Vec::new();
        lock.clsig.encode(&mut buf);
        peer.send("clsig", buf);
        peer.sync_with_ping();
    }

    fn stop(self) {
        self.rpc.stop();
    }
}

fn alerts(home: &Path) -> PathBuf {
    home.join("alerts.txt")
}

fn alert_lines(home: &Path) -> usize {
    std::fs::read_to_string(alerts(home)).map_or(0, |t| t.lines().count())
}

fn divergence(datadir: &Path) -> PathBuf {
    net(datadir).join("divergence")
}

fn entries(dir: &Path) -> BTreeSet<String> {
    let names = std::fs::read_dir(dir).map(|d| d.map(|e| e.unwrap().file_name()));
    names.map(|n| n.map(|n| n.into_string().unwrap()).collect()).unwrap_or_default()
}

fn records(path: &Path) -> Vec<Record> {
    Records::open(path).unwrap().map(|r| r.unwrap().1).collect()
}

fn write_records(path: &Path, records: &[Record]) {
    let mut bytes = Vec::new();
    for r in records {
        r.encode(&mut bytes);
    }
    std::fs::write(path, bytes).unwrap();
}

/// What one shadow poll found: its CRIT alarms, sorted, with their heights, and the checkpoint
/// height its comparison reached.
#[derive(Debug, PartialEq)]
struct Shadowed {
    crits: Vec<(Crit, Option<i64>)>,
    checkpoint: Option<i64>,
}

/// Step 5: one shadow poll over Core's node0 recording (left) and rdashd's `-statedigestlog` at
/// `right` (right), the peer settled by the ChainLock at h, rdashd's status from `node` now.
fn shadow(chain: &Chain, right: &Path, node: &Rdashd, out: &Path) -> Shadowed {
    let core = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/statedigest/regtest-v24")
        .join(RUN)
        .join("node0");
    // Node0's final chain: its header, then the record that connected each block of it.
    let recorded = records(&core.join("digest.jsonl.zst"));
    let mut projector = Projector::new();
    for (i, r) in recorded.iter().enumerate() {
        projector.feed(i + 1, r).unwrap();
    }
    let header = recorded.iter().find(|r| matches!(r, Record::Header(_))).expect("a header");
    let mut left = vec![header.clone()];
    left.extend(projector.chain().iter().map(|s| recorded[s.at - 1].clone()));
    std::fs::create_dir_all(out).unwrap();
    write_records(&out.join("left.jsonl"), &left);
    write_records(&out.join("right.jsonl"), &records(right));

    let h = i64::try_from(chain.lock.height).unwrap();
    let settled = ChainLock {
        h,
        hash: chain.hash().to_owned(),
    };
    let status = PeerStatus {
        index_height: h,
        headers: h,
        chainlock: Some(settled),
    };
    let peer = RecordedPeer::open(status, &core.join("golden.jsonl.zst")).unwrap();
    let best = node.json("getbestchainlock", "[]");
    let rdashd = NodeStatus {
        warnings: node.warnings(),
        chainlock: best["blockhash"].as_str().map(|hash| ChainLock {
            h: best["height"].as_i64().expect("a height"),
            hash: hash.to_owned(),
        }),
    };
    let config = Config {
        left: out.join("left.jsonl"),
        right: out.join("right.jsonl"),
        out: out.join("state"),
    };
    let now = u64::try_from(chain.mocktime).unwrap();
    let mut shadow = Shadow::open(config, now).unwrap();
    shadow.poll(&peer, &rdashd, now, 100_000).unwrap();
    eprintln!("shadow alarms: {:#?}", shadow.state.alarms);
    let mut crits: Vec<_> = shadow
        .state
        .alarms
        .iter()
        .filter_map(|a| match a.class {
            Class::Crit(c) => Some((c, a.h)),
            Class::Warn(_) => None,
        })
        .collect();
    crits.sort();
    Shadowed {
        crits,
        checkpoint: shadow.state.checkpoint.map(|cp| cp.h),
    }
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// One planted run: the trip, the shadow's CRITs over it (`expected` at h), then the restart and
/// the redelivery. `stage` is the plant's rejection stage; only a Connect bundle keeps
/// `block.dat`.
fn forced_divergence(plant: &str, stage: &str, expected: fn(i64) -> Vec<(Crit, Option<i64>)>) {
    let block_data = stage == "Connect";
    let chain = Chain::open();
    let h = chain.lock.height;
    let hash = chain.hash().to_owned();
    let episode = format!("T1-{h}-{}", &hash[..12]);
    let (home, datadir) = home_and_datadir();
    let node = Rdashd::start(home.path(), &datadir, &chain, Some(plant));
    let log = read(&debug_log(&datadir));
    assert!(log.contains(&format!("ST3b: planted bug {plant} armed at height {h}\n")), "{plant}");

    for height in 1..h {
        assert_eq!(node.submit(&chain, height), "null", "block {height}");
    }
    assert_eq!(node.submit(&chain, h), r#""bad-planted""#, "block {h}");
    assert_eq!(node.json("getbestblockhash", "[]"), chain.run.hash(h - 1), "the tip stays");
    let clean = node.warnings();
    assert!(!clean.contains(TRIP), "{clean}");
    // §3.6's evidence, before the trip. ConnectTip's line and the digest log's `R` record name the
    // block; AcceptBlock's line names none (as Core's), so `getchaintips` ties it to the block.
    let logs = [read(&net(&datadir).join("digest.jsonl")), read(&debug_log(&datadir))];
    let planted: Vec<_> =
        logs.iter().flat_map(|l| l.lines()).filter(|l| l.contains("bad-planted")).collect();
    let named = planted.iter().filter(|l| l.contains(&hash)).count();
    if block_data {
        assert_eq!(named, 2, "ConnectTip's line and the R record at {hash}: {planted:#?}");
    } else {
        assert!(planted.iter().any(|l| l.ends_with("AcceptBlock: bad-planted")), "{planted:#?}");
        let tips = node.json("getchaintips", "[]");
        let tip = tips.as_array().expect("tips").iter().find(|t| t["hash"] == hash.as_str());
        assert_eq!(tip.map(|t| &t["status"]), Some(&Json::from("invalid")), "{tips}");
    }

    let mut peer = Peer::dial(node.p2p);
    node.chainlocks_on(&mut peer, &chain);
    node.deliver(&mut peer, &chain.lock);
    wait_until("the alert", || alert_lines(home.path()) == 1);
    let warning = node.warnings();
    let reason = format!("{TRIP}{h} (");
    assert!(warning.starts_with(&reason), "{warning}");
    let dir = divergence(&datadir);
    assert!(warning.ends_with(&format!("see {}/.", dir.display())), "{warning}");

    // The marker, then the first bundle, whose writer runs detached.
    let marker = format!("latch-0-{episode}.json");
    let bundle = format!("{h}-{}-0-1", &hash[..12]);
    wait_until("the bundle", || dir.join(&bundle).join("info.json").exists());
    assert_eq!(
        entries(&dir),
        BTreeSet::from([bundle.clone(), marker.clone()]),
        "{}",
        dir.display()
    );
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(&marker)), 0o600);
    assert_eq!(mode(&dir.join(&bundle)), 0o700);
    let stored: Json = serde_json::from_str(&read(&dir.join(&marker))).expect("the marker");
    assert_eq!(stored["episode"], episode.as_str());
    assert_eq!(stored["stage"], stage);
    assert_eq!(stored["hash"], hash.as_str());
    assert_eq!(stored["height"], h);
    let files = entries(&dir.join(&bundle));
    for f in ["info.json", "clsig.hex", "reason.txt", "digest-tail.jsonl", "chaintips.json"] {
        assert!(files.contains(f), "{f}: {files:?}");
    }
    let info: Json = serde_json::from_str(&read(&dir.join(&bundle).join("info.json"))).unwrap();
    assert_eq!(info["stage"], stage);
    // The ChainLock's signature, the message's last 96 bytes.
    let mut clsig = Vec::new();
    chain.lock.clsig.encode(&mut clsig);
    let sig = common::mine::hex(&clsig[clsig.len() - 96..]);
    assert_eq!(read(&dir.join(&bundle).join("clsig.hex")), sig);
    assert_eq!(files.contains("block.dat"), block_data, "{files:?}");
    if !block_data {
        assert!(!files.contains("undo.dat"), "{files:?}");
    }
    let tripped = entries(&dir);

    // Step 5: the shadow over the planted run compares through h - 1 and raises `expected`.
    let right = net(&datadir).join("digest.jsonl");
    let shadowed = shadow(&chain, &right, &node, &home.path().join("shadow"));
    let at = i64::try_from(h).unwrap();
    let want = Shadowed {
        crits: expected(at),
        checkpoint: Some(at - 1),
    };
    assert_eq!(shadowed, want, "{plant}");
    drop(peer);
    node.stop();

    // r1: latched from the marker at startup; r2: the redelivery alerts once, with no new marker
    // and no new bundle.
    let node = Rdashd::start(home.path(), &datadir, &chain, Some(plant));
    let restarted = node.warnings();
    assert!(restarted.starts_with(&reason), "{restarted}");
    let mut peer = Peer::dial(node.p2p);
    node.chainlocks_on(&mut peer, &chain);
    node.deliver(&mut peer, &chain.lock);
    wait_until("the redelivery's alert", || alert_lines(home.path()) == 2);
    peer.sync_with_ping();
    assert_eq!(entries(&dir), tripped, "no new marker or bundle");
    drop(peer);
    node.stop();
    let alerted = read(&alerts(home.path()));
    let alerted: Vec<_> = alerted.lines().collect();
    assert_eq!(alerted.len(), 2, "{alerted:#?}");
    assert!(alerted[0].starts_with(&reason), "the trip's warning: {alerted:#?}");
    let again = format!("ChainLock divergence redelivered: T1 at height {h} (block {hash}");
    assert!(alerted[1].starts_with(&again), "{alerted:#?}");
}

#[test]
fn the_connect_plant_trips_with_block_data_and_alerts_once_on_redelivery() {
    // D2 and D6 at h from the digest log's `R` record; D3 from the warning, at rdashd's tip.
    forced_divergence("RejectConnectAtHeight", "Connect", |h| {
        vec![(Crit::D2, Some(h)), (Crit::D3, Some(h - 1)), (Crit::D6, Some(h))]
    });
}

#[test]
fn the_accept_plant_trips_without_block_data_and_alerts_once_on_redelivery() {
    // AcceptBlock's rejection writes no digest record, so the shadow sees only the warning.
    forced_divergence("RejectAcceptAtHeight", "Accept", |h| vec![(Crit::D3, Some(h - 1))]);
}

#[test]
fn an_unplanted_node_takes_the_chainlocked_block_and_stays_clean() {
    let chain = Chain::open();
    let h = chain.lock.height;
    let (home, datadir) = home_and_datadir();
    let node = Rdashd::start(home.path(), &datadir, &chain, None);
    for height in 1..=h {
        assert_eq!(node.submit(&chain, height), "null", "block {height}");
    }
    let mut peer = Peer::dial(node.p2p);
    node.chainlocks_on(&mut peer, &chain);
    node.deliver(&mut peer, &chain.lock);
    wait_until("the ChainLock", || {
        node.rpc.call("getbestchainlock", "[]").result().contains(chain.hash())
    });
    let warnings = node.warnings();
    assert!(!warnings.contains(TRIP), "{warnings}");
    assert!(!divergence(&datadir).exists());
    // Step 5: the same shadow compares through h and raises no CRIT.
    let right = net(&datadir).join("digest.jsonl");
    let shadowed = shadow(&chain, &right, &node, &home.path().join("shadow"));
    let want = Shadowed {
        crits: Vec::new(),
        checkpoint: Some(i64::try_from(h).unwrap()),
    };
    assert_eq!(shadowed, want);
    drop(peer);
    node.stop();
    assert_eq!(alert_lines(home.path()), 0);
    assert!(!read(&debug_log(&datadir)).contains("ChainLock divergence"));
}
