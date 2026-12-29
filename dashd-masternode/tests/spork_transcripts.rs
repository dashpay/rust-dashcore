//! Spork transcript equality with dashd v24.0.0 (SP0; `sporks-serve` with v24.0.3): each fixture
//! under `tests/fixtures/dashd-v24/` (`contrib/node/sp0-transcripts/capture.py`; provenance in the
//! directory's `PROVENANCE.md`) replayed by [`dashd_p2p::sim::transcript`] against a node whose
//! registry holds SP0's [`SporkHandler`].
//!
//! dashd's `inv`s of sporks are compared too: `RelayInv`'s, which P5a's tracker and relay
//! complete (P5a D13), and the announcement at `verack` (Core a56ed47c98a, BL-732). The sporks
//! the node signs (`sporkupdate`) are compared byte for byte, so the signatures are Core's
//! (RFC 6979 nonces).

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

use dash_clock::{AdjustedTime, Clock, NodeSeconds};
use dash_evo::spork::{Processed, SporkId, id_by_name, spork_hash};
use dash_num::Hash256;
use dash_p2p::ConnectionType;
use dash_p2p::conn::Permissions;
use dash_p2p_core::{InvType, Inventory, Spork};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_types::Numeric;
use dash_types::codec::BaseCodec;
use dashd_masternode::sporks::{SporkHandler, SporkManager};
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::logic::ProcessorOptions;
use dashd_p2p::sim::transcript::{Hooks, replay};
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, VirtualClock};
use dashd_p2p::{Registry, Seams};

mod common;

/// The sim's clock as the adjusted time, with no peer offsets; the sim makes the clock after the
/// registry, so it is set once the sim exists.
#[derive(Default)]
struct SimTime(OnceLock<Arc<VirtualClock>>);

impl AdjustedTime for SimTime {
    fn now(&self) -> NodeSeconds {
        self.0.get().expect("the sim's clock").node_now()
    }
}

struct SporkHooks(Arc<SporkManager>);

impl Hooks for SporkHooks {
    fn input(&mut self, sim: &mut Sim, f: &[&str]) -> bool {
        if f[0] != "sporkupdate" {
            return false;
        }
        let id = id_by_name(f[1]).expect("a spork name");
        let hash =
            self.0.update_spork(id, f[2].parse().unwrap()).expect("the node is the spork signer");
        // The RPC relays what it signed (rpc/misc.cpp `sporkupdate`).
        sim.shared.relay_inv(&Inventory::new(InvType::Spork, Hash256::from_lendian(hash)));
        true
    }
}

/// A regtest node whose registry holds SP0's handler; with the spork key if `signer`.
fn node(signer: bool) -> (Sim, Arc<SporkManager>) {
    let p = Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let id = local_identity(&p, &IdentityOptions::new()).unwrap();
    let time = Arc::new(SimTime::default());
    let sporks = Arc::new(SporkManager::new(&p, Arc::clone(&time) as _));
    if signer {
        sporks.set_priv_key(common::REGTEST_WIF).unwrap();
    }
    let mut registry = Registry::new();
    registry.register(Box::new(SporkHandler::new(Arc::clone(&sporks))));
    let sim = Sim::with(p, id, ProcessorOptions::default(), registry, Seams::default(), |cfg| {
        // dashd's default `-peertimeout` (`sim` departs from it).
        cfg.peer_timeout = 60;
    });
    assert!(time.0.set(Arc::clone(&sim.clock)).is_ok(), "one clock");
    (sim, sporks)
}

fn run(name: &str, signer: bool) {
    let path = format!("{}/tests/fixtures/dashd-v24/{name}.txt", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (sim, sporks) = node(signer);
    replay(name, &text, sim, &mut SporkHooks(sporks));
}

#[test]
fn sporks_serve() {
    run("sporks-serve", true);
}

#[test]
fn sporks_receive() {
    run("sporks-receive", false);
}

#[test]
fn handshake_sporks_matches_dashd_v24_final() {
    let fixture = include_str!("../../dashd-p2p/tests/fixtures/dashd-v24/handshake-sporks.txt");
    let (sim, sporks) = node(true);
    replay("handshake-sporks", fixture, sim, &mut SporkHooks(sporks));
}

/// The `inv`s `peer` was sent since the last call, once at least `n` frames have arrived.
fn invs(sim: &Sim, peer: &dashd_p2p::sim::SimPeer, n: usize) -> Vec<Inventory> {
    sim.sent_at_least(peer, n)
        .into_iter()
        .filter(|(cmd, _)| cmd.as_str() == "inv")
        .flat_map(|(_, p)| dash_p2p_core::Inv::decode(&mut &p[..]).unwrap().inventory().clone())
        .collect()
}

/// Core's `spork` branch: `ReceivedResponse` for every decoded spork, valid or not; `ForgetTxHash`
/// and `RelayInv` only for one that changed the store. The relay reaches every peer, the source
/// and a block-relay-only peer included (P5a D11), once per peer (the known filter).
// Core: net_processing.cpp:5700-5722, 2546-2553, 6719-6747
#[test]
fn a_new_spork_is_relayed_to_every_peer_once() {
    // The spork from the signer: byte-equal to dashd's (`spork_signatures`).
    let (_, signer) = node(true);
    let hash = signer.update_spork(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 0).unwrap();
    let good = signer.spork_by_hash(&hash).unwrap();
    let mut bad = good.clone();
    {
        let mut sig = bad.sig().clone();
        sig[10] ^= 1;
        bad = dash_p2p_core::Spork::new(bad.spork_id(), bad.value(), bad.time_signed(), sig);
    }
    let g = Inventory::new(InvType::Spork, Hash256::from_lendian(spork_hash(&good)));

    let (mut sim, _) = node(false);
    let src = sim.connect(1, ConnectionType::Inbound, Permissions::NONE);
    let other = sim.connect(2, ConnectionType::OutboundFullRelay, Permissions::NONE);
    let blocks = sim.connect(3, ConnectionType::BlockRelay, Permissions::NONE);
    for p in [&src, &other, &blocks] {
        sim.handshake(p, PeerVersionMsg::v24(SIM_START));
        while sim.pass() {}
        invs(&sim, p, 0);
    }
    let deliver = |sim: &mut Sim, s: &Spork| {
        let mut payload = Vec::new();
        s.encode(&mut payload);
        sim.deliver(&src, &[("spork", payload)]);
        while sim.pass() {}
        // A peer that came before the source in the pass's shuffle announces on the next one.
        sim.pass();
    };
    deliver(&mut sim, &good);
    for p in [&src, &other, &blocks] {
        assert_eq!(invs(&sim, p, 1), [g], "peer {}", p.handle.id());
    }
    // A repeat changes nothing: no second relay.
    deliver(&mut sim, &good);
    for p in [&src, &other, &blocks] {
        assert_eq!(invs(&sim, p, 0), [], "peer {}", p.handle.id());
    }
    deliver(&mut sim, &bad);
    assert!(src.handle.disconnect_requested());
}

/// A mock adjusted time (`SetMockTime`).
struct MockTime(AtomicI64);

impl AdjustedTime for MockTime {
    fn now(&self) -> NodeSeconds {
        NodeSeconds(self.0.load(Ordering::SeqCst))
    }
}

/// Core's `rapid_updates_are_accepted_by_peers`: each update is signed at the adjusted time or one
/// second after the active spork's, a peer at the same time accepts it once, and an update whose
/// time would be more than two hours ahead is not signed and leaves the value as it was.
// Core: test/spork_tests.cpp:86-124 (v24.0.3); spork.cpp:138-173 (v24.0.3)
#[test]
fn rapid_updates_are_accepted_by_peers() {
    let p = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let time = Arc::new(MockTime(AtomicI64::new(0)));
    let signer = SporkManager::new(&p, Arc::clone(&time) as _);
    signer.set_priv_key(common::REGTEST_WIF).unwrap();
    let peer = SporkManager::new(&p, Arc::clone(&time) as _);

    let id = SporkId::SPORK_2_INSTANTSEND_ENABLED;
    let now = 1_791_370_200;
    let times = [(now, now), (now, now + 1), (now - 10, now + 2), (now + 100, now + 100)];
    let mut value = 0;
    for (i, (mock_time, signed_time)) in times.into_iter().enumerate() {
        time.0.store(mock_time, Ordering::SeqCst);
        value += 1;
        let hash = signer.update_spork(id, value).expect("signed");
        let spork = signer.spork_by_hash(&hash).expect("stored by hash");
        assert_eq!(spork.time_signed(), signed_time, "update {i}");
        assert_eq!(peer.is_valid_spork(&spork), Ok(()), "update {i}");
        let expected = if i == 0 {
            Processed::New
        } else {
            Processed::Updated
        };
        assert_eq!(peer.process_spork(spork.clone(), None), expected, "update {i}");
        assert_eq!(peer.value(id), value);
        assert_eq!(signer.value(id), value);
        assert_eq!(peer.process_spork(spork, None), Processed::Seen, "update {i}");
    }

    time.0.store(now - 3 * 60 * 60, Ordering::SeqCst);
    let stored = signer.active_sporks();
    assert_eq!(signer.update_spork(id, value + 1), None);
    assert_eq!(signer.value(id), value);
    assert_eq!(signer.active_sporks(), stored);
}

/// Two updates in the same second are signed one second apart; with the active spork's time at
/// exactly two hours ahead, the next update is refused and nothing is stored.
// Core: spork.cpp:140-152 (v24.0.3)
#[test]
fn rapid_updates_sign_one_second_apart() {
    let p = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let start = SIM_START;
    let time = Arc::new(MockTime(AtomicI64::new(start)));
    let signer = SporkManager::new(&p, Arc::clone(&time) as _);
    signer.set_priv_key(common::REGTEST_WIF).unwrap();
    let id = SporkId::SPORK_19_CHAINLOCKS_ENABLED;

    let first = signer.update_spork(id, 0).unwrap();
    let second = signer.update_spork(id, 1).unwrap();
    assert_ne!(first, second);
    let first = signer.spork_by_hash(&first).unwrap();
    let second = signer.spork_by_hash(&second).unwrap();
    assert_eq!(first.time_signed(), start);
    assert_eq!(second.time_signed(), start + 1);

    // A spork for another id is signed at the adjusted time.
    let other = signer.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).unwrap();
    assert_eq!(signer.spork_by_hash(&other).unwrap().time_signed(), start);

    // The active spork signed at now + 2 h - 1 s: the next one, at now + 2 h, is still signed.
    time.0.store(start + 1 - 2 * 60 * 60 + 1, Ordering::SeqCst);
    let at_limit = signer.update_spork(id, 2).unwrap();
    assert_eq!(signer.spork_by_hash(&at_limit).unwrap().time_signed(), start + 2);
    // Now the floor is now + 2 h + 1 s.
    let before = (signer.active_sporks(), signer.value(id));
    assert_eq!(signer.update_spork(id, 3), None);
    assert_eq!((signer.active_sporks(), signer.value(id)), before);
}

/// A peer's active spork floors the next update: the inbound spork, signed at `now + 100` with
/// the spork key, is stored through `process_spork`, and the manager's next `update_spork` for
/// that id is signed at `now + 101`.
// Core: spork.cpp:144-149 (v24.0.3)
#[test]
fn update_spork_floors_on_a_peers_active_spork() {
    let p = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let now = 1_791_370_200;
    let time = Arc::new(MockTime(AtomicI64::new(now)));
    let manager = SporkManager::new(&p, Arc::clone(&time) as _);
    manager.set_priv_key(common::REGTEST_WIF).unwrap();

    let id = SporkId::SPORK_2_INSTANTSEND_ENABLED;
    let inbound =
        dash_evo::spork::sign(id, 0, now + 100, &common::regtest_key(), true, manager.form());
    assert_eq!(manager.is_valid_spork(&inbound), Ok(()));
    assert_eq!(manager.process_spork(inbound, Some(1)), Processed::New);

    let hash = manager.update_spork(id, 1).expect("signed");
    assert_eq!(manager.spork_by_hash(&hash).expect("stored").time_signed(), now + 101);
}
