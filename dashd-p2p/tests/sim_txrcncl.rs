//! `-txreconciliation`: BIP330's `sendtxrcncl` negotiation, which is all that Core v24 has of it.
// Core: test/functional/p2p_sendtxrcncl.py; node/txreconciliation.cpp

use std::sync::Arc;

use dash_p2p::ConnectionType;
use dash_p2p::conn::Permissions;
use dash_p2p_core::SendTxRcncl;
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_types::codec::BaseCodec;
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::logic::ProcessorOptions;
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimPeer};
use dashd_p2p::{Registry, Seams};
use log_capture::{LogCapture, capture};

mod log_capture;

const ON: ProcessorOptions = ProcessorOptions {
    blocks_only: false,
    max_tip_age: 24 * 60 * 60,
    max_orphan_tx_bytes: 10_000_000,
    tx_reconciliation: true,
};

fn sim(opts: ProcessorOptions) -> Sim {
    let p = Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let id = local_identity(&p, &IdentityOptions::new()).unwrap();
    let blocks_only = opts.blocks_only;
    Sim::with(p, id, opts, Registry::new(), Seams::default(), |cfg| cfg.blocks_only = blocks_only)
}

fn logs() -> LogCapture {
    capture(&["net", "txreconciliation"])
}

fn logged(log: &LogCapture, line: &str) -> bool {
    log.lines().iter().any(|l| l == line)
}

/// A peer whose `version` is answered and whose `verack` has not come: what it was sent since.
fn versioned(
    sim: &mut Sim,
    n: u8,
    ct: ConnectionType,
    v: &PeerVersionMsg,
) -> (SimPeer, Vec<(String, Vec<u8>)>) {
    let p = sim.connect(n, ct, Permissions::NONE);
    sim.pass();
    sim.deliver(&p, &[("version", v.payload())]);
    sim.pass();
    let sent = sim.sent(&p).into_iter().map(|(c, b)| (c.as_str().to_owned(), b)).collect();
    (p, sent)
}

fn offer(version: u32) -> (&'static str, Vec<u8>) {
    let mut payload = Vec::new();
    SendTxRcncl::new(version, 2).encode(&mut payload);
    ("sendtxrcncl", payload)
}

/// The offer goes out between `version` and `verack`, with a salt of its own per peer, to every
/// peer that relays transactions and speaks 70235.
#[test]
fn the_offer_precedes_verack_where_core_sends_it() {
    let v24 = PeerVersionMsg::v24(SIM_START);
    let old = |version| PeerVersionMsg {
        version,
        ..PeerVersionMsg::v24(SIM_START)
    };
    let no_relay = PeerVersionMsg {
        relay: false,
        ..PeerVersionMsg::v24(SIM_START)
    };
    let off = ProcessorOptions::default();
    let blocks_only = ProcessorOptions {
        blocks_only: true,
        ..ON
    };
    for (opts, ct, v, sends) in [
        (ON, ConnectionType::Inbound, &v24, true),
        (ON, ConnectionType::OutboundFullRelay, &v24, true),
        (ON, ConnectionType::Manual, &v24, true),
        (ON, ConnectionType::Inbound, &old(70235), true),
        (ON, ConnectionType::Inbound, &old(70234), false),
        // Our `NODE_BLOOM` gives this peer a transaction relay, and its `fRelay` keeps the offer.
        (ON, ConnectionType::Inbound, &no_relay, false),
        (ON, ConnectionType::BlockRelay, &v24, false),
        (ON, ConnectionType::Feeler, &v24, false),
        (ON, ConnectionType::AddrFetch, &v24, false),
        (off, ConnectionType::Inbound, &v24, false),
        (blocks_only, ConnectionType::Inbound, &v24, false),
    ] {
        let case = format!("{ct:?} {} {}", v.version, v.relay);
        let mut sim = sim(opts);
        let (_p, sent) = versioned(&mut sim, 1, ct, v);
        let at = |name: &str| sent.iter().position(|(c, _)| c == name);
        let verack = at("verack").unwrap_or_else(|| panic!("{case}: no verack"));
        assert_eq!(at("sendtxrcncl").is_some(), sends, "{case}");
        if let Some(i) = at("sendtxrcncl") {
            assert!(i < verack, "{case}");
            let m = SendTxRcncl::decode(&mut &sent[i].1[..]).unwrap();
            assert_eq!(m.version(), 1, "{case}");
            let (_q, second) = versioned(&mut sim, 2, ct, v);
            let other = second.iter().find(|(c, _)| c == "sendtxrcncl").expect("an offer");
            let other = SendTxRcncl::decode(&mut &other.1[..]).unwrap();
            assert_ne!(m.salt(), other.salt(), "{case}");
        }
    }
}

/// An offer back registers the peer, at any version from 1 up, and `verack` keeps it; the peer's
/// end forgets it.
#[test]
fn an_offer_back_registers_the_peer() {
    for (n, ct, version, inbound) in
        [(1, ConnectionType::Inbound, 1, 1), (2, ConnectionType::OutboundFullRelay, 2, 0)]
    {
        let mut sim = sim(ON);
        let log = logs();
        let (p, _) = versioned(&mut sim, n, ct, &PeerVersionMsg::v24(SIM_START));
        let id = p.handle.id();
        assert!(logged(&log, &format!("Pre-register peer={id}")));
        sim.deliver(&p, &[offer(version), ("verack", vec![])]);
        while sim.pass() {}
        assert!(logged(&log, &format!("Register peer={id} (inbound={inbound})")));
        assert!(p.handle.successfully_connected() && !p.handle.disconnect_requested());
        let forget = format!("Forget txreconciliation state of peer={id}");
        assert!(!logged(&log, &forget));
        sim.core.disconnect(id, dash_p2p::Why::Processor("test"));
        sim.remove_disconnected();
        assert!(logged(&log, &forget));
    }
}

/// `verack` without an offer forgets the peer, once.
#[test]
fn verack_without_an_offer_forgets_the_peer() {
    let mut sim = sim(ON);
    let log = logs();
    let (p, _) = versioned(&mut sim, 1, ConnectionType::Inbound, &PeerVersionMsg::v24(SIM_START));
    let forget = format!("Forget txreconciliation state of peer={}", p.handle.id());
    sim.deliver(&p, &[("verack", vec![])]);
    while sim.pass() {}
    assert!(logged(&log, &forget));
    sim.core.disconnect(p.handle.id(), dash_p2p::Why::Processor("test"));
    sim.remove_disconnected();
    assert_eq!(log.lines().iter().filter(|l| **l == forget).count(), 1);
}

/// Each offer Core refuses, by its log line, and the two it ignores.
#[test]
fn offers_out_of_place_disconnect_as_in_core() {
    let v24 = PeerVersionMsg::v24(SIM_START);
    let old = PeerVersionMsg {
        version: 70234,
        ..PeerVersionMsg::v24(SIM_START)
    };
    let no_relay = PeerVersionMsg {
        relay: false,
        ..PeerVersionMsg::v24(SIM_START)
    };
    let off = ProcessorOptions::default();
    let blocks_only = ProcessorOptions {
        blocks_only: true,
        ..ON
    };
    let inbound = ConnectionType::Inbound;
    let verack = ("verack", vec![]);
    for (opts, ct, v, frames, line, drops) in [
        (
            off,
            inbound,
            &v24,
            vec![offer(1)],
            "sendtxrcncl from peer={id} ignored, as our node does not have txreconciliation enabled",
            false,
        ),
        (
            ON,
            inbound,
            &old,
            vec![offer(1)],
            "Ignore unexpected txreconciliation signal from peer={id}",
            false,
        ),
        (
            ON,
            inbound,
            &v24,
            vec![offer(1), offer(1)],
            "txreconciliation protocol violation from peer={id} (sendtxrcncl received from already registered peer); disconnecting",
            true,
        ),
        (
            ON,
            inbound,
            &v24,
            vec![offer(0)],
            "txreconciliation protocol violation from peer={id}; disconnecting",
            true,
        ),
        (
            ON,
            inbound,
            &v24,
            vec![verack, offer(1)],
            "sendtxrcncl received after verack from peer={id}; disconnecting",
            true,
        ),
        (
            ON,
            ConnectionType::BlockRelay,
            &v24,
            vec![offer(1)],
            "sendtxrcncl received from peer={id} to which we indicated no tx relay; disconnecting",
            true,
        ),
        (
            blocks_only,
            inbound,
            &v24,
            vec![offer(1)],
            "sendtxrcncl received from peer={id} to which we indicated no tx relay; disconnecting",
            true,
        ),
        (
            ON,
            inbound,
            &no_relay,
            vec![offer(1)],
            "sendtxrcncl received from peer={id} which indicated no tx relay to us; disconnecting",
            true,
        ),
    ] {
        let mut sim = sim(opts);
        let log = logs();
        let (p, _) = versioned(&mut sim, 1, ct, v);
        sim.deliver(&p, &frames);
        while sim.pass() {}
        let line = line.replace("{id}", &p.handle.id().to_string());
        assert!(logged(&log, &line), "{line}: {:?}", log.lines());
        assert_eq!(p.handle.disconnect_requested(), drops, "{line}");
    }
}

/// A short offer is Core's read exception: the peer stays, unregistered.
#[test]
fn a_short_offer_registers_nothing() {
    let mut sim = sim(ON);
    let log = logs();
    let (p, _) = versioned(&mut sim, 1, ConnectionType::Inbound, &PeerVersionMsg::v24(SIM_START));
    let (cmd, mut payload) = offer(1);
    payload.pop();
    sim.deliver(&p, &[(cmd, payload)]);
    while sim.pass() {}
    assert!(!p.handle.disconnect_requested());
    assert!(!log.lines().iter().any(|l| l.starts_with("Register peer=")));
}
