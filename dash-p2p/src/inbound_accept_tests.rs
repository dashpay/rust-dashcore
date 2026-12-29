//! `accept` and `eviction_candidates` against a live table (SB6 review M2): Core's
//! `CreateNodeFromAcceptedSocket` limits and `GetEvictionCandidates` protections.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use dash_p2p_core::ServiceFlags;

use crate::conn::{ConnectionType, PeerHandle, Permissions};
use crate::dial::loop_tests::{Net, T0, regtest};
use crate::netaddr::{Address, NetAddr, Network, Service, SubNet};
use crate::netcore::NetConfig;

fn addr(octets: [u8; 4]) -> Address {
    Address {
        service: Service::new(NetAddr::ipv4(octets), 40000),
        services: ServiceFlags::NODE_NETWORK,
        time: 0,
    }
}

/// A core with `max_inbound` inbound slots: Core's `nMaxConnections - m_max_outbound`, the
/// outbound being 8 + 2 + 1.
fn inbound_slots(max_inbound: usize, f: impl FnOnce(&mut NetConfig)) -> Net {
    Net::new(regtest(), |cfg| {
        cfg.max_connections = 11 + max_inbound;
        f(cfg);
    })
}

/// Accepts a connection from `a`, the host's permissions `NONE` unless given.
fn accept_as(
    net: &Net,
    a: Address,
    permissions: Permissions,
    unsynced: bool,
) -> Option<PeerHandle> {
    net.core.accept(net.sock(), a, Service::default(), permissions, false, &|| unsynced)
}

fn accept(net: &Net, a: Address) -> Option<PeerHandle> {
    accept_as(net, a, Permissions::NONE, false)
}

/// `n` inbound peers from distinct /16s, each accepted.
fn fill(net: &Net, n: u8) -> Vec<PeerHandle> {
    (0..n).map(|i| accept(net, addr([20 + i, 1, 1, 1])).unwrap()).collect()
}

fn marked(peers: &[PeerHandle]) -> usize {
    peers.iter().filter(|p| p.disconnect_requested()).count()
}

/// The inbound limit (net.cpp:1968-1976): with every slot held, one inbound is evicted per
/// accept; with too few candidates for `SelectNodeToEvict`, the new connection is dropped.
#[tokio::test]
async fn accept_evicts_down_to_the_limit() {
    let net = inbound_slots(40, |_| {});
    let peers = fill(&net, 40);
    assert_eq!(marked(&peers), 0);
    let p = accept(&net, addr([90, 1, 1, 1])).unwrap();
    assert_eq!(p.conn_type(), ConnectionType::Inbound);
    assert_eq!(marked(&peers), 1);

    let net = inbound_slots(3, |_| {});
    let peers = fill(&net, 3);
    assert!(accept(&net, addr([90, 1, 1, 1])).is_none(), "full, no candidate");
    assert_eq!(marked(&peers), 0);
    assert_eq!(net.core.peers().len(), 3);
}

/// Connections that arrive together at one socket evict one peer each: the one evicted for the
/// last connection is removed before the next is counted (`DisconnectNodes` ends the pass that
/// accepted it). The background sweep cannot run in between, as nothing here awaits.
// Core: v24.1.0-rc.3 src/net.cpp:2704-2724 ThreadSocketHandler
#[tokio::test]
async fn each_of_several_connections_at_once_evicts_one_peer() {
    let net = inbound_slots(40, |_| {});
    fill(&net, 40);
    for i in 1..=11u8 {
        accept(&net, addr([90 + i, 1, 1, 1])).expect("accepted");
        let peers = net.core.peers();
        assert_eq!((peers.len(), marked(&peers)), (41, 1), "connection {i}");
    }
}

/// A marked peer that still lingers is in the table and counts (`m_nodes`), so a connection that
/// finds it there evicts one more.
// Core: v24.1.0-rc.3 src/net.cpp:2147-2176 DisconnectNodes
#[tokio::test]
async fn a_lingering_peer_counts_as_inbound() {
    let net = inbound_slots(40, |_| {});
    let peers = fill(&net, 40);
    peers[0].mark_disconnect();
    accept(&net, addr([90, 1, 1, 1])).expect("accepted");
    assert_eq!(net.core.peers().len(), 41);
    assert_eq!(marked(&peers), 2);
}

/// Only inbound peers count toward the inbound limit (net.cpp:1895-1904): with every kind of
/// outbound peer attached, the one inbound slot is still free, and taken by the first accept.
/// Below 11 connections Core's `nMaxInbound` is negative, so nothing is admitted.
#[tokio::test]
async fn accept_counts_only_inbound_peers() {
    let net = inbound_slots(1, |_| {});
    let outbound = [
        ConnectionType::OutboundFullRelay,
        ConnectionType::BlockRelay,
        ConnectionType::Feeler,
        ConnectionType::Manual,
    ];
    for (i, conn_type) in outbound.into_iter().enumerate() {
        net.attach(addr([50 + i as u8, 1, 1, 1]), conn_type);
    }
    let p = accept(&net, addr([90, 1, 1, 1])).expect("the inbound slot is free");
    assert_eq!(marked(&net.core.peers()), 0);
    assert!(accept(&net, addr([91, 1, 1, 1])).is_none(), "full, no candidate");
    assert!(!p.disconnect_requested());

    let net = Net::new(regtest(), |cfg| cfg.max_connections = 5);
    assert!(accept(&net, addr([90, 1, 1, 1])).is_none());
}

/// Discouraged peers are refused only when `nInbound + 1 >= nMaxInbound` (net.cpp:1957), and
/// never with `NoBan`; accepted ones are preferred for eviction. Banned ones are always refused
/// without `NoBan`, and nothing is accepted with the network inactive.
#[tokio::test]
async fn accept_refuses_discouraged_when_nearly_full() {
    let bad = addr([66, 1, 1, 1]);
    for (held, refused) in [(0u8, false), (1, false), (2, true)] {
        let net = inbound_slots(3, |_| {});
        net.core.banlist().discourage(&bad.service.addr);
        fill(&net, held);
        let p = accept(&net, bad.clone());
        assert_eq!(p.is_none(), refused, "{held} held");
        assert!(p.is_none_or(|p| p.prefer_evict()));
        let noban = accept_as(&net, bad.clone(), Permissions::NO_BAN, false);
        assert!(noban.unwrap().prefer_evict(), "{held} held, noban");
    }

    let net = inbound_slots(3, |_| {});
    net.core.ban(SubNet::single(bad.service.addr.clone()), 3600, false);
    assert!(accept(&net, bad.clone()).is_none());
    assert!(accept_as(&net, bad.clone(), Permissions::NO_BAN, false).is_some());
    net.core.set_network_active(false);
    assert!(accept(&net, addr([1, 2, 3, 4])).is_none());
}

/// Verified masternodes are not counted against the inbound limit (net.cpp:1968).
#[tokio::test]
async fn accept_does_not_count_verified_masternodes() {
    for verified in [false, true] {
        let net = inbound_slots(3, |_| {});
        let peers = fill(&net, 3);
        if verified {
            peers[0].set_verified_proreg_hash([7; 32]);
        }
        assert_eq!(accept(&net, addr([90, 1, 1, 1])).is_some(), verified);
        assert_eq!(marked(&peers), 0);
    }
}

/// `m_active_masternode && !IsBlockchainSynced()` refuses after the eviction loop (net.cpp:
/// 1979-1982): a full table still loses a peer.
#[tokio::test]
async fn accept_refuses_unsynced_after_evicting() {
    let net = inbound_slots(40, |_| {});
    let peers = fill(&net, 40);
    assert!(accept_as(&net, addr([90, 1, 1, 1]), Permissions::NONE, true).is_none());
    assert_eq!(marked(&peers), 1);
    assert_eq!(net.core.peers().len(), 40);

    let net = inbound_slots(40, |_| {});
    let peers = fill(&net, 2);
    assert!(accept_as(&net, addr([90, 1, 1, 1]), Permissions::NONE, true).is_none());
    assert_eq!(marked(&peers), 0);
}

/// The refusal is read where Core reads `IsBlockchainSynced()`, after the eviction loop
/// (net.cpp:1979): the state it reads changes during admission (here the loop marks a peer),
/// and the later state decides. A drop before that point never reads it.
#[tokio::test]
async fn accept_reads_the_refusal_after_the_eviction_loop() {
    let net = inbound_slots(40, |_| {});
    let peers = fill(&net, 40);
    let reads = AtomicUsize::new(0);
    let unsynced_once_a_peer_is_evicted = || {
        reads.fetch_add(1, Ordering::SeqCst);
        marked(&peers) == 1
    };
    let refused = net.core.accept(
        net.sock(),
        addr([90, 1, 1, 1]),
        Service::default(),
        Permissions::NONE,
        false,
        &unsynced_once_a_peer_is_evicted,
    );
    assert!(refused.is_none());
    assert_eq!(marked(&peers), 1);
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    net.core.set_network_active(false);
    let a = addr([91, 1, 1, 1]);
    let dropped =
        net.core.accept(net.sock(), a, Service::default(), Permissions::NONE, false, &|| {
            reads.fetch_add(1, Ordering::SeqCst);
            false
        });
    assert!(dropped.is_none());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

/// `-whitelist` and the implicit flags (net.cpp:553-566): `Implicit` becomes `Mempool`,
/// `NoBan`, `Relay` with `-whitelistrelay` and `ForceRelay` with `-whitelistforcerelay`, from a
/// matching `-whitelist` subnet or from the host (a `-whitebind`).
#[tokio::test]
async fn accept_implicit_whitelist_flags() {
    let listed = SubNet::with_prefix(NetAddr::ipv4([1, 2, 0, 0]), 16);
    let implicit = |relay: bool, force: bool| {
        inbound_slots(10, |cfg| {
            cfg.whitelist_incoming = vec![(listed.clone(), Permissions::IMPLICIT)];
            cfg.whitelist_relay = relay;
            cfg.whitelist_force_relay = force;
        })
    };
    let base = Permissions::MEMPOOL.0 | Permissions::NO_BAN.0;

    let net = implicit(true, false);
    let p = accept(&net, addr([1, 2, 3, 4])).unwrap();
    assert_eq!(p.permissions().0, base | Permissions::RELAY.0);
    assert_eq!(accept(&net, addr([1, 3, 3, 4])).unwrap().permissions(), Permissions::NONE);
    let host = accept_as(&net, addr([1, 3, 3, 5]), Permissions::IMPLICIT, false).unwrap();
    assert_eq!(host.permissions().0, base | Permissions::RELAY.0);

    let net = implicit(false, true);
    let p = accept(&net, addr([1, 2, 3, 4])).unwrap();
    assert_eq!(p.permissions().0, base | Permissions::FORCE_RELAY.0);

    let net = implicit(false, false);
    let p = accept(&net, addr([1, 2, 3, 4])).unwrap();
    assert_eq!(p.permissions().0, base);
    assert!(!p.has_permission(Permissions::IMPLICIT));
}

/// A connection accepted on an onion bind gets no address-based `-whitelist` permissions; the
/// listener's (`-whitebind`) permissions still apply, `Implicit` expanded. Outgoing ranges never
/// apply to inbound peers.
// Core: net.cpp:1903-1907, :553-566
#[tokio::test]
async fn onion_inbound_has_no_address_whitelist() {
    let listed = SubNet::with_prefix(NetAddr::ipv4([1, 2, 0, 0]), 16);
    let net = inbound_slots(10, |cfg| {
        cfg.whitelist_incoming = vec![(listed.clone(), Permissions::NO_BAN)];
        cfg.whitelist_outgoing = vec![(listed.clone(), Permissions::BLOOM_FILTER)];
    });
    let onion = |perms| {
        net.core.accept(net.sock(), addr([1, 2, 3, 4]), Service::default(), perms, true, &|| false)
    };
    assert_eq!(onion(Permissions::NONE).unwrap().permissions(), Permissions::NONE);
    assert_eq!(onion(Permissions::MEMPOOL).unwrap().permissions(), Permissions::MEMPOOL);
    let implicit = onion(Permissions::IMPLICIT).unwrap().permissions();
    assert_eq!(implicit.0, Permissions::MEMPOOL.0 | Permissions::NO_BAN.0 | Permissions::RELAY.0);
    assert_eq!(accept(&net, addr([1, 2, 3, 5])).unwrap().permissions(), Permissions::NO_BAN);
}

/// An inbound peer speaks V2 iff we advertise `NODE_P2P_V2` (net.cpp:1987-1989).
#[tokio::test]
async fn accept_v2_iff_advertised() {
    for v2 in [false, true] {
        let net = inbound_slots(10, |cfg| {
            if v2 {
                cfg.local_services =
                    ServiceFlags::new(cfg.local_services.get() | ServiceFlags::NODE_P2P_V2.get());
            }
        });
        assert_eq!(accept(&net, addr([1, 2, 3, 4])).unwrap().use_v2(), v2);
    }
}

fn ids(net: &Net) -> Vec<i64> {
    net.core.eviction_candidates().iter().map(|c| c.id).collect()
}

/// `GetEvictionCandidates` (net.cpp:1775-1820) without an active masternode: every peer not
/// being disconnected, with `m_is_local` for loopback and the network it connected through.
#[tokio::test]
async fn eviction_candidates_fields() {
    let net = inbound_slots(10, |_| {});
    let local = accept(&net, addr([127, 0, 0, 1])).unwrap();
    let public = accept(&net, addr([1, 2, 3, 4])).unwrap();
    let onion = net
        .core
        .accept(
            net.sock(),
            addr([127, 0, 0, 2]),
            Service::default(),
            Permissions::NONE,
            true,
            &|| false,
        )
        .unwrap();
    let gone = accept(&net, addr([5, 6, 7, 8])).unwrap();
    gone.mark_disconnect();
    let c = net.core.eviction_candidates();
    assert_eq!(ids(&net), [local.id(), public.id(), onion.id()]);
    assert!(c[0].is_local && !c[1].is_local && c[2].is_local);
    assert_eq!(
        c.iter().map(|c| c.network).collect::<Vec<_>>(),
        [Network::Unroutable, Network::Ipv4, Network::Onion]
    );
    assert_eq!(c[1].connected, T0);
}

/// With an active masternode (v24.0.6 net.cpp:1794-1851): an inbound peer is left out for its
/// first second unless its first message was not `mnauth`, and a verified inbound masternode
/// always. Outbound peers are always listed.
#[tokio::test]
async fn eviction_candidates_masternode_protections() {
    // 10 slots: the total cap is 2. The outbound peers come first, so taking a slot would
    // leave `mnauth` listed.
    let net = inbound_slots(10, |cfg| cfg.active_masternode = true);
    let out_fresh = net.attach(addr([5, 1, 1, 1]), ConnectionType::OutboundFullRelay);
    let out_verified = net.attach(addr([6, 1, 1, 1]), ConnectionType::OutboundFullRelay);
    out_verified.set_verified_proreg_hash([8; 32]);
    let fresh = accept(&net, addr([1, 1, 1, 1])).unwrap();
    let chatty = accept(&net, addr([2, 1, 1, 1])).unwrap();
    chatty.set_first_message(T0, false);
    let mnauth = accept(&net, addr([3, 1, 1, 1])).unwrap();
    mnauth.set_first_message(T0, true);
    let verified = accept(&net, addr([4, 1, 1, 1])).unwrap();
    verified.set_first_message(T0, false);
    verified.set_verified_proreg_hash([7; 32]);
    assert_eq!(ids(&net), [out_fresh.id(), out_verified.id(), chatty.id()]);

    let listed = [out_fresh.id(), out_verified.id(), fresh.id(), chatty.id(), mnauth.id()];
    net.clock.set_mocktime(T0 + 1);
    assert_eq!(ids(&net), listed);
    net.clock.set_mocktime(T0 + 100_000);
    assert_eq!(ids(&net), listed);

    // Without an active masternode none of this applies.
    let net = inbound_slots(10, |_| {});
    let fresh = accept(&net, addr([1, 1, 1, 1])).unwrap();
    let verified = accept(&net, addr([4, 1, 1, 1])).unwrap();
    verified.set_verified_proreg_hash([7; 32]);
    assert_eq!(ids(&net), [fresh.id(), verified.id()]);
}

/// At most `MAX_UNVERIFIED_EVICTION_PROTECTED_PER_NETGROUP` (2) fresh inbound peers per keyed
/// netgroup are left out, the first in connection order.
// Core: v24.0.6 src/net.cpp:1794-1851, src/net.h:89-91
#[tokio::test]
async fn eviction_candidates_protect_two_per_netgroup() {
    // 64 slots: the total cap is 16.
    let net = inbound_slots(64, |cfg| cfg.active_masternode = true);
    let peers: Vec<_> = (0..20u8)
        .map(|i| {
            let a = addr([30 + i % 3, 1, 1, 1 + i]);
            let p = accept(&net, a.clone()).unwrap();
            assert_eq!(p.keyed_net_group(), net.core.keyed_net_group(&a.service.addr));
            p
        })
        .collect();
    let groups: std::collections::BTreeSet<_> = peers.iter().map(|p| p.keyed_net_group()).collect();
    assert_eq!(groups.len(), 3);
    assert_eq!(ids(&net), peers[6..].iter().map(|p| p.id()).collect::<Vec<_>>());
}

/// At most `min(16, max(1, inbound slots / 4))` fresh inbound peers are left out in all, the
/// first in connection order; below 11 connections the slots are negative and the cap is 1.
// Core: v24.0.6 src/net.cpp:1794-1851, src/net.h:89-91
#[tokio::test]
async fn eviction_candidates_protect_up_to_the_total_cap() {
    let peer_addr = |i: u8| addr([40 + i % 20, 1, 1, 1 + i / 20]);
    for (slots, cap) in [(125, 16), (10, 2), (3, 1)] {
        let net = inbound_slots(slots, |cfg| cfg.active_masternode = true);
        let n = 40.min(slots as u8);
        let peers: Vec<_> = (0..n).map(|i| accept(&net, peer_addr(i)).unwrap()).collect();
        assert_eq!(
            ids(&net),
            peers[cap..].iter().map(|p| p.id()).collect::<Vec<_>>(),
            "{slots} slots"
        );
    }
    for max_connections in [0, 5] {
        let net = Net::new(regtest(), |cfg| {
            cfg.max_connections = max_connections;
            cfg.active_masternode = true;
        });
        let peers: Vec<_> =
            (0..3).map(|i| net.attach(peer_addr(i), ConnectionType::Inbound)).collect();
        assert_eq!(
            ids(&net),
            peers[1..].iter().map(|p| p.id()).collect::<Vec<_>>(),
            "{max_connections} connections"
        );
    }
}

/// Verified inbound peers are left out without taking a cap slot. A protected peer whose
/// window ends (a second passes, or its first message is not `mnauth`) frees its slot for the
/// next fresh peer.
// Core: v24.0.6 src/net.cpp:1794-1851
#[tokio::test]
async fn eviction_candidates_free_protection_slots() {
    // 10 slots: the total cap is 2.
    let net = inbound_slots(10, |cfg| cfg.active_masternode = true);
    let verified: Vec<_> = (0..2u8)
        .map(|i| {
            let p = accept(&net, addr([60 + i, 1, 1, 1])).unwrap();
            p.set_verified_proreg_hash([7 + i; 32]);
            p
        })
        .collect();
    let a = accept(&net, addr([70, 1, 1, 1])).unwrap();
    let b = accept(&net, addr([71, 1, 1, 1])).unwrap();
    let c = accept(&net, addr([72, 1, 1, 1])).unwrap();
    assert_eq!(ids(&net), [c.id()]);
    a.set_first_message(T0, false);
    assert_eq!(ids(&net), [a.id()]);
    net.clock.set_mocktime(T0 + 100_000);
    assert_eq!(ids(&net), [a.id(), b.id(), c.id()]);
    assert!(verified.iter().all(|p| !ids(&net).contains(&p.id())));

    // Per netgroup: the two oldest pass their second, so the next two of the group are left out.
    let net = inbound_slots(64, |cfg| cfg.active_masternode = true);
    let group: Vec<_> = (0..3u8).map(|i| accept(&net, addr([80, 1, 1, 1 + i])).unwrap()).collect();
    assert_eq!(ids(&net), [group[2].id()]);
    net.clock.set_mocktime(T0 + 1);
    let late = accept(&net, addr([80, 1, 1, 10])).unwrap();
    let mnauth = accept(&net, addr([80, 1, 1, 11])).unwrap();
    mnauth.set_first_message(T0 + 1, true);
    let last = accept(&net, addr([80, 1, 1, 12])).unwrap();
    assert_eq!(ids(&net), [group[0].id(), group[1].id(), group[2].id(), last.id()]);
    assert!(!ids(&net).contains(&late.id()));
}

/// Up to `n` callers meeting: each waits until all `n` have arrived or `patience` passes.
struct Rendezvous {
    arrived: Mutex<usize>,
    all: Condvar,
    n: usize,
    patience: Duration,
}

impl Rendezvous {
    fn wait(&self) {
        let mut arrived = self.arrived.lock().unwrap();
        *arrived += 1;
        self.all.notify_all();
        let _ = self.all.wait_timeout_while(arrived, self.patience, |a| *a < self.n).unwrap();
    }
}

/// BL-327 D20: two listener tasks accept at once for the last inbound slot. Each `accept`
/// that reaches the attach waits there for the other (up to 2 s). Without the admission lock
/// both have counted no inbound peer by then and both attach, one past the limit. With it, the
/// second counts the first, finds no eviction candidate and drops, as Core's one socket thread
/// decides them in turn.
// Core: net.cpp:1881-1883, :1948-1961, :2009-2012, :2579-2589
#[tokio::test]
async fn concurrent_accepts_take_one_slot() {
    let net = inbound_slots(1, |_| {});
    let meet = Arc::new(Rendezvous {
        arrived: Mutex::new(0),
        all: Condvar::new(),
        n: 2,
        patience: Duration::from_secs(2),
    });
    let hook = Arc::clone(&meet);
    assert!(net.core.admission_hook.set(Box::new(move || hook.wait())).is_ok());
    let admitted = std::thread::scope(|s| {
        let a = s.spawn(|| accept(&net, addr([20, 1, 1, 1])).is_some());
        let b = s.spawn(|| accept(&net, addr([21, 1, 1, 1])).is_some());
        [a.join().unwrap(), b.join().unwrap()]
    });
    let inbound = net.core.peers().iter().filter(|p| p.is_inbound()).count();
    assert_eq!((admitted.iter().filter(|a| **a).count(), inbound), (1, 1), "{admitted:?}");
    assert_eq!(*meet.arrived.lock().unwrap(), 1, "only the admitted accept reaches the attach");
}

/// BL-704 test 8: on an active masternode, three legs of one protx marked through
/// `try_mark_verified` hold no inbound slot and are never offered for eviction. At the limit,
/// each accept of an unverified leg evicts an unverified peer, never a verified one.
// Core: net.cpp:1802-1818, :1910-1920, :1963-1975
#[tokio::test]
async fn verified_legs_are_never_evicted_at_the_limit() {
    let net = inbound_slots(40, |cfg| cfg.active_masternode = true);
    let verified: Vec<_> =
        (0..3).map(|i| accept(&net, addr([100 + i, 1, 1, 1])).unwrap()).collect();
    for p in &verified {
        assert!(net.core.try_mark_verified(p.id(), [7; 32], [8; 32]));
    }
    let held = fill(&net, 40);
    assert_eq!(marked(&net.core.peers()), 0, "the verified legs hold no slot");
    // Past the first second, so only verification protects.
    net.clock.set_mocktime(T0 + 1);
    let evictable = ids(&net);
    assert_eq!(evictable.len(), 40);
    assert!(verified.iter().all(|p| !evictable.contains(&p.id())));
    assert!(accept(&net, addr([90, 1, 1, 1])).is_some());
    assert_eq!(marked(&held), 1);
    assert!(accept(&net, addr([91, 1, 1, 1])).is_some());
    assert_eq!(marked(&held), 2);
    assert_eq!(marked(&verified), 0);
}
