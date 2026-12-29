//! The mixing client's view of the node: one masternode list, `mn_metaman` and the peers.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_coinjoin::manager::ClientEnv;
use dash_dml::testkit::dmn_with;
use dash_dml::{Dmn, MnList, MnType};
use dash_netaddr::{NetAddr, Service};
use dash_p2p_core::ProtocolVersion;
use dash_params::Network;
use dash_primitives::{AddrV1, NetInfo, NetInfoV1, ServiceV1, TxHash};
use dashd_coinjoin::client_env::{ClientHost, NodeClientEnv};
use dashd_coinjoin::testing::{FakeChainView, FakeMempool, FakeRandom};
use dashd_masternode::meta::MasternodeMetaMan;

const PORT: u16 = 19_899;

fn service(n: u8) -> Service {
    Service::new(NetAddr::ipv4([127, 0, 0, n]), PORT)
}

fn masternode(n: u8, mn_type: MnType, banned: bool) -> Arc<Dmn> {
    dmn_with(n, mn_type, |dmn, cold| {
        dmn.hot.last_paid_height = i32::from(n) * 10;
        if banned {
            dmn.hot.ban_if_not_banned(5);
        }
        cold.net_info = Arc::new(NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(
            AddrV1::from([127, 0, 0, n]),
            PORT,
        ))));
    })
}

struct Host(BTreeMap<Service, ProtocolVersion>);

impl ClientHost for Host {
    fn network(&self) -> Network {
        Network::Regtest
    }

    fn has_disk_space(&self) -> bool {
        true
    }

    fn is_masternode_or_disconnect_requested(&self, address: &Service) -> bool {
        *address == service(3)
    }

    fn peer_version(&self, address: &Service) -> Option<ProtocolVersion> {
        self.0.get(address).copied()
    }
}

/// Three valid masternodes, one of them an Evo node, and a banned one.
#[test]
fn reads_one_list() {
    let mut list = MnList::default_pre_dip3().with_height(1_234);
    let entries = [
        masternode(1, MnType::Regular, false),
        masternode(2, MnType::Evo, false),
        masternode(3, MnType::Regular, false),
        masternode(4, MnType::Regular, true),
    ];
    for entry in &entries {
        list.insert_for_tests(Arc::clone(entry));
    }
    let list = Arc::new(list);
    let hash = |i: usize| TxHash::from(*entries[i].pro_tx_hash.as_bytes());
    let meta = MasternodeMetaMan::new();
    let mut random = FakeRandom {
        draws: vec![7],
        ..FakeRandom::default()
    };
    let mut env = NodeClientEnv {
        chain: &FakeChainView {
            v24_after_tip: true,
            synced: true,
            ..FakeChainView::default()
        },
        list: Arc::clone(&list),
        mempool: &FakeMempool::default(),
        meta: &meta,
        random: &mut random,
        host: &Host(BTreeMap::from([(service(1), ProtocolVersion::V24_0)])),
        now: 100,
        adjusted_time: 101,
    };
    assert_eq!((env.now(), env.adjusted_time(), env.rand_below(9)), (100, 101, 7));
    assert_eq!((env.v24_active_at_tip(), env.v24_active_after_tip()), (false, true));
    assert!(env.is_synced());

    assert_eq!(env.list_height(), 1_234);
    assert_eq!(env.enabled_count(), 3);
    // An Evo node counts four times.
    assert_eq!(env.weighted_count(), 6);
    let valid = env.valid_masternodes();
    let order: Vec<_> = list
        .core_order()
        .iter()
        .filter(|h| **h != entries[3].pro_tx_hash)
        .map(|h| TxHash::from(*h.as_bytes()))
        .collect();
    assert_eq!(valid.iter().map(|mn| mn.pro_tx_hash).collect::<Vec<_>>(), order);

    let by_collateral = |i: usize| env.valid_mn_by_collateral(&entries[i].collateral);
    let mn = by_collateral(1).expect("valid");
    assert_eq!((mn.pro_tx_hash, mn.address, mn.last_paid_height), (hash(1), service(2), 20));
    assert_eq!(by_collateral(3), None);
    // A request goes on when its masternode is banned meanwhile.
    assert_eq!(env.masternode_address(&hash(3)), Some(service(4)));
    assert_eq!(env.masternode_address(&TxHash::default()), None);

    assert_eq!(env.peer_version(&service(1)), Some(ProtocolVersion::V24_0));
    assert_eq!(env.peer_version(&service(2)), None);
    assert!(env.is_masternode_or_disconnect_requested(&service(3)));
}

/// `mn_metaman` forgets the oldest used masternodes first.
#[test]
fn used_masternodes() {
    let meta = MasternodeMetaMan::new();
    let mut env = NodeClientEnv {
        chain: &FakeChainView::default(),
        list: Arc::new(MnList::default_pre_dip3()),
        mempool: &FakeMempool::default(),
        meta: &meta,
        random: &mut FakeRandom::default(),
        host: &Host(BTreeMap::new()),
        now: 0,
        adjusted_time: 0,
    };
    let hash = |n: u8| TxHash::from([n; 32]);
    for n in [1, 2, 2, 3] {
        env.add_used(&hash(n));
    }
    assert_eq!(env.used_count(), 3);
    env.remove_used(2);
    assert_eq!([1, 2, 3].map(|n| env.is_used(&hash(n))), [false, false, true]);
    assert!(!env.is_mixing_threshold_exceeded(&hash(3), 10));
    assert_eq!(env.valid_masternodes(), []);
}
