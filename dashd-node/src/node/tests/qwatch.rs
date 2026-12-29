//! `qwatch` on an in-process regtest node with spork 17 on: an active masternode marks the
//! connection and then serves its `qgetdata`; any other node scores the sender 10.
// Core: v24.0.0 src/llmq/net_dkg.cpp:514-521, src/llmq/net_quorum.cpp:79-83

use dash_evo::spork::SporkId;
use dash_llmq::dkg::wire::QData;
use dash_types::codec::BaseCodec;

use super::filters::Peer;
use super::txindex::started;
use super::*;

const SPORK_KEY: &str = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";

/// A started node listening on loopback with `extra`, spork 17 on.
fn node(dir: &Path, extra: &[&str]) -> Node {
    let bind = format!("-bind=127.0.0.1:{}", node_test_ports::free_port());
    let mut argv = vec![SPORK_KEY, &bind, "-dnsseed=0", "-fixedseeds=0", "-listenonion=0"];
    argv.extend_from_slice(extra);
    let node = started(dir, &argv);
    let sporks = node.steps.sporks().unwrap();
    sporks.update_spork(SporkId::SPORK_17_QUORUM_DKG_ENABLED, 0).unwrap();
    node
}

/// Sends `msgs` and a `ping`; the `qdata` replies up to the `pong`, and the misbehaviour score
/// and discourage flag of the node's one peer.
fn exchange(node: &Node, peer: &mut Peer, msgs: &[(&str, Vec<u8>)]) -> (Vec<QData>, (i32, bool)) {
    for (cmd, payload) in msgs {
        peer.send(cmd, payload);
    }
    peer.send("ping", &7u64.to_le_bytes());
    let replies = peer
        .until("pong")
        .into_iter()
        .filter(|(cmd, _)| cmd == "qdata")
        .map(|(_, payload)| QData::decode(&mut &payload[..]).unwrap())
        .collect();
    let net = node.net.as_ref().unwrap();
    let peers = net.core().peers();
    assert_eq!(peers.len(), 1, "one peer");
    let score = net.shared().unwrap().misbehavior(peers[0].id()).unwrap();
    (replies, score)
}

/// Core's `test_qwatch_connections`: an unverified peer's `qwatch` reaches the masternode's
/// `NetDKG`, and its `qgetdata` on that connection passes `NetQuorum`'s gate and is answered,
/// here for a block the node does not have, with the peer unscored.
// Core: v24.0.0 src/llmq/net_dkg.cpp:514-521, src/llmq/net_quorum.cpp:79-83;
// test/functional/p2p_quorum_data.py:453-478
#[cfg(feature = "dkg-runtime")]
#[test]
fn a_masternode_serves_qgetdata_on_a_qwatch_connection() {
    use dash_consensus::primitives::TxHash;
    use dash_llmq::dkg::wire::{QuorumDataError, QuorumDataRequest, QuorumHash};
    use dash_llmq::qdata::tracker::Request;
    use dash_params::LlmqType;

    let dir = tempfile::tempdir().unwrap();
    let key = format!("-masternodeblsprivkey={}", "01".repeat(32));
    let mut node = node(dir.path(), &[&key]);
    let (tx, rx) = crossbeam_channel::bounded(1);
    node.steps.chain().unwrap().signals().enqueue(dashd_chainstate::chain::Queued::Barrier(tx));
    rx.recv_timeout(Duration::from_secs(60)).expect("the signals thread reaches the barrier");
    node.net.as_ref().unwrap().mn_sync().expect("the masternode services").switch_to_next_asset();

    let mut qgetdata = Vec::new();
    QuorumDataRequest::new(
        LlmqType::LlmqTest,
        QuorumHash::from([0x52; 32]),
        Request::QUORUM_VERIFICATION_VECTOR,
        TxHash::from([0; 32]),
    )
    .encode(&mut qgetdata);
    let mut peer = Peer::connect(&node);
    let (replies, score) =
        exchange(&node, &mut peer, &[("qwatch", Vec::new()), ("qgetdata", qgetdata)]);
    let errors: Vec<_> = replies.iter().map(QData::error).collect();
    assert_eq!((errors, score), (vec![QuorumDataError::QuorumBlockNotFound], (0, false)));
    node.interrupt();
    node.shutdown();
}

/// A node with no masternode key, plain or a `-watchquorums` observer, scores `qwatch` 10.
// Core: v24.0.0 src/llmq/net_dkg.cpp:514-519, :938-944
#[test]
fn qwatch_scores_10_on_a_node_that_is_not_a_masternode() {
    for extra in [&[][..], &["-watchquorums=1"][..]] {
        let dir = tempfile::tempdir().unwrap();
        let mut node = node(dir.path(), extra);
        let mut peer = Peer::connect(&node);
        let (replies, score) = exchange(&node, &mut peer, &[("qwatch", Vec::new())]);
        assert!(replies.is_empty(), "{extra:?}");
        assert_eq!(score, (10, false), "{extra:?}");
        node.interrupt();
        node.shutdown();
    }
}
