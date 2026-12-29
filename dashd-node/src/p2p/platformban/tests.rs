use dash_consensus::BlockId;
use dash_consensus::primitives::{CommitmentParts, P2pCommitment};
use dash_dml::StoreError;
use dash_evo::types::RawMnType;
use dash_p2p::{CommandString, ConnectionType, Permissions};
use dash_p2p_core::{GetData, InvType, Inventory};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_pkc::bls::BlsSchemeKind;
use dash_pkc::bls::core::{BlsPkValue, BlsSigValue};
use dash_primitives::{DynBitset, QuorumHash};
use dash_types::codec::BaseCodec;
use dash_types::{Hashable, Numeric};
use dashd_chainstate::llmq::quorum::NodeQuorum;
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::platformban::PlatformBanHandler;
use dashd_p2p::processing::seams::{MasternodeSeams, OperatorKeyRef};
use dashd_p2p::processing::serve_mnlistdiff::NoEvoServe;
use dashd_p2p::sim::masternode::{FakeMnList, FakeMnNet};
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim};
use dashd_p2p::{ProcessorOptions, Seams};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::p2p::node_registry;

struct OneQuorum(Arc<NodeQuorum>, AtomicUsize);

impl QuorumLookup for OneQuorum {
    fn quorum(
        &self,
        t: LlmqType,
        hash: &QuorumHash,
    ) -> Result<Option<Arc<NodeQuorum>>, StoreError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Ok((t == self.0.llmq_type && *hash == self.0.commitment.quorum_hash())
            .then(|| self.0.clone()))
    }
}

fn bytes<const N: usize>(row: &Value, field: &str) -> [u8; N] {
    let hex = row[field].as_str().unwrap();
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn payload(msg: &impl BaseCodec) -> Vec<u8> {
    let mut out = Vec::new();
    msg.encode(&mut out);
    out
}

#[test]
fn recorded_bans_use_the_commitment_key_and_serve_superseded_messages() {
    let capture: Value = serde_json::from_str(include_str!(
        "../../../../dashd-masternode/tests/fixtures/platformban/core-v24.json"
    ))
    .unwrap();
    let row = |height| {
        capture["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["case"] == "height" && r["legacy"] == false && r["height"] == height)
            .unwrap()
    };
    let row0 = row(0);
    let protx = bytes(row0, "protx");
    let hash: QuorumHash = bytes(row0, "quorum_hash").into();
    let params =
        Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let t = params.consensus.llmq_type_platform;
    let bits = DynBitset::new(3, vec![7]).unwrap();
    let commitment = P2pCommitment::build(CommitmentParts {
        version: 3,
        llmq_type: t,
        quorum_hash: hash,
        quorum_index: None,
        signers: bits.clone(),
        valid_members: bits,
        quorum_public_key: BlsPkValue::from_canonical(
            &bytes(row0, "public_key"),
            BlsSchemeKind::Basic,
        )
        .unwrap(),
        quorum_vvec_hash: [0; 32].into(),
        quorum_sig: BlsSigValue::invalid(),
        members_sig: BlsSigValue::invalid(),
    });
    let quorum = Arc::new(NodeQuorum {
        llmq_type: t,
        commitment: Arc::new(commitment),
        base: BlockId(0),
        base_hash: (*hash.as_bytes()).into(),
        mined_block: [0; 32].into(),
        members: Arc::from([]),
        keys: Default::default(),
    });
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let one = Arc::new(OneQuorum(quorum, AtomicUsize::new(0)));
    let source = Arc::new(NodePlatformQuorums {
        lookup: one.clone(),
        runtime: rt.handle().clone(),
    });
    let metaman = Arc::new(MasternodeMetaMan::new());
    let bans: Arc<dyn PlatformBans> = Arc::new(NodePlatformBans(metaman.clone()));
    let registry =
        node_registry(Box::new(NoEvoServe), PlatformBanHandler::new(bans.clone(), source), None);
    let operator = OperatorKeyRef {
        stored: [0; 48],
        stored_legacy: false,
        pubkey_hash: [0; 32],
    };
    let list = FakeMnList::new().with(protx, operator).with_mn_type(protx, RawMnType::EVO);
    let mn = MasternodeSeams {
        net: Arc::new(FakeMnNet::new(true, Arc::new(list))),
        signer: None,
    };
    let identity = local_identity(&params, &IdentityOptions::new()).unwrap();
    let mut sim = Sim::with_masternode(
        params,
        identity,
        ProcessorOptions::default(),
        registry,
        Seams {
            platform_bans: bans,
            ..Default::default()
        },
        mn,
        |_| {},
    );
    let peer = sim.connect(1, ConnectionType::Inbound, Permissions::NONE);
    sim.handshake(&peer, PeerVersionMsg::v24(SIM_START));
    let observer = sim.connect(2, ConnectionType::Inbound, Permissions::NONE);
    sim.handshake(&observer, PeerVersionMsg::v24(SIM_START));
    while sim.pass() {}
    sim.sent(&observer);
    for height in [0, -1] {
        let ban = PlatformBan::new(
            protx.into(),
            height,
            hash,
            bytes::<96>(row(height), "signature").into(),
        );
        sim.admitted(&peer, "platformban", payload(&ban)).unwrap();
        while sim.pass() {}
        let announced =
            sim.sent(&observer).iter().filter(|(cmd, _)| *cmd == CommandString::INV).count();
        assert_eq!(announced, usize::from(height == 0));
        assert_eq!(metaman.platform_ban(&ban.hash().to_lendian()), Some(ban.clone()));
        let info = metaman.info(&protx.into());
        assert!(info.platform_ban);
        assert_eq!(info.platform_ban_updated, 0);
        let inv = Inventory::new(InvType::PlatformBan, ban.hash());
        sim.admitted(&observer, "getdata", payload(&GetData::new(vec![inv]))).unwrap();
        assert_eq!(sim.sent(&observer), vec![(CommandString::PLATFORMBAN, payload(&ban))]);
    }
    let accepted = PlatformBan::new(protx.into(), 0, hash, bytes::<96>(row(0), "signature").into());
    let reads = one.1.load(Ordering::Relaxed);
    assert_eq!(reads, 2);
    sim.admitted(&peer, "platformban", payload(&accepted)).unwrap();
    while sim.pass() {}
    assert_eq!(one.1.load(Ordering::Relaxed), reads, "the composed store's dedupe skips the read");
    assert!(sim.sent(&observer).is_empty(), "the composed store's dedupe relays no resend");
    assert_eq!(metaman.platform_ban(&accepted.hash().to_lendian()), Some(accepted));
    assert_eq!(sim.shared.misbehavior(peer.handle.id()).unwrap().0, 0);
}
