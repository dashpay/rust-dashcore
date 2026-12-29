//! A ProRegTx naming as its external collateral an outpoint whose bytes are another masternode's
//! netinfo entry replaces that masternode (`v24.0.6 src/evo/specialtxman.cpp:391-403`). Core's
//! vector is `v24.0.6 src/test/evo_deterministicmns_tests.cpp:4503-4573`.

use std::sync::Arc;

use dash_consensus::BlockId;
use dash_consensus::primitives::{Block, Tx};
use dash_evo::EffectSink;
use dash_evo::llmq::{MemberError, QuorumMemberSource, QuorumMembers};
use dash_params::{ChainParamsBuilder, LlmqType, Network, Release};
use dash_pkc::bls::BlsSchemeKind;
use dash_primitives::{
    AddrV1, AddrV2, MnType as PayloadMnType, NIEntry, NIPurpose, NetInfo, NetInfoV1, NetInfoV2,
    OutPoint, ProTxVersion, ServiceV1, ServiceV2, Transaction, TxHash, TxIn, TxOut, TxType,
};
use dash_script::PubKeyHash;

use super::{DmlParams, DmlRules, NoCoins, PrevBlock, build_new_list_from_block};
use crate::netinfo::NetInfoRules;
use crate::store::StoreError;
use crate::testkit::replay::{CORE_NET_INFO, mainnet};
use crate::testkit::{MemChain, WithSig, dmn_with, operator_key, wire_key};
use crate::{Dmn, MnList, MnType, NoTrace, ProTxHash, UniqueKey};

struct NoMembers;

impl QuorumMemberSource for NoMembers {
    type Entry = Arc<Dmn>;
    type Error = StoreError;

    fn members(
        &self,
        _: LlmqType,
        _: BlockId,
        _: &mut dyn EffectSink,
    ) -> Result<QuorumMembers<Arc<Dmn>>, MemberError<StoreError>> {
        Ok(Vec::new().into())
    }
}

fn coinbase() -> Arc<Tx> {
    Arc::new(Tx::new(Transaction::new(
        1,
        TxType::Spend,
        vec![TxIn::new(OutPoint::new(TxHash::from([0; 32]), u32::MAX), vec![].into(), u32::MAX)],
        vec![TxOut::from_duffs(0, vec![0x51].into())],
        0,
        vec![],
    )))
}

/// A registration with `collateral` as its external collateral, its own keys and no service.
fn registration(collateral: OutPoint) -> Arc<Tx> {
    let payload = dash_primitives::ProRegTx::new(
        ProTxVersion::BasicBls,
        PayloadMnType::Regular,
        0,
        collateral.txid(),
        collateral.index(),
        NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(AddrV1::from_bytes([0; 16]), 0))),
        PubKeyHash::from([7; 20]),
        wire_key(&operator_key(7, BlsSchemeKind::Basic)),
        PubKeyHash::from([8; 20]),
        0,
        vec![].into(),
        vec![],
        vec![],
        vec![],
        0,
        0,
        Default::default(),
        None,
        None,
        None,
    );
    let bytes = [payload.unsigned_wire(), payload.sig_wire(&payload.sig_field())].concat();
    Arc::new(Tx::new(Transaction::new(
        3,
        TxType::ProviderRegister,
        vec![TxIn::new(OutPoint::new(TxHash::from([0x17; 32]), 0), vec![].into(), u32::MAX)],
        vec![TxOut::from_duffs(0, vec![0x51].into())],
        0,
        bytes,
    )))
}

/// The I2P entry's outpoint as a ProRegTx's external collateral, over a null best block that
/// skips the collateral coin check: the entry's masternode is removed, and the new one is found
/// by that collateral.
#[test]
fn a_registration_reusing_a_netinfo_alias_replaces_its_masternode() {
    let params =
        ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().expect("regtest");
    let dml = DmlParams::new(&params);
    let net_info = NetInfoRules::new(&params, mainnet(), CORE_NET_INFO);
    let rules = DmlRules {
        params: &dml,
        net_info: &net_info,
        v19: false,
        mn_rr: false,
        v24: false,
    };
    let chain = MemChain::new();
    let prev = PrevBlock {
        id: chain.genesis(),
        hash: chain.hash(chain.genesis()),
        height: 0,
        chain: &chain,
    };

    let i2p = ServiceV2::new(AddrV2::I2p([0xa5; 32]), 0);
    let holder = dmn_with(1, MnType::Regular, |_, cold| {
        cold.version = 3;
        let entries = vec![
            NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 1, 1, 1]), 9999)),
            NIEntry::Service(i2p.clone()),
        ];
        cold.net_info =
            Arc::new(NetInfo::Extended(NetInfoV2::new(1, vec![(NIPurpose::CoreP2p, entries)])));
    });
    let mut prev_list = MnList::new(prev.hash, 0, 0);
    prev_list.try_add(Arc::clone(&holder), true).expect("addable");
    let key = UniqueKey::service(&i2p);
    let (txid, n) = key.as_bytes().split_at(32);
    let alias = OutPoint::new(
        TxHash::from(<[u8; 32]>::try_from(txid).expect("36 bytes")),
        u32::from_le_bytes(n.try_into().expect("36 bytes")),
    );
    assert_eq!(
        prev_list.get_replaced_by_collateral(&alias).map(|d| d.pro_tx_hash),
        Some(holder.pro_tx_hash)
    );
    assert!(prev_list.get_by_collateral(&alias).is_none());

    let reg = registration(alias);
    let header = dash_primitives::BlockHeader::new(
        1,
        prev.hash,
        dash_primitives::MerkleRoot::from([0; 32]),
        0,
        0x207f_ffff,
        0,
    );
    let block = Block::new(dash_consensus::Header::new(header), vec![coinbase(), Arc::clone(&reg)]);
    let built = build_new_list_from_block(
        &block,
        prev,
        &prev_list,
        &NoCoins,
        &NoMembers,
        &rules,
        &mut Vec::new(),
        &mut NoTrace,
    )
    .expect("the block builds");
    let new = &built.list;
    assert!(new.get(&holder.pro_tx_hash).is_none(), "the slot's masternode is replaced");
    let registered = ProTxHash::from(*reg.txid().as_bytes());
    assert_eq!(new.get(&registered).map(|d| d.collateral), Some(alias));
    assert_eq!(new.get_by_collateral(&alias).map(|d| d.pro_tx_hash), Some(registered));
}
