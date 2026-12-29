//! Two same-block registrations whose txid order is not their block order (O2b P4a).
//! The chainstate test arms this through [`crate::PlantedBuild`] that `Planted::P4a` sets.

use std::sync::Arc;

use dash_consensus::primitives::{Block, Tx};
use dash_consensus::{BlockId, TxRef};
use dash_evo::EffectSink;
use dash_evo::llmq::{MemberError, QuorumMemberSource, QuorumMembers};
use dash_params::{ChainParamsBuilder, LlmqType, Network, Release};
use dash_pkc::bls::BlsSchemeKind;
use dash_primitives::{
    AddrV1, MnType as PayloadMnType, NetInfo, NetInfoV1, ProTxVersion, ServiceV1, Transaction,
    TxHash, TxIn, TxOut, TxType,
};
use dash_script::PubKeyHash;

use super::{
    DmlBuildError, DmlParams, DmlRules, NoCoins, PrevBlock, build_new_list_from_block_planted,
};
use crate::netinfo::NetInfoRules;
use crate::store::StoreError;
use crate::testkit::replay::{CORE_NET_INFO, mainnet};
use crate::testkit::{WithSig, operator_key, wire_key};
use crate::{Dmn, MnList, NoTrace, PlantedBuild};

/// Internal ids of two same-block registrations: in block order, and in txid order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SameBlockIds {
    /// The first and second registration in the block.
    pub block_order: [u64; 2],
    /// The lower txid, then the higher.
    pub txid_order: [u64; 2],
}

/// Build one block with two `ProRegTx`s (txid order opposite block order) under `plant`.
///
/// # Errors
///
/// The build's own error. The fixture's registrations are accepted.
///
/// # Panics
///
/// The regtest parameters fail to build, or the two registrations do not both land.
pub fn same_block_registration_ids(plant: &PlantedBuild) -> Result<SameBlockIds, DmlBuildError> {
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
    let chain = crate::testkit::MemChain::new();
    let prev = PrevBlock {
        id: chain.genesis(),
        hash: chain.hash(chain.genesis()),
        height: 0,
        chain: &chain,
    };
    let (block, placed) = two_registrations(dash_primitives::BlockHash::from([0; 32]));
    let members = NoMembers;
    let built = build_new_list_from_block_planted(
        &block,
        prev,
        &MnList::default_pre_dip3(),
        &NoCoins,
        &members,
        &rules,
        &mut Vec::new(),
        &mut NoTrace,
        plant,
    )?;
    let id_of = |tx: &Tx| {
        let key = crate::ProTxHash::from(*tx.txid().as_bytes());
        built.list.get(&key).map(|d| d.internal_id)
    };
    let block_order = [id_of(placed[0].as_ref()), id_of(placed[1].as_ref())];
    let (block_order, txid_order) = match block_order {
        [Some(a), Some(b)] => {
            let mut by_txid = [(placed[0].txid(), a), (placed[1].txid(), b)];
            by_txid.sort_by(|x, y| x.0.as_bytes().cmp(y.0.as_bytes()));
            ([a, b], [by_txid[0].1, by_txid[1].1])
        }
        _ => panic!("both registrations are in the list, got {block_order:?}"),
    };
    Ok(SameBlockIds {
        block_order,
        txid_order,
    })
}

/// A coinbase and two registrations on `prev`, the higher txid placed first.
///
/// Collateral is the registration itself (a null collateral hash), so a coins view with a
/// best block does not re-check an external output.
pub fn two_registrations(prev: dash_primitives::BlockHash) -> (Block, [TxRef; 2]) {
    let mut regs = [registration(1), registration(2)];
    if regs[0].txid().as_bytes() < regs[1].txid().as_bytes() {
        regs.swap(0, 1);
    }
    assert!(
        regs[0].txid().as_bytes() > regs[1].txid().as_bytes(),
        "the fixture's txid order differs from its block order"
    );
    let txs = vec![coinbase(), Arc::clone(&regs[0]), Arc::clone(&regs[1])];
    let header = dash_primitives::BlockHeader::new(
        1,
        prev,
        dash_primitives::MerkleRoot::from([0; 32]),
        0,
        0x207f_ffff,
        0,
    );
    (Block::new(dash_consensus::Header::new(header), txs), regs)
}

fn coinbase() -> TxRef {
    Arc::new(Tx::new(Transaction::new(
        1,
        TxType::Spend,
        vec![TxIn::new(
            dash_primitives::OutPoint::new(TxHash::from([0; 32]), u32::MAX),
            vec![].into(),
            u32::MAX,
        )],
        vec![TxOut::from_duffs(0, vec![0x51].into())],
        0,
        vec![],
    )))
}

/// Registration `n`: internal collateral, its own owner and operator, empty service.
fn registration(n: u8) -> TxRef {
    let payload = dash_primitives::ProRegTx::new(
        ProTxVersion::BasicBls,
        PayloadMnType::Regular,
        0,
        TxHash::from([0; 32]),
        0,
        empty_service(),
        PubKeyHash::from([n; 20]),
        wire_key(&operator_key(n, BlsSchemeKind::Basic)),
        PubKeyHash::from([n.wrapping_add(1); 20]),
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
        vec![TxIn::new(
            dash_primitives::OutPoint::new(TxHash::from([0x10 + n; 32]), 0),
            vec![].into(),
            u32::MAX,
        )],
        vec![TxOut::from_duffs(0, vec![0x51].into())],
        0,
        bytes,
    )))
}

fn empty_service() -> NetInfo {
    NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(AddrV1::from_bytes([0; 16]), 0)))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Armed, the two registrations take internal ids in txid order. Unarmed, block order.
    #[test]
    fn planted_p4a_orders_same_block_registrations_by_txid() {
        let unarmed = same_block_registration_ids(&PlantedBuild::unarmed()).expect("unarmed build");
        assert_eq!(unarmed.block_order, [0, 1], "block order kept");
        assert_ne!(unarmed.txid_order, [0, 1], "the fixture's txids are not in block order");

        let mut plant = PlantedBuild::unarmed();
        plant.arm_p4a();
        let armed = same_block_registration_ids(&plant).expect("planted build");
        assert_eq!(armed.txid_order, [0, 1], "txid order");
        assert_ne!(armed.block_order, [0, 1], "block order was not kept");
    }
}
