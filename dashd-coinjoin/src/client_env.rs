//! The node as a wallet's mixing client reads it: [`ClientEnv`] over the chain, one masternode
//! list, the mempool, `mn_metaman` and the peers. Core citations are v24.0.7.

use std::sync::Arc;

use dash_coinjoin::collateral::MempoolAccept;
use dash_coinjoin::inouts::{CoinView, ViewCoin};
use dash_coinjoin::manager::{ClientEnv, ClientMasternode};
use dash_dml::{Dmn, MnList, ProTxHash};
use dash_netaddr::{NetAddr, Service};
use dash_p2p_core::ProtocolVersion;
use dash_params::Network;
use dash_primitives::{NITrait, OutPoint, Transaction, TxHash};
use dashd_masternode::meta::MasternodeMetaMan;

use crate::env::{ChainView, Mempool};
use crate::server::RandomSource;

/// What only the client asks of the node.
pub trait ClientHost {
    /// The chain's network.
    fn network(&self) -> Network;

    /// `CheckDiskSpace(gArgs.GetDataDirNet())`.
    fn has_disk_space(&self) -> bool;

    /// `CConnman::IsMasternodeOrDisconnectRequested`.
    fn is_masternode_or_disconnect_requested(&self, address: &Service) -> bool;

    /// The version spoken with the fully connected peer at `address`
    /// (`ForNode(addr, func)`, `GetCommonVersion`).
    fn peer_version(&self, address: &Service) -> Option<ProtocolVersion>;
}

/// [`ClientEnv`] for one call of a [`ClientManager`](dash_coinjoin::manager::ClientManager).
/// Reads may wait on validation or the mempool, which never take a wallet's lock (WL2 §3.7), so
/// it may be used under one, but not on a thread those two wait for.
pub struct NodeClientEnv<'a, C, P, R, H> {
    pub chain: &'a C,
    /// The list at the chain tip, one for the whole call.
    pub list: Arc<MnList>,
    pub mempool: &'a P,
    pub meta: &'a MasternodeMetaMan,
    pub random: &'a mut R,
    pub host: &'a H,
    /// `GetTime()` at the start of the call; the caller keeps it from going back.
    pub now: i64,
    /// `GetAdjustedTime()` at the start of the call.
    pub adjusted_time: i64,
}

fn protx(hash: &TxHash) -> ProTxHash {
    ProTxHash::from(*hash.as_bytes())
}

/// `netInfo->GetPrimary()`: the empty service when there is none.
fn primary(dmn: &Dmn) -> Service {
    dmn.cold.net_info.primary().map_or_else(Service::default, |primary| {
        Service::new(NetAddr::from_addrv2(primary.addr()), primary.port())
    })
}

fn client_masternode(dmn: &Dmn) -> ClientMasternode<Service> {
    ClientMasternode {
        pro_tx_hash: TxHash::from(*dmn.pro_tx_hash.as_bytes()),
        collateral: dmn.collateral,
        last_paid_height: dmn.hot.last_paid_height,
        address: primary(dmn),
    }
}

fn count(n: u64) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

impl<C, P: CoinView, R, H> CoinView for NodeClientEnv<'_, C, P, R, H> {
    fn coin(&self, outpoint: &OutPoint) -> Option<ViewCoin> {
        self.mempool.coin(outpoint)
    }

    fn is_instantsend_locked(&self, txid: &TxHash) -> bool {
        self.mempool.is_instantsend_locked(txid)
    }
}

impl<C, P: MempoolAccept, R, H> MempoolAccept for NodeClientEnv<'_, C, P, R, H> {
    fn test_accept(&self, tx: &Transaction) -> Option<i64> {
        self.mempool.test_accept(tx)
    }
}

impl<C, P, R, H> ClientEnv for NodeClientEnv<'_, C, P, R, H>
where
    C: ChainView,
    P: Mempool,
    R: RandomSource,
    H: ClientHost,
{
    type Address = Service;

    fn now(&self) -> i64 {
        self.now
    }

    fn adjusted_time(&self) -> i64 {
        self.adjusted_time
    }

    fn rand_below(&mut self, n: u32) -> u32 {
        self.random.below(n)
    }

    fn network(&self) -> Network {
        self.host.network()
    }

    fn is_synced(&self) -> bool {
        self.chain.blockchain_synced()
    }

    fn has_disk_space(&self) -> bool {
        self.host.has_disk_space()
    }

    fn v24_active_at_tip(&self) -> bool {
        self.chain.v24_active_at_tip()
    }

    fn v24_active_after_tip(&self) -> bool {
        self.chain.v24_active_after_tip()
    }

    fn list_height(&self) -> i32 {
        self.list.height()
    }

    fn enabled_count(&self) -> i32 {
        count(self.list.counts().enabled())
    }

    fn weighted_count(&self) -> i32 {
        count(self.list.counts().valid_weighted)
    }

    fn valid_masternodes(&self) -> Vec<ClientMasternode<Service>> {
        self.list
            .core_order()
            .iter()
            .filter_map(|pro_tx_hash| self.list.get_valid(pro_tx_hash))
            .map(|dmn| client_masternode(dmn))
            .collect()
    }

    fn valid_mn_by_collateral(&self, collateral: &OutPoint) -> Option<ClientMasternode<Service>> {
        self.list.get_valid_by_collateral(collateral).map(|dmn| client_masternode(dmn))
    }

    fn masternode_address(&self, pro_tx_hash: &TxHash) -> Option<Service> {
        self.list.get(&protx(pro_tx_hash)).map(|dmn| primary(dmn))
    }

    fn used_count(&self) -> usize {
        self.meta.used_masternodes_count()
    }

    fn is_used(&self, pro_tx_hash: &TxHash) -> bool {
        self.meta.is_used_masternode(&protx(pro_tx_hash))
    }

    fn add_used(&mut self, pro_tx_hash: &TxHash) {
        self.meta.add_used_masternode(&protx(pro_tx_hash));
    }

    fn remove_used(&mut self, count: usize) {
        self.meta.remove_used_masternodes(count);
    }

    fn is_mixing_threshold_exceeded(&self, pro_tx_hash: &TxHash, mn_count: i32) -> bool {
        self.meta.is_mixing_threshold_exceeded(&protx(pro_tx_hash), mn_count)
    }

    fn is_masternode_or_disconnect_requested(&self, address: &Service) -> bool {
        self.host.is_masternode_or_disconnect_requested(address)
    }

    fn peer_version(&self, address: &Service) -> Option<ProtocolVersion> {
        self.host.peer_version(address)
    }
}
