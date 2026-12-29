use dashcore::network::message::{NetworkMessage, RawNetworkMessage};
use dashcore::network::message_qrinfo::{QRInfo, QuorumSnapshot};
use dashcore::network::message_sml::MnListDiff;
use dashcore::sml::masternode_list_entry::{net_info::NetInfoEntry, MasternodeNetInfo};
use dashcore::transaction::special_transaction::{
    provider_registration::MasternodePayoutShare, quorum_commitment::QuorumEntry,
    TransactionPayload::*,
};
use dashcore::{Transaction, TxOut};

use super::InboundMessage;

fn allocation<T>(values: &Vec<T>) -> usize {
    values.capacity() * size_of::<T>()
}

fn nested<T>(values: &Vec<T>, heap: impl Fn(&T) -> usize) -> usize {
    allocation(values) + values.iter().map(heap).sum::<usize>()
}

fn address(info: &MasternodeNetInfo) -> usize {
    let MasternodeNetInfo::Extended(info) = info else {
        return 0;
    };
    nested(&info.purposes, |(_, entries)| {
        nested(entries, |entry| match entry {
            NetInfoEntry::Service {
                addr,
                ..
            }
            | NetInfoEntry::Malformed(addr) => addr.capacity(),
            NetInfoEntry::Domain {
                host,
                ..
            } => host.capacity(),
            NetInfoEntry::Invalid | NetInfoEntry::UnknownType(_) => 0,
        })
    })
}

fn quorum(q: &QuorumEntry) -> usize {
    allocation(&q.signers) + allocation(&q.valid_members)
}

fn payouts(p: &Option<Vec<MasternodePayoutShare>>) -> usize {
    p.as_ref().map_or(0, |shares| nested(shares, |s| s.script_payout.0.capacity()))
}

fn outputs(out: &Vec<TxOut>) -> usize {
    nested(out, |o| o.script_pubkey.0.capacity())
}

fn transaction(tx: &Transaction) -> usize {
    // Dash's transaction decoder constructs each input with an unallocated witness.
    let base = nested(&tx.input, |i| i.script_sig.0.capacity()) + outputs(&tx.output);
    let Some(payload) = &tx.special_transaction_payload else {
        return base;
    };
    base + match payload {
        ProviderRegistrationPayloadType(p) => {
            address(&p.service_address)
                + p.script_payout.0.capacity()
                + p.signature.capacity()
                + payouts(&p.payouts)
                + p.shared_collateral.as_ref().map_or(0, |c| {
                    allocation(&c.join_sigs)
                        + nested(&c.shares, |s| {
                            s.script_refund.0.capacity() + s.script_reward.0.capacity()
                        })
                })
        }
        ProviderUpdateServicePayloadType(p) => {
            address(&p.service_address) + p.script_payout.0.capacity()
        }
        ProviderUpdateRegistrarPayloadType(p) => {
            p.script_payout.0.capacity() + p.payload_sig.capacity() + payouts(&p.payouts)
        }
        ProviderUpdateSharePayloadType(p) => {
            p.script_reward.0.capacity() + p.payload_sig.capacity()
        }
        ProviderUpdateSharedRegistrarPayloadType(p) => allocation(&p.signatures),
        ProviderDissolvePayloadType(p) => allocation(&p.signatures),
        // The decoder reserves one bool per bit of each of the two packed bitsets.
        QuorumCommitmentPayloadType(p) => 8 * p.size(),
        RawPayloadType(_, bytes) => bytes.capacity(),
        AssetLockPayloadType(p) => outputs(&p.credit_outputs),
        AssetUnlockPayloadType(_)
        | ClassicalWithNonStandardVersionTypeBytesPayloadType(_)
        | ProviderUpdateRevocationPayloadType(_)
        | MnhfSignalPayloadType(_)
        | CoinbasePayloadType(_) => 0,
    }
}

fn diff(d: &MnListDiff) -> usize {
    allocation(&d.merkle_hashes)
        + d.merkle_flags.capacity()
        + transaction(&d.coinbase_tx)
        + allocation(&d.deleted_masternodes)
        + nested(&d.new_masternodes, |mn| address(&mn.service_address))
        + allocation(&d.deleted_quorums)
        + nested(&d.new_quorums, quorum)
        + nested(&d.quorums_chainlock_signatures, |s| allocation(&s.index_set))
}

fn snapshot(s: &QuorumSnapshot) -> usize {
    allocation(&s.active_quorum_members) + allocation(&s.skip_list)
}

fn qr(q: &QRInfo) -> usize {
    snapshot(&q.quorum_snapshot_at_h_minus_c)
        + snapshot(&q.quorum_snapshot_at_h_minus_2c)
        + snapshot(&q.quorum_snapshot_at_h_minus_3c)
        + diff(&q.mn_list_diff_tip)
        + diff(&q.mn_list_diff_h)
        + diff(&q.mn_list_diff_at_h_minus_c)
        + diff(&q.mn_list_diff_at_h_minus_2c)
        + diff(&q.mn_list_diff_at_h_minus_3c)
        + q.quorum_snapshot_and_mn_list_diff_at_h_minus_4c
            .as_ref()
            .map_or(0, |(s, d)| snapshot(s) + diff(d))
        + nested(&q.last_commitment_per_index, quorum)
        + nested(&q.quorum_snapshot_list, snapshot)
        + nested(&q.mn_list_diff_list, diff)
}

impl InboundMessage {
    pub(crate) fn normalize(msg: NetworkMessage) -> Option<Self> {
        // Refusing inconsistent caller-built payloads after an encoder panic requires panic = "unwind".
        let raw = RawNetworkMessage {
            magic: 0,
            payload: msg,
        };
        let bytes = std::panic::catch_unwind(|| dashcore::consensus::serialize(&raw)).ok()?;
        let decoded: RawNetworkMessage = dashcore::consensus::deserialize(&bytes).ok()?;
        (decoded.cmd() == raw.cmd()).then(|| Self::new(decoded.payload))
    }

    /// Bytes kept by a hub-eligible decoded message including its Arc allocation.
    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        use NetworkMessage::*;
        let heap = match &**self {
            Inv(v) | NotFound(v) => allocation(v),
            Headers(v) => allocation(v),
            Headers2(v) => allocation(&v.headers),
            CFilter(f) => f.filter.capacity(),
            CFHeaders(f) => allocation(&f.filter_hashes),
            Block(b) => nested(&b.txdata, transaction),
            Tx(t) => size_of_val(&**t) + transaction(t),
            MerkleBlock(b) => allocation(b.txn.bits()) + allocation(b.txn.hashes()),
            MnListDiff(d) => size_of_val(&**d) + diff(d),
            QRInfo(q) => size_of_val(&**q) + qr(q),
            ISLock(i) => allocation(&i.inputs),
            CLSig(_) => 0,
            _ => return None,
        };
        Some(size_of::<Self>() + 2 * size_of::<usize>() + self.bridged_capacity_bytes() + heap)
    }
}

#[cfg(test)]
mod tests;
