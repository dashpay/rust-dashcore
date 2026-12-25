use std::ops::Range;

use crate::bls_sig_utils::{BLSPublicKey, BLSSignature};
use crate::consensus::serialize;
use crate::hash_types::{
    InputsHash, MerkleRootAssetUnlocks, MerkleRootMasternodeList, MerkleRootQuorums,
    MerkleRootWitnesses,
};
use crate::sml::masternode_list_entry::MasternodeNetInfo;
use crate::transaction::special_transaction::asset_unlock::qualified_asset_unlock::AssetUnlockPayload;
use crate::transaction::special_transaction::asset_unlock::request_info::AssetUnlockRequestInfo;
use crate::transaction::special_transaction::asset_unlock::unqualified_asset_unlock::AssetUnlockBasePayload;
use crate::transaction::special_transaction::coinbase::{BlockSizeCommitment, CoinbasePayload};
use crate::transaction::special_transaction::provider_registration::{
    ProviderMasternodeType, ProviderRegistrationPayload,
};
use crate::transaction::special_transaction::{TransactionPayload, TransactionType};
use crate::{
    Address, OutPoint, PubkeyHash, QuorumHash, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness,
};

/// A special transaction type no Dash Core version assigns
pub const UNASSIGNED_SPECIAL_TX_TYPE: u16 = 0xffff;

impl Transaction {
    /// Creates a transaction with no inputs or outputs.
    pub fn dummy_empty() -> Transaction {
        Transaction {
            version: 1,
            lock_time: 0,
            input: Vec::new(),
            output: Vec::new(),
            special_transaction_payload: None,
        }
    }

    /// Creates an asset unlock (Platform withdrawal) paying `value` to `address`.
    pub fn dummy_asset_unlock(address: &Address, index: u64, value: u64) -> Transaction {
        Transaction {
            version: 3,
            lock_time: 0,
            input: Vec::new(),
            output: vec![TxOut {
                value,
                script_pubkey: address.script_pubkey(),
            }],
            special_transaction_payload: Some(TransactionPayload::AssetUnlockPayloadType(
                AssetUnlockPayload {
                    base: AssetUnlockBasePayload {
                        version: 1,
                        index,
                        fee: 0,
                    },
                    request_info: AssetUnlockRequestInfo {
                        request_height: 0,
                        quorum_hash: QuorumHash::all_zeros(),
                    },
                    quorum_sig: BLSSignature::from([0; 96]),
                },
            )),
        }
    }

    pub fn dummy(
        address: &Address,
        inputs_ids_range: Range<u8>,
        outputs_values: &[u64],
    ) -> Transaction {
        let inputs = inputs_ids_range
            .enumerate()
            .map(|(i, id)| {
                let mut txid_bytes = [id; 32];
                txid_bytes[0] = 1; // This ensures that the txid is not all zeros

                TxIn {
                    previous_output: OutPoint::new(Txid::from(txid_bytes), i as u32),
                    script_sig: address.script_pubkey(),
                    sequence: 0xffffffff,
                    witness: Witness::new(),
                }
            })
            .collect();

        let outputs = outputs_values
            .iter()
            .map(|&value| TxOut {
                value,
                script_pubkey: address.script_pubkey(),
            })
            .collect();

        Transaction {
            version: 1,
            lock_time: 0,
            input: inputs,
            output: outputs,
            special_transaction_payload: None,
        }
    }

    /// Creates a ProRegTx registering `collateral`, with `owner_key_hash` as
    /// its owner and voting key, paying `outputs`. `input_id` sets its one
    /// input and so varies the txid.
    pub fn dummy_provider_registration(
        collateral: OutPoint,
        owner_key_hash: PubkeyHash,
        outputs: Vec<TxOut>,
        input_id: u8,
    ) -> Transaction {
        Transaction {
            version: 3,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from([input_id; 32]), 0),
                ..Default::default()
            }],
            output: outputs,
            special_transaction_payload: Some(TransactionPayload::ProviderRegistrationPayloadType(
                ProviderRegistrationPayload {
                    version: 1,
                    masternode_type: ProviderMasternodeType::Regular,
                    masternode_mode: 0,
                    collateral_outpoint: collateral,
                    service_address: MasternodeNetInfo::Legacy(([127, 0, 0, 1], 19999).into()),
                    owner_key_hash,
                    operator_public_key: BLSPublicKey::from([0x11; 48]),
                    voting_key_hash: owner_key_hash,
                    operator_reward: 0,
                    script_payout: ScriptBuf::new(),
                    inputs_hash: InputsHash::all_zeros(),
                    signature: vec![0x33; 65],
                    platform_node_id: None,
                    platform_p2p_port: None,
                    platform_http_port: None,
                    payouts: None,
                    shared_collateral: None,
                },
            )),
        }
    }

    pub fn dummy_coinbase(address: &Address, value: u64) -> Transaction {
        let inputs = vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: 0xffffffff,
            witness: Witness::new(),
        }];

        let outputs = vec![TxOut {
            value,
            script_pubkey: address.script_pubkey(),
        }];

        Transaction {
            version: 1,
            lock_time: 0,
            input: inputs,
            output: outputs,
            special_transaction_payload: None,
        }
    }

    /// This coinbase with its version 3 payload written as a version this crate does not decode,
    /// the way a later Dash Core release that appends fields would write it: the version 5
    /// fields under version 6, then 8 bytes of a field of its own. The transaction decoder keeps
    /// such a payload raw.
    pub fn with_newer_coinbase_payload(&self) -> Transaction {
        let Some(TransactionPayload::CoinbasePayloadType(payload)) =
            &self.special_transaction_payload
        else {
            panic!("a coinbase payload");
        };
        assert_eq!(payload.version, 3, "a version 3 coinbase payload");
        let mut bytes = serialize(&CoinbasePayload {
            version: 5,
            merkle_root_asset_unlocks: Some(MerkleRootAssetUnlocks::all_zeros()),
            block_size: Some(BlockSizeCommitment {
                control: 256_000_000,
                buffer: 256_000_000,
                counted: 0,
            }),
            merkle_root_witnesses: Some(MerkleRootWitnesses::from_byte_array([0xcd; 32])),
            ..payload.clone()
        });
        bytes[..2].copy_from_slice(&6u16.to_le_bytes());
        bytes.extend([0xA5; 8]);
        Transaction {
            special_transaction_payload: Some(TransactionPayload::RawPayloadType(
                TransactionType::Coinbase.to_u16(),
                bytes,
            )),
            ..self.clone()
        }
    }
}

impl CoinbasePayload {
    /// A current version payload at `height` committing to empty lists.
    pub fn dummy(height: u32) -> Self {
        CoinbasePayload {
            version: CoinbasePayload::CURRENT_VERSION,
            height,
            merkle_root_masternode_list: MerkleRootMasternodeList::all_zeros(),
            merkle_root_quorums: MerkleRootQuorums::all_zeros(),
            best_cl_height: Some(0),
            best_cl_signature: Some(BLSSignature::from([0; 96])),
            asset_locked_amount: Some(0),
            merkle_root_asset_unlocks: None,
            block_size: None,
            merkle_root_witnesses: None,
        }
    }
}
