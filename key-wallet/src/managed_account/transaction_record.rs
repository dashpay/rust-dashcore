//! Transaction record for account management
//!
//! This module contains the transaction record structure used to track
//! transactions associated with accounts.

use crate::account::AccountType;
use crate::error::Error;
use crate::transaction_checking::transaction_router::TransactionType;
use crate::transaction_checking::{BlockInfo, TransactionContext};
use crate::{Address, Network};
#[cfg(feature = "serde")]
use core::str::FromStr;
#[cfg(feature = "serde")]
use dashcore::address::NetworkUnchecked;
use dashcore::blockdata::transaction::Transaction;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::Txid;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum length of a transaction label in bytes.
pub const MAX_LABEL_LENGTH: usize = 256;

/// Wallet-context metadata for a transaction input.
/// The index references `transaction.input[index]`.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct InputDetail {
    /// Index into the transaction's input array
    pub index: u32,
    /// Value of the UTXO being spent
    pub value: u64,
    /// Address that owned the spent UTXO
    pub address: Address,
}

/// Wallet-context metadata for a transaction output.
/// The index references `transaction.output[index]`.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "StoredOutputDetail"))]
pub struct OutputDetail {
    /// Index into the transaction's output array
    pub index: u32,
    /// Role of this output from the wallet's perspective
    pub role: OutputRole,
    /// Decoded address (None for non-standard scripts)
    pub address: Option<Address>,
    /// Value in satoshis
    pub value: u64,
}

/// `OutputDetail` as stored, with the address still unparsed.
#[cfg(feature = "serde")]
#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct StoredOutputDetail {
    index: u32,
    role: OutputRole,
    address: Option<String>,
    value: u64,
}

#[cfg(feature = "serde")]
impl TryFrom<StoredOutputDetail> for OutputDetail {
    type Error = String;

    /// Loads an unparsable counterparty address as `None`, since it is only informational.
    /// An unparsable address on one of our own outputs fails the load.
    fn try_from(stored: StoredOutputDetail) -> Result<Self, Self::Error> {
        let address = match stored.address {
            None => None,
            Some(text) => match Address::<NetworkUnchecked>::from_str(&text) {
                Ok(address) => Some(address.assume_checked()),
                Err(err) if matches!(stored.role, OutputRole::Received | OutputRole::Change) => {
                    return Err(format!(
                        "unparsable address {text} of own output {}: {err}",
                        stored.index
                    ));
                }
                Err(err) => {
                    tracing::warn!(
                        "Dropping unparsable address {text} of output {}: {err}",
                        stored.index
                    );
                    None
                }
            },
        };
        Ok(OutputDetail {
            index: stored.index,
            role: stored.role,
            address,
            value: stored.value,
        })
    }
}

/// Role of a transaction output from the wallet's perspective
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum OutputRole {
    /// Output to our external/receive address
    Received,
    /// Output to our internal/change address
    Change,
    /// Output to counterparty address
    Sent,
    /// Unspendable output (OP_RETURN, non-standard, bare multisig)
    Unspendable,
}

/// Direction of a transaction from the wallet's perspective
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum TransactionDirection {
    /// Received funds from external source
    Incoming,
    /// Sent funds to external address
    Outgoing,
    /// Self-transfer or consolidation (no outputs to external addresses; may include unspendable data outputs)
    Internal,
    /// CoinJoin mixing transaction
    CoinJoin,
}

/// What an account keeps of a record that ChainLock finality pruned: the
/// outputs it owned and the inputs that spent the account's coins. A rescan
/// that re-delivers the transaction rebuilds the record from it when the
/// transaction now owns more outputs.
#[cfg(not(feature = "keep-finalized-transactions"))]
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub(crate) struct FinalizedSummary {
    /// Indices of the outputs the record owned, ascending.
    pub(crate) owned_outputs: Box<[u32]>,
    /// The record's `input_details`.
    pub(crate) input_details: Box<[InputDetail]>,
}

#[cfg(not(feature = "keep-finalized-transactions"))]
impl FinalizedSummary {
    pub(crate) fn of(record: &TransactionRecord) -> Self {
        Self {
            owned_outputs: TransactionRecord::owned_indices(&record.output_details)
                .into_iter()
                .collect(),
            input_details: record.input_details.iter().cloned().collect(),
        }
    }
}

/// Transaction record with full details
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct TransactionRecord {
    /// The transaction
    pub transaction: Transaction,
    /// Transaction ID
    pub txid: Txid,
    /// Account this record belongs to.
    pub account_type: AccountType,
    /// The context in which this transaction was last seen
    pub context: TransactionContext,
    /// The InstantSend lock seen for this transaction. It is kept once the transaction is mined.
    /// It is not serialized, so data stored before this field still decodes.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub instant_lock: Option<InstantLock>,
    /// Classification of the transaction type
    pub transaction_type: TransactionType,
    /// Direction of the transaction from the wallet's perspective
    pub direction: TransactionDirection,
    /// Wallet-relevant input details
    pub input_details: Vec<InputDetail>,
    /// Wallet-relevant output details
    pub output_details: Vec<OutputDetail>,
    /// Net amount for this account
    pub net_amount: i64,
    /// Fee paid (if we created it)
    pub fee: Option<u64>,
    /// Transaction label
    pub label: String,
}

impl TransactionRecord {
    /// Create a new transaction record with the given context.
    ///
    /// `account_type` identifies the owning account.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transaction: Transaction,
        account_type: AccountType,
        context: TransactionContext,
        transaction_type: TransactionType,
        direction: TransactionDirection,
        input_details: Vec<InputDetail>,
        output_details: Vec<OutputDetail>,
        net_amount: i64,
    ) -> Self {
        let txid = transaction.txid();
        let instant_lock = match &context {
            TransactionContext::InstantSend(lock) => Some(lock.clone()),
            _ => None,
        };
        Self {
            txid,
            account_type,
            transaction,
            instant_lock,
            context,
            transaction_type,
            direction,
            input_details,
            output_details,
            net_amount,
            fee: None,
            label: String::new(),
        }
    }

    /// Derive account-local flow from attributed inputs and owned outputs.
    pub(crate) fn recompute_net_and_direction(&mut self) {
        let owned: i64 = self
            .output_details
            .iter()
            .filter(|o| matches!(o.role, OutputRole::Received | OutputRole::Change))
            .map(|o| o.value as i64)
            .sum();
        let spent: i64 = self.input_details.iter().map(|i| i.value as i64).sum();
        self.net_amount = owned - spent;
        self.direction = Self::direction_for(
            self.transaction_type,
            !self.input_details.is_empty(),
            &self.output_details,
        );
    }

    /// Classify account-local flow consistently for initial records and late-input corrections.
    pub(crate) fn direction_for(
        transaction_type: TransactionType,
        has_inputs: bool,
        output_details: &[OutputDetail],
    ) -> TransactionDirection {
        let has_sent = output_details.iter().any(|d| d.role == OutputRole::Sent);
        let has_our_outputs = output_details
            .iter()
            .any(|d| matches!(d.role, OutputRole::Received | OutputRole::Change));
        if transaction_type == TransactionType::CoinJoin {
            TransactionDirection::CoinJoin
        } else if !has_sent && has_inputs && has_our_outputs {
            TransactionDirection::Internal
        } else if has_inputs {
            TransactionDirection::Outgoing
        } else {
            TransactionDirection::Incoming
        }
    }

    /// Every output's role for one account. `owned` names the role of an
    /// output paying one of the account's addresses. `has_inputs` says
    /// whether the transaction spends the account's coins, which makes every
    /// other output a payment out. Outputs that are neither are left out.
    pub(crate) fn output_details_for(
        transaction: &Transaction,
        network: Network,
        has_inputs: bool,
        owned: impl Fn(&Address) -> Option<OutputRole>,
    ) -> Vec<OutputDetail> {
        let mut output_details = Vec::new();
        for (index, output) in transaction.output.iter().enumerate() {
            let address = Address::from_script(&output.script_pubkey, network).ok();
            let role = match &address {
                Some(address) => match owned(address) {
                    Some(role) => role,
                    None if has_inputs => OutputRole::Sent,
                    None => continue,
                },
                None if output.script_pubkey.is_provably_unspendable() => OutputRole::Unspendable,
                None if has_inputs => OutputRole::Sent,
                None => continue,
            };
            output_details.push(OutputDetail {
                index: index as u32,
                role,
                address,
                value: output.value,
            });
        }
        output_details
    }

    /// Indices of the outputs among `output_details` that pay the account.
    pub(crate) fn owned_indices(output_details: &[OutputDetail]) -> BTreeSet<u32> {
        output_details
            .iter()
            .filter(|d| matches!(d.role, OutputRole::Received | OutputRole::Change))
            .map(|d| d.index)
            .collect()
    }

    /// Take `output_details`, built by [`Self::output_details_for`], as this
    /// record's outputs and return whether any role changed. The net amount
    /// and direction are left to the caller.
    pub(crate) fn replace_output_details(&mut self, output_details: Vec<OutputDetail>) -> bool {
        let roles = |details: &[OutputDetail]| -> Vec<(u32, OutputRole)> {
            details.iter().map(|d| (d.index, d.role)).collect()
        };
        if roles(&self.output_details) == roles(&output_details) {
            return false;
        }
        self.output_details = output_details;
        true
    }

    /// Calculate the number of confirmations based on current chain height
    pub fn confirmations(&self, current_height: u32) -> u32 {
        match self.context.block_info() {
            Some(info) if current_height >= info.height => (current_height - info.height) + 1,
            _ => 0,
        }
    }

    /// Check if the transaction is confirmed (has at least 1 confirmation)
    pub fn is_confirmed(&self) -> bool {
        self.context.confirmed()
    }

    /// Check if the transaction has at least the specified number of confirmations
    pub fn has_confirmations(&self, required: u32, current_height: u32) -> bool {
        self.confirmations(current_height) >= required
    }

    /// Block info if confirmed
    pub fn block_info(&self) -> Option<&BlockInfo> {
        self.context.block_info()
    }

    /// Block height if confirmed
    pub fn height(&self) -> Option<u32> {
        self.context.block_info().map(|info| info.height)
    }

    /// Set the fee for this transaction
    pub fn set_fee(&mut self, fee: u64) {
        self.fee = Some(fee);
    }

    /// Set the label for this transaction.
    ///
    /// Returns an error if the label exceeds [`MAX_LABEL_LENGTH`] bytes.
    pub fn set_label(&mut self, label: String) -> Result<(), Error> {
        if label.len() > MAX_LABEL_LENGTH {
            return Err(Error::InvalidParameter(format!(
                "Label exceeds {} bytes",
                MAX_LABEL_LENGTH
            )));
        }
        self.label = label;
        Ok(())
    }

    /// Update the transaction context
    pub fn update_context(&mut self, context: TransactionContext) {
        // A decoded record holds its lock only in `context`.
        if let TransactionContext::InstantSend(lock) = &self.context {
            self.instant_lock.get_or_insert_with(|| lock.clone());
        }
        if let TransactionContext::InstantSend(lock) = &context {
            self.instant_lock = Some(lock.clone());
        }
        self.context = context;
    }

    /// Check if this is an incoming transaction
    pub fn is_incoming(&self) -> bool {
        self.direction == TransactionDirection::Incoming
    }

    /// Check if this is an outgoing transaction
    pub fn is_outgoing(&self) -> bool {
        self.direction == TransactionDirection::Outgoing
    }

    /// Get the absolute value of the net amount
    pub fn amount(&self) -> u64 {
        self.net_amount.unsigned_abs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::StandardAccountType;
    use crate::ChildIndex;
    #[cfg(feature = "serde")]
    use bincode::config;
    #[cfg(feature = "serde")]
    use bincode::serde::{decode_from_slice, encode_to_vec};
    use dashcore::BlockHash;

    fn test_account_type() -> AccountType {
        AccountType::Standard {
            index: ChildIndex::ZERO,
            standard_account_type: StandardAccountType::BIP44Account,
        }
    }

    fn test_block_context(height: u32) -> TransactionContext {
        TransactionContext::InBlock(BlockInfo::new(height, BlockHash::all_zeros(), 1234567890))
    }

    fn simple_record(
        tx: Transaction,
        context: TransactionContext,
        net_amount: i64,
    ) -> TransactionRecord {
        TransactionRecord::new(
            tx,
            test_account_type(),
            context,
            TransactionType::Standard,
            TransactionDirection::Incoming,
            Vec::new(),
            Vec::new(),
            net_amount,
        )
    }

    #[test]
    fn test_transaction_record_creation() {
        let tx = Transaction::dummy_empty();
        let record = simple_record(tx.clone(), TransactionContext::Mempool, 50000);

        assert_eq!(record.txid, tx.txid());
        assert_eq!(record.net_amount, 50000);
        assert_eq!(record.direction, TransactionDirection::Incoming);
        assert!(!record.is_confirmed());
    }

    /// The lock is left out of the serialized record, so its encoding matches data stored before.
    #[cfg(feature = "serde")]
    #[test]
    fn the_instant_lock_is_not_serialized() {
        let tx = Transaction::dummy_empty();
        let without = simple_record(tx.clone(), test_block_context(95), 50000);
        let mut with =
            simple_record(tx, TransactionContext::InstantSend(InstantLock::dummy(0..1)), 50000);
        with.update_context(test_block_context(95));
        assert!(with.instant_lock.is_some());

        let bytes = encode_to_vec(&with, config::standard()).unwrap();

        assert_eq!(bytes, encode_to_vec(&without, config::standard()).unwrap());
        let (decoded, _) =
            decode_from_slice::<TransactionRecord, _>(&bytes, config::standard()).unwrap();
        assert!(decoded.instant_lock.is_none());

        // A record stored while InstantSend-locked keeps its lock once mined.
        let lock = InstantLock::dummy(0..1);
        let locked = simple_record(
            Transaction::dummy_empty(),
            TransactionContext::InstantSend(lock.clone()),
            50000,
        );
        assert_eq!(locked.instant_lock.as_ref(), Some(&lock));
        let bytes = encode_to_vec(&locked, config::standard()).unwrap();
        let (mut decoded, _) =
            decode_from_slice::<TransactionRecord, _>(&bytes, config::standard()).unwrap();
        decoded.update_context(test_block_context(95));
        assert_eq!(decoded.instant_lock, Some(lock));
    }

    #[test]
    fn test_confirmations_calculation() {
        let tx = Transaction::dummy_empty();
        let mut record = simple_record(tx, TransactionContext::Mempool, 50000);

        // Unconfirmed transaction
        assert_eq!(record.confirmations(100), 0);
        assert!(!record.is_confirmed());

        // Confirm at height 95
        record.update_context(test_block_context(95));
        assert!(record.is_confirmed());

        // At height 100, should have 6 confirmations (100 - 95 + 1)
        assert_eq!(record.confirmations(100), 6);
        assert!(record.has_confirmations(6, 100));
        assert!(!record.has_confirmations(7, 100));

        // At height 95 (same as tx height), should have 1 confirmation
        assert_eq!(record.confirmations(95), 1);

        // Edge case: current height less than tx height
        assert_eq!(record.confirmations(90), 0);
    }

    #[test]
    fn test_incoming_outgoing() {
        let tx = Transaction::dummy_empty();

        let incoming = simple_record(tx.clone(), TransactionContext::Mempool, 50000);
        assert!(incoming.is_incoming());
        assert!(!incoming.is_outgoing());
        assert_eq!(incoming.amount(), 50000);

        let outgoing = TransactionRecord::new(
            tx.clone(),
            test_account_type(),
            TransactionContext::Mempool,
            TransactionType::Standard,
            TransactionDirection::Outgoing,
            Vec::new(),
            Vec::new(),
            -50000,
        );
        assert!(!outgoing.is_incoming());
        assert!(outgoing.is_outgoing());
        assert_eq!(outgoing.amount(), 50000);

        let internal = TransactionRecord::new(
            tx.clone(),
            test_account_type(),
            TransactionContext::Mempool,
            TransactionType::Standard,
            TransactionDirection::Internal,
            Vec::new(),
            Vec::new(),
            0,
        );
        assert!(!internal.is_incoming());
        assert!(!internal.is_outgoing());

        let coinjoin = TransactionRecord::new(
            tx,
            test_account_type(),
            TransactionContext::Mempool,
            TransactionType::CoinJoin,
            TransactionDirection::CoinJoin,
            Vec::new(),
            Vec::new(),
            0,
        );
        assert!(!coinjoin.is_incoming());
        assert!(!coinjoin.is_outgoing());
    }

    #[test]
    fn test_confirmed_transaction_creation() {
        let tx = Transaction::dummy_empty();
        let record = simple_record(tx.clone(), test_block_context(100), 50000);

        assert_eq!(record.height(), Some(100));
        assert!(record.is_confirmed());
    }

    #[test]
    fn test_update_context_reorg() {
        let tx = Transaction::dummy_empty();
        let mut record = simple_record(tx, test_block_context(100), 50000);

        assert!(record.is_confirmed());

        // Simulate reorg — back to mempool
        record.update_context(TransactionContext::Mempool);
        assert!(!record.is_confirmed());
        assert_eq!(record.block_info(), None);
    }

    #[test]
    fn test_labels_and_fees() {
        let tx = Transaction::dummy_empty();
        let mut record = simple_record(tx, TransactionContext::Mempool, -50000);

        assert_eq!(record.fee, None);
        assert!(record.label.is_empty());

        record.set_fee(226);
        record.set_label("Payment to Bob".to_string()).unwrap();

        assert_eq!(record.fee, Some(226));
        assert_eq!(record.label, "Payment to Bob");

        // Empty string clears the label
        record.set_label(String::new()).unwrap();
        assert!(record.label.is_empty());

        // Exceeding max length returns an error
        let long_label = "x".repeat(MAX_LABEL_LENGTH + 1);
        assert!(record.set_label(long_label).is_err());
        assert!(record.label.is_empty()); // unchanged

        // Exactly max length is fine
        let max_label = "x".repeat(MAX_LABEL_LENGTH);
        record.set_label(max_label.clone()).unwrap();
        assert_eq!(record.label, max_label);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn test_output_detail_address_serde() {
        let bincode_config = config::standard();
        let witness = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        let cases = [
            (OutputRole::Received, Some("XgjvsEewx8SHii5SFYM856eU2qGrJuZ3AN"), true),
            (OutputRole::Change, Some("yWZBnVvSxS5xSq27dHVAJpuqbt7vvwGFL1"), true),
            (OutputRole::Sent, Some("XgjvsEewx8SHii5SFYM856eU2qGrJuZ3AN"), true),
            (OutputRole::Sent, None, true),
            (OutputRole::Unspendable, None, true),
            (OutputRole::Sent, Some(witness), false),
            (OutputRole::Sent, Some("ds1qw508d6qejxtdg4y5r3zarvary0c5xw7kdmvh9f"), false),
            (
                OutputRole::Sent,
                Some("dsrt1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqwl4t5d"),
                false,
            ),
            (OutputRole::Unspendable, Some(witness), false),
            (OutputRole::Received, Some(witness), false),
            (OutputRole::Change, Some(witness), false),
        ];

        for (role, stored, parses) in cases {
            let stored_detail = StoredOutputDetail {
                index: 3,
                role,
                address: stored.map(String::from),
                value: 12_345,
            };
            let bytes = encode_to_vec(&stored_detail, bincode_config).unwrap();
            let json = serde_json::to_string(&stored_detail).unwrap();
            let from_bincode = decode_from_slice::<OutputDetail, _>(&bytes, bincode_config);
            let from_json = serde_json::from_str::<OutputDetail>(&json);

            if !parses && matches!(role, OutputRole::Received | OutputRole::Change) {
                assert!(from_bincode.is_err(), "{role:?} {stored:?}");
                assert!(from_json.is_err(), "{role:?} {stored:?}");
                continue;
            }

            let (from_bincode, _) = from_bincode.unwrap();
            let from_json = from_json.unwrap();
            let expected = stored.filter(|_| parses).map(String::from);
            for detail in [&from_bincode, &from_json] {
                assert_eq!(detail.index, 3, "{role:?} {stored:?}");
                assert_eq!(detail.role, role, "{role:?} {stored:?}");
                assert_eq!(detail.value, 12_345, "{role:?} {stored:?}");
                assert_eq!(
                    detail.address.as_ref().map(Address::to_string),
                    expected,
                    "{role:?} {stored:?}"
                );
            }

            if parses {
                assert_eq!(
                    encode_to_vec(&from_bincode, bincode_config).unwrap(),
                    bytes,
                    "{role:?} {stored:?}"
                );
                assert_eq!(serde_json::to_string(&from_json).unwrap(), json, "{role:?} {stored:?}");
            }
        }
    }
}
