//! Wallet-level transaction checking
//!
//! This module provides methods on ManagedWalletInfo for checking
//! if transactions belong to the wallet.

pub(crate) use super::account_checker::TransactionCheckResult;
use super::account_checker::{AccountMatch, DerivedAddressInfo};
use super::transaction_context::TransactionContext;
use super::transaction_router::{AccountTypeToCheck, TransactionRouter};
use crate::account::AccountType;
use crate::managed_account::managed_account_trait::ManagedAccountTrait;
use crate::managed_account::transaction_record::{InputDetail, TransactionRecord};
use crate::managed_account::ManagedAccountRef;
use crate::wallet::managed_wallet_info::locked_outpoints::masternode_collateral;
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use crate::wallet::managed_wallet_info::ManagedWalletInfo;
use crate::{KeySource, Wallet};
use async_trait::async_trait;
use dashcore::blockdata::transaction::Transaction;
use dashcore::constants::MAX_MONEY;
use dashcore::{Address, Amount, OutPoint, SignedAmount, Txid};
use std::collections::HashMap;

/// Extension trait for ManagedWalletInfo to add transaction checking capabilities
#[async_trait]
pub trait WalletTransactionChecker {
    /// Check if a transaction belongs to this wallet with optimized routing
    /// Only checks relevant account types based on transaction type
    ///
    /// The mutable wallet reference is required to support address generation and potential
    /// platform queries (e.g., for DashPay transactions).
    ///
    /// If `update_state` is true, updates account state (transactions, UTXOs, balances, addresses).
    /// If `update_state` is false, only checks relevance without modifying state (useful for previews).
    ///
    /// If `update_balance` is true, refreshes the cached wallet balance after mutations.
    /// Callers that batch multiple transactions (e.g. block processing) can pass `false`
    /// and refresh once at the end via `update_last_processed_height`.
    ///
    /// Late funding corrects accounting only while the spender's full record is retained.
    /// By default, ChainLocks prune funds records to txids and summaries; later funding
    /// cannot correct those records or previously emitted copies, and a record a rescan
    /// rebuilds from its summary has only the inputs known when it was pruned. Enable
    /// `keep-finalized-transactions` before processing for corrections after finalization,
    /// at the cost of retaining history.
    ///
    /// The context parameter indicates where the transaction comes from (mempool, block, etc.)
    ///
    /// With `update_state`, a ProRegTx also locks its collateral when that
    /// coin is this wallet's, and [`TransactionCheckResult::locked_outpoints`]
    /// lists the new locks. See [`ManagedWalletInfo::locked_outpoints`].
    async fn check_core_transaction(
        &mut self,
        tx: &Transaction,
        context: TransactionContext,
        wallet: &mut Wallet,
        update_state: bool,
        update_balance: bool,
    ) -> TransactionCheckResult;
}

impl ManagedWalletInfo {
    /// Correct late inputs in existing records; missing account slices use block replay.
    fn attribute_late_inputs(&mut self, tx: &Transaction, result: &mut TransactionCheckResult) {
        let txid = tx.txid();
        for mut account in self.accounts.all_accounts_mut() {
            let Some(funds) = account.as_funds_mut() else {
                continue;
            };
            for (vout, output) in tx.output.iter().enumerate() {
                let outpoint = OutPoint::new(txid, vout as u32);
                if !funds.is_outpoint_spent(&outpoint) {
                    continue;
                }
                let Ok(address) = Address::from_script(&output.script_pubkey, self.network) else {
                    continue;
                };
                if !funds.contains_address(&address) {
                    continue;
                }
                let spenders: Vec<_> = funds
                    .transactions()
                    .values()
                    .filter_map(|record| {
                        let index = record
                            .transaction
                            .input
                            .iter()
                            .position(|i| i.previous_output == outpoint)?;
                        if record.input_details.iter().any(|d| d.index == index as u32) {
                            return None;
                        }
                        // Classified the way recording it would now, so a
                        // re-delivery finds the same roles.
                        let account_match =
                            funds.check_transaction_for_match(&record.transaction, None);
                        let lookup = account_match.as_ref().map(AccountMatch::output_role_lookup);
                        let outputs = TransactionRecord::output_details_for(
                            &record.transaction,
                            self.network,
                            true,
                            |address| lookup.as_ref().and_then(|role_of| role_of(address)),
                        );
                        Some((record.txid, index as u32, outputs))
                    })
                    .collect();
                for (spender_txid, index, outputs) in spenders {
                    let Some(record) = funds.transactions_mut().get_mut(&spender_txid) else {
                        continue;
                    };
                    let spent = record.input_details.iter().map(|d| d.value);
                    if !within_money_range(spender_txid, spent.chain([output.value])) {
                        continue;
                    }
                    record.input_details.push(InputDetail {
                        index,
                        value: output.value,
                        address: address.clone(),
                    });
                    record.input_details.sort_by_key(|d| d.index);
                    // Address pools may have expanded since this spender was recorded.
                    let before = TransactionRecord::owned_indices(&record.output_details);
                    record.replace_output_details(outputs.clone());
                    record.recompute_net_and_direction();
                    let record = record.clone();
                    // A mined record owns only outputs whose coins were taken
                    // in: a finalized re-delivery credits just the outputs it
                    // does not own yet, and so does one after finality pruned
                    // the record to its summary.
                    if record.context.confirmed() {
                        let adopted_indices =
                            &TransactionRecord::owned_indices(&record.output_details) - &before;
                        let adopted = outputs.iter().filter(|d| adopted_indices.contains(&d.index));
                        funds.take_in_mined_outputs(
                            &record.transaction,
                            &record.context,
                            adopted,
                            &self.observed_spent_outpoints,
                            &self.spent_claims,
                        );
                    }
                    result
                        .updated_records
                        .retain(|r| r.txid != record.txid || r.account_type != record.account_type);
                    result.updated_records.push(record);
                }
            }
        }
    }

    /// Returns the matches in `matches` whose account holds no record of `txid`.
    fn matches_without_record(&self, matches: &[AccountMatch], txid: &Txid) -> Vec<AccountMatch> {
        matches
            .iter()
            .filter(|m| {
                self.accounts
                    .get_by_account_type_match(&m.account_type_match)
                    .is_some_and(|account| !account.transactions().contains_key(txid))
            })
            .cloned()
            .collect()
    }

    /// Whether the funds account of `account_match` holds `txid` finalized without a record or a
    /// summary. Such an account tells a new output by its address being unused, so it must not
    /// settle before it confirms.
    fn finalized_without_summary(&self, account_match: &AccountMatch, txid: &Txid) -> bool {
        matches!(
            self.accounts.get_by_account_type_match(&account_match.account_type_match),
            Some(ManagedAccountRef::Funds(account)) if account.keys().finalized_without_summary(txid)
        )
    }

    /// Marks the addresses the matches in `result` involve as used and checks `tx` again until
    /// nothing new is derived. Without `include_recorded`, only accounts holding no record of `tx`
    /// take part. With it, funds accounts holding `tx` finalized without a summary are left out.
    /// Then reports each derived address as its pool now holds it.
    fn use_addresses_until_settled(
        &mut self,
        wallet: &Wallet,
        tx: &Transaction,
        relevant_types: &[AccountTypeToCheck],
        result: &mut TransactionCheckResult,
        include_recorded: bool,
    ) {
        let txid = tx.txid();
        loop {
            let matches = if include_recorded {
                let settles = |m: &&AccountMatch| !self.finalized_without_summary(m, &txid);
                result.affected_accounts.iter().filter(settles).cloned().collect()
            } else {
                self.matches_without_record(&result.affected_accounts, &txid)
            };
            if !self.use_involved_addresses(wallet, &matches, &mut result.new_addresses) {
                break;
            }
            let rechecked = self.accounts.check_transaction(tx, relevant_types);
            result.affected_accounts = rechecked.affected_accounts;
            result.total_received = rechecked.total_received;
            result.total_sent = rechecked.total_sent;
        }
        self.refresh_reported_addresses(&mut result.new_addresses);
    }

    /// Replaces each entry of `new_addresses` with its account's current info, which a later
    /// settle round may have marked used.
    fn refresh_reported_addresses(&self, new_addresses: &mut [DerivedAddressInfo]) {
        if new_addresses.is_empty() {
            return;
        }
        let accounts: HashMap<AccountType, ManagedAccountRef<'_>> = self
            .accounts
            .all_accounts()
            .into_iter()
            .map(|account| (account.managed_account_type().to_account_type(), account))
            .collect();
        for reported in new_addresses {
            let current = accounts.get(&reported.account_type).and_then(|account| {
                account.managed_account_type().get_address_info(&reported.info.address)
            });
            if let Some(current) = current {
                reported.info = current;
            }
        }
    }

    /// Mark every address `affected` involves as used and extend the address
    /// windows of each account it names. Returns whether any address was
    /// derived.
    fn use_involved_addresses(
        &mut self,
        wallet: &Wallet,
        affected: &[AccountMatch],
        new_addresses: &mut Vec<DerivedAddressInfo>,
    ) -> bool {
        let derived_before = new_addresses.len();
        for account_match in affected {
            let Some(mut account) =
                self.accounts.get_by_account_type_match_mut(&account_match.account_type_match)
            else {
                continue;
            };
            for address_info in account_match.account_type_match.all_involved_addresses() {
                account.mark_address_used(&address_info.address);
            }

            let owning_account_type = account.managed_account_type().to_account_type();
            let key_source = wallet.key_source_for_account(owning_account_type);
            if matches!(key_source, KeySource::NoKeySource) {
                continue;
            }
            for pool in account.managed_account_type_mut().address_pools_mut() {
                let pool_type = pool.pool_type();
                match pool.maintain_gap_limit(&key_source) {
                    Ok(infos) => {
                        new_addresses.extend(infos.into_iter().map(|info| DerivedAddressInfo {
                            account_type: owning_account_type,
                            pool_type,
                            info,
                        }))
                    }
                    Err(e) => {
                        tracing::error!(
                            account_index = ?account_match.account_type_match.account_index(),
                            pool_type = ?pool_type,
                            error = %e,
                            "Failed to maintain gap limit for address pool"
                        );
                    }
                }
            }
        }
        new_addresses.len() > derived_before
    }

    /// Promote records whose first sighting already consumed the live UTXO
    /// evidence used by transaction relevance checks.
    ///
    /// A spend-only mempool transaction can remove its inputs from `utxos`
    /// while paying no wallet-owned output. When the mined transaction is seen
    /// again, its txid is the remaining wallet attribution. Only accounts the
    /// transaction router selected are searched, and only an unconfirmed
    /// record's context is changed.
    fn promote_stored_transaction_context(
        &mut self,
        txid: &dashcore::Txid,
        context: &TransactionContext,
        relevant_types: &[AccountTypeToCheck],
        result: &mut TransactionCheckResult,
    ) {
        debug_assert!(context.confirmed());

        for mut account in self.accounts.all_accounts_mut() {
            let Ok(account_type) = AccountTypeToCheck::try_from(account.managed_account_type())
            else {
                continue;
            };
            if !relevant_types.contains(&account_type) || account.transaction_is_finalized(txid) {
                continue;
            }

            let Some(record) = account.transactions_mut().get_mut(txid) else {
                continue;
            };
            if record.is_confirmed() {
                continue;
            }

            record.update_context(context.clone());
            let updated = record.clone();

            if context.is_chain_locked() {
                if let crate::managed_account::ManagedAccountRefMut::Funds(funds) = &mut account {
                    funds.settle_spend(txid);
                }
            }

            // Match the existing finalized-record retention policy after the
            // event payload has captured the promoted context.
            #[cfg(not(feature = "keep-finalized-transactions"))]
            if context.is_chain_locked() {
                match &mut account {
                    crate::managed_account::ManagedAccountRefMut::Funds(funds) => {
                        funds.keys_mut().drop_finalized_transaction(txid)
                    }
                    crate::managed_account::ManagedAccountRefMut::Keys(keys) => {
                        keys.drop_finalized_transaction(txid)
                    }
                }
            }

            result.updated_records.push(updated);
        }

        if !result.updated_records.is_empty() {
            result.is_relevant = true;
            result.is_new_transaction = false;
        }
    }
}

#[async_trait]
impl WalletTransactionChecker for ManagedWalletInfo {
    async fn check_core_transaction(
        &mut self,
        tx: &Transaction,
        context: TransactionContext,
        wallet: &mut Wallet,
        update_state: bool,
        update_balance: bool,
    ) -> TransactionCheckResult {
        if !update_state {
            return self
                .check_core_transaction_inner(tx, context, wallet, update_state, update_balance)
                .await
                .unwrap_or_default();
        }

        let collateral = masternode_collateral(tx);
        let held_before = collateral.is_some_and(|collateral| self.holds_coin(&collateral));
        let confirmed = context.confirmed();

        let Some(mut result) = self
            .check_core_transaction_inner(tx, context, wallet, update_state, update_balance)
            .await
        else {
            return TransactionCheckResult::default();
        };

        // After the accounts recorded `tx`: whether its collateral is this
        // wallet's depends on what the check found.
        let locked = collateral.filter(|collateral| {
            self.lock_masternode_collateral(
                tx,
                *collateral,
                confirmed,
                held_before,
                result.is_relevant,
            )
        });

        // The balance refresh inside the check ran before the lock, and block
        // processing passes `update_balance = false`: set the lock flags of
        // the coins `tx` pays this wallet and of the collateral here.
        let txid = tx.txid();
        let outputs = (0..tx.output.len() as u32).map(|vout| OutPoint::new(txid, vout));
        let flags_changed = self.refresh_lock_flags(outputs.chain(locked));

        if let Some(collateral) = locked {
            result.locked_outpoints.push(collateral);
        }
        if flags_changed && update_balance {
            self.update_balance();
        }

        result
    }
}

impl ManagedWalletInfo {
    /// Everything [`WalletTransactionChecker::check_core_transaction`] does
    /// except keeping coin locks: the caller locks a ProRegTx's collateral and
    /// refreshes the lock flags around it. Returns `None` for a transaction whose
    /// outputs, or whose coins spent from one account, add up past `MAX_MONEY`.
    async fn check_core_transaction_inner(
        &mut self,
        tx: &Transaction,
        context: TransactionContext,
        wallet: &mut Wallet,
        update_state: bool,
        update_balance: bool,
    ) -> Option<TransactionCheckResult> {
        let txid = tx.txid();
        if !within_money_range(txid, tx.output.iter().map(|output| output.value)) {
            return None;
        }

        // Classify the transaction
        let tx_type = TransactionRouter::classify_transaction(tx);

        // Get relevant account types for this transaction type
        let relevant_types = TransactionRouter::get_relevant_account_types(&tx_type);

        // Check only relevant account types
        let mut result = self.accounts.check_transaction(tx, &relevant_types);
        if !result.affected_accounts.iter().all(|m| within_money_range(txid, [m.sent])) {
            return None;
        }

        // #649: remember every spend seen in a block, independent of the
        // spending tx's classification or whether the wallet can attribute it.
        // Insert-only here (no account mutation), so a spend that IS attributed
        // still has its `input_details` built from the live funding UTXO by
        // `record_transaction` below. Mempool / IS-lock spends are deliberately
        // never recorded — an unconfirmed spend must not invalidate a coin.
        let block_height = if update_state {
            context.block_info().map(|info| info.height())
        } else {
            None
        };
        if let Some(height) = block_height {
            // A chain-locked block settles spends and drops finalized records
            // in the accounts below.
            if context.is_chain_locked() {
                self.raise_finality_floor(height);
            }
            self.record_observed_spends(tx, height);
        }

        // A final arrival settles its inputs whether or not this transaction
        // looks relevant to us. Relevance is computed from matching outputs
        // and from inputs still present in `utxos` — but a recorded loser
        // already removed the shared input, so a winner that spends our coin
        // and pays only external addresses matches nothing and would return
        // below with the loser still credited. Sweep first, wallet-wide, next
        // to `record_observed_spends` above for the same reason it is
        // unconditional.
        if update_state && (context.confirmed() || context.is_instant_send()) {
            let sweep = self.sweep_conflicts(tx, &context);
            result.swept_transactions = sweep.txids;
            result.released_outpoints = sweep.released_outpoints;
        }

        if !update_state {
            return Some(result);
        }
        if !result.is_relevant {
            if context.confirmed() {
                self.promote_stored_transaction_context(
                    &tx.txid(),
                    &context,
                    &relevant_types,
                    &mut result,
                );
            }
            return Some(result);
        }

        // Wallet-wide view of this transaction's input parents, taken while
        // every account is still readable and before any `update_utxos` call
        // starts removing spent parents. Without it a pooled self-send — the
        // normal shape for asset locks, which fund from BIP44 + BIP32 + the
        // DashPay contact-receiving accounts — is not recognised as ours by
        // the account holding the change, and that change lands in the
        // `unconfirmed` bucket.
        let external_final_parents = self.accounts.final_parents_of(tx);

        let is_new = !self.accounts.all_accounts().into_iter().any(|a| a.has_transaction(&txid));
        result.is_new_transaction = is_new;

        if !is_new {
            // IS lock on a transaction that is already confirmed is stale — ignore
            if context.is_instant_send() {
                if self.instant_send_locks.contains(&txid) {
                    return Some(result);
                }
                // Only accept IS transitions for unconfirmed transactions.
                // A chainlocked tx may have had its full record dropped
                // under the default feature config — `transaction_is_finalized`
                // catches that case via `finalized_txids` and the in-map
                // record check covers `InBlock`. Every account is asked, since an
                // account whose chainlocked spend has settled no longer matches it.
                let already_confirmed = self.accounts.all_accounts().into_iter().any(|account| {
                    account.transaction_is_finalized(&txid)
                        || account.transactions().get(&txid).is_some_and(|r| r.is_confirmed())
                });
                if already_confirmed {
                    return Some(result);
                }
                // A stale full delivery must leave the lock-only UTXO notification available.
                self.instant_send_locks.insert(txid);
                // Extend a backfilled account's windows and check again before recording it, as on
                // first sight, so its record holds every output. An account already holding the
                // record only changes context; its derivations travel with the block's new record.
                self.use_addresses_until_settled(wallet, tx, &relevant_types, &mut result, false);
                // Mark UTXOs as IS-locked and update the transaction context.
                // An account can match (its address pool detects the tx) without
                // already holding a record — backfill via `record_transaction`
                // before marking UTXOs so the freshly registered UTXOs get the
                // IS-lock flag too.
                for account_match in result.affected_accounts.clone() {
                    let Some(mut account) = self
                        .accounts
                        .get_by_account_type_match_mut(&account_match.account_type_match)
                    else {
                        continue;
                    };
                    if account.transactions().contains_key(&txid) {
                        account.mark_utxos_instant_send(&txid);
                        if let Some(record) = account.transactions_mut().get_mut(&txid) {
                            record.update_context(context.clone());
                            result.updated_records.push(record.clone());
                        }
                    } else {
                        let record = account.record_transaction_with_observed_spends(
                            tx,
                            &account_match,
                            context.clone(),
                            tx_type,
                            &self.observed_spent_outpoints,
                            &self.spent_claims,
                            &external_final_parents,
                        );
                        account.mark_utxos_instant_send(&txid);
                        result.new_records.push(record);
                    }
                }
                self.attribute_late_inputs(tx, &mut result);
                if update_balance {
                    self.update_balance();
                }
                return Some(result);
            }
            // Only proceed if the new context is a block confirmation
            if !context.confirmed() {
                return Some(result);
            }
        }

        // Using a paid address can extend the window over further outputs of `tx`, so settle
        // before recording or confirming. The loop ends: each further round marks another
        // output's address of `tx` used.
        self.use_addresses_until_settled(wallet, tx, &relevant_types, &mut result, true);

        // Process each affected account
        for account_match in result.affected_accounts.clone() {
            let Some(mut account) =
                self.accounts.get_by_account_type_match_mut(&account_match.account_type_match)
            else {
                continue;
            };

            if is_new {
                let record = account.record_transaction_with_observed_spends(
                    tx,
                    &account_match,
                    context.clone(),
                    tx_type,
                    &self.observed_spent_outpoints,
                    &self.spent_claims,
                    &external_final_parents,
                );
                result.new_records.push(record);
            } else {
                let existed_before = account.has_transaction(&tx.txid());
                let confirmed = account.confirm_transaction_with_observed_spends(
                    tx,
                    &account_match,
                    context.clone(),
                    tx_type,
                    &self.observed_spent_outpoints,
                    &self.spent_claims,
                    &external_final_parents,
                );
                if let Some(record) = confirmed {
                    if existed_before {
                        result.updated_records.push(record);
                    } else {
                        result.new_records.push(record);
                    }
                }
            }
        }
        self.use_involved_addresses(wallet, &result.affected_accounts, &mut result.new_addresses);

        self.attribute_late_inputs(tx, &mut result);

        if is_new {
            // Populate dedup sets when a tx arrives with an initial IS status
            if context.is_instant_send() {
                self.instant_send_locks.insert(txid);
            }

            let wallet_net = result.total_received as i64 - result.total_sent as i64;
            tracing::info!(
                txid = %tx.txid(),
                context = %context,
                net_change = %SignedAmount::from_sat(wallet_net),
                received = %Amount::from_sat(result.total_received),
                sent = %Amount::from_sat(result.total_sent),
                "New wallet transaction detected"
            );
        }

        if update_balance {
            self.update_balance();
        }

        Some(result)
    }
}

/// Whether `amounts` add up to at most `MAX_MONEY`, warning for `txid` when not.
/// Core's `CheckTransaction` and `CheckTxInputs` apply the same bound, so the
/// amounts of a valid transaction fit an `i64`.
fn within_money_range(txid: Txid, amounts: impl IntoIterator<Item = u64>) -> bool {
    let sum = amounts.into_iter().try_fold(0, u64::checked_add);
    let within = sum.is_some_and(|sum| sum <= MAX_MONEY);
    if !within {
        tracing::warn!(%txid, "Ignoring transaction amounts beyond MAX_MONEY");
    }
    within
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::account_type::StandardAccountType;
    use crate::account::derivation::AccountDerivation;
    use crate::account::{ECDSAAddressDerivation, TransactionRecord};
    use crate::managed_account::address_pool::{
        AddressPoolType, DEFAULT_COINJOIN_GAP_LIMIT, DEFAULT_EXTERNAL_GAP_LIMIT,
        DEFAULT_INTERNAL_GAP_LIMIT, DEFAULT_SPECIAL_GAP_LIMIT,
    };
    use crate::managed_account::managed_account_trait::ManagedAccountTrait;
    use crate::managed_account::managed_core_funds_account::ManagedCoreFundsAccount;
    use crate::managed_account::transaction_record::{OutputRole, TransactionDirection};
    use crate::managed_account::ManagedCoreKeysAccount;
    use crate::test_utils::TestWalletContext;
    use crate::transaction_checking::BlockInfo;
    use crate::transaction_checking::TransactionType;
    use crate::utxo::Utxo;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use crate::wallet::managed_wallet_info::managed_account_operations::ManagedAccountOperations;
    use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    use crate::wallet::{ManagedWalletInfo, Wallet};
    use crate::ChildIndex;
    use crate::{AccountType, Network};
    use dashcore::blockdata::script::ScriptBuf;
    use dashcore::blockdata::transaction::special_transaction::asset_lock::AssetLockPayload;
    use dashcore::blockdata::transaction::special_transaction::TransactionPayload;
    use dashcore::blockdata::transaction::Transaction;
    use dashcore::ephemerealdata::chain_lock::ChainLock;
    use dashcore::ephemerealdata::instant_lock::InstantLock;
    use dashcore::OutPoint;
    use dashcore::TxOut;
    use dashcore::{Address, BlockHash, TxIn, Txid};
    use std::collections::{BTreeMap, BTreeSet};
    use std::mem;

    /// Test wallet checker with unrelated transaction
    #[tokio::test]
    async fn test_wallet_checker_unrelated_transaction() {
        let network = Network::Testnet;

        // Create wallet on testnet
        let wallet = Wallet::new_random(network, WalletAccountCreationOptions::Default)
            .expect("Should create wallet");

        let mut managed_wallet =
            ManagedWalletInfo::from_wallet_with_name(&wallet, "Test".to_string(), 0);

        // Create a transaction to an external address
        let dummy_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("Should create pubkey"),
            network,
        );
        let tx = Transaction::dummy(&dummy_address, 0..1, &[100_000]);

        let context = TransactionContext::Mempool;

        let mut wallet_mut = wallet;
        let result =
            managed_wallet.check_core_transaction(&tx, context, &mut wallet_mut, true, true).await;

        // Should return default result with no relevance
        assert!(!result.is_relevant);
        assert_eq!(result.total_received, 0);
        assert_eq!(result.total_sent, 0);
        assert!(result.affected_accounts.is_empty());
    }

    /// Test wallet checker with different account types to cover error branches
    #[tokio::test]
    async fn test_wallet_checker_different_account_types() {
        let network = Network::Testnet;

        // Create wallet with multiple account types
        let mut wallet = Wallet::new_random(network, WalletAccountCreationOptions::None)
            .expect("Should create wallet");

        // Add different types of accounts
        use crate::account::AccountType;
        use crate::account::StandardAccountType;

        // Add BIP32 account
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::ZERO,
                    standard_account_type: StandardAccountType::BIP32Account,
                },
                None,
            )
            .expect("Should add BIP32 account");

        // Add CoinJoin account
        wallet
            .add_account(
                AccountType::CoinJoin {
                    index: ChildIndex::ZERO,
                },
                None,
            )
            .expect("Should add CoinJoin account");

        // Add identity accounts
        wallet
            .add_account(AccountType::IdentityRegistration, None)
            .expect("Should add identity registration account");

        let mut managed_wallet =
            ManagedWalletInfo::from_wallet_with_name(&wallet, "Test".to_string(), 0);

        // Get BIP32 account address - scope the immutable borrow
        let (bip32_xpub, bip32_address) = {
            if let Some(bip32_account) =
                wallet.accounts.standard_bip32_accounts.get(&ChildIndex::ZERO)
            {
                let xpub = bip32_account.account_xpub;
                if let Some(managed_account) = managed_wallet.first_bip32_managed_account_mut() {
                    let address = managed_account
                        .next_receive_address(Some(&xpub))
                        .expect("Should get BIP32 address");
                    (Some(xpub), Some(address))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        };

        if let (Some(_xpub), Some(address)) = (bip32_xpub, bip32_address) {
            let tx = Transaction::dummy(&address, 0..1, &[50_000]);

            let context = TransactionContext::InBlock(BlockInfo::new(
                100000,
                BlockHash::from_slice(&[0u8; 32]).expect("Should create block hash"),
                1234567890,
            ));

            // This should exercise BIP32 account branch in the update logic
            let result =
                managed_wallet.check_core_transaction(&tx, context, &mut wallet, true, true).await;

            // Should be relevant since it's our address
            assert!(result.is_relevant);
            assert_eq!(result.total_received, 50_000);
        }

        // Get CoinJoin account address - scope the immutable borrow
        let (coinjoin_xpub, coinjoin_address) = {
            if let Some(coinjoin_account) = wallet.accounts.coinjoin_accounts.get(&ChildIndex::ZERO)
            {
                let xpub = coinjoin_account.account_xpub;
                if let Some(managed_account) = managed_wallet.first_coinjoin_managed_account_mut() {
                    let address = managed_account
                        .next_address(Some(&xpub))
                        .expect("Should get CoinJoin address");
                    (Some(xpub), Some(address))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        };

        if let (Some(_xpub), Some(address)) = (coinjoin_xpub, coinjoin_address) {
            let tx = Transaction::dummy(&address, 0..1, &[75_000]);

            let context = TransactionContext::InChainLockedBlock(BlockInfo::new(
                100001,
                BlockHash::from_slice(&[1u8; 32]).expect("Should create block hash"),
                1234567891,
            ));

            // This should exercise CoinJoin account branch in the update logic
            let result =
                managed_wallet.check_core_transaction(&tx, context, &mut wallet, true, true).await;

            // The tx does not look like CoinJoin (it classifies as Standard), but routing checks
            // every fund-bearing account, so a payment to our CoinJoin address is still picked up.
            // Discovery is membership-based, like Dash Core's `IsMine`, not gated on the tx shape.
            assert!(result.is_relevant);
            assert_eq!(result.total_received, 75_000);
        }
    }

    /// Test coinbase transaction handling for immature transaction logic
    #[tokio::test]
    async fn test_wallet_checker_coinbase_immature_handling() {
        let TestWalletContext {
            mut managed_wallet,
            mut wallet,
            receive_address: address,
            ..
        } = TestWalletContext::new_random();

        // Create a coinbase transaction
        let coinbase_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::all_zeros(), // Coinbase has null previous output
                    vout: 0xffffffff,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: 5_000_000_000, // 50 DASH block reward
                script_pubkey: address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };

        let block_height = 100000;

        // Test with InBlock context
        let context = TransactionContext::InBlock(BlockInfo::new(
            block_height,
            BlockHash::from_slice(&[1u8; 32]).expect("Should create block hash"),
            1234567890,
        ));

        let result = managed_wallet
            .check_core_transaction(&coinbase_tx, context, &mut wallet, true, true)
            .await;
        // Set last_processed_height to block where coinbase was received to trigger balance updates.
        managed_wallet.update_last_processed_height(block_height);

        // Should be relevant
        assert!(result.is_relevant);
        assert_eq!(result.total_received, 5_000_000_000);

        let managed_account =
            managed_wallet.first_bip44_managed_account().expect("Should have managed account");
        assert!(
            managed_account.transactions().contains_key(&coinbase_tx.txid()),
            "Coinbase should be in regular transactions"
        );

        // UTXO should be created with is_coinbase = true
        assert!(!managed_account.utxos.is_empty(), "UTXO should be created for coinbase");
        let utxo = managed_account.utxos.values().next().expect("Should have UTXO");
        assert!(utxo.is_coinbase, "UTXO should be marked as coinbase");

        // Coinbase should be in immature_transactions() since it hasn't matured
        let immature_txs = managed_wallet.immature_transactions();
        assert_eq!(immature_txs.len(), 1, "Should have one immature transaction");
        assert_eq!(immature_txs[0].txid(), coinbase_tx.txid());

        // Immature balance should reflect the coinbase value
        assert_eq!(managed_wallet.balance.immature(), 5_000_000_000);

        // Spendable UTXOs should be empty (coinbase not mature)
        let last_processed_height = managed_wallet.last_processed_height();
        assert!(
            managed_wallet
                .first_bip44_managed_account()
                .expect("Should have managed account")
                .spendable_utxos(last_processed_height)
                .is_empty(),
            "Coinbase UTXO should not be spendable until mature"
        );
    }

    /// Test that spending a wallet-owned UTXO without creating change is detected
    #[tokio::test]
    async fn test_wallet_checker_detects_spend_only_transaction() {
        let TestWalletContext {
            mut managed_wallet,
            mut wallet,
            receive_address,
            ..
        } = TestWalletContext::new_random();

        // Fund the wallet with a transaction paying to the receive address
        let funding_value = 50_000_000u64;
        let funding_tx = Transaction::dummy(&receive_address, 0..1, &[funding_value]);
        let funding_context = TransactionContext::InBlock(BlockInfo::new(
            1,
            BlockHash::from_slice(&[2u8; 32]).expect("Should create block hash"),
            1_650_000_000,
        ));

        let funding_result = managed_wallet
            .check_core_transaction(&funding_tx, funding_context, &mut wallet, true, true)
            .await;
        assert!(funding_result.is_relevant, "Funding transaction must be relevant");
        assert_eq!(funding_result.total_received, funding_value);

        // Build a spend transaction that sends funds to an external address only
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("Should create pubkey"),
            Network::Testnet,
        );
        let spend_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: funding_value - 1_000, // leave a small fee
                script_pubkey: external_address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };

        let spend_context = TransactionContext::InBlock(BlockInfo::new(
            2,
            BlockHash::from_slice(&[3u8; 32]).expect("Should create block hash"),
            1_650_000_100,
        ));

        let spend_result = managed_wallet
            .check_core_transaction(&spend_tx, spend_context, &mut wallet, true, true)
            .await;

        assert!(spend_result.is_relevant, "Spend transaction should be detected");
        assert_eq!(spend_result.total_received, 0);
        assert_eq!(spend_result.total_sent, funding_value);

        // Ensure the UTXO was removed and the transaction record reflects the spend
        let account = managed_wallet
            .accounts
            .standard_bip44_accounts
            .get(&ChildIndex::ZERO)
            .expect("Should have managed BIP44 account");

        assert!(account.utxos.is_empty(), "Spent UTXO should be removed");

        let record = account
            .transactions()
            .get(&spend_tx.txid())
            .expect("Spend transaction should be recorded");
        assert_eq!(record.net_amount, -(funding_value as i64));
    }

    /// Regression: an asset-lock transaction that spends a CoinJoin UTXO must
    /// debit that UTXO.
    ///
    /// `check_core_transaction` only marks a UTXO spent for the account types
    /// returned by `TransactionRouter::get_relevant_account_types`. Before the
    /// fix, the `AssetLock` arm omitted `CoinJoin` (and the DashPay accounts),
    /// so an asset lock funded from a CoinJoin UTXO never had that input
    /// debited: the spent UTXO kept counting toward the balance while the BIP44
    /// change output was still credited, inflating the balance by exactly the
    /// spent amount — on both relay and rescan (dashpay/platform#4073, #4074,
    /// dashpay/dash-wallet#1507).
    #[tokio::test]
    async fn test_asset_lock_spending_coinjoin_utxo_is_debited() {
        use crate::account::AccountType;
        use crate::managed_account::managed_account_type::ManagedAccountType;
        use dashcore::blockdata::transaction::special_transaction::asset_lock::AssetLockPayload;
        use dashcore::blockdata::transaction::special_transaction::TransactionPayload;

        let network = Network::Testnet;

        // Wallet with a BIP44 account (asset-lock change lands here) and a
        // CoinJoin account (funds the asset lock).
        let mut wallet = Wallet::new_random(network, WalletAccountCreationOptions::None)
            .expect("Should create wallet");
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::ZERO,
                    standard_account_type: StandardAccountType::BIP44Account,
                },
                None,
            )
            .expect("Should add BIP44 account");
        wallet
            .add_account(
                AccountType::CoinJoin {
                    index: ChildIndex::ZERO,
                },
                None,
            )
            .expect("Should add CoinJoin account");

        let mut managed_wallet =
            ManagedWalletInfo::from_wallet_with_name(&wallet, "Test".to_string(), 0);

        // Derive a CoinJoin external address and a BIP44 change address.
        let coinjoin_xpub = wallet
            .accounts
            .coinjoin_accounts
            .get(&ChildIndex::ZERO)
            .expect("coinjoin account")
            .account_xpub;
        let coinjoin_address = {
            let managed_account =
                managed_wallet.first_coinjoin_managed_account_mut().expect("managed coinjoin");
            if let ManagedAccountType::CoinJoin {
                external_addresses,
                ..
            } = managed_account.managed_account_type_mut()
            {
                external_addresses
                    .next_unused(&KeySource::Public(coinjoin_xpub))
                    .expect("coinjoin address")
            } else {
                panic!("Expected CoinJoin account type");
            }
        };
        let bip44_xpub = wallet
            .accounts
            .standard_bip44_accounts
            .get(&ChildIndex::ZERO)
            .expect("bip44 account")
            .account_xpub;
        let change_address = managed_wallet
            .first_bip44_managed_account_mut()
            .expect("managed bip44")
            .next_change_address(Some(&bip44_xpub))
            .expect("bip44 change address");

        // Fund the CoinJoin address, creating a CoinJoin UTXO.
        let funding_value = 100_000_000u64;
        let funding_tx = Transaction::dummy(&coinjoin_address, 0..1, &[funding_value]);
        let funding_context = TransactionContext::InChainLockedBlock(BlockInfo::new(
            1,
            BlockHash::from_slice(&[7u8; 32]).expect("Should create block hash"),
            1_650_000_000,
        ));
        let funding_result = managed_wallet
            .check_core_transaction(&funding_tx, funding_context, &mut wallet, true, true)
            .await;
        assert!(funding_result.is_relevant, "CoinJoin funding must be relevant");
        assert_eq!(funding_result.total_received, funding_value);
        assert_eq!(
            managed_wallet.first_coinjoin_managed_account().expect("coinjoin account").utxos.len(),
            1,
            "CoinJoin funding must create a UTXO"
        );

        // Build an asset-lock tx spending the CoinJoin UTXO, with BIP44 change.
        let credit_value = 40_000_000u64;
        let change_value = funding_value - credit_value - 1_000; // small fee
        let asset_lock_tx = Transaction {
            version: 3,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: change_value,
                script_pubkey: change_address.script_pubkey(),
            }],
            special_transaction_payload: Some(TransactionPayload::AssetLockPayloadType(
                AssetLockPayload {
                    version: 1,
                    credit_outputs: vec![TxOut {
                        value: credit_value,
                        script_pubkey: change_address.script_pubkey(),
                    }],
                },
            )),
        };
        assert_eq!(
            TransactionRouter::classify_transaction(&asset_lock_tx),
            TransactionType::AssetLock,
            "tx must classify as AssetLock so it routes through the AssetLock arm"
        );

        let spend_context = TransactionContext::InChainLockedBlock(BlockInfo::new(
            2,
            BlockHash::from_slice(&[8u8; 32]).expect("Should create block hash"),
            1_650_000_100,
        ));
        let spend_result = managed_wallet
            .check_core_transaction(&asset_lock_tx, spend_context, &mut wallet, true, true)
            .await;

        assert!(spend_result.is_relevant, "asset lock spending our UTXO must be relevant");
        // The load-bearing assertion: the CoinJoin input must be debited.
        assert_eq!(
            spend_result.total_sent, funding_value,
            "asset lock must debit the CoinJoin UTXO it spends"
        );
        assert_eq!(
            spend_result.total_received, change_value,
            "BIP44 change output must be credited"
        );
        assert!(
            managed_wallet
                .first_coinjoin_managed_account()
                .expect("coinjoin account")
                .utxos
                .is_empty(),
            "spent CoinJoin UTXO must be removed"
        );

        // Aggregate wallet balance — the actual regression is balance inflation.
        // `check_core_transaction` was called with `update_balance = true`, so
        // the cached balance now reflects the spend. If the spent CoinJoin coin
        // were NOT debited, the wallet would still count its `funding_value`
        // (100_000_000) on top of the new BIP44 change, reporting
        // `funding_value + change_value`. After a correct debit only the
        // confirmed BIP44 change UTXO remains (the asset-lock credit output is
        // locked into Platform, never counted as a spendable wallet UTXO — see
        // the `total_received == change_value` assertion above).
        assert_eq!(
            managed_wallet.balance.confirmed(),
            change_value,
            "confirmed balance must be only the BIP44 change; the spent CoinJoin \
             coin must not inflate it"
        );
        assert_eq!(
            managed_wallet.balance.spendable(),
            change_value,
            "spendable balance must fall from funding_value to change_value after the spend"
        );
        assert_eq!(
            managed_wallet.balance.total(),
            change_value,
            "total balance must not double-count the spent CoinJoin UTXO"
        );
    }

    /// Test the full coinbase maturity flow - immature to mature transition
    #[tokio::test]
    async fn test_wallet_checker_immature_transaction_flow() {
        let TestWalletContext {
            mut managed_wallet,
            mut wallet,
            receive_address: address,
            ..
        } = TestWalletContext::new_random();

        // Create a coinbase transaction
        let coinbase_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::all_zeros(), // Coinbase has null previous output
                    vout: 0xffffffff,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: 5_000_000_000, // 50 DASH block reward
                script_pubkey: address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };

        let block_height = 100000;

        let context = TransactionContext::InBlock(BlockInfo::new(
            block_height,
            BlockHash::from_slice(&[1u8; 32]).expect("Should create block hash"),
            1234567890,
        ));

        // Process the coinbase transaction
        let result = managed_wallet
            .check_core_transaction(&coinbase_tx, context, &mut wallet, true, true)
            .await;
        // Set last_processed_height to block where coinbase was received to trigger balance updates.
        managed_wallet.update_last_processed_height(block_height);

        // Should be relevant
        assert!(result.is_relevant);
        assert_eq!(result.total_received, 5_000_000_000);

        let managed_account =
            managed_wallet.first_bip44_managed_account().expect("Should have managed account");
        assert!(
            managed_account.transactions().contains_key(&coinbase_tx.txid()),
            "Coinbase should be in regular transactions"
        );

        assert!(!managed_account.utxos.is_empty(), "UTXO should be created for coinbase");
        let utxo = managed_account.utxos.values().next().expect("Should have UTXO");
        assert!(utxo.is_coinbase, "UTXO should be marked as coinbase");
        assert_eq!(utxo.height, block_height);

        // Coinbase is in immature_transactions() since it hasn't matured
        let immature_txs = managed_wallet.immature_transactions();
        assert_eq!(immature_txs.len(), 1, "Should have one immature transaction");

        // Immature balance should reflect the coinbase value
        assert_eq!(managed_wallet.balance.immature(), 5_000_000_000);

        // Spendable UTXOs should be empty (coinbase not mature yet)
        let last_processed_height = managed_wallet.last_processed_height();
        assert!(
            managed_wallet
                .first_bip44_managed_account()
                .expect("Should have managed account")
                .spendable_utxos(last_processed_height)
                .is_empty(),
            "No spendable UTXOs while coinbase is immature"
        );

        // Now advance the chain height past maturity (100 blocks)
        let mature_height = block_height + 100;
        managed_wallet.update_last_processed_height(mature_height);

        let managed_account =
            managed_wallet.first_bip44_managed_account().expect("Should have managed account");
        assert!(
            managed_account.transactions().contains_key(&coinbase_tx.txid()),
            "Coinbase should still be in regular transactions"
        );

        // Coinbase is no longer in immature_transactions()
        let immature_txs = managed_wallet.immature_transactions();
        assert!(immature_txs.is_empty(), "Matured coinbase should not be in immature transactions");

        // Immature balance should now be zero
        let immature_balance = managed_wallet.balance.immature();
        assert_eq!(immature_balance, 0, "Immature balance should be zero after maturity");

        // Spendable UTXOs should now contain the matured coinbase
        let last_processed_height = managed_wallet.last_processed_height();
        let spendable = managed_wallet
            .first_bip44_managed_account()
            .expect("Should have managed account")
            .spendable_utxos(last_processed_height);
        assert_eq!(spendable.len(), 1, "Should have one spendable UTXO after maturity");
    }

    /// Test mempool context for timestamp/height handling
    #[tokio::test]
    async fn test_wallet_checker_mempool_context() {
        let TestWalletContext {
            mut managed_wallet,
            mut wallet,
            receive_address: address,
            ..
        } = TestWalletContext::new_random();
        let tx = Transaction::dummy(&address, 0..1, &[100_000]);

        // Test with Mempool context
        let context = TransactionContext::Mempool;

        let result =
            managed_wallet.check_core_transaction(&tx, context, &mut wallet, true, true).await;

        // Should be relevant
        assert!(result.is_relevant);
        assert_eq!(result.total_received, 100_000);

        // Check that transaction was stored with correct context (no height, no block hash)
        let managed_account =
            managed_wallet.first_bip44_managed_account().expect("Should have managed account");

        let stored_tx =
            managed_account.transactions().get(&tx.txid()).expect("Should have stored transaction");
        assert_eq!(
            stored_tx.context,
            TransactionContext::Mempool,
            "Mempool transaction should have mempool context"
        );
    }

    /// Test that rescanning a block marks transactions as existing
    #[tokio::test]
    async fn test_transaction_rescan_marks_as_existing() {
        let TestWalletContext {
            mut managed_wallet,
            mut wallet,
            receive_address: address,
            ..
        } = TestWalletContext::new_random();
        let tx = Transaction::dummy(&address, 0..1, &[100_000]);

        let context = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[1u8; 32]).expect("Should create block hash"),
            1234567890,
        ));

        // First processing - should be marked as new
        let result1 = managed_wallet
            .check_core_transaction(&tx, context.clone(), &mut wallet, true, true)
            .await;

        assert!(result1.is_relevant, "Transaction should be relevant");
        assert!(
            result1.is_new_transaction,
            "First time seeing transaction should be marked as new"
        );
        assert_eq!(result1.total_received, 100_000);

        // Verify transaction is stored
        let managed_account =
            managed_wallet.first_bip44_managed_account().expect("Should have managed account");
        assert!(
            managed_account.transactions().contains_key(&tx.txid()),
            "Transaction should be stored"
        );
        let tx_count_before = managed_account.transactions().len();

        // Second processing (simulating rescan) - should be marked as existing
        let result2 =
            managed_wallet.check_core_transaction(&tx, context, &mut wallet, true, true).await;

        assert!(result2.is_relevant, "Transaction should still be relevant on rescan");
        assert!(
            !result2.is_new_transaction,
            "Re-processing transaction should be marked as existing, not new"
        );
        assert_eq!(result2.total_received, 100_000);

        // Verify transaction count hasn't changed (no duplicates)
        let managed_account =
            managed_wallet.first_bip44_managed_account().expect("Should have managed account");
        assert_eq!(
            managed_account.transactions().len(),
            tx_count_before,
            "Transaction count should not increase on rescan"
        );

        // Verify UTXO state is unchanged after rescan
        assert_eq!(managed_account.utxos.len(), 1, "Should still have exactly one UTXO");
        let utxo = managed_account.utxos.values().next().expect("Should have UTXO");
        assert!(utxo.is_confirmed);
        assert_eq!(utxo.txout.value, 100_000);
    }

    /// Test that UTXO is not created when a spending tx has already been stored
    #[tokio::test]
    async fn test_utxo_not_created_when_already_spent() {
        let TestWalletContext {
            mut managed_wallet,
            mut wallet,
            receive_address,
            xpub,
        } = TestWalletContext::new_random();

        let change_address = managed_wallet
            .first_bip44_managed_account_mut()
            .expect("Should have managed account")
            .next_change_address(Some(&xpub))
            .expect("Should get change address");

        // Create the funding transaction
        let funding_tx = Transaction::dummy(&receive_address, 0..1, &[100_000]);

        // Create a spending transaction that:
        // 1. Spends the funding tx's output
        // 2. Sends change back to our wallet (so it WILL be detected as relevant)
        let spend_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: 50_000, // Change back to us
                script_pubkey: change_address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };

        // Process spending tx FIRST (out of order)
        // This time it HAS an output to our wallet, so it should be stored
        let spend_context = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[1u8; 32]).expect("Should create block hash"),
            1234567890,
        ));

        let spend_result = managed_wallet
            .check_core_transaction(&spend_tx, spend_context, &mut wallet, true, true)
            .await;

        // Spending tx should be detected because of the change output
        assert!(
            spend_result.is_relevant,
            "Spending transaction should be detected (has change output to our wallet)"
        );
        assert_eq!(spend_result.total_received, 50_000);
        assert_eq!(spend_result.total_sent, 0); // Can't detect spend without UTXO

        // Verify the transaction was stored
        let account = managed_wallet.first_bip44_managed_account().expect("Should have account");
        assert!(
            account.transactions().contains_key(&spend_tx.txid()),
            "Spending tx should be stored"
        );

        // One UTXO should exist (the change output from spend_tx)
        assert_eq!(account.utxos.len(), 1, "Should have one UTXO (change output)");

        // Now process the funding tx (which was spent by spend_tx that we already stored)
        let fund_context = TransactionContext::InBlock(BlockInfo::new(
            99,
            BlockHash::from_slice(&[2u8; 32]).expect("Should create block hash"),
            1234567880,
        ));

        let fund_result = managed_wallet
            .check_core_transaction(&funding_tx, fund_context, &mut wallet, true, true)
            .await;

        // Funding tx should be detected
        assert!(fund_result.is_relevant, "Funding transaction should be detected");
        assert_eq!(fund_result.total_received, 100_000);

        // Check UTXO state - the funding tx's UTXO should NOT have been added
        // because the stored spend_tx spends it
        let account = managed_wallet.first_bip44_managed_account().expect("Should have account");

        // Should still only have one UTXO (the change from spend_tx)
        assert_eq!(
            account.utxos.len(),
            1,
            "Should still have only one UTXO (change), funding UTXO should not be added"
        );

        // The one UTXO should be the change output, not the funding output
        let utxo = account.utxos.values().next().expect("Should have UTXO");
        assert_eq!(
            utxo.outpoint.txid,
            spend_tx.txid(),
            "UTXO should be from spend_tx (change), not funding_tx"
        );
        assert_eq!(utxo.txout.value, 50_000, "UTXO value should be 50k (change amount)");
    }

    /// Test that a mempool transaction gets confirmed when later seen in a block
    #[tokio::test]
    async fn test_mempool_transaction_confirmed_by_block() {
        let (mut ctx, tx) = TestWalletContext::new_random().with_mempool_funding(200_000).await;
        let txid = tx.txid();

        // Verify unconfirmed state
        assert!(!ctx.transaction(&txid).is_confirmed(), "Mempool tx should be unconfirmed");
        assert_eq!(ctx.transaction(&txid).context, TransactionContext::Mempool);
        assert!(!ctx.first_utxo().is_confirmed, "Mempool UTXO should be unconfirmed");

        // Same transaction now seen in a block
        let block_hash = BlockHash::from_slice(&[5u8; 32]).expect("Should create block hash");
        let block_context =
            TransactionContext::InBlock(BlockInfo::new(500, block_hash, 1700000000));

        let result = ctx.check_transaction(&tx, block_context).await;
        assert!(result.is_relevant);
        assert!(!result.is_new_transaction, "Re-processing should mark as existing");

        // Verify confirmed state
        let record = ctx.transaction(&txid);
        assert!(record.is_confirmed(), "Tx should now be confirmed");
        assert_eq!(record.height(), Some(500));
        assert_eq!(record.block_info().unwrap().block_hash, block_hash);
        assert_eq!(record.block_info().unwrap().timestamp, 1700000000);
        assert!(ctx.first_utxo().is_confirmed, "UTXO should now be confirmed");
    }

    /// Test the full lifecycle: mempool -> IS -> block -> chain-locked block -> late IS
    #[tokio::test]
    async fn test_full_confirmation_lifecycle() {
        let (mut ctx, tx) = TestWalletContext::new_random().with_mempool_funding(200_000).await;
        let txid = tx.txid();

        // Stage 1: mempool (already done in setup). Mempool funds land
        // in the unconfirmed bucket but are spendable.
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 200_000);
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 0);
        assert_eq!(ctx.managed_wallet.balance.spendable(), 200_000);

        // Stage 2: IS lock
        let is_lock = InstantLock {
            txid,
            ..InstantLock::default()
        };
        let result = ctx.check_transaction(&tx, TransactionContext::InstantSend(is_lock)).await;
        assert!(result.is_relevant);
        assert!(!result.is_new_transaction);
        assert_eq!(ctx.managed_wallet.balance.spendable(), 200_000);
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 0);
        assert!(ctx.first_utxo().is_instantlocked);
        assert!(!ctx.first_utxo().is_confirmed);
        assert!(ctx.managed_wallet.instant_send_locks.contains(&txid));

        // Verify the TransactionRecord stores the IS lock payload
        let record = ctx.transaction(&txid);
        if let TransactionContext::InstantSend(ref lock) = record.context {
            assert_eq!(lock.txid, txid);
        } else {
            panic!("expected InstantSend context, got {:?}", record.context);
        }

        // Duplicate IS lock should be a no-op
        let result_dup = ctx
            .check_transaction(&tx, TransactionContext::InstantSend(InstantLock::default()))
            .await;
        assert!(result_dup.is_relevant);
        assert!(!result_dup.is_new_transaction);
        assert_eq!(ctx.managed_wallet.balance.spendable(), 200_000);

        // Stage 3: block confirmation
        let block_hash = BlockHash::from_slice(&[10u8; 32]).expect("hash");
        let block_context =
            TransactionContext::InBlock(BlockInfo::new(1000, block_hash, 1700000000));
        let result = ctx.check_transaction(&tx, block_context).await;
        assert!(!result.is_new_transaction);
        assert!(ctx.transaction(&txid).is_confirmed());
        assert_eq!(ctx.transaction(&txid).height(), Some(1000));
        assert!(ctx.first_utxo().is_confirmed);
        // The earlier IS lock must survive the mempool→block reprocess.
        assert!(ctx.first_utxo().is_instantlocked, "IS-lock flag must not be lost on confirmation");
        assert_eq!(ctx.managed_wallet.balance.spendable(), 200_000);

        // Stage 4: chain-locked block (rescan with stronger context)
        let cl_context =
            TransactionContext::InChainLockedBlock(BlockInfo::new(1000, block_hash, 1700000000));
        let result = ctx.check_transaction(&tx, cl_context).await;
        assert!(!result.is_new_transaction);
        assert_eq!(ctx.managed_wallet.balance.spendable(), 200_000);

        // Stage 5: late IS lock on already-confirmed tx should be ignored
        let balance_before = ctx.managed_wallet.balance;
        let result = ctx
            .check_transaction(&tx, TransactionContext::InstantSend(InstantLock::default()))
            .await;
        assert!(result.is_relevant);
        assert!(!result.is_new_transaction);
        assert_eq!(ctx.managed_wallet.balance.spendable(), balance_before.spendable());
    }

    /// Test that a new transaction arriving directly with IS context populates the dedup set
    #[tokio::test]
    async fn test_new_transaction_with_instantsend_context() {
        let mut ctx = TestWalletContext::new_random();
        let tx = Transaction::dummy(&ctx.receive_address, 0..1, &[150_000]);
        let txid = tx.txid();

        // Arrive directly as IS (skipping plain mempool)
        let result = ctx
            .check_transaction(&tx, TransactionContext::InstantSend(InstantLock::default()))
            .await;
        assert!(result.is_relevant);
        assert!(result.is_new_transaction);
        assert_eq!(result.total_received, 150_000);

        // Should be IS-locked and spendable immediately
        assert!(ctx.first_utxo().is_instantlocked);
        assert_eq!(ctx.managed_wallet.balance.spendable(), 150_000);
        assert!(ctx.managed_wallet.instant_send_locks.contains(&txid));

        // A follow-up IS lock should be a no-op
        let result2 = ctx
            .check_transaction(&tx, TransactionContext::InstantSend(InstantLock::default()))
            .await;
        assert!(!result2.is_new_transaction);
        assert_eq!(ctx.managed_wallet.balance.spendable(), 150_000);
    }

    /// A transaction the wallet already holds must not be reported new again
    /// when the account holding it stops matching.
    #[tokio::test]
    async fn known_transaction_is_not_new_again_when_its_holder_stops_matching() {
        let mut wallet =
            Wallet::new_random(Network::Testnet, WalletAccountCreationOptions::Default)
                .expect("Should create wallet");
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::new_const(1),
                    standard_account_type: StandardAccountType::BIP44Account,
                },
                None,
            )
            .expect("Should add second BIP44 account");

        let mut managed_wallet =
            ManagedWalletInfo::from_wallet_with_name(&wallet, "Test".to_string(), 0);

        let xpub0 = wallet
            .accounts
            .standard_bip44_accounts
            .get(&ChildIndex::ZERO)
            .expect("account 0")
            .account_xpub;
        let address0 = managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::ZERO)
            .expect("managed account 0")
            .next_receive_address(Some(&xpub0))
            .expect("address for account 0");
        let xpub1 = wallet
            .accounts
            .standard_bip44_accounts
            .get(&ChildIndex::new_const(1))
            .expect("account 1")
            .account_xpub;
        let address1 = managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::new_const(1))
            .expect("managed account 1")
            .next_receive_address(Some(&xpub1))
            .expect("address for account 1");

        let mut wallet_mut = wallet;
        let in_block = |h: u32, tag: u8| {
            TransactionContext::InBlock(BlockInfo::new(
                h,
                BlockHash::from_slice(&[tag; 32]).expect("hash"),
                1_650_000_000 + h,
            ))
        };

        let funding = Transaction::dummy(&address0, 0..1, &[100_000]);
        let funded = managed_wallet
            .check_core_transaction(&funding, in_block(100, 1), &mut wallet_mut, true, true)
            .await;
        assert!(funded.is_relevant);

        let spend = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint::new(funding.txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: 90_000,
                script_pubkey: address1.script_pubkey(),
            }],
            special_transaction_payload: None,
        };
        let txid = spend.txid();

        let first = managed_wallet
            .check_core_transaction(&spend, in_block(200, 2), &mut wallet_mut, true, true)
            .await;
        assert!(first.is_new_transaction, "first sight of the spend is new");
        assert_eq!(first.affected_accounts.len(), 2, "account 0 by input, account 1 by output");

        managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::new_const(1))
            .expect("managed account 1")
            .transactions_mut()
            .remove(&txid);

        assert!(
            managed_wallet
                .bip44_managed_account_at_index(ChildIndex::ZERO)
                .expect("managed account 0")
                .utxos
                .is_empty(),
            "account 0 matched only through the coin this spend consumed"
        );
        assert!(
            managed_wallet
                .bip44_managed_account_at_index(ChildIndex::ZERO)
                .expect("managed account 0")
                .has_transaction(&txid),
            "account 0 still holds the record"
        );
        assert!(
            !managed_wallet
                .bip44_managed_account_at_index(ChildIndex::new_const(1))
                .expect("managed account 1")
                .has_transaction(&txid),
            "account 1 does not"
        );

        let again = managed_wallet
            .check_core_transaction(&spend, in_block(200, 2), &mut wallet_mut, true, true)
            .await;
        assert!(
            !again.is_new_transaction,
            "the wallet already holds this transaction in account 0"
        );
    }

    /// Test that the InstantSend branch backfills a `TransactionRecord` on accounts
    /// that match the transaction but have no prior record. This mirrors the
    /// confirmation path's backfill: a tx pays outputs to two accounts but only
    /// the first holds a record (e.g., a missed mempool delivery on the second
    /// account); when the IS lock arrives, the wallet-level `is_new` is `false`,
    /// yet the second account must still be backfilled or its UTXOs would be
    /// IS-locked without a matching `TransactionRecord`.
    #[tokio::test]
    async fn test_instantsend_backfills_missing_record_in_other_account() {
        let mut wallet =
            Wallet::new_random(Network::Testnet, WalletAccountCreationOptions::Default)
                .expect("Should create wallet");
        wallet
            .add_account(
                AccountType::Standard {
                    index: ChildIndex::new_const(1),
                    standard_account_type: StandardAccountType::BIP44Account,
                },
                None,
            )
            .expect("Should add second BIP44 account");

        let mut managed_wallet =
            ManagedWalletInfo::from_wallet_with_name(&wallet, "Test".to_string(), 0);

        let xpub0 = wallet
            .accounts
            .standard_bip44_accounts
            .get(&ChildIndex::ZERO)
            .expect("Should have BIP44 account 0")
            .account_xpub;
        let address0 = managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::ZERO)
            .expect("Should have managed account 0")
            .next_receive_address(Some(&xpub0))
            .expect("Should generate address for account 0");

        let xpub1 = wallet
            .accounts
            .standard_bip44_accounts
            .get(&ChildIndex::new_const(1))
            .expect("Should have BIP44 account 1")
            .account_xpub;
        let address1 = managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::new_const(1))
            .expect("Should have managed account 1")
            .next_receive_address(Some(&xpub1))
            .expect("Should generate address for account 1");

        // Build a tx with outputs to both accounts.
        let mut tx = Transaction::dummy(&address0, 0..1, &[100_000]);
        tx.output.push(TxOut {
            value: 50_000,
            script_pubkey: address1.script_pubkey(),
        });
        let txid = tx.txid();

        // Process as mempool first so both accounts record the tx.
        let mut wallet_mut = wallet;
        let mempool_result = managed_wallet
            .check_core_transaction(&tx, TransactionContext::Mempool, &mut wallet_mut, true, true)
            .await;
        assert!(mempool_result.is_relevant);
        assert!(mempool_result.is_new_transaction);
        assert_eq!(mempool_result.affected_accounts.len(), 2);

        // Drop the record + UTXOs from account 1 to simulate a missed delivery
        // there. Account 0 keeps the record so wallet-level `is_new` will be
        // `false` when the IS lock arrives, exercising the backfill branch.
        let account1 = managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::new_const(1))
            .expect("Should have managed account 1");
        account1.transactions_mut().remove(&txid);
        account1.utxos.clear();
        assert!(!account1.transactions().contains_key(&txid));
        assert!(account1.utxos.is_empty());

        let is_result = managed_wallet
            .check_core_transaction(
                &tx,
                TransactionContext::InstantSend(InstantLock::default()),
                &mut wallet_mut,
                true,
                true,
            )
            .await;
        assert!(is_result.is_relevant);
        assert!(!is_result.is_new_transaction, "Account 0 still holds the record");

        // Account 0 was already known: classified as updated.
        assert_eq!(is_result.updated_records.len(), 1);
        assert_eq!(is_result.updated_records[0].txid, txid);
        // Account 1 was backfilled: classified as new.
        assert_eq!(is_result.new_records.len(), 1);
        assert_eq!(is_result.new_records[0].txid, txid);

        // Both accounts should now hold the record with IS context and IS-locked UTXOs.
        for account_index in 0..=1 {
            let account = managed_wallet
                .bip44_managed_account_at_index(ChildIndex::new_const(account_index))
                .expect("Should have account");
            let record = account
                .transactions()
                .get(&txid)
                .expect("Both accounts should hold the record after IS backfill");
            assert!(matches!(record.context, TransactionContext::InstantSend(_)));
            assert!(
                account.utxos.values().any(|u| u.outpoint.txid == txid && u.is_instantlocked),
                "Account {account_index} should have an IS-locked UTXO from this tx"
            );
        }
        assert!(managed_wallet.instant_send_locks.contains(&txid));
    }

    /// Test that `confirm_transaction` backfills a `TransactionRecord` when the account
    /// doesn't already have it. This covers the case where a block confirmation is processed
    /// on an account that missed the initial mempool recording (e.g., due to gap limit
    /// expansion revealing new address matches).
    #[tokio::test]
    async fn test_confirm_transaction_backfills_missing_record() {
        let (mut ctx, tx) = TestWalletContext::new_random().with_mempool_funding(300_000).await;
        let txid = tx.txid();

        // Simulate the account missing the mempool record by removing it
        let account = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("Should have BIP44 account");
        assert!(account.transactions().contains_key(&txid));
        account.transactions_mut().remove(&txid);
        assert!(!account.transactions().contains_key(&txid));

        // Now process the same tx as a block confirmation.
        // Since the wallet's `check_core_transaction` still sees no record,
        // `is_new` will be true and `record_transaction` is called directly.
        // To exercise `confirm_transaction`'s backfill, we need the wallet
        // to think this is NOT new. Re-insert into a second processing path:
        // first re-add as mempool so `is_new` becomes false, then remove again
        // and confirm via block.
        //
        // Cleaner approach: test `confirm_transaction` directly on the account.
        let block_hash = BlockHash::from_slice(&[7u8; 32]).expect("hash");
        let block_context =
            TransactionContext::InBlock(BlockInfo::new(800, block_hash, 1700000000));

        // Re-check the transaction: check_core_transaction will see no record in any
        // account, so it will treat it as new and call `record_transaction`. This still
        // validates the end-to-end path works after the record was lost.
        let result = ctx.check_transaction(&tx, block_context).await;
        assert!(result.is_relevant);
        assert!(result.is_new_transaction, "Wallet should treat missing record as new");

        let record = ctx.transaction(&txid);
        assert!(record.is_confirmed());
        assert_eq!(record.height(), Some(800));
        assert_eq!(record.block_info().unwrap().block_hash, block_hash);
        assert_eq!(record.block_info().unwrap().timestamp, 1700000000);
        assert!(ctx.first_utxo().is_confirmed);
    }

    /// Test `confirm_transaction` backfill directly on `ManagedCoreFundsAccount` when the
    /// account has no prior record of the transaction.
    #[tokio::test]
    async fn test_managed_account_confirm_backfills_missing_transaction() {
        let mut ctx = TestWalletContext::new_random();
        let tx = Transaction::dummy(&ctx.receive_address, 0..1, &[250_000]);
        let txid = tx.txid();

        // First, process the tx as mempool to get the AccountMatch
        let result = ctx.check_transaction(&tx, TransactionContext::Mempool).await;
        assert!(result.is_relevant);
        let account_match = result.affected_accounts[0].clone();

        // Remove the transaction record (simulating a missing account scenario)
        let account = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("Should have BIP44 account");
        account.transactions_mut().remove(&txid);
        account.utxos.clear();
        assert!(!account.transactions().contains_key(&txid));
        assert!(account.utxos.is_empty());

        // Call `confirm_transaction` directly — the backfill path should create the record
        let block_hash = BlockHash::from_slice(&[9u8; 32]).expect("hash");
        let block_context =
            TransactionContext::InBlock(BlockInfo::new(600, block_hash, 1700000000));
        let tx_type = TransactionRouter::classify_transaction(&tx);
        let backfilled = account.confirm_transaction(
            &tx,
            &account_match,
            block_context,
            tx_type,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        assert!(backfilled.is_some(), "Should return Some when backfilling a missing record");

        // Verify the transaction was recorded with block context
        let record = account.transactions().get(&txid).expect("Should have backfilled record");
        assert!(record.is_confirmed());
        assert_eq!(record.height(), Some(600));
        assert_eq!(record.block_info().unwrap().block_hash, block_hash);
        assert_eq!(record.block_info().unwrap().timestamp, 1700000000);
        assert_eq!(record.net_amount, 250_000);

        // Verify UTXO was also created
        assert_eq!(account.utxos.len(), 1);
        let utxo = account.utxos.values().next().expect("Should have UTXO");
        assert_eq!(utxo.outpoint.txid, txid);
        assert_eq!(utxo.txout.value, 250_000);
        assert!(utxo.is_confirmed);
    }

    /// Test that `confirm_transaction` still works normally when the record already exists.
    #[tokio::test]
    async fn test_managed_account_confirm_existing_transaction() {
        let (mut ctx, tx) = TestWalletContext::new_random().with_mempool_funding(180_000).await;
        let txid = tx.txid();

        // Get the AccountMatch from the initial processing
        let account = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("Should have BIP44 account");
        assert!(account.transactions().contains_key(&txid));
        assert!(!account.transactions().get(&txid).unwrap().is_confirmed());

        // Build a dummy AccountMatch for the confirm call
        let result = ctx.managed_wallet.accounts.check_transaction(
            &tx,
            &TransactionRouter::get_relevant_account_types(
                &TransactionRouter::classify_transaction(&tx),
            ),
        );
        let account_match = result.affected_accounts[0].clone();

        let block_hash = BlockHash::from_slice(&[11u8; 32]).expect("hash");
        let block_context =
            TransactionContext::InBlock(BlockInfo::new(700, block_hash, 1700000000));

        let account = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("Should have BIP44 account");
        let tx_type = TransactionRouter::classify_transaction(&tx);
        let confirmed = account.confirm_transaction(
            &tx,
            &account_match,
            block_context,
            tx_type,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        assert!(confirmed.is_some(), "Should return Some when confirming unconfirmed tx");

        let record = account.transactions().get(&txid).expect("Should have record");
        assert!(record.is_confirmed());
        assert_eq!(record.height(), Some(700));
        assert_eq!(record.block_info().unwrap().block_hash, block_hash);
    }

    // ── Record-detail tests ─────────────────────────────────────────────

    /// Exercises record details across all standard transaction shapes:
    /// incoming, multi-output incoming, outgoing with change, internal
    /// (self-transfer), sweep (no change), OP_RETURN + change, OP_RETURN
    /// only (all-burn), coinbase, and confirmation preserving details.
    #[tokio::test]
    async fn test_record_details_across_transaction_types() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );
        let mut block_height = 10u32;

        let block_ctx = |height: &mut u32| {
            let ctx = TransactionContext::InBlock(BlockInfo::new(
                *height,
                BlockHash::from_slice(&[*height as u8; 32]).expect("hash"),
                1_700_000_000 + *height,
            ));
            *height += 1;
            ctx
        };

        // ── Incoming ────────────────────────────────────────────────────
        let incoming_amount = 500_000u64;
        let incoming_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[incoming_amount]);
        let result = ctx.check_transaction(&incoming_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&incoming_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Incoming);
        assert_eq!(record.transaction_type, TransactionType::Standard);
        assert_eq!(record.net_amount, incoming_amount as i64);
        assert!(record.input_details.is_empty());
        assert_eq!(record.output_details.len(), 1);
        assert_eq!(record.output_details[0].index, 0);
        assert_eq!(record.output_details[0].role, OutputRole::Received);
        assert!(!record.output_details.iter().any(|d| d.role == OutputRole::Sent));

        // ── Multi-output incoming ───────────────────────────────────────
        let amount_1 = 300_000u64;
        let amount_2 = 200_000u64;
        let second_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_receive_address(Some(&ctx.xpub))
            .expect("second receive address");

        let multi_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from([50u8; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: amount_1,
                    script_pubkey: ctx.receive_address.script_pubkey(),
                },
                TxOut {
                    value: amount_2,
                    script_pubkey: second_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&multi_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&multi_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Incoming);
        assert_eq!(record.output_details.len(), 2);
        assert!(record.output_details.iter().all(|d| d.role == OutputRole::Received));
        assert_eq!(record.output_details[0].index, 0);
        assert_eq!(record.output_details[1].index, 1);
        assert_eq!(record.net_amount, (amount_1 + amount_2) as i64);

        // ── Outgoing with change ────────────────────────────────────────
        // Fund with a fresh UTXO so the spend has a known input.
        // Each funding tx uses a different input range to produce unique txids.
        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 10..11, &[funding_value]);
        ctx.check_transaction(&funding_tx, block_ctx(&mut block_height)).await;

        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");

        let send_amount = 600_000u64;
        let change_amount = funding_value - send_amount - 1_000;
        let spend_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: send_amount,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&spend_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&spend_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Outgoing);
        assert_eq!(record.transaction_type, TransactionType::Standard);
        assert_eq!(record.input_details.len(), 1);
        assert_eq!(record.input_details[0].index, 0);
        assert_eq!(record.input_details[0].value, funding_value);
        assert_eq!(record.input_details[0].address, ctx.receive_address);
        assert_eq!(record.output_details.len(), 2);
        let sent = record.output_details.iter().find(|d| d.role == OutputRole::Sent);
        let change = record.output_details.iter().find(|d| d.role == OutputRole::Change);
        assert!(sent.is_some() && change.is_some());
        assert_eq!(sent.unwrap().index, 0);
        assert_eq!(change.unwrap().index, 1);
        assert_eq!(record.net_amount, change_amount as i64 - funding_value as i64);

        // ── Internal (self-transfer) ────────────────────────────────────
        let funding_tx = Transaction::dummy(&ctx.receive_address, 20..21, &[funding_value]);
        ctx.check_transaction(&funding_tx, block_ctx(&mut block_height)).await;

        let self_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_receive_address(Some(&ctx.xpub))
            .expect("self address");
        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");

        let self_amount = 800_000u64;
        let change_amount = funding_value - self_amount - 1_000;
        let internal_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: self_amount,
                    script_pubkey: self_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&internal_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&internal_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Internal);
        assert_eq!(record.transaction_type, TransactionType::Standard);
        assert_eq!(record.input_details.len(), 1);
        assert_eq!(record.input_details[0].value, funding_value);
        assert!(!record.output_details.iter().any(|d| d.role == OutputRole::Sent));
        assert!(record.output_details.iter().any(|d| d.role == OutputRole::Received));
        assert!(record.output_details.iter().any(|d| d.role == OutputRole::Change));
        assert_eq!(record.output_details.len(), 2);
        assert_eq!(record.net_amount, (self_amount + change_amount) as i64 - funding_value as i64);

        // ── Sweep (outgoing, no change) ─────────────────────────────────
        let funding_tx = Transaction::dummy(&ctx.receive_address, 30..31, &[funding_value]);
        ctx.check_transaction(&funding_tx, block_ctx(&mut block_height)).await;

        let sweep_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: funding_value - 1_000,
                script_pubkey: external_address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&sweep_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&sweep_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Outgoing);
        assert_eq!(record.input_details.len(), 1);
        assert_eq!(record.input_details[0].value, funding_value);
        assert_eq!(record.output_details.len(), 1);
        assert_eq!(record.output_details[0].role, OutputRole::Sent);
        assert!(!record.output_details.iter().any(|d| d.role == OutputRole::Change));
        assert_eq!(record.net_amount, -(funding_value as i64));

        // ── OP_RETURN with change ───────────────────────────────────────
        let funding_tx = Transaction::dummy(&ctx.receive_address, 40..41, &[funding_value]);
        ctx.check_transaction(&funding_tx, block_ctx(&mut block_height)).await;

        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");

        let send_amount = 400_000u64;
        let change_amount = funding_value - send_amount - 1_000;
        let op_return_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: send_amount,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: 0,
                    script_pubkey: ScriptBuf::new_op_return(&[0x01, 0x02, 0x03]),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&op_return_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&op_return_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Outgoing);
        assert_eq!(record.output_details.len(), 3);
        let sent = record.output_details.iter().find(|d| d.role == OutputRole::Sent);
        let unspendable = record.output_details.iter().find(|d| d.role == OutputRole::Unspendable);
        let change = record.output_details.iter().find(|d| d.role == OutputRole::Change);
        assert!(sent.is_some());
        assert_eq!(sent.unwrap().index, 0);
        assert!(unspendable.is_some());
        assert_eq!(unspendable.unwrap().index, 1);
        assert!(change.is_some());
        assert_eq!(change.unwrap().index, 2);

        // ── OP_RETURN only (all-burn) ───────────────────────────────────
        let funding_tx = Transaction::dummy(&ctx.receive_address, 50..51, &[funding_value]);
        ctx.check_transaction(&funding_tx, block_ctx(&mut block_height)).await;

        let burn_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![TxOut {
                value: 0,
                script_pubkey: ScriptBuf::new_op_return(&[0x01]),
            }],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&burn_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&burn_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Outgoing);
        assert_eq!(record.input_details.len(), 1);
        assert_eq!(record.output_details.len(), 1);
        assert_eq!(record.output_details[0].role, OutputRole::Unspendable);
        assert_eq!(record.net_amount, -(funding_value as i64));

        // ── Coinbase ────────────────────────────────────────────────────
        let reward = 5_000_000_000u64;
        let coinbase_tx = Transaction::dummy_coinbase(&ctx.receive_address, reward);
        let result = ctx.check_transaction(&coinbase_tx, block_ctx(&mut block_height)).await;
        assert!(result.is_relevant);

        let record = ctx.transaction(&coinbase_tx.txid());
        assert_eq!(record.direction, TransactionDirection::Incoming);
        assert_eq!(record.transaction_type, TransactionType::Coinbase);
        assert!(record.input_details.is_empty());
        assert_eq!(record.output_details.len(), 1);
        assert_eq!(record.output_details[0].role, OutputRole::Received);
        assert_eq!(record.output_details[0].index, 0);

        // ── Confirmation preserves details ──────────────────────────────
        let amount = 750_000u64;
        let mempool_tx = Transaction::dummy(&ctx.receive_address, 60..61, &[amount]);
        let mempool_txid = mempool_tx.txid();
        ctx.check_transaction(&mempool_tx, TransactionContext::Mempool).await;

        let record_before = ctx.transaction(&mempool_txid);
        assert!(!record_before.is_confirmed());
        assert_eq!(record_before.direction, TransactionDirection::Incoming);
        assert_eq!(record_before.output_details.len(), 1);
        assert_eq!(record_before.output_details[0].role, OutputRole::Received);
        assert!(record_before.input_details.is_empty());

        ctx.check_transaction(&mempool_tx, block_ctx(&mut block_height)).await;

        let record_after = ctx.transaction(&mempool_txid);
        assert!(record_after.is_confirmed());
        assert_eq!(record_after.direction, TransactionDirection::Incoming);
        assert_eq!(record_after.input_details.len(), 0);
        assert_eq!(record_after.output_details.len(), 1);
        assert_eq!(record_after.output_details[0].role, OutputRole::Received);
    }

    /// CoinJoin transaction: direction should be `CoinJoin` regardless of output roles.
    #[tokio::test]
    async fn test_record_details_coinjoin_transaction() {
        use crate::account::AccountType;
        use crate::managed_account::managed_account_type::ManagedAccountType;

        // Create a wallet with a CoinJoin account
        let mut wallet = Wallet::new_random(Network::Testnet, WalletAccountCreationOptions::None)
            .expect("wallet");
        wallet
            .add_account(
                AccountType::CoinJoin {
                    index: ChildIndex::ZERO,
                },
                None,
            )
            .expect("add coinjoin");

        let mut managed_wallet =
            ManagedWalletInfo::from_wallet_with_name(&wallet, "Test".to_string(), 0);

        let xpub = wallet
            .accounts
            .coinjoin_accounts
            .get(&ChildIndex::ZERO)
            .expect("coinjoin account")
            .account_xpub;

        let managed_account =
            managed_wallet.first_coinjoin_managed_account_mut().expect("managed coinjoin");

        // Get an address from the CoinJoin external (receive) pool
        let coinjoin_address = if let ManagedAccountType::CoinJoin {
            external_addresses,
            ..
        } = managed_account.managed_account_type_mut()
        {
            external_addresses.next_unused(&KeySource::Public(xpub)).expect("coinjoin address")
        } else {
            panic!("Expected CoinJoin account type");
        };

        // Build a CoinJoin-like tx: 3+ inputs, 3+ outputs with denomination amounts
        let denomination = 100_001u64; // 0.001 DASH + per-round fee
        let external_addr = Address::dummy(Network::Testnet, 99);
        let tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(Txid::from([1u8; 32]), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: 0xffffffff,
                    witness: dashcore::Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint::new(Txid::from([2u8; 32]), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: 0xffffffff,
                    witness: dashcore::Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint::new(Txid::from([3u8; 32]), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: 0xffffffff,
                    witness: dashcore::Witness::new(),
                },
            ],
            output: vec![
                TxOut {
                    value: denomination,
                    script_pubkey: coinjoin_address.script_pubkey(),
                },
                TxOut {
                    value: denomination,
                    script_pubkey: external_addr.script_pubkey(),
                },
                TxOut {
                    value: denomination,
                    script_pubkey: Address::dummy(Network::Testnet, 100).script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let context = TransactionContext::InBlock(BlockInfo::new(
            50,
            BlockHash::from_slice(&[5u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        let result =
            managed_wallet.check_core_transaction(&tx, context, &mut wallet, true, true).await;
        assert!(result.is_relevant, "CoinJoin tx should be relevant");

        let account = managed_wallet.first_coinjoin_managed_account().expect("coinjoin account");
        let record = account.transactions().get(&tx.txid()).expect("should have record");
        assert_eq!(record.direction, TransactionDirection::CoinJoin);
        assert_eq!(record.transaction_type, TransactionType::CoinJoin);
        assert!(record.input_details.is_empty(), "CoinJoin test has no funded UTXOs");
        assert_eq!(record.output_details.len(), 1, "One output to our CoinJoin address");
        assert_eq!(record.output_details[0].role, OutputRole::Received);
    }

    /// A change output produced by a mempool transaction that also spends one of
    /// our own UTXOs is just our previously-tracked funds returning. It should
    /// land in the confirmed balance rather than the unconfirmed balance, so the
    /// user's confirmed total does not appear to drop by the entire input value
    /// while the change waits in the mempool.
    #[tokio::test]
    async fn test_self_send_change_in_mempool_lands_in_confirmed_balance() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // Confirmed funding UTXO at the receive address.
        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[funding_value]);
        let block_context = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[1u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        ctx.check_transaction(&funding_tx, block_context).await;
        assert_eq!(ctx.managed_wallet.balance.confirmed(), funding_value);
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 0);

        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");

        // Spend the funding UTXO: send some out, send the rest back to ourselves
        // as change. The transaction is broadcast into the mempool.
        let send_amount = 600_000u64;
        let fee = 1_000u64;
        let change_amount = funding_value - send_amount - fee;
        let spend_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: send_amount,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&spend_tx, TransactionContext::Mempool).await;
        assert!(result.is_relevant);
        assert!(result.is_new_transaction);

        // The transaction record itself is still tagged as mempool.
        let record = ctx.transaction(&spend_tx.txid());
        assert_eq!(record.context, TransactionContext::Mempool);
        assert!(!record.is_confirmed());
        assert_eq!(record.direction, TransactionDirection::Outgoing);

        // The change UTXO should be flagged via `is_trusted` so that
        // `update_balance` credits it to the confirmed bucket, despite the
        // parent transaction still being in the mempool.
        let change_outpoint = OutPoint {
            txid: spend_tx.txid(),
            vout: 1,
        };
        let change_utxo =
            ctx.bip44_account().utxos.get(&change_outpoint).expect("change UTXO recorded");
        // The parent transaction is still in the mempool, so `is_confirmed`
        // stays false; the trust signal is what shifts the UTXO into the
        // confirmed balance bucket.
        assert!(!change_utxo.is_confirmed);
        assert!(!change_utxo.is_instantlocked);
        assert!(change_utxo.is_trusted, "self-send change UTXO should be trusted");
        assert_eq!(change_utxo.txout.value, change_amount);

        // Account-level balance: change lives in `confirmed`, not `unconfirmed`.
        assert_eq!(ctx.managed_wallet.balance.confirmed(), change_amount);
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 0);
        assert_eq!(ctx.managed_wallet.balance.spendable(), change_amount);
    }

    /// The rescan recovery above has a boundary: a funding transaction that
    /// was chainlock-finalized is not a new sighting when it is re-delivered,
    /// and it credits only outputs its record did not own. This coin's output
    /// was owned, so the coin stays absent. Documented rather than fixed — recovering it
    /// needs a rescan deep enough to re-fetch the block, which is above this
    /// layer.
    #[tokio::test]
    async fn test_rescan_recovery_does_not_reach_a_finalized_funding_transaction() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[1_000_000]);
        let finalized = TransactionContext::InChainLockedBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[5u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        ctx.check_transaction(&funding_tx, finalized.clone()).await;

        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let spend = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: 900_000,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: 99_000,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };
        ctx.check_transaction(&spend, TransactionContext::Mempool).await;

        ctx.managed_wallet.abandon_transaction(spend.txid());
        ctx.managed_wallet.update_balance();

        // Re-delivering the funding block does not bring the coin back.
        ctx.check_transaction(&funding_tx, finalized).await;
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            0,
            "a finalized funding record blocks the redelivery path this \
             recovery depends on"
        );
    }

    /// A winner that spends our coin but pays only external addresses matches
    /// nothing: its outputs are not ours, and the input it shares with the
    /// loser was already removed from `utxos` when the loser was recorded. It
    /// is therefore classified irrelevant — and the sweep still has to run,
    /// or the loser's change stays credited with nothing left to clear it.
    #[tokio::test]
    async fn test_an_irrelevant_winner_still_sweeps_its_loser() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[funding_value]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let funding_outpoint = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let input = || TxIn {
            previous_output: funding_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: 0xffffffff,
            witness: dashcore::Witness::new(),
        };

        // The loser pays us change, so it is relevant and gets recorded.
        let loser_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let loser = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![input()],
            output: vec![
                TxOut {
                    value: 600_000,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: 399_000,
                    script_pubkey: loser_change.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            399_000,
            "trusted self-send change counts as confirmed"
        );

        // The winner spends the same coin and pays only outside the wallet.
        let winner = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![input()],
            output: vec![TxOut {
                value: 999_000,
                script_pubkey: external_address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };
        let result = ctx
            .check_transaction(
                &winner,
                TransactionContext::InBlock(BlockInfo::new(
                    101,
                    BlockHash::from_slice(&[2u8; 32]).expect("hash"),
                    1_700_000_100,
                )),
            )
            .await;
        assert!(
            !result.is_relevant,
            "the precondition: nothing about this winner matches the wallet"
        );

        assert!(
            !ctx.bip44_account().transactions().contains_key(&loser.txid()),
            "the loser must be swept even though the winner is irrelevant"
        );
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            0,
            "and its change must stop counting as confirmed money"
        );
        assert!(
            result.released_outpoints.is_empty(),
            "the ordinary case: the winner spends the loser's only input, so nothing is freed"
        );
    }

    /// Pooled funding puts a loser's change in an account the winner never
    /// touches. Sweeping only the winner's matched accounts leaves it behind.
    #[tokio::test]
    async fn test_a_loser_in_a_sibling_account_is_swept() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // Fund the BIP32 account.
        let bip32_xpub = ctx
            .wallet
            .accounts
            .standard_bip32_accounts
            .get(&ChildIndex::ZERO)
            .expect("BIP32 account")
            .account_xpub;
        let bip32_address = ctx
            .managed_wallet
            .first_bip32_managed_account_mut()
            .expect("BIP32 managed account")
            .next_receive_address(Some(&bip32_xpub))
            .expect("BIP32 receive address");
        let funding_tx = Transaction::dummy(&bip32_address, 0..1, &[1_000_000]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[3u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let funding_outpoint = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let spend = |change: &Address, change_amount: u64, sent: u64| Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: funding_outpoint,
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: sent,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        // The loser's change lands on BIP44 — an account the winner, whose
        // change goes back to BIP32, never matches.
        let loser_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let loser = spend(&loser_change, 399_000, 600_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;

        let winner_change = ctx
            .managed_wallet
            .first_bip32_managed_account_mut()
            .expect("BIP32 managed account")
            .next_change_address(Some(&bip32_xpub))
            .expect("BIP32 change address");
        let winner = spend(&winner_change, 299_000, 700_000);
        ctx.check_transaction(
            &winner,
            TransactionContext::InBlock(BlockInfo::new(
                101,
                BlockHash::from_slice(&[4u8; 32]).expect("hash"),
                1_700_000_100,
            )),
        )
        .await;

        assert!(
            !ctx.bip44_account().transactions().contains_key(&loser.txid()),
            "a loser in a sibling account must be swept too"
        );
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            299_000,
            "only the winner's change survives"
        );
    }

    /// The reverse arrival order: the winner confirms first, and the loser
    /// turns up afterwards from the mempool. No sweep can help — the sweep
    /// fires on the *arriving* transaction being final, and here the arrival
    /// is the loser. The refusal has to happen at record time.
    #[tokio::test]
    async fn test_a_loser_arriving_after_its_winner_is_never_credited() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[1_000_000]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[8u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let shared = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let spend = |change: &Address, change_amount: u64, sent: u64| Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: shared,
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: sent,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        // The winner confirms first.
        let winner_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let winner = spend(&winner_change, 299_000, 700_000);
        ctx.check_transaction(
            &winner,
            TransactionContext::InBlock(BlockInfo::new(
                101,
                BlockHash::from_slice(&[9u8; 32]).expect("hash"),
                1_700_000_100,
            )),
        )
        .await;
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 299_000);

        // Then the loser turns up. Its input is provably spent, so its
        // outputs must never be credited.
        let loser_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let loser = spend(&loser_change, 399_000, 600_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;

        assert!(
            !ctx.bip44_account().utxos.keys().any(|o| o.txid == loser.txid()),
            "a transaction whose input a block already spent must not be credited"
        );
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            299_000,
            "only the winner's change counts"
        );
    }

    /// `abandon_transaction_with_spends`' external view: a descendant whose
    /// own record the load path never restored, a stale row naming a settled
    /// transaction that must not be followed, and a settled root refused
    /// outright. None of these are reachable through the no-argument form.
    #[tokio::test]
    async fn test_abandon_honours_the_external_spend_view_and_refuses_settled() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[1_000_000]);
        let block = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[7u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        ctx.check_transaction(&funding_tx, block.clone()).await;

        let spend_of =
            |parent: OutPoint, change: &Address, change_amount: u64, sent: u64| Transaction {
                version: 2,
                lock_time: 0,
                input: vec![TxIn {
                    previous_output: parent,
                    script_sig: ScriptBuf::new(),
                    sequence: 0xffffffff,
                    witness: dashcore::Witness::new(),
                }],
                output: vec![
                    TxOut {
                        value: sent,
                        script_pubkey: external_address.script_pubkey(),
                    },
                    TxOut {
                        value: change_amount,
                        script_pubkey: change.script_pubkey(),
                    },
                ],
                special_transaction_payload: None,
            };
        let next_change = |ctx: &mut TestWalletContext| {
            ctx.managed_wallet
                .first_bip44_managed_account_mut()
                .expect("account")
                .next_change_address(Some(&ctx.xpub))
                .expect("change address")
        };

        // Root, then a child spending its change.
        let root_change = next_change(&mut ctx);
        let root = spend_of(
            OutPoint {
                txid: funding_tx.txid(),
                vout: 0,
            },
            &root_change,
            399_000,
            600_000,
        );
        ctx.check_transaction(&root, TransactionContext::Mempool).await;
        let child_change = next_change(&mut ctx);
        let child = spend_of(
            OutPoint {
                txid: root.txid(),
                vout: 1,
            },
            &child_change,
            298_000,
            100_000,
        );
        ctx.check_transaction(&child, TransactionContext::Mempool).await;

        // A settled root is refused outright, whatever the map says.
        ctx.check_transaction(&funding_tx, block).await;
        let refused = ctx.managed_wallet.abandon_transaction(funding_tx.txid());
        assert!(refused.is_empty(), "a settled root must be refused: {refused:?}");

        // Simulate the restore: the child's record is absent, so the plain
        // walk cannot reach it — only the mirror's linkage can.
        ctx.managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .keys_mut()
            .transactions_mut()
            .remove(&child.txid());

        let plain = ctx.managed_wallet.abandon_transaction(root.txid());
        assert_eq!(plain.abandoned.len(), 1, "without the map the walk stops at the root");
        assert!(
            ctx.bip44_account().utxos.keys().any(|o| o.txid == child.txid()),
            "the child's output is still credited"
        );

        // Now with the map, plus a stale row naming the settled funding tx —
        // which must not be followed.
        let mut external = BTreeMap::new();
        external.insert(
            OutPoint {
                txid: root.txid(),
                vout: 1,
            },
            child.txid(),
        );
        external.insert(
            OutPoint {
                txid: child.txid(),
                vout: 1,
            },
            funding_tx.txid(),
        );
        let outcome = ctx.managed_wallet.abandon_transaction_with_spends(root.txid(), &external);
        ctx.managed_wallet.update_balance();

        assert!(
            outcome.abandoned.contains(&child.txid()),
            "the map must reach a descendant whose record is gone"
        );
        assert!(
            !outcome.abandoned.contains(&funding_tx.txid()),
            "a settled spender named by a stale row must not be followed"
        );
        assert!(
            !ctx.bip44_account().utxos.keys().any(|o| o.txid == child.txid()),
            "the child's outputs must be gone"
        );
        assert!(
            ctx.bip44_account().transactions().contains_key(&funding_tx.txid()),
            "the settled funding record must survive"
        );
    }

    /// The sweep must never free the outpoint the winner itself spends.
    ///
    /// Two of the three arrival paths hide this: a block winner is already in
    /// `observed_spent_outpoints`, and a relevant winner re-marks the outpoint
    /// when it is recorded. An InstantSend winner has neither — the context
    /// carries no block info, so no observed spend is recorded, and an
    /// irrelevant one is never recorded at all. Releasing the shared coin
    /// there lets a rescan re-insert money that is spent on chain.
    #[tokio::test]
    async fn test_the_sweep_never_frees_the_winners_own_input() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[1_000_000]);
        let funding_context = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[6u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        ctx.check_transaction(&funding_tx, funding_context.clone()).await;

        let shared_input = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let input = || TxIn {
            previous_output: shared_input,
            script_sig: ScriptBuf::new(),
            sequence: 0xffffffff,
            witness: dashcore::Witness::new(),
        };

        // Loser first: recorded, so the coin leaves `utxos`.
        let loser_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let loser = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![input()],
            output: vec![
                TxOut {
                    value: 600_000,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: 399_000,
                    script_pubkey: loser_change.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;

        // The winner arrives InstantSend-locked and pays only outside the
        // wallet: no block info to record an observed spend, and nothing
        // about it matches, so it is never recorded either.
        let winner = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![input()],
            output: vec![TxOut {
                value: 999_000,
                script_pubkey: external_address.script_pubkey(),
            }],
            special_transaction_payload: None,
        };
        let is_lock = InstantLock {
            txid: winner.txid(),
            ..InstantLock::default()
        };
        let result = ctx.check_transaction(&winner, TransactionContext::InstantSend(is_lock)).await;
        assert!(!result.is_relevant, "the precondition: the winner matches nothing");
        assert!(
            !ctx.bip44_account().transactions().contains_key(&loser.txid()),
            "the loser is still swept"
        );

        // The shared coin is spent on chain by the winner. Re-delivering the
        // funding block must not bring it back.
        ctx.check_transaction(&funding_tx, funding_context).await;
        assert!(
            !ctx.bip44_account().utxos.contains_key(&shared_input),
            "a rescan must not resurrect a coin the winner consumed"
        );
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 0);
    }

    /// A loser can spend inputs the winner does not. Sweeping it frees those
    /// coins and credits them again, as they were when the loser took them;
    /// a rescan re-delivering their funding does not count them twice.
    ///
    /// The loser is an asset lock, so the identity account it pays records it
    /// too: a record left there would keep claiming B and withhold its release.
    #[tokio::test]
    async fn test_a_swept_losers_extra_input_is_credited_again() {
        use dashcore::blockdata::transaction::special_transaction::asset_lock::AssetLockPayload;
        use dashcore::blockdata::transaction::special_transaction::TransactionPayload;

        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // One funding transaction pays us twice: A and B.
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..2, &[500_000, 400_000]);
        let funding_context = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[1u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        ctx.check_transaction(&funding_tx, funding_context.clone()).await;
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 900_000);

        let coin_a = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let coin_b = OutPoint {
            txid: funding_tx.txid(),
            vout: 1,
        };
        let spend =
            |inputs: Vec<OutPoint>, change: &Address, change_amount: u64, sent: u64| Transaction {
                version: 2,
                lock_time: 0,
                input: inputs
                    .into_iter()
                    .map(|previous_output| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::new(),
                        sequence: 0xffffffff,
                        witness: dashcore::Witness::new(),
                    })
                    .collect(),
                output: vec![
                    TxOut {
                        value: sent,
                        script_pubkey: external_address.script_pubkey(),
                    },
                    TxOut {
                        value: change_amount,
                        script_pubkey: change.script_pubkey(),
                    },
                ],
                special_transaction_payload: None,
            };

        // The loser spends A and B; the winner spends only A, and confirms.
        let loser_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let identity_xpub = ctx
            .wallet
            .accounts
            .identity_registration
            .as_ref()
            .expect("identity account")
            .account_xpub;
        let identity_address = ctx
            .managed_wallet
            .identity_registration_managed_account_mut()
            .expect("managed identity account")
            .next_address(Some(&identity_xpub))
            .expect("identity address");
        let mut loser = spend(vec![coin_a, coin_b], &loser_change, 99_000, 800_000);
        loser.version = 3;
        loser.special_transaction_payload =
            Some(TransactionPayload::AssetLockPayloadType(AssetLockPayload {
                version: 1,
                credit_outputs: vec![TxOut {
                    value: 100_000,
                    script_pubkey: identity_address.script_pubkey(),
                }],
            }));
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;
        assert!(
            ctx.managed_wallet
                .identity_registration_managed_account()
                .expect("managed identity account")
                .has_transaction(&loser.txid()),
            "the identity account records the asset lock it is paid by"
        );

        let winner_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let winner = spend(vec![coin_a], &winner_change, 99_000, 400_000);
        let result = ctx
            .check_transaction(
                &winner,
                TransactionContext::InBlock(BlockInfo::new(
                    101,
                    BlockHash::from_slice(&[2u8; 32]).expect("hash"),
                    1_700_000_100,
                )),
            )
            .await;

        // The loser is gone from every account that recorded it, and B, which
        // only the loser spent, is credited again as it was.
        assert!(
            !ctx.managed_wallet
                .accounts
                .all_accounts()
                .into_iter()
                .any(|account| account.has_transaction(&loser.txid())),
            "a swept loser must not stay recorded in any account"
        );
        let restored = ctx.bip44_account().utxos.get(&coin_b).expect("B is unspent");
        assert!(restored.is_confirmed);
        assert_eq!(restored.txout.value, 400_000);
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 499_000, "B plus the winner's change");

        // The event carries exactly what was released: B, and not A — A is
        // the winner's own input, still spent on chain by `winner` itself.
        assert_eq!(
            result.released_outpoints,
            vec![coin_b],
            "the sweep must name B as released and must not name A"
        );

        // Re-delivering the funding block keeps B once.
        ctx.check_transaction(&funding_tx, funding_context).await;
        assert!(ctx.bip44_account().utxos.contains_key(&coin_b));
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 499_000, "B plus the winner's change");
    }

    /// A loser's change may already have funded further unconfirmed
    /// transactions, and the sweep removes those too — that is the descendant
    /// closure `drop_conflicted_transactions` walks. Their inputs land in
    /// `freed` like any other, including the ones pointing at a removed
    /// loser's own output.
    ///
    /// Such an outpoint must not be reported released. It is not a coin
    /// becoming spendable: it is an output of a transaction being deleted for
    /// never being able to confirm, so telling a mirror to mark it spendable
    /// re-credits money that does not exist — the exact class of bug the
    /// sweep exists to remove.
    #[tokio::test]
    async fn test_a_swept_descendants_claim_on_its_parents_output_is_not_released() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // Two confirmed coins: X, which the winner will take, and C, which
        // only the descendant spends.
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..2, &[500_000, 400_000]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let coin_x = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let coin_c = OutPoint {
            txid: funding_tx.txid(),
            vout: 1,
        };
        let spend =
            |inputs: Vec<OutPoint>, change: &Address, change_amount: u64, sent: u64| Transaction {
                version: 2,
                lock_time: 0,
                input: inputs
                    .into_iter()
                    .map(|previous_output| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::new(),
                        sequence: 0xffffffff,
                        witness: dashcore::Witness::new(),
                    })
                    .collect(),
                output: vec![
                    TxOut {
                        value: sent,
                        script_pubkey: external_address.script_pubkey(),
                    },
                    TxOut {
                        value: change_amount,
                        script_pubkey: change.script_pubkey(),
                    },
                ],
                special_transaction_payload: None,
            };

        // The parent spends X and pays itself change.
        let parent_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let parent = spend(vec![coin_x], &parent_change, 99_000, 400_000);
        ctx.check_transaction(&parent, TransactionContext::Mempool).await;
        let parent_change_outpoint = OutPoint {
            txid: parent.txid(),
            vout: 1,
        };

        // The descendant spends that change plus C — the ordinary shape of
        // chaining a second spend before the first confirms.
        let child_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let child = spend(vec![parent_change_outpoint, coin_c], &child_change, 89_000, 400_000);
        ctx.check_transaction(&child, TransactionContext::Mempool).await;

        // The winner takes X and confirms, sweeping the parent and, through
        // the descendant closure, the child.
        let winner_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let winner = spend(vec![coin_x], &winner_change, 99_000, 400_000);
        let result = ctx
            .check_transaction(
                &winner,
                TransactionContext::InBlock(BlockInfo::new(
                    101,
                    BlockHash::from_slice(&[2u8; 32]).expect("hash"),
                    1_700_000_100,
                )),
            )
            .await;

        assert!(
            result.swept_transactions.contains(&child.txid()),
            "sanity: the descendant is swept with its parent"
        );
        assert!(
            !result.released_outpoints.contains(&parent_change_outpoint),
            "an output of a transaction being deleted is not a coin becoming \
             spendable, got {:?}",
            result.released_outpoints
        );
        assert_eq!(
            result.released_outpoints,
            vec![coin_c],
            "only the real coin the descendant spent is released"
        );
    }

    /// A loser is removed from every account it was recorded in, and each of
    /// those accounts decides what it released from its own records alone. An
    /// account that never recorded the transaction still claiming one of the
    /// loser's inputs therefore sees nothing retaining that coin and calls it
    /// free — so the wallet-level union has to re-check the released set
    /// against every account before reporting it.
    ///
    /// Reachable through pooled funding: the loser's change lands in a second
    /// account, which is where its removal reports the release, while the
    /// surviving claim on that coin lives back in the funding account.
    #[tokio::test]
    async fn test_a_released_outpoint_another_account_still_claims_is_withheld() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // The BIP32 account is where the loser's change will land, which is
        // what gets the loser recorded in an account that knows nothing about
        // the coins it spent.
        let bip32_xpub = ctx
            .wallet
            .accounts
            .standard_bip32_accounts
            .get(&ChildIndex::ZERO)
            .expect("default options create BIP32 account 0")
            .account_xpub;
        let bip32_change = ctx
            .managed_wallet
            .first_bip32_managed_account_mut()
            .expect("BIP32 account")
            .next_receive_address(Some(&bip32_xpub))
            .expect("BIP32 address");

        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..2, &[500_000, 400_000]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let coin_a = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let coin_b = OutPoint {
            txid: funding_tx.txid(),
            vout: 1,
        };
        let spend =
            |inputs: Vec<OutPoint>, change: &Address, change_amount: u64, sent: u64| Transaction {
                version: 2,
                lock_time: 0,
                input: inputs
                    .into_iter()
                    .map(|previous_output| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::new(),
                        sequence: 0xffffffff,
                        witness: dashcore::Witness::new(),
                    })
                    .collect(),
                output: vec![
                    TxOut {
                        value: sent,
                        script_pubkey: external_address.script_pubkey(),
                    },
                    TxOut {
                        value: change_amount,
                        script_pubkey: change.script_pubkey(),
                    },
                ],
                special_transaction_payload: None,
            };

        // The loser spends A and B, paying its change into the BIP32 account.
        let loser = spend(vec![coin_a, coin_b], &bip32_change, 99_000, 800_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;

        // A second unconfirmed transaction also claims B. Neither is final, so
        // neither sweeps the other, and this one survives what follows.
        let rival_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let rival = spend(vec![coin_b], &rival_change, 50_000, 340_000);
        ctx.check_transaction(&rival, TransactionContext::Mempool).await;

        // The winner takes A and confirms, sweeping the loser — but not the
        // rival, which shares no input with it.
        let winner_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let winner = spend(vec![coin_a], &winner_change, 99_000, 400_000);
        let result = ctx
            .check_transaction(
                &winner,
                TransactionContext::InBlock(BlockInfo::new(
                    101,
                    BlockHash::from_slice(&[2u8; 32]).expect("hash"),
                    1_700_000_100,
                )),
            )
            .await;

        assert!(
            !ctx.bip44_account().transactions().contains_key(&loser.txid()),
            "sanity: the loser was swept"
        );
        assert!(
            ctx.bip44_account().transactions().contains_key(&rival.txid()),
            "sanity: the rival is unconfirmed but shares no input with the winner"
        );
        assert!(!result.released_outpoints.contains(&coin_a), "A is the winner's own input");
        assert!(
            !result.released_outpoints.contains(&coin_b),
            "B is still claimed by the rival, whichever account noticed"
        );
    }

    /// An InstantSend lock is final, so it settles the winner's inputs just as
    /// a block would — including when the winner was already sitting in the
    /// mempool alongside its loser, which is the transition that skips
    /// `record_transaction` and so skips the sweep it carries.
    #[tokio::test]
    async fn test_instant_send_on_an_existing_mempool_tx_drops_its_conflict() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[funding_value]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let funding_outpoint = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let spend_of = |change: &Address, change_amount: u64, sent: u64| Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: funding_outpoint,
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: sent,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        // Both competing spends land in the mempool, loser first.
        let loser_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let loser = spend_of(&loser_change, 399_000, 600_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;

        let winner_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let winner = spend_of(&winner_change, 299_000, 700_000);
        ctx.check_transaction(&winner, TransactionContext::Mempool).await;

        let loser_change_outpoint = OutPoint {
            txid: loser.txid(),
            vout: 1,
        };
        assert!(
            ctx.bip44_account().utxos.contains_key(&loser_change_outpoint),
            "both are live while neither is final"
        );

        // The winner is InstantSend-locked. It is already recorded, so this
        // takes the update-in-place branch rather than recording afresh.
        let is_lock = InstantLock {
            txid: winner.txid(),
            ..InstantLock::default()
        };
        ctx.check_transaction(&winner, TransactionContext::InstantSend(is_lock)).await;

        assert!(
            !ctx.bip44_account().utxos.contains_key(&loser_change_outpoint),
            "an IS lock settles the input, so the loser's change must not survive"
        );
        assert!(
            !ctx.bip44_account().transactions().contains_key(&loser.txid()),
            "the loser's record must be dropped too"
        );
    }

    /// Abandoning a transaction that never reached the network must take the
    /// transactions built on its change with it. This reproduces the shape
    /// seen on a testnet device: an asset-lock funding transaction stuck at
    /// `Built` whose broadcast never happened, then two further self-sends
    /// chained onto its phantom change. Five UTXOs from three transactions,
    /// none of which the network ever saw, and the whole chain has to go.
    #[tokio::test]
    async fn test_abandoning_an_unbroadcast_root_cascades_to_its_descendants() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // A real, confirmed coin funds the chain.
        let funding_value = 100_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[funding_value]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;
        assert_eq!(ctx.managed_wallet.balance.confirmed(), funding_value);

        // Build a three-link chain, each link spending its parent's change.
        // Every one of them stays in the mempool: nothing was ever broadcast.
        let mut parent = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let mut change_left = funding_value;
        let mut chain = Vec::new();
        for (link, sent) in [40_000_000u64, 20_000_000, 5_000_000].into_iter().enumerate() {
            let fee = 226u64;
            let change = change_left - sent - fee;
            let change_address = ctx
                .managed_wallet
                .first_bip44_managed_account_mut()
                .expect("account")
                .next_change_address(Some(&ctx.xpub))
                .expect("change address");
            // The tip pays us twice, and nothing spends it onward, so both
            // outputs are still live when the cascade runs — exercising the
            // per-txid removal loops against a transaction contributing more
            // than one UTXO. A filter that dropped only the first would
            // otherwise pass every test here.
            let split = link == 2;
            let (change_a, change_b) = if split {
                (change / 2, change - change / 2)
            } else {
                (change, 0)
            };
            let mut outputs = vec![
                TxOut {
                    value: sent,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_a,
                    script_pubkey: change_address.script_pubkey(),
                },
            ];
            if split {
                let second = ctx
                    .managed_wallet
                    .first_bip44_managed_account_mut()
                    .expect("account")
                    .next_change_address(Some(&ctx.xpub))
                    .expect("change address");
                outputs.push(TxOut {
                    value: change_b,
                    script_pubkey: second.script_pubkey(),
                });
            }
            let tx = Transaction {
                version: 2,
                lock_time: 0,
                input: vec![TxIn {
                    previous_output: parent,
                    script_sig: ScriptBuf::new(),
                    sequence: 0xffffffff,
                    witness: dashcore::Witness::new(),
                }],
                output: outputs,
                special_transaction_payload: None,
            };
            ctx.check_transaction(&tx, TransactionContext::Mempool).await;
            parent = OutPoint {
                txid: tx.txid(),
                vout: 1,
            };
            change_left = change;
            chain.push(tx);
        }

        let root = chain[0].txid();
        // Both live UTXOs belong to the tip, which pays us twice and is spent
        // onward by nothing — so the cascade has to drop two UTXOs for that
        // one txid rather than assuming one each. The earlier links' change
        // is consumed by the next link.
        assert_eq!(ctx.bip44_account().utxos.len(), 2, "live change outputs");

        let outcome = ctx.managed_wallet.abandon_transaction(root);
        ctx.managed_wallet.update_balance();

        assert_eq!(
            outcome.abandoned.len(),
            3,
            "the root and both descendants must be abandoned, got {:?}",
            outcome.abandoned
        );
        for tx in &chain {
            assert!(
                outcome.abandoned.contains(&tx.txid()),
                "chain member {} must be abandoned",
                tx.txid()
            );
            assert!(
                !ctx.bip44_account().transactions().contains_key(&tx.txid()),
                "chain member {} must lose its record",
                tx.txid()
            );
        }
        assert!(ctx.bip44_account().utxos.is_empty(), "no phantom output may survive the cascade");
        // The load-bearing assertion. Trusted self-send change is bucketed as
        // *confirmed*, so `unconfirmed() == 0` holds before the abandon too
        // and proves nothing on its own.
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            0,
            "the phantom counts as confirmed, so that is where its absence must show"
        );
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 0);

        // The real coin the chain consumed is released from the spent set, so
        // a rescan can rediscover it — but only while its funding record is
        // still live. A chainlock-finalized funding transaction keeps just its
        // txid, so `has_transaction` stays true, `is_new` stays false, and
        // `confirm_transaction` returns before reaching `update_utxos` — the
        // only production insert site. See the sibling test below.
        let rediscovered = ctx
            .check_transaction(
                &funding_tx,
                TransactionContext::InBlock(BlockInfo::new(
                    100,
                    BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                    1_700_000_000,
                )),
            )
            .await;
        assert!(rediscovered.is_relevant);
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            funding_value,
            "the funding coin comes back on rescan — the chain never spent it on chain"
        );
    }

    /// A transaction that loses a race for its inputs can never confirm, so
    /// the change it contributed is money that does not exist. Nothing else
    /// removes it — the loser is in no block, so no block processing revisits
    /// it — and it would otherwise sit in the `unconfirmed` bucket forever.
    #[tokio::test]
    async fn test_conflicting_confirmed_spend_drops_the_losing_transactions_outputs() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // Confirmed funding UTXO.
        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[funding_value]);
        ctx.check_transaction(
            &funding_tx,
            TransactionContext::InBlock(BlockInfo::new(
                100,
                BlockHash::from_slice(&[1u8; 32]).expect("hash"),
                1_700_000_000,
            )),
        )
        .await;

        let funding_outpoint = OutPoint {
            txid: funding_tx.txid(),
            vout: 0,
        };
        let spend_of = |change_address: &Address, change_amount: u64, sent: u64| Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: funding_outpoint,
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: sent,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        // First attempt: broadcast into the mempool, change comes back to us.
        let first_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let loser = spend_of(&first_change, 399_000, 600_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;

        let loser_change = OutPoint {
            txid: loser.txid(),
            vout: 1,
        };
        assert!(
            ctx.bip44_account().utxos.contains_key(&loser_change),
            "the first attempt's change is tracked while it is still live"
        );

        // Second attempt spends the same input and confirms in a block. The
        // first attempt can now never confirm.
        let second_change = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");
        let winner = spend_of(&second_change, 299_000, 700_000);
        ctx.check_transaction(
            &winner,
            TransactionContext::InBlock(BlockInfo::new(
                101,
                BlockHash::from_slice(&[2u8; 32]).expect("hash"),
                1_700_000_100,
            )),
        )
        .await;

        assert!(
            !ctx.bip44_account().utxos.contains_key(&loser_change),
            "the losing transaction's change must not survive as spendable money"
        );
        assert!(
            !ctx.bip44_account().transactions().contains_key(&loser.txid()),
            "the losing transaction's record must be dropped too"
        );

        // Only the winner's change remains, and it is the whole balance.
        let winner_change = OutPoint {
            txid: winner.txid(),
            vout: 1,
        };
        assert!(ctx.bip44_account().utxos.contains_key(&winner_change));
        // Without the sweep this is 698_000 — the loser's change is trusted
        // self-send change and lands in the confirmed bucket, so only the
        // exact total catches a regression.
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 299_000);
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 0);
    }

    /// Pooled funding spans account families — an asset lock draws from BIP44,
    /// BIP32 and the DashPay contact-receiving accounts at once — so the
    /// trusted-self-send check must be answered by the whole wallet, not by
    /// the single account that happens to hold the change. Here the only input
    /// belongs to the BIP32 account while the change lands on BIP44: the
    /// transaction is still entirely ours, and its change must be trusted.
    #[tokio::test]
    async fn test_self_send_change_is_trusted_when_parent_is_in_a_sibling_account() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // Fund the *BIP32* account, confirmed in a block.
        let bip32_xpub = ctx
            .wallet
            .accounts
            .standard_bip32_accounts
            .get(&ChildIndex::ZERO)
            .expect("BIP32 account")
            .account_xpub;
        let bip32_address = ctx
            .managed_wallet
            .first_bip32_managed_account_mut()
            .expect("BIP32 managed account")
            .next_receive_address(Some(&bip32_xpub))
            .expect("BIP32 receive address");

        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&bip32_address, 0..1, &[funding_value]);
        let block_context = TransactionContext::InBlock(BlockInfo::new(
            100,
            BlockHash::from_slice(&[7u8; 32]).expect("hash"),
            1_700_000_000,
        ));
        ctx.check_transaction(&funding_tx, block_context).await;
        assert_eq!(ctx.managed_wallet.balance.confirmed(), funding_value);

        // Change goes to the BIP44 account, which holds none of the inputs.
        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");

        let send_amount = 600_000u64;
        let fee = 1_000u64;
        let change_amount = funding_value - send_amount - fee;
        let spend_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: send_amount,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };

        let result = ctx.check_transaction(&spend_tx, TransactionContext::Mempool).await;
        assert!(result.is_relevant);

        let change_outpoint = OutPoint {
            txid: spend_tx.txid(),
            vout: 1,
        };
        let change_utxo =
            ctx.bip44_account().utxos.get(&change_outpoint).expect("change UTXO recorded");
        assert!(!change_utxo.is_confirmed);
        assert!(
            change_utxo.is_trusted,
            "change of a wallet-owned transfer must be trusted even when the spent \
             parent lives in a sibling account"
        );

        // And therefore it is confirmed, not unconfirmed, in the balance split.
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), 0);
        assert_eq!(ctx.managed_wallet.balance.confirmed(), change_amount);
    }

    /// Sibling of `test_self_send_change_in_mempool_lands_in_confirmed_balance`:
    /// a self-send change output is only trusted when the spent parent is
    /// itself final. `Utxo::is_trusted` mirrors Bitcoin Core's
    /// `CWalletTx::IsTrusted`, which is recursive: a 0-conf output is trusted
    /// only if every parent resolves to confirmed, InstantSend-locked, or
    /// trusted. Change spending an unconfirmed external parent must therefore
    /// stay in the unconfirmed bucket, otherwise non-final funds surface as
    /// confirmed/spendable and downstream asset locks get built on them.
    #[tokio::test]
    async fn test_self_send_change_with_unconfirmed_parent_is_not_trusted() {
        let mut ctx = TestWalletContext::new_random();
        let external_address = Address::p2pkh(
            &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
            Network::Testnet,
        );

        // Unconfirmed external funding UTXO: the parent stays in the mempool.
        let funding_value = 1_000_000u64;
        let funding_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[funding_value]);
        ctx.check_transaction(&funding_tx, TransactionContext::Mempool).await;
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 0);
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), funding_value);

        let change_address = ctx
            .managed_wallet
            .first_bip44_managed_account_mut()
            .expect("account")
            .next_change_address(Some(&ctx.xpub))
            .expect("change address");

        // Spend the still-unconfirmed funding UTXO: some out, the rest back
        // to ourselves as change, broadcast into the mempool.
        let send_amount = 600_000u64;
        let fee = 1_000u64;
        let change_amount = funding_value - send_amount - fee;
        let spend_tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_tx.txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: 0xffffffff,
                witness: dashcore::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: send_amount,
                    script_pubkey: external_address.script_pubkey(),
                },
                TxOut {
                    value: change_amount,
                    script_pubkey: change_address.script_pubkey(),
                },
            ],
            special_transaction_payload: None,
        };
        ctx.check_transaction(&spend_tx, TransactionContext::Mempool).await;

        let change_outpoint = OutPoint {
            txid: spend_tx.txid(),
            vout: 1,
        };
        let change_utxo =
            ctx.bip44_account().utxos.get(&change_outpoint).expect("change UTXO recorded");

        assert!(
            !change_utxo.is_trusted,
            "change spending an unconfirmed parent must not be trusted"
        );
        assert_eq!(
            ctx.managed_wallet.balance.confirmed(),
            0,
            "non-final funds must not be counted as confirmed"
        );
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), change_amount);
    }

    /// Sibling of `test_self_send_change_in_mempool_lands_in_confirmed_balance`:
    /// when the wallet receives a mempool payment but does not own any of the
    /// inputs, an output that happens to land on one of our addresses must
    /// remain in the unconfirmed bucket. The "self-send" carve-out only applies
    /// when at least one input is one of our own UTXOs.
    #[tokio::test]
    async fn test_external_mempool_payment_remains_unconfirmed() {
        let mut ctx = TestWalletContext::new_random();
        let payment_value = 250_000u64;
        let payment_tx = Transaction::dummy(&ctx.receive_address, 0..1, &[payment_value]);

        let result = ctx.check_transaction(&payment_tx, TransactionContext::Mempool).await;
        assert!(result.is_relevant);
        assert!(result.is_new_transaction);

        let utxo = ctx.first_utxo();
        assert!(!utxo.is_confirmed, "external mempool payment must stay unconfirmed");
        assert!(!utxo.is_trusted, "external payment is not a self-send change");
        assert_eq!(ctx.managed_wallet.balance.confirmed(), 0);
        assert_eq!(ctx.managed_wallet.balance.unconfirmed(), payment_value);
    }

    /// An imported account can discover a mempool child before its known parent's IS redelivery.
    #[tokio::test]
    async fn born_spent_attribution_runs_on_the_instant_send_backfill_branch() {
        use crate::wallet::managed_wallet_info::managed_account_operations::ManagedAccountOperations;
        let mut ctx = TestWalletContext::new_random();
        let account_type = AccountType::Standard {
            index: ChildIndex::new_const(1),
            standard_account_type: StandardAccountType::BIP44Account,
        };
        ctx.wallet.add_account(account_type, None).unwrap();
        let xpub =
            ctx.wallet.accounts.standard_bip44_accounts[&ChildIndex::new_const(1)].account_xpub;
        let mut preview =
            ManagedWalletInfo::from_wallet_with_name(&ctx.wallet, "preview".into(), 0);
        let account = preview.bip44_managed_account_at_index_mut(ChildIndex::new_const(1)).unwrap();
        let crate::ManagedAccountType::Standard {
            external_addresses,
            ..
        } = account.managed_account_type_mut()
        else {
            panic!("expected standard account");
        };
        let addresses: Vec<_> = (0..=30)
            .map(|index| {
                external_addresses
                    .generate_address_at_index(index, &KeySource::Public(xpub))
                    .unwrap()
                    .address
            })
            .collect();
        let address = &addresses[0];
        let mut funding = Transaction::dummy(&ctx.receive_address, 0..1, &[100_000]);
        funding.output.push(TxOut {
            value: 50_000,
            script_pubkey: address.script_pubkey(),
        });
        let first = ctx.check_transaction(&funding, TransactionContext::Mempool).await;
        assert_eq!(first.new_records.len(), 1);

        ctx.managed_wallet.add_managed_account(&ctx.wallet, account_type).unwrap();
        let mut spender = Transaction::dummy(&addresses[1], 1..2, &[40_000]);
        let outpoint = OutPoint::new(funding.txid(), 1);
        spender.input[0].previous_output = outpoint;
        spender.output.push(TxOut {
            value: 5_000,
            script_pubkey: addresses[30].script_pubkey(),
        });
        assert!(!ctx
            .managed_wallet
            .bip44_managed_account_at_index(ChildIndex::new_const(1))
            .unwrap()
            .contains_address(&addresses[30]));
        ctx.check_transaction(&spender, TransactionContext::Mempool).await;
        let account = ctx
            .managed_wallet
            .bip44_managed_account_at_index_mut(ChildIndex::new_const(1))
            .unwrap();
        assert!(account.contains_address(&addresses[30]));
        let original = account.transactions_mut().get_mut(&spender.txid()).unwrap();
        assert_eq!(original.net_amount, 45_000);
        original.set_fee(5_000);
        original.set_label("retained child".into()).unwrap();
        let original_output = original.output_details[0].clone();
        let result = ctx
            .check_transaction(
                &funding,
                TransactionContext::InstantSend(InstantLock {
                    txid: funding.txid(),
                    ..InstantLock::default()
                }),
            )
            .await;
        assert!(!result.is_new_transaction);
        assert_eq!(result.new_records.len(), 1);
        assert_eq!(result.new_records[0].account_type, account_type);
        let corrected = result.updated_records.iter().find(|r| r.txid == spender.txid()).unwrap();
        assert_eq!(corrected.net_amount, -5_000);
        assert_eq!(
            corrected.direction,
            crate::managed_account::transaction_record::TransactionDirection::Internal
        );
        assert_eq!(corrected.output_details.len(), 2);
        assert_eq!(corrected.output_details[0].role, original_output.role);
        assert_eq!(corrected.output_details[0].address, original_output.address);
        assert_eq!(corrected.output_details[0].value, original_output.value);
        assert_eq!(corrected.output_details[1].role, OutputRole::Received);
        assert_eq!(corrected.fee, Some(5_000));
        assert_eq!(corrected.label, "retained child");
        let stored = &ctx
            .managed_wallet
            .bip44_managed_account_at_index(ChildIndex::new_const(1))
            .unwrap()
            .transactions()[&spender.txid()];
        assert_eq!(stored.net_amount, corrected.net_amount);
        assert_eq!(stored.direction, corrected.direction);
        assert_eq!(stored.context, corrected.context);
        assert_eq!(stored.output_details[1].role, OutputRole::Received);
        assert_eq!(corrected.input_details.len(), 1);
        assert_eq!(corrected.context, TransactionContext::Mempool);
        assert!(!ctx
            .managed_wallet
            .bip44_managed_account_at_index(ChildIndex::new_const(1))
            .unwrap()
            .utxos
            .contains_key(&outpoint));
    }

    /// The first `count` receive addresses of the wallet's BIP44 account,
    /// derived from its xpub, past the window the wallet itself watches.
    fn bip44_receive_addresses(ctx: &TestWalletContext, count: u32) -> Vec<Address> {
        ctx.wallet
            .get_bip44_account(ChildIndex::ZERO)
            .expect("Should have BIP44 account")
            .derive_receive_addresses(0, count)
            .expect("Should derive")
    }

    /// A foreign-funded transaction paying `value` to each of `addresses`,
    /// spending a foreign outpoint unique to `seed`.
    fn paying(seed: u8, addresses: &[&Address], value: u64) -> Transaction {
        let mut tx = Transaction::dummy(addresses[0], seed..seed + 1, &[]);
        tx.output = addresses
            .iter()
            .map(|address| TxOut {
                value,
                script_pubkey: address.script_pubkey(),
            })
            .collect();
        tx
    }

    fn in_block(height: u32, byte: u8) -> TransactionContext {
        TransactionContext::InBlock(BlockInfo::new(
            height,
            BlockHash::from_slice(&[byte; 32]).unwrap(),
            1_700_000_000,
        ))
    }

    fn chain_locked(height: u32, byte: u8) -> TransactionContext {
        TransactionContext::InChainLockedBlock(BlockInfo::new(
            height,
            BlockHash::from_slice(&[byte; 32]).unwrap(),
            1_700_000_000,
        ))
    }

    fn owned_output_count(record: &TransactionRecord) -> usize {
        record
            .output_details
            .iter()
            .filter(|d| matches!(d.role, OutputRole::Received | OutputRole::Change))
            .count()
    }

    /// A transaction can own an output only a LATER transaction's window
    /// extension reveals. Re-applying it (a filter rescan re-delivers its
    /// block) credits the coin; the record must be corrected and reported as
    /// updated too, or every store built from emitted records drops the coin
    /// on its next load (dashpay/rust-dashcore#714).
    #[tokio::test]
    async fn test_redelivered_transaction_owning_a_newly_derived_output_is_updated() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 3 * gap as u32 + 2);

        // Pays index 1, 2*gap and 3*gap: the second is past the window even
        // after the first extends it to 1+gap.
        let early = paying(1, &[&addresses[1], &addresses[2 * gap], &addresses[3 * gap]], 40_000);
        let first = ctx.check_transaction(&early, in_block(100, 1)).await;
        assert_eq!(first.total_received, 40_000, "only index 1 is visible yet");

        // Uses index gap, which extends the window over index 2*gap.
        let later = paying(2, &[&addresses[gap]], 7_000);
        ctx.check_transaction(&later, in_block(101, 2)).await;
        assert!(!ctx.bip44_account().contains_address(&addresses[3 * gap]));

        // Using index 2*gap extends the window over 3*gap on the same delivery.
        let again = ctx.check_transaction(&early, in_block(100, 1)).await;
        assert!(!again.is_new_transaction);
        assert_eq!(again.total_received, 120_000);
        assert_eq!(again.updated_records.len(), 1, "the corrected record is re-emitted");
        let updated = &again.updated_records[0];
        assert_eq!(owned_output_count(updated), 3);
        assert_eq!(updated.net_amount, 120_000);
        assert_eq!(updated.direction, TransactionDirection::Incoming);
        assert_eq!(ctx.transaction(&early.txid()).net_amount, 120_000, "stored record");
        let credited = ctx.bip44_account().utxos.keys().filter(|o| o.txid == early.txid()).count();
        assert_eq!(credited, 3);

        // Nothing new to learn the third time: no event.
        let settled = ctx.check_transaction(&early, in_block(100, 1)).await;
        assert!(settled.updated_records.is_empty());
    }

    /// A transaction paying index 1, 1+gap, 1+2*gap and so on is recorded whole on first sight,
    /// each paid address is reported once and used, and a rescan finds nothing to correct.
    #[tokio::test]
    async fn test_transaction_owning_outputs_its_own_extension_derives_is_recorded_whole() {
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        for outputs in [3, 40] {
            let mut ctx = TestWalletContext::new_random();
            let addresses = bip44_receive_addresses(&ctx, ((outputs - 1) * gap + 2) as u32);
            let paid: Vec<&Address> = (0..outputs).map(|k| &addresses[1 + k * gap]).collect();
            let tx = paying(1, &paid, 40_000);
            let total = 40_000 * outputs as i64;

            let first = ctx.check_transaction(&tx, in_block(100, 1)).await;
            assert_eq!(first.total_received, total as u64);
            assert_eq!(first.new_records.len(), 1);
            assert_eq!(first.new_records[0].net_amount, total);
            assert_eq!(owned_output_count(&first.new_records[0]), outputs);
            assert_eq!(ctx.transaction(&tx.txid()).net_amount, total, "stored record");
            let credited = ctx.bip44_account().utxos.keys().filter(|o| o.txid == tx.txid()).count();
            assert_eq!(credited, outputs);
            for address in &paid[1..] {
                let reported: Vec<_> =
                    first.new_addresses.iter().filter(|d| &d.info.address == *address).collect();
                assert_eq!(reported.len(), 1, "derived once");
                assert!(reported[0].info.is_used(), "reported as the pool holds it");
            }

            let again = ctx.check_transaction(&tx, in_block(100, 1)).await;
            assert!(again.updated_records.is_empty());
        }
    }

    /// The same on the change chain: the far output is recorded as `Change`.
    #[tokio::test]
    async fn test_change_output_its_own_extension_derives_is_recorded_as_change() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_INTERNAL_GAP_LIMIT as usize;
        let change = ctx
            .wallet
            .get_bip44_account(ChildIndex::ZERO)
            .expect("Should have BIP44 account")
            .derive_change_addresses(0, gap as u32 + 2)
            .expect("Should derive");
        let tx = paying(1, &[&change[1], &change[gap + 1]], 40_000);

        let first = ctx.check_transaction(&tx, in_block(100, 1)).await;
        assert_eq!(first.total_received, 80_000);
        assert_eq!(first.new_records.len(), 1);
        let roles: Vec<_> = first.new_records[0].output_details.iter().map(|d| d.role).collect();
        assert_eq!(roles, [OutputRole::Change, OutputRole::Change]);

        let again = ctx.check_transaction(&tx, in_block(100, 1)).await;
        assert!(again.updated_records.is_empty());
    }

    /// One transaction paying more consecutive receive addresses than the gap
    /// window holds — a self-split, a batch payout to fresh invoices. The
    /// outputs to the first addresses extend the window over the rest, so
    /// the record emitted on first sight must already own every output, in
    /// every context, without waiting for the filter rescan to re-deliver
    /// the block.
    #[tokio::test]
    async fn test_transaction_paying_past_the_gap_window_is_recorded_whole() {
        let block = BlockInfo::new(500, BlockHash::from_slice(&[5u8; 32]).unwrap(), 1_700_000_000);
        for context in [
            TransactionContext::Mempool,
            TransactionContext::InBlock(block),
            TransactionContext::InChainLockedBlock(block),
        ] {
            let mut ctx = TestWalletContext::new_random();
            let addresses = bip44_receive_addresses(&ctx, DEFAULT_EXTERNAL_GAP_LIMIT * 2 + 5);
            let tx = paying(1, &addresses.iter().collect::<Vec<_>>(), 10_000);
            let total = 10_000 * addresses.len() as u64;

            let result = ctx.check_transaction(&tx, context.clone()).await;

            assert_eq!(result.total_received, total, "{context}: every output is ours");
            assert_eq!(result.new_records.len(), 1, "{context}");
            let record = &result.new_records[0];
            assert_eq!(owned_output_count(record), addresses.len(), "{context}: record");
            assert_eq!(record.net_amount, total as i64, "{context}: record net");
            assert_eq!(
                ctx.bip44_account().utxos.len(),
                addresses.len(),
                "{context}: every output is credited"
            );
            let new_scripts: BTreeSet<ScriptBuf> =
                result.new_addresses.iter().map(|d| d.info.address.script_pubkey()).collect();
            assert!(
                addresses[DEFAULT_EXTERNAL_GAP_LIMIT as usize..]
                    .iter()
                    .all(|a| new_scripts.contains(&a.script_pubkey())),
                "{context}: the window extension is reported for the filter rescan"
            );
        }
    }

    /// An account that matches a known transaction only at its InstantSend
    /// lock or its block records it as on first sight: whole, with every
    /// address the transaction pays marked used and the window extended.
    #[tokio::test]
    async fn test_backfill_at_a_lock_or_block_marks_paid_addresses_used() {
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        for block in [None, Some(in_block(100, 4)), Some(in_chain_locked_block(100, 4))] {
            let mut ctx = TestWalletContext::new_random();
            let addresses = bip44_receive_addresses(&ctx, 3 * gap as u32 + 2);
            let bip32_xpub =
                ctx.wallet.accounts.standard_bip32_accounts[&ChildIndex::ZERO].account_xpub;
            let bip32_address = ctx
                .managed_wallet
                .first_bip32_managed_account_mut()
                .expect("BIP32 account")
                .next_receive_address(Some(&bip32_xpub))
                .expect("BIP32 address");

            let tx = paying(1, &[&bip32_address, &addresses[2 * gap], &addresses[3 * gap]], 40_000);
            let mempool = ctx.check_transaction(&tx, TransactionContext::Mempool).await;
            assert_eq!(mempool.affected_accounts.len(), 1, "only BIP32 sees it in the mempool");

            ctx.check_transaction(&paying(2, &[&addresses[1]], 7_000), TransactionContext::Mempool)
                .await;
            ctx.check_transaction(
                &paying(3, &[&addresses[gap]], 7_000),
                TransactionContext::Mempool,
            )
            .await;
            let far =
                ctx.bip44_account().get_address_info(&addresses[2 * gap]).expect("far address");
            assert!(!far.is_used());
            assert!(!ctx.bip44_account().contains_address(&addresses[3 * gap]));

            let context = block.unwrap_or_else(|| {
                TransactionContext::InstantSend(InstantLock {
                    txid: tx.txid(),
                    ..InstantLock::default()
                })
            });
            let result = ctx.check_transaction(&tx, context.clone()).await;
            assert!(!result.is_new_transaction);
            assert_eq!(result.new_records.len(), 1, "BIP44 backfills a record at {context}");
            let record = &result.new_records[0];
            assert_eq!(owned_output_count(record), 2, "the record holds both outputs at {context}");
            let credited = ctx.bip44_account().utxos.keys().filter(|o| o.txid == tx.txid()).count();
            assert_eq!(credited, 2, "{context}");

            let account = ctx.bip44_account();
            for index in [2 * gap, 3 * gap] {
                let info = account.get_address_info(&addresses[index]).expect("paid address");
                assert!(info.is_used(), "the backfilled transaction pays index {index}");
            }
            assert!(account.contains_address(&addresses[3 * gap + 1]), "the window extends");
            assert!(
                result.new_addresses.iter().any(|d| d.info.address == addresses[3 * gap + 1]),
                "the extension is reported with the backfilled record"
            );
        }
    }

    /// A late lock on a mined transaction that only a spend-only record holds is stale: an
    /// account that matches it only now is not backfilled with an `InstantSend` context.
    #[tokio::test]
    async fn test_late_lock_on_a_mined_spend_backfills_nothing() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let bip32_xpub =
            ctx.wallet.accounts.standard_bip32_accounts[&ChildIndex::ZERO].account_xpub;
        let bip32_address = ctx
            .managed_wallet
            .first_bip32_managed_account_mut()
            .expect("BIP32 account")
            .next_receive_address(Some(&bip32_xpub))
            .expect("BIP32 address");

        let funding = paying(1, &[&bip32_address], 50_000);
        ctx.check_transaction(&funding, chain_locked(1, 1)).await;
        let mut spend = paying(2, &[&addresses[2 * gap]], 40_000);
        spend.input[0].previous_output = OutPoint {
            txid: funding.txid(),
            vout: 0,
        };
        let mined = ctx.check_transaction(&spend, chain_locked(2, 2)).await;
        assert_eq!(mined.affected_accounts.len(), 1, "only BIP32 sees the spend in its block");

        ctx.check_transaction(&paying(3, &[&addresses[1]], 7_000), TransactionContext::Mempool)
            .await;
        ctx.check_transaction(&paying(4, &[&addresses[gap]], 7_000), TransactionContext::Mempool)
            .await;
        assert!(ctx.bip44_account().contains_address(&addresses[2 * gap]));

        let lock = TransactionContext::InstantSend(InstantLock {
            txid: spend.txid(),
            ..InstantLock::default()
        });
        let result = ctx.check_transaction(&spend, lock).await;
        assert!(result.new_records.is_empty(), "a mined transaction takes no lock-only record");
        assert!(!ctx.bip44_account().transactions().contains_key(&spend.txid()));
    }

    /// The same late recognition on a transaction we funded: its first record
    /// filed the far output as a payment to someone else (`Sent`), so the
    /// correction flips the role, and the record turns from a payment into
    /// a transfer between our own addresses.
    #[tokio::test]
    async fn test_redelivered_spend_whose_far_output_is_ours_becomes_internal() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let funding = paying(1, &[&addresses[0]], 100_000);
        ctx.check_transaction(&funding, in_block(100, 1)).await;

        let mut spend = paying(0, &[&addresses[2 * gap]], 60_000);
        spend.input[0].previous_output = OutPoint::new(funding.txid(), 0);
        spend.output.push(TxOut {
            value: 39_000,
            script_pubkey: addresses[1].script_pubkey(),
        });
        let first = ctx.check_transaction(&spend, in_block(101, 2)).await;
        let record = &first.new_records[0];
        assert_eq!(record.direction, TransactionDirection::Outgoing);
        assert_eq!(record.net_amount, -61_000);

        ctx.check_transaction(&paying(3, &[&addresses[gap]], 7_000), in_block(102, 3)).await;
        let again = ctx.check_transaction(&spend, in_block(101, 2)).await;

        assert_eq!(again.updated_records.len(), 1);
        let updated = &again.updated_records[0];
        assert_eq!(updated.output_details[0].role, OutputRole::Received);
        assert_eq!(updated.direction, TransactionDirection::Internal);
        assert_eq!(updated.net_amount, -1_000);
        assert!(ctx.bip44_account().utxos.contains_key(&OutPoint::new(spend.txid(), 0)));
    }

    fn in_chain_locked_block(height: u32, byte: u8) -> TransactionContext {
        TransactionContext::InChainLockedBlock(BlockInfo::new(
            height,
            BlockHash::from_slice(&[byte; 32]).unwrap(),
            1_700_000_000,
        ))
    }

    /// A rescan of a block below the wallet's last ChainLock re-delivers a
    /// finalized transaction. The output a later extension revealed must
    /// still be credited, and the record corrected and reported, rebuilt
    /// from its summary when it was pruned.
    #[tokio::test]
    async fn test_redelivered_finalized_transaction_owning_a_newly_derived_output_is_credited() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 3 * gap as u32 + 2);

        let early = paying(1, &[&addresses[1], &addresses[2 * gap], &addresses[3 * gap]], 40_000);
        let first = ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        assert_eq!(first.total_received, 40_000, "only index 1 is visible yet");
        let later = paying(2, &[&addresses[gap]], 7_000);
        ctx.check_transaction(&later, in_chain_locked_block(101, 2)).await;
        assert!(!ctx.bip44_account().contains_address(&addresses[3 * gap]));

        let again = ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        let credited = ctx.bip44_account().utxos.keys().filter(|o| o.txid == early.txid()).count();
        assert_eq!(credited, 3);
        assert_eq!(ctx.managed_wallet.balance.total(), 127_000);
        assert_eq!(again.updated_records.len(), 1, "the corrected record is re-emitted");
        let updated = &again.updated_records[0];
        assert_eq!(owned_output_count(updated), 3);
        assert_eq!(updated.net_amount, 120_000);
        assert_eq!(updated.direction, TransactionDirection::Incoming);
        assert!(updated.context.is_chain_locked());
        #[cfg(feature = "keep-finalized-transactions")]
        assert_eq!(ctx.transaction(&early.txid()).net_amount, 120_000, "stored record");

        let settled = ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        assert!(settled.updated_records.is_empty());
        assert_eq!(ctx.managed_wallet.balance.total(), 127_000);
    }

    /// A foreign-funded asset lock whose credit outputs pay `value` to each of `addresses`.
    fn asset_lock_paying(seed: u8, addresses: &[&Address], value: u64) -> Transaction {
        let mut tx = paying(seed, addresses, value);
        tx.version = 3;
        let credit_outputs = mem::take(&mut tx.output);
        tx.special_transaction_payload =
            Some(TransactionPayload::AssetLockPayloadType(AssetLockPayload {
                version: 1,
                credit_outputs,
            }));
        tx
    }

    /// The same cascade on a keys-only account: its window advances over every key the
    /// finalized transaction pays on one re-delivery.
    #[tokio::test]
    async fn test_redelivered_finalized_transaction_advances_a_keys_account_over_every_key() {
        fn identity(ctx: &TestWalletContext) -> &ManagedCoreKeysAccount {
            ctx.managed_wallet.identity_registration_managed_account().expect("identity account")
        }
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_SPECIAL_GAP_LIMIT;
        let account = ctx.wallet.accounts.identity_registration.as_ref().expect("identity account");
        let keys: Vec<Address> = (0..3 * gap + 2)
            .map(|index| account.derive_address_at(AddressPoolType::Absent, index, None).unwrap())
            .collect();
        let gap = gap as usize;

        let early = asset_lock_paying(1, &[&keys[1], &keys[2 * gap], &keys[3 * gap]], 40_000);
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        #[cfg(not(feature = "keep-finalized-transactions"))]
        {
            assert!(identity(&ctx).transaction_is_finalized(&early.txid()));
            assert!(!identity(&ctx).transactions().contains_key(&early.txid()));
        }
        let later = asset_lock_paying(2, &[&keys[gap]], 7_000);
        ctx.check_transaction(&later, in_chain_locked_block(101, 2)).await;
        let second = identity(&ctx).get_address_info(&keys[2 * gap]).expect("watched");
        assert!(!second.is_used());
        assert!(!identity(&ctx).contains_address(&keys[3 * gap]));

        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        let third = identity(&ctx).get_address_info(&keys[3 * gap]).expect("derived");
        assert!(third.is_used(), "the re-delivered transaction pays index {}", 3 * gap);
        assert!(identity(&ctx).contains_address(&keys[3 * gap + 1]));
    }

    /// A host that keeps only the emitted records, and on load restores the
    /// coins they own, must find the coin a rescan's finalized re-delivery
    /// credited (dashpay/rust-dashcore#714).
    #[tokio::test]
    async fn test_store_built_from_emitted_records_keeps_a_rescan_credit_across_a_restart() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let early = paying(1, &[&addresses[1], &addresses[2 * gap]], 40_000);
        let later = paying(2, &[&addresses[gap]], 7_000);

        let mut store: BTreeMap<(AccountType, Txid), TransactionRecord> = BTreeMap::new();
        for (tx, context) in [
            (&early, in_chain_locked_block(100, 1)),
            (&later, in_chain_locked_block(101, 2)),
            (&early, in_chain_locked_block(100, 1)),
        ] {
            let result = ctx.check_transaction(tx, context).await;
            for record in result.new_records.into_iter().chain(result.updated_records) {
                store.insert((record.account_type, record.txid), record);
            }
        }
        assert_eq!(ctx.managed_wallet.balance.total(), 87_000);

        let spent: BTreeSet<OutPoint> = store
            .values()
            .flat_map(|record| &record.transaction.input)
            .map(|input| input.previous_output)
            .collect();
        let coins: Vec<Utxo> = store
            .values()
            .flat_map(|record| {
                record
                    .output_details
                    .iter()
                    .filter(|d| matches!(d.role, OutputRole::Received | OutputRole::Change))
                    .map(move |d| {
                        let outpoint = OutPoint::new(record.txid, d.index);
                        let txout = record.transaction.output[d.index as usize].clone();
                        let address = d.address.clone().expect("owned output has an address");
                        let height = record.height().unwrap_or(0);
                        let mut utxo = Utxo::new(outpoint, txout, address, height, false);
                        utxo.is_confirmed = true;
                        utxo
                    })
            })
            .filter(|utxo| !spent.contains(&utxo.outpoint))
            .collect();

        let mut restarted = ManagedWalletInfo::from_wallet_with_name(&ctx.wallet, "R".into(), 0);
        let unmatched = restarted.restore_utxos(&ctx.wallet, coins).expect("restore");
        assert!(unmatched.is_empty());
        restarted.update_balance();
        let far = OutPoint::new(early.txid(), 1);
        assert!(
            restarted.first_bip44_managed_account().unwrap().utxos.contains_key(&far),
            "the late coin survives the restart"
        );
        assert_eq!(restarted.balance.total(), 87_000);
    }

    /// The summary a pruned record leaves persists with the account: a
    /// reloaded account still rebuilds and emits the record a rescan
    /// corrects. An account saved as JSON before summaries were kept loads
    /// too, and its finalized txids still get the late coin, though not the
    /// record.
    #[cfg(not(feature = "keep-finalized-transactions"))]
    #[tokio::test]
    async fn test_reloaded_account_rebuilds_the_pruned_record_a_rescan_corrects() {
        type Reload = fn(&ManagedCoreFundsAccount) -> ManagedCoreFundsAccount;
        let json: Reload =
            |account| serde_json::from_str(&serde_json::to_string(account).unwrap()).unwrap();
        let bincode: Reload = |account| {
            let config = bincode::config::standard();
            let bytes = bincode::serde::encode_to_vec(account, config).unwrap();
            bincode::serde::decode_from_slice(&bytes, config).unwrap().0
        };
        let without_summaries: Reload = |account| {
            let mut value = serde_json::to_value(account).unwrap();
            let keys = value["keys"].as_object_mut().unwrap();
            assert!(keys.remove("finalized_summaries").is_some());
            serde_json::from_value(value).unwrap()
        };

        for (format, reload, has_summary) in
            [("json", json, true), ("bincode", bincode, true), ("legacy", without_summaries, false)]
        {
            let mut ctx = TestWalletContext::new_random();
            let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
            let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
            let early = paying(1, &[&addresses[1], &addresses[2 * gap]], 40_000);
            ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
            let account = ctx.managed_wallet.first_bip44_managed_account_mut().unwrap();
            assert!(!account.transactions().contains_key(&early.txid()), "pruned");
            *account = reload(account);
            assert!(ctx.bip44_account().transaction_is_finalized(&early.txid()), "{format}");

            let later = paying(2, &[&addresses[gap]], 7_000);
            ctx.check_transaction(&later, in_chain_locked_block(101, 2)).await;
            let again = ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;

            assert_eq!(ctx.managed_wallet.balance.total(), 87_000, "{format}");
            if has_summary {
                assert_eq!(again.updated_records.len(), 1, "{format}");
                assert_eq!(owned_output_count(&again.updated_records[0]), 2, "{format}");
                assert_eq!(again.updated_records[0].net_amount, 80_000, "{format}");
            } else {
                assert!(again.updated_records.is_empty(), "{format}");
            }
        }

        // A legacy account confirms before marking its addresses used: one cascade step per
        // re-delivery, and each coin is credited once.
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 3 * gap as u32 + 1);
        let early = paying(1, &[&addresses[1], &addresses[2 * gap], &addresses[3 * gap]], 40_000);
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        let account = ctx.managed_wallet.first_bip44_managed_account_mut().unwrap();
        *account = without_summaries(account);
        let later = paying(2, &[&addresses[gap]], 7_000);
        ctx.check_transaction(&later, in_chain_locked_block(101, 2)).await;
        for (coins, total) in [(2, 87_000), (3, 127_000), (3, 127_000)] {
            ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
            let credited =
                ctx.bip44_account().utxos.keys().filter(|o| o.txid == early.txid()).count();
            assert_eq!((credited, ctx.managed_wallet.balance.total()), (coins, total));
        }
    }

    /// Whether a finalized re-delivery's output is new follows from what its
    /// record owned, not from its address being unused: another payment to
    /// the late address before the rescan must not cost the coin.
    #[tokio::test]
    async fn test_redelivered_finalized_transaction_credits_a_late_output_another_payment_used() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let early = paying(1, &[&addresses[1], &addresses[2 * gap]], 40_000);
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        ctx.check_transaction(&paying(2, &[&addresses[gap]], 7_000), in_chain_locked_block(101, 2))
            .await;
        ctx.check_transaction(
            &paying(3, &[&addresses[2 * gap]], 5_000),
            in_chain_locked_block(102, 3),
        )
        .await;

        // Delivered as `InBlock`, as below another wallet's lower ChainLock.
        let again = ctx.check_transaction(&early, in_block(100, 1)).await;
        assert!(ctx.bip44_account().utxos.contains_key(&OutPoint::new(early.txid(), 1)));
        assert_eq!(ctx.managed_wallet.balance.total(), 40_000 + 40_000 + 7_000 + 5_000);
        assert_eq!(again.updated_records.len(), 1);
        assert_eq!(again.updated_records[0].net_amount, 80_000);
        assert!(again.updated_records[0].context.is_chain_locked());
    }

    /// A late output's coin that an unsettled transaction already spends is
    /// held under that spend, whether a late input or a finalized
    /// re-delivery makes the record own it, so a fork dropping the spend
    /// gives it back.
    #[tokio::test]
    async fn test_late_owned_output_spent_by_a_reorged_transaction_comes_back() {
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;

        // A late input makes the record own it.
        let mut ctx = TestWalletContext::new_random();
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let funding = paying(4, &[&addresses[3]], 100_000);
        let mut spend = paying(0, &[&addresses[1], &addresses[2 * gap]], 30_000);
        spend.input[0].previous_output = OutPoint::new(funding.txid(), 0);
        ctx.check_transaction(&spend, in_block(101, 2)).await;
        ctx.check_transaction(&paying(3, &[&addresses[gap]], 7_000), in_block(102, 3)).await;
        let far = OutPoint::new(spend.txid(), 1);
        let mut child = paying(9, &[&addresses[5]], 1_000);
        child.input[0].previous_output = far;
        ctx.check_transaction(&child, in_block(103, 4)).await;
        ctx.check_transaction(&funding, in_block(100, 1)).await;
        ctx.managed_wallet.truncate_above(102).expect("truncate");
        assert!(ctx.bip44_account().utxos.contains_key(&far), "late input");
        assert_eq!(ctx.managed_wallet.balance.total(), 30_000 + 30_000 + 7_000);
        ctx.managed_wallet.apply_chain_lock(ChainLock::dummy(102));
        ctx.check_transaction(&spend, in_chain_locked_block(101, 2)).await;
        assert_eq!(ctx.managed_wallet.balance.total(), 30_000 + 30_000 + 7_000);

        // A finalized re-delivery makes it own it.
        let mut ctx = TestWalletContext::new_random();
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let early = paying(1, &[&addresses[1], &addresses[2 * gap]], 40_000);
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        ctx.check_transaction(&paying(2, &[&addresses[gap]], 7_000), in_chain_locked_block(101, 2))
            .await;
        ctx.managed_wallet.apply_chain_lock(ChainLock::dummy(101));
        let far = OutPoint::new(early.txid(), 1);
        let mut child = paying(9, &[&addresses[5]], 1_000);
        child.input[0].previous_output = far;
        ctx.check_transaction(&child, in_block(102, 3)).await;
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        ctx.managed_wallet.truncate_above(101).expect("truncate");
        assert!(ctx.bip44_account().utxos.contains_key(&far), "finalized re-delivery");
        assert_eq!(ctx.managed_wallet.balance.total(), 40_000 + 40_000 + 7_000);
    }

    /// A late input that makes a mined spender's record own a late output
    /// takes its coin in: a finalized re-delivery credits only outputs the
    /// record, or the summary finality pruned it to, does not own yet. The
    /// spender is either finalized on arrival or chainlocked later.
    #[tokio::test]
    async fn test_mined_spender_output_is_credited_when_a_late_input_relabels_it() {
        for chainlocked_on_arrival in [true, false] {
            let mut ctx = TestWalletContext::new_random();
            let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
            let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
            let mined = |height, byte| match chainlocked_on_arrival {
                true => in_chain_locked_block(height, byte),
                false => in_block(height, byte),
            };
            let funding = paying(4, &[&addresses[3]], 100_000);
            let mut spend = paying(0, &[&addresses[1], &addresses[2 * gap]], 30_000);
            spend.input[0].previous_output = OutPoint::new(funding.txid(), 0);
            ctx.check_transaction(&spend, mined(101, 2)).await;
            ctx.check_transaction(&paying(3, &[&addresses[gap]], 7_000), mined(102, 3)).await;
            ctx.check_transaction(&funding, mined(100, 1)).await;
            ctx.managed_wallet.apply_chain_lock(ChainLock::dummy(102));
            let other = paying(5, &[&addresses[2 * gap]], 1_000);
            ctx.check_transaction(&other, in_chain_locked_block(103, 4)).await;

            ctx.check_transaction(&spend, in_chain_locked_block(101, 2)).await;
            let far = OutPoint::new(spend.txid(), 1);
            assert!(ctx.bip44_account().utxos.contains_key(&far), "{chainlocked_on_arrival}");
            assert_eq!(ctx.managed_wallet.balance.total(), 30_000 + 30_000 + 7_000 + 1_000);
        }
    }

    /// A reload rebuilds the spent marks from the records it holds, so a
    /// pruned spender's are gone, and finality has pruned its observed spend.
    /// A rescan re-delivering the funding transaction credits its late output
    /// again; re-delivering the finalized spender must spend it again.
    #[tokio::test]
    async fn test_redelivered_finalized_spender_spends_a_late_output_a_reload_forgot() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let early = paying(1, &[&addresses[1], &addresses[2 * gap]], 40_000);
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        let far = OutPoint::new(early.txid(), 1);
        let mut spend = paying(0, &[&addresses[2]], 39_000);
        spend.input[0].previous_output = far;
        ctx.check_transaction(&spend, in_chain_locked_block(101, 2)).await;
        ctx.managed_wallet.note_chain_lock_height(101);
        ctx.managed_wallet.update_synced_height(101);
        let snapshot = serde_json::to_string(ctx.bip44_account()).unwrap();
        *ctx.managed_wallet.first_bip44_managed_account_mut().unwrap() =
            serde_json::from_str(&snapshot).unwrap();

        let later = paying(3, &[&addresses[gap]], 7_000);
        ctx.check_transaction(&later, in_chain_locked_block(102, 3)).await;
        ctx.check_transaction(&early, in_chain_locked_block(100, 1)).await;
        ctx.check_transaction(&spend, in_chain_locked_block(101, 2)).await;

        assert!(!ctx.bip44_account().utxos.contains_key(&far));
        assert_eq!(ctx.managed_wallet.balance.total(), 40_000 + 39_000 + 7_000);
    }

    /// A late input can file a finalized spender's late-derived output as
    /// ours before any re-delivery: the re-delivery that follows must still
    /// credit its coin, though the roles no longer change.
    #[tokio::test]
    async fn test_redelivered_finalized_spender_credits_an_output_its_late_input_relabelled() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_EXTERNAL_GAP_LIMIT as usize;
        let addresses = bip44_receive_addresses(&ctx, 2 * gap as u32 + 1);
        let funding = paying(4, &[&addresses[3]], 100_000);
        let mut spend = paying(0, &[&addresses[1], &addresses[2 * gap]], 30_000);
        spend.input[0].previous_output = OutPoint::new(funding.txid(), 0);
        ctx.check_transaction(&spend, in_chain_locked_block(101, 2)).await;
        let later = paying(3, &[&addresses[gap]], 7_000);
        ctx.check_transaction(&later, in_chain_locked_block(102, 3)).await;
        ctx.check_transaction(&funding, in_chain_locked_block(100, 1)).await;

        ctx.check_transaction(&spend, in_chain_locked_block(101, 2)).await;
        assert!(ctx.bip44_account().utxos.contains_key(&OutPoint::new(spend.txid(), 1)));
        assert_eq!(ctx.managed_wallet.balance.total(), 30_000 + 30_000 + 7_000);
    }

    /// A late input's correction and a rescan's re-delivery must give a
    /// CoinJoin account's internal output the same role, or the re-delivery
    /// rewrites it and reports a correction that changes nothing.
    #[tokio::test]
    async fn test_coinjoin_internal_output_keeps_its_role_across_a_late_input_and_a_rescan() {
        let mut ctx = TestWalletContext::new_random();
        let gap = DEFAULT_COINJOIN_GAP_LIMIT;
        let account = &ctx.wallet.accounts.coinjoin_accounts[&ChildIndex::ZERO];
        let external = account.derive_receive_addresses(0, 2).unwrap();
        let internal = account.derive_change_addresses(0, 2 * gap).unwrap();
        let (near, far) = (&internal[gap as usize - 1], &internal[2 * gap as usize - 1]);
        fn coinjoin(ctx: &TestWalletContext) -> &ManagedCoreFundsAccount {
            ctx.managed_wallet.first_coinjoin_managed_account().unwrap()
        }
        assert!(coinjoin(&ctx).contains_address(near));
        assert!(!coinjoin(&ctx).contains_address(far));

        let funding = paying(1, &[&external[1]], 100_000);
        let mut spend = paying(0, &[&external[0], far], 40_000);
        spend.input[0].previous_output = OutPoint::new(funding.txid(), 0);
        ctx.check_transaction(&spend, in_block(101, 2)).await;
        ctx.check_transaction(&paying(3, &[near], 7_000), in_block(102, 3)).await;
        assert!(coinjoin(&ctx).contains_address(far));

        let late = ctx.check_transaction(&funding, in_block(100, 1)).await;
        assert_eq!(late.updated_records.len(), 1, "the late input corrects the spend");
        let corrected = late.updated_records[0].clone();
        assert_eq!(owned_output_count(&corrected), 2);

        let again = ctx.check_transaction(&spend, in_block(101, 2)).await;
        assert!(again.updated_records.is_empty(), "the rescan learns nothing new");
        let roles =
            |r: &TransactionRecord| r.output_details.iter().map(|d| d.role).collect::<Vec<_>>();
        assert_eq!(roles(&coinjoin(&ctx).transactions()[&spend.txid()]), roles(&corrected));
    }

    /// Outputs adding up past `MAX_MONEY` make a transaction invalid, so the
    /// wallet records nothing for it.
    #[tokio::test]
    async fn test_outputs_beyond_max_money_are_refused() {
        for (values, accepted) in [
            (&[MAX_MONEY][..], true),
            (&[MAX_MONEY + 1][..], false),
            (&[MAX_MONEY, MAX_MONEY][..], false),
            (&[u64::MAX, 1][..], false),
        ] {
            for context in [TransactionContext::Mempool, in_block(100, 1)] {
                let mut ctx = TestWalletContext::new_random();
                let mut tx = paying(1, &[&ctx.receive_address], 0);
                tx.output = values
                    .iter()
                    .map(|&value| TxOut {
                        value,
                        script_pubkey: ctx.receive_address.script_pubkey(),
                    })
                    .collect();
                let result = ctx.check_transaction(&tx, context).await;
                assert_eq!(result.is_relevant, accepted, "{values:?}");
                assert_eq!(ctx.bip44_account().transactions().contains_key(&tx.txid()), accepted);
                assert_eq!(ctx.bip44_account().utxos.is_empty(), !accepted);
            }
        }
    }

    /// Spending coins worth more than `MAX_MONEY` makes a transaction
    /// invalid, so the wallet keeps the coins and records nothing for it.
    #[tokio::test]
    async fn test_spending_coins_beyond_max_money_is_refused() {
        let mut ctx = TestWalletContext::new_random();
        let addresses = bip44_receive_addresses(&ctx, 2);
        let first = paying(1, &[&addresses[0]], MAX_MONEY);
        let second = paying(2, &[&addresses[1]], MAX_MONEY);
        ctx.check_transaction(&first, in_block(100, 1)).await;
        ctx.check_transaction(&second, in_block(100, 1)).await;

        let foreign = TestWalletContext::new_random().receive_address;
        let mut spend = paying(3, &[&foreign], 1_000);
        spend.input[0].previous_output = OutPoint::new(first.txid(), 0);
        let mut input = spend.input[0].clone();
        input.previous_output = OutPoint::new(second.txid(), 0);
        spend.input.push(input);
        let result = ctx.check_transaction(&spend, in_block(101, 2)).await;

        assert!(!result.is_relevant);
        assert!(!ctx.bip44_account().transactions().contains_key(&spend.txid()));
        assert_eq!(ctx.bip44_account().utxos.len(), 2);
        assert_eq!(ctx.managed_wallet.balance.total(), 2 * MAX_MONEY);
    }

    /// A coin that two accounts track counts once per account toward
    /// `MAX_MONEY`, so spending it is accepted.
    #[tokio::test]
    async fn test_spending_a_coin_two_accounts_track_is_accepted() {
        let mut ctx = TestWalletContext::new_random();
        let second = AccountType::Standard {
            index: ChildIndex::new_const(1),
            standard_account_type: StandardAccountType::BIP44Account,
        };
        ctx.managed_wallet.add_managed_account_from_xpub(second, ctx.xpub).unwrap();
        let funding = paying(1, &[&ctx.receive_address], MAX_MONEY / 2 + 1);
        let funded = ctx.check_transaction(&funding, in_block(100, 1)).await;
        assert_eq!(funded.affected_accounts.len(), 2);

        let foreign = TestWalletContext::new_random().receive_address;
        let mut spend = paying(2, &[&foreign], 1_000);
        spend.input[0].previous_output = OutPoint::new(funding.txid(), 0);
        let result = ctx.check_transaction(&spend, in_block(101, 2)).await;

        assert_eq!(result.affected_accounts.len(), 2);
        assert!(ctx.bip44_account().utxos.is_empty());
    }

    /// A funding transaction arriving after its spender adds no input that
    /// would take the spender's inputs past `MAX_MONEY`.
    #[tokio::test]
    async fn test_late_input_beyond_max_money_is_not_attributed() {
        let mut ctx = TestWalletContext::new_random();
        let addresses = bip44_receive_addresses(&ctx, 2);
        let early = paying(1, &[&addresses[0]], MAX_MONEY);
        let late = paying(2, &[&addresses[1]], MAX_MONEY);
        ctx.check_transaction(&early, in_block(100, 1)).await;

        let foreign = TestWalletContext::new_random().receive_address;
        let mut spend = paying(3, &[&foreign], 1_000);
        spend.input[0].previous_output = OutPoint::new(early.txid(), 0);
        let mut input = spend.input[0].clone();
        input.previous_output = OutPoint::new(late.txid(), 0);
        spend.input.push(input);
        ctx.check_transaction(&spend, in_block(101, 2)).await;
        ctx.check_transaction(&late, in_block(102, 3)).await;

        let record = ctx.transaction(&spend.txid());
        assert_eq!(record.input_details.len(), 1);
        assert_eq!(record.net_amount, -(MAX_MONEY as i64));
    }
}
