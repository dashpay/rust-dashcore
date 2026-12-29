//! Comprehensive test suite for the key-wallet library
//!
//! This module contains exhaustive tests for all functionality.

mod account_tests;

mod balance_tests;

mod address_reservation_tests;

mod advanced_transaction_tests;

mod backup_restore_tests;

mod dashpay_contact_gap_limit_tests;

mod edge_case_tests;

mod finality_floor_tests;

mod integration_tests;

mod keep_finalized_transactions_tests;

mod loser_sweep_credit_tests;

mod locked_outpoints_tests;

mod managed_account_collection_tests;

mod masternode_key_tests;

mod observed_spent_outpoints_tests;

mod provider_key_derivation_tests;

mod restore_utxos_tests;

mod special_transaction_matching_tests;

mod special_transaction_tests;

mod synced_height_tests;

mod transaction_tests;

mod truncate_above_tests;

mod spent_outpoints_tests;

mod synced_checkpoint_tests;

mod unit_variant_wallet_tests;

mod wallet_tests;
