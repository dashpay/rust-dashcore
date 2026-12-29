//! Shared wallet/logging helpers for integration tests.

use key_wallet::ChildIndex;
use std::collections::BTreeSet;
use std::env;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use key_wallet::bip32::{DerivationPath, ExtendedPrivKey};
use key_wallet::managed_account::managed_account_trait::ManagedAccountTrait;
use key_wallet::managed_account::managed_account_type::ManagedAccountType;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::Mnemonic;
use key_wallet_manager::{WalletId, WalletManager};
use serde_json::{json, Value};
use tokio::sync::RwLock;
use tracing::level_filters::LevelFilter;

use crate::logging::{init_logging, LogFileConfig, LoggingConfig, LoggingGuard};
use crate::Network;

/// Account creation options for tests: a single standard BIP44 account 0.
pub fn default_test_account_options() -> WalletAccountCreationOptions {
    WalletAccountCreationOptions::SpecificAccounts(
        BTreeSet::from([ChildIndex::ZERO]),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        None,
    )
}

/// Create a test wallet from a BIP39 mnemonic.
pub fn create_test_wallet(
    mnemonic: &str,
    network: Network,
) -> (Arc<RwLock<WalletManager<ManagedWalletInfo>>>, WalletId) {
    let mut wallet_manager = WalletManager::<ManagedWalletInfo>::new(network);
    let wallet_id = wallet_manager
        .create_wallet_from_mnemonic(mnemonic, 0, default_test_account_options())
        .expect("Failed to create wallet from mnemonic");
    (Arc::new(RwLock::new(wallet_manager)), wallet_id)
}

/// Return the next unused BIP44 account-0 external address from the wallet.
pub async fn next_unused_receive_address(
    wallet: &Arc<RwLock<WalletManager<ManagedWalletInfo>>>,
    wallet_id: &WalletId,
) -> dashcore::Address {
    let wallet_read = wallet.read().await;
    let wallet_info = wallet_read.get_wallet_info(wallet_id).expect("Wallet info not found");
    let account = wallet_info
        .accounts()
        .standard_bip44_accounts
        .get(&ChildIndex::ZERO)
        .expect("BIP44 account 0 not found");
    let ManagedAccountType::Standard {
        external_addresses,
        ..
    } = account.managed_account_type()
    else {
        panic!("Account 0 is not a Standard account type");
    };
    external_addresses
        .unused_addresses()
        .into_iter()
        .next()
        .expect("No unused receive address available")
}

/// Makes the wallet `name` over a node's wallet RPCs with the keys of account 0 of `mnemonic`, which
/// may be as old as the chain. `rpc` returns the result of a call.
pub async fn create_account_wallet(
    name: &str,
    mnemonic: &str,
    load_on_startup: bool,
    mut rpc: impl AsyncFnMut(&'static str, Vec<Value>) -> Value,
) -> Result<(), String> {
    let account = account_key(mnemonic)?;
    let (blank, descriptors) = (true, true);
    let create = json!([name, false, blank, "", false, descriptors, load_on_startup]);
    rpc("createwallet", create.as_array().cloned().unwrap_or_default()).await;
    let mut requests = Vec::new();
    for change in [0, 1] {
        let text = format!("pkh({account}/{change}/*)");
        let info = rpc("getdescriptorinfo", vec![json!(text)]).await;
        let sum = info["checksum"].as_str().ok_or_else(|| format!("no checksum in {info}"))?;
        requests.push(json!({
            "desc": format!("{text}#{sum}"),
            "active": true,
            "internal": change == 1,
            "range": [0, 19],
            "timestamp": 0,
        }));
    }
    let answers = rpc("importdescriptors", vec![Value::from(requests)]).await;
    let is_ok = |answer: &Value| answer["success"] == json!(true);
    match answers.as_array().is_some_and(|answers| answers.iter().all(is_ok)) {
        true => Ok(()),
        false => Err(format!("importdescriptors failed: {answers}")),
    }
}

/// The secret key of `m/44'/1'/0'`.
fn account_key(mnemonic: &str) -> Result<String, String> {
    let seed = Mnemonic::from_phrase(mnemonic).map_err(|e| format!("mnemonic: {e}"))?.to_seed("");
    let path = DerivationPath::from_str("m/44'/1'/0'").map_err(|e| format!("path: {e}"))?;
    let key = ExtendedPrivKey::new_master(Network::Regtest, &*seed)
        .and_then(|master| master.derive_priv(&path))
        .map_err(|e| format!("account key: {e}"))?;
    Ok(key.to_string())
}

/// Initialize per-test thread-local logging into the given directory.
///
/// Honors `DASHD_TEST_LOG` to additionally enable console output.
pub fn init_test_logging(log_dir: PathBuf) -> LoggingGuard {
    init_logging(LoggingConfig {
        level: Some(LevelFilter::DEBUG),
        console: env::var("DASHD_TEST_LOG").is_ok(),
        file: Some(LogFileConfig {
            log_dir,
            max_files: 1,
        }),
        thread_local: true,
    })
    .expect("Failed to initialize test logging")
}
