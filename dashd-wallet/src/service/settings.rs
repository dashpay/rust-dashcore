//! The `wallet` list of the settings file.

use dash_args::SettingsValue;
use dashd_wallet_api::WalletChain;

/// Adds the wallet to the list, or takes it out; the warning when that was not written.
// Core: wallet/wallet.cpp:97 UpdateWalletSetting
pub(super) fn update(
    chain: &dyn WalletChain,
    name: &str,
    load_on_startup: Option<bool>,
) -> Option<String> {
    let (written, outcome) = match load_on_startup? {
        true => (add(chain, name), "may not be loaded"),
        false => (remove(chain, name), "may still be loaded"),
    };
    (!written).then(|| {
        format!(
            "Wallet load on startup setting could not be updated, so wallet {outcome} next node \
             startup."
        )
    })
}

/// The list as it is, or `None` when the setting is not a list.
fn stored(chain: &dyn WalletChain) -> Option<SettingsValue> {
    let value = SettingsValue::read(chain.rw_setting("wallet")?.as_bytes())?;
    value.is_array().then_some(value)
}

fn is(value: &SettingsValue, name: &str) -> bool {
    value.get_str() == Ok(name)
}

// Core: wallet/wallet.cpp:74 AddWalletSetting
fn add(chain: &dyn WalletChain, name: &str) -> bool {
    let mut list = stored(chain).unwrap_or_else(SettingsValue::new_array);
    if list.get_values().unwrap_or_default().iter().any(|value| is(value, name)) {
        return true;
    }
    list.push_back(SettingsValue::Str(name.to_owned()));
    chain.update_rw_setting("wallet", Some(list.write()), true)
}

// Core: wallet/wallet.cpp:85 RemoveWalletSetting
fn remove(chain: &dyn WalletChain, name: &str) -> bool {
    let Some(old) = stored(chain) else {
        return true;
    };
    let values = old.get_values().unwrap_or_default();
    let mut list = SettingsValue::new_array();
    for value in values.iter().filter(|value| !is(value, name)) {
        list.push_back((*value).clone());
    }
    list == old || chain.update_rw_setting("wallet", Some(list.write()), true)
}
