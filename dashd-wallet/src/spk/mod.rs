//! Which scripts are the wallet's, and the descriptors they come from.

pub(crate) mod descriptor;
pub(crate) mod import;
pub(crate) mod legacy;
mod pool;
pub(crate) mod registry;
pub(crate) mod rows;

use std::sync::Arc;

use dash_params::ChainSetup;
use dash_signing::key_io::KeyIoParams;

use crate::keys::{HdDefaults, KEY_MEMORY};

/// What a wallet's descriptors depend on besides their rows.
pub(crate) struct SpkParams {
    pub io: KeyIoParams,
    /// `ExtCoinType`.
    pub coin_type: u32,
    /// `-keypool`.
    pub keypool: u32,
    /// `-mnemonicbits`.
    pub mnemonic_bits: u32,
    /// `-allow-deprecated-long-mnemonics`.
    pub allow_long_passphrase: bool,
}

impl SpkParams {
    pub fn new(params: &ChainSetup, keypool: u32, hd: &HdDefaults) -> Arc<SpkParams> {
        let addr = &params.addr_params;
        Arc::new(SpkParams {
            io: KeyIoParams {
                pubkey_address: addr.pubkey_addr,
                script_address: addr.script_addr,
                secret_key: addr.secret_key,
                ext_public_key: addr.ext_pubkey,
                ext_secret_key: addr.ext_secret,
                platform_hrp: params.platform_hrp.map(str::to_owned),
                secret_memory: &KEY_MEMORY,
            },
            coin_type: addr.bip44_idx,
            keypool,
            mnemonic_bits: hd.mnemonic_bits,
            allow_long_passphrase: hd.allow_long_passphrase,
        })
    }
}
