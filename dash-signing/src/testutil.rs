//! The chains' [`KeyIoParams`] for the tests.

use crate::key_io::KeyIoParams;
use crate::secret::SecretMemory;

/// `CMainParams`' Base58 prefixes, which Core's descriptor tests run on.
// Core: chainparams.cpp:263-273
pub(crate) fn mainnet() -> KeyIoParams {
    KeyIoParams {
        pubkey_address: 76,
        script_address: 16,
        secret_key: 204,
        ext_public_key: [0x04, 0x88, 0xB2, 0x1E],
        ext_secret_key: [0x04, 0x88, 0xAD, 0xE4],
        platform_hrp: Some("dash".into()),
        secret_memory: &SecretMemory::HEAP,
    }
}

/// `CRegTestParams`' (testnet's and the devnets' too).
// Core: chainparams.cpp:933-943
pub(crate) fn regtest() -> KeyIoParams {
    KeyIoParams {
        pubkey_address: 140,
        script_address: 19,
        secret_key: 239,
        ext_public_key: [0x04, 0x35, 0x87, 0xCF],
        ext_secret_key: [0x04, 0x35, 0x83, 0x94],
        platform_hrp: Some("tdash".into()),
        secret_memory: &SecretMemory::HEAP,
    }
}
