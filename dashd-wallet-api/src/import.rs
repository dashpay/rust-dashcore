//! [`WalletImport`]: a whole wallet as data. An importer builds one, and
//! [`WalletLoader::import`](crate::WalletLoader::import) writes it.

use std::collections::BTreeMap;

use dash_consensus::primitives::{BlockHash, OutPoint};
use dashd_lockedpool::Secure;

use crate::Script;
use crate::keys::{Birth, DescriptorImport, KeyOrigin, SecretBytes};
use crate::ops::{AddressBookEntry, ExtTable};
use crate::wallet::WalletKind;

/// It carries secret keys, so it is never printed.
pub struct WalletImport {
    pub kind: WalletKind,
    /// Core's bits ([`flags`](crate::flags)).
    pub flags: u64,
    /// Core's `minversion`, the `walletversion` of `getwalletinfo`.
    pub version: i32,
    pub birth_time: Option<i64>,
    pub seed: Option<SeedImport>,
    pub hd_counters: Vec<HdCounter>,
    /// Public key and creation time of each HD key.
    pub hd_key_times: Vec<(Vec<u8>, i64)>,
    pub key_pool: Vec<PoolImport>,
    /// Loose keys, outside the seed.
    pub keys: Vec<KeyImport>,
    pub watch: Vec<WatchImport>,
    /// True for a descriptor the wallet made itself.
    pub descriptors: Vec<(DescriptorImport, bool)>,
    pub txs: Vec<TxImport>,
    pub address_book: Vec<AddressBookEntry>,
    /// Script, key and value of Core's `destdata` records.
    pub dest_data: Vec<(Script, String, Vec<u8>)>,
    pub locked_coins: Vec<OutPoint>,
    /// Table, key and value.
    pub ext: Vec<(ExtTable, Vec<u8>, Vec<u8>)>,
    /// Core's `nOrderPosNext`.
    pub order_pos_next: i64,
    /// Core's best-block locator.
    pub best_block: Vec<BlockHash>,
    pub encrypt_with: Option<SecretBytes>,
}

/// The root is what the keys derive from; the phrase is kept beside it and never derived from.
pub struct SeedImport {
    pub root: RootImport,
    pub phrase: Option<PhraseImport>,
}

pub enum RootImport {
    /// Of any length, as `-hdseed` takes it.
    Seed(SecretBytes),
    /// A BIP32 master key.
    MasterKey {
        secret: Secure<32>,
        chain_code: Secure<32>,
    },
}

pub struct PhraseImport {
    pub mnemonic: SecretBytes,
    pub passphrase: SecretBytes,
}

/// One counter of Core's `CHDAccount`.
// Core: wallet/hdchain.h:12
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdCounter {
    pub account: u32,
    pub internal: bool,
    pub next_index: u32,
}

/// Core's `CKeyPool`.
// Core: wallet/scriptpubkeyman.h:114
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolImport {
    pub index: i64,
    pub internal: bool,
    pub created: i64,
    pub pubkey: Vec<u8>,
}

pub struct KeyImport {
    pub secret: Secure<32>,
    pub compressed: bool,
    /// `None` when the wallet has none for it.
    pub origin: Option<KeyOrigin>,
    pub birth: Birth,
}

/// What a legacy wallet watches or solves for without a secret key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchImport {
    /// A key to solve with. It watches nothing: each watched script is a `Script` of its own.
    PubKey {
        pubkey: Vec<u8>,
        origin: Option<KeyOrigin>,
        birth: Birth,
    },
    Script {
        script: Script,
        birth: Birth,
    },
    RedeemScript {
        script: Script,
        birth: Birth,
    },
    /// The origin of a key that the wallet only meets in a script. It does not solve with the key.
    Origin {
        pubkey: Vec<u8>,
        origin: KeyOrigin,
    },
}

/// A [`WalletTx`](crate::WalletTx) in Core's serialization, as the importer read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxImport {
    pub bytes: Vec<u8>,
    pub state: StoredTxState,
    /// `None` in an old wallet: the import orders those as Core does at load.
    pub order_pos: Option<i64>,
    pub time_received: u32,
    pub time_smart: u32,
    pub from_me: bool,
    pub values: BTreeMap<String, String>,
    pub order_form: Vec<(String, String)>,
}

/// What Core's file records of a transaction's state: no height.
// Core: wallet/transaction.h:80 TxStateInterpretSerialized
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredTxState {
    Confirmed {
        block: BlockHash,
        pos: u32,
    },
    Conflicted {
        block: BlockHash,
    },
    Inactive {
        abandoned: bool,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub name: String,
    /// Records written, by kind.
    pub counts: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An importer may build it on another thread than the one that imports it.
    const _: fn() = || {
        fn send<T: Send>() {}
        send::<WalletImport>();
    };
}
