//! `CWallet::SignTransaction`.

use std::collections::BTreeMap;

use bitcoin_hashes::hash160;
use dash_consensus::coins::Coin;
use dash_consensus::primitives::{OutPoint, Transaction};
use dash_consensus::script::SIGHASH_ALL;
use dash_signing::key_io::Key;
use dash_signing::secret::{SecretBytes, SecretMemory};
use dash_signing::sign::{FillableSigningProvider, sign_transaction};
use dashd_lockedpool::Secure;
use dashd_wallet_api::{KeyUse, SigningData, TxState, WalletKey, WalletOps};

static KEY_MEMORY: SecretMemory = SecretMemory {
    key: || Box::new(Secure::<32>::zeroed()),
    hash: || Box::new(Secure::<64>::zeroed()),
};

/// Signs every input of `tx`: false when a coin is not in one of the wallet's transactions, the
/// wallet is locked, or an input is still not valid afterwards.
// Core: wallet/wallet.cpp:2351-2383
pub(super) fn sign(ops: &dyn WalletOps, tx: &mut Transaction, use_: KeyUse) -> bool {
    let mut coins: BTreeMap<OutPoint, Coin> = BTreeMap::new();
    for input in tx.inputs() {
        let outpoint = input.prevout();
        let Some(from) = ops.tx(&outpoint.txid()) else {
            return false;
        };
        let Some(out) = from.tx.raw().outputs().get(outpoint.index() as usize) else {
            return false;
        };
        let height = match from.state {
            TxState::Confirmed {
                height,
                ..
            } => u32::try_from(height).unwrap_or(0),
            _ => 0,
        };
        let script = out.script_pubkey().as_bytes();
        let coin = Coin::new(out.value(), script, height, from.tx.is_coinbase());
        coins.insert(outpoint, coin);
    }
    let scripts: Vec<&[u8]> = coins.values().map(|coin| coin.script_pubkey().as_slice()).collect();
    let mut keystore = FillableSigningProvider::default();
    let read = ops.with_signing_data(&scripts, use_, &mut |data| {
        keystore = signing_provider(data);
    });
    read.is_ok() && sign_transaction(tx, &keystore, &coins, SIGHASH_ALL).is_empty()
}

/// The keys and redeem scripts of `data`, for signing.
pub fn signing_provider(data: &SigningData) -> FillableSigningProvider {
    let mut keystore = FillableSigningProvider::default();
    for script in &data.public.redeem_scripts {
        keystore.add_cscript(script);
    }
    for public in &data.public.pubkeys {
        let id = hash160::Hash::hash(&public.pubkey).to_byte_array();
        if let Some(key) = data.key(&id) {
            keystore.add_key(signing_key(key));
        }
    }
    keystore
}

fn signing_key(key: &WalletKey) -> Key {
    Key {
        secret: SecretBytes::new(key.secret(), &KEY_MEMORY).expect("a wallet's key is valid"),
        compressed: key.compressed(),
    }
}
