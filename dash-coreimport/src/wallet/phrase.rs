//! A descriptor wallet from a recovery phrase alone, with the keys of every Dash wallet that makes
//! its coins' keys from one: Dash Core, the mobile wallets, Dash Evo Tool.
//!
//! Not found this way: accounts other than the first, and payments from DashPay contacts, whose keys
//! come from both sides' identities.
//!
//! Which seed a phrase makes is for the caller: Core hashes a passphrase as it is, and the others by
//! BIP39's rule.

use dash_params::{AddrSetup, ChainSetup};
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    Birth, DescriptorImport, PhraseImport, RootImport, SecretBytes as ApiSecret, SeedImport,
    WalletKind, flags,
};
use zeroize::Zeroizing;

use super::crypter::ExtKey;
use super::load::FEATURE_LATEST;
use super::plan::{Plan, Planner, encode_check, own_paths};

/// Core's default key pool size, which is also far enough past the last used address: Core hands out
/// receiving keys for CoinJoin from a pool of this size.
// Core: wallet/scriptpubkeyman.h DEFAULT_KEYPOOL_SIZE
pub(super) const LOOKAHEAD: i32 = 1000;

/// The descriptor wallet of `seed`, a BIP39 seed, which `phrase` is kept beside. `birth` is the time
/// before which it has no transactions. `None` if the seed makes no master key.
///
/// The first three descriptors are those of a new Core wallet, so new addresses are where the other
/// wallets look for them too. The rest only find and spend what is there.
pub fn from_phrase(
    seed: &[u8],
    phrase: PhraseImport,
    birth: Birth,
    chain: &ChainSetup,
    encrypt_with: Option<ApiSecret>,
) -> Option<Plan> {
    let addr = &chain.addr_params;
    let coin = addr.bip44_idx;
    let master = ExtKey::master(seed)?;
    let xprv = master_text(&master, addr);

    let mut plan = Planner::new(chain, WalletKind::Descriptor, encrypt_with);
    plan.import.flags = flags::DESCRIPTORS;
    plan.import.version = FEATURE_LATEST;
    plan.born(match birth {
        Birth::Time(time) => time,
        _ => 0,
    });
    plan.import.seed = Some(SeedImport {
        root: RootImport::MasterKey {
            secret: Secure::from_slice(master.key.expose()),
            chain_code: Secure::from_slice(master.chain_code.expose()),
        },
        phrase: Some(phrase),
    });
    let others = [
        // The chain the mobile wallets began with, and still watch.
        "0h/0/*".to_owned(),
        "0h/1/*".to_owned(),
        // CoinJoin change, which Core has no chain for.
        format!("9h/{coin}h/4h/0h/1/*"),
        // A masternode's collateral, and its voting and owner keys.
        format!("9h/{coin}h/3h/0h/*"),
        format!("9h/{coin}h/3h/1h/*"),
        format!("9h/{coin}h/3h/2h/*"),
    ];
    let own = own_paths(coin);
    let count = own.len();
    for (at, path) in own.into_iter().chain(others).enumerate() {
        let descriptor = DescriptorImport {
            descriptor: std::mem::take(&mut *below("pkh", &xprv, &path)),
            active: at < 2,
            internal: at == 1,
            range: Some((0, LOOKAHEAD)),
            next_index: Some(0),
            timestamp: birth,
            label: None,
        };
        plan.import.descriptors.push((descriptor, at < count));
    }
    Some(plan.finish())
}

pub(super) fn master_text(master: &ExtKey, addr: &AddrSetup) -> Zeroizing<String> {
    encode_check(&[
        &addr.ext_secret,
        &[0; 9],
        master.chain_code.expose(),
        &[0],
        master.key.expose(),
    ])
}

/// The descriptor of the keys on a path below an extended key.
pub(super) fn below(function: &str, key: &str, path: &str) -> Zeroizing<String> {
    concat(&[function, "(", key, "/", path, ")"])
}

/// `parts` as one text, in memory that never moves.
pub(super) fn concat(parts: &[&str]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(parts.iter().map(|part| part.len()).sum()));
    for part in parts {
        text.push_str(part);
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use dash_params::{ChainParamsBuilder, Network, Release};
    use dashd_wallet_api::WalletImport;

    use super::super::crypter::mnemonic_to_seed;
    use super::super::plan::from_wallet;
    use super::super::{CoreWallet, read_file};
    use super::*;

    /// The wallet Core made of a phrase, and the one made here.
    #[test]
    fn it_is_the_wallet_core_makes_and_more() {
        let chain = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        let file =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/wallet/desc-mnemonic.dat");
        let core = CoreWallet::load(&read_file(&file).unwrap()).unwrap();
        let core = from_wallet(core, &chain, None).unwrap().import;
        let root = core.seed.as_ref().unwrap();
        let PhraseImport {
            mnemonic,
            passphrase,
        } = root.phrase.as_ref().unwrap();
        let seed = mnemonic_to_seed(mnemonic.as_bytes(), passphrase.as_bytes());
        let phrase = PhraseImport {
            mnemonic: ApiSecret::new(mnemonic.as_bytes().to_vec()),
            passphrase: ApiSecret::new(passphrase.as_bytes().to_vec()),
        };
        let made = from_phrase(seed.expose(), phrase, Birth::Time(5), &chain, None).unwrap();
        assert_eq!(made.notes, []);
        let made = made.import;
        assert_eq!((made.kind, made.version, made.birth_time), (core.kind, core.version, Some(5)));
        assert_eq!(made.flags, core.flags & !flags::AVOID_REUSE);

        let parts = |import: &WalletImport| match &import.seed.as_ref().unwrap().root {
            RootImport::MasterKey {
                secret,
                chain_code,
            } => (secret.to_vec(), chain_code.to_vec()),
            RootImport::Seed(_) => panic!("a master key"),
        };
        assert!(parts(&made) == parts(&core));
        let own = |import: &WalletImport| {
            let mut own: Vec<_> = import
                .descriptors
                .iter()
                .filter(|(_, own)| *own)
                .map(|(d, _)| (d.descriptor.replace('\'', "h"), d.active, d.internal))
                .collect();
            own.sort();
            own
        };
        assert_eq!(own(&made).len(), 3);
        assert!(own(&made) == own(&core));

        // No path twice, and only Core's are active.
        assert_eq!(made.descriptors.len(), 9);
        let texts: std::collections::BTreeSet<_> =
            made.descriptors.iter().map(|(d, _)| &d.descriptor).collect();
        assert_eq!(texts.len(), 9);
        assert!(made.descriptors[3..].iter().all(|(d, own)| !own && !d.active && !d.internal));
        assert!(made.descriptors.iter().all(|(d, _)| d.timestamp == Birth::Time(5)));
    }
}
