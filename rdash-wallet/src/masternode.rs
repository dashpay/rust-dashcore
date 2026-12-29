//! `masternodekeys`: the keys of a masternode from the seed of a wallet of rdashd's (US-MN-21).
//! They are those that Dash Wallet for iOS and Android shows at the same index. Dash Core has no
//! such command.
//!
//! Secret keys are printed with `-showsecrets` only. The wallet is loaded as `dump` loads it, and
//! nothing about the keys is written to it: no index is reserved, and no address is watched.

use std::fmt::{Display, Write as _};
use std::io::Write;

use dash_args::{ArgsManager, OptionsCategory};
use dash_params::{ChainSetup, Network as Chain};
use dashd_wallet_api::{RootImport, SeedImport, WalletLoader as _};
use key_wallet::bip32::ExtendedPrivKey;
use key_wallet::mnemonic::core_seed;
use key_wallet::wallet::Wallet;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::{Address, Mnemonic, Network, Seed};
use zeroize::Zeroizing;

use crate::Failure;
use crate::import::inside;
use crate::own::{load, refusal, unlock};

pub(crate) const COMMAND: &str = "masternodekeys";
pub(crate) const SHOW_SECRETS: &str = "-showsecrets";

/// The most sets of keys that one call prints.
const MOST: u32 = 100;
/// More than the text of one set of keys, so that no secret is left behind by a move.
const TEXT: usize = 2048;

pub(crate) fn setup_args(args: &ArgsManager) {
    args.add_arg(
        SHOW_SECRETS,
        "When used with 'masternodekeys', also prints the secret keys (default: 0)",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_command(
        COMMAND,
        "Print the masternode keys of a wallet of rdashd: owner, voting, operator and Platform \
         node, as the mobile wallets have them. The operator key is for the node \
         (masternodeblsprivkey) and the Platform key for Tenderdash; the owner key never belongs \
         on the masternode's machine. Arguments: [<index> [<count>]] (default: 0 1, at \
         most 100 sets). The passphrase of an encrypted wallet is asked for",
    );
}

pub(crate) fn run(
    args: &ArgsManager,
    params: &ChainSetup,
    operands: &[String],
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let indexes = indexes(operands).map_err(Failure::Error)?;
    let secrets = args.get_bool_arg(SHOW_SECRETS, false)?;
    let name = args.get_arg("-wallet", "")?;
    inside(&name).map_err(Failure::Error)?;
    let Some((loader, loaded)) = load(&name, args, params)? else {
        return Err(Failure::Error(format!(
            "There is no wallet of rdashd's with the name \"{name}\". One of Dash Core's has to be \
             imported first, with import-core"
        )));
    };
    for warning in &loaded.warnings {
        eprintln!("{warning}");
    }
    unlock(&loaded)?;
    let plan = loader.export(&name).map_err(refusal)?;
    loader.unload(loaded.wallet, None).map_err(refusal)?;
    let seed = plan.seed.as_ref().map_or(Err(NO_SEED), seed_of);
    drop(plan);
    let seed = seed.map_err(|text| Failure::Error(format!("The wallet \"{name}\" {text}")))?;
    let failed = |e: key_wallet::Error| Failure::Error(e.to_string());
    let network = match params.network {
        Chain::Main => Network::Mainnet,
        Chain::Testnet3 => Network::Testnet,
        Chain::Devnet => Network::Devnet,
        Chain::Regtest => Network::Regtest,
    };
    let wallet = Wallet::from_seed(seed, network, WalletAccountCreationOptions::None);
    let wallet = wallet.map_err(failed)?;
    for index in indexes {
        out.write_all(keys(&wallet, index, secrets).map_err(failed)?.as_bytes())?;
    }
    if !secrets {
        writeln!(out, "The secret keys are printed with {SHOW_SECRETS}.")?;
    }
    Ok(())
}

const NO_SEED: &str = "has no recovery phrase or seed that masternode keys are made of";

/// BIP39's seed of 64 bytes: the operator and Platform keys derive from it, not from BIP32's master
/// key. An older wallet's own seed is a key of 32 bytes, or of any length.
fn seed_of(stored: &SeedImport) -> Result<Seed, &'static str> {
    let (secret, chain_code) = match &stored.root {
        RootImport::Seed(seed) => {
            return Seed::from_slice(seed.as_bytes()).map_err(|_| NO_SEED);
        }
        RootImport::MasterKey {
            secret,
            chain_code,
        } => (secret, chain_code),
    };
    // The phrase is only kept beside the master key. Core cuts a passphrase of more than 248 bytes,
    // and BIP39 does not.
    let phrase = stored.phrase.as_ref().ok_or(NO_SEED)?;
    let (words, passphrase) = (phrase.mnemonic.as_bytes(), phrase.passphrase.as_bytes());
    let bip39 = || {
        let words = Mnemonic::from_phrase(std::str::from_utf8(words).ok()?).ok()?;
        Some(words.to_seed(std::str::from_utf8(passphrase).ok()?))
    };
    let makes = |seed: &Zeroizing<[u8; 64]>| {
        ExtendedPrivKey::new_master(Network::Mainnet, &**seed).is_ok_and(|master| {
            *master.private_key.to_bytes() == **secret
                && master.chain_code.to_bytes() == **chain_code
        })
    };
    let seed = Some(core_seed(words, passphrase)).filter(makes).or_else(|| bip39().filter(makes));
    seed.map(|seed| Seed::new(*seed))
        .ok_or("has a recovery phrase that does not make its master key")
}

fn indexes(operands: &[String]) -> Result<std::ops::Range<u32>, String> {
    let number = |what: &str, arg: &String| {
        arg.parse::<u32>().map_err(|_| format!("Invalid {what} '{arg}'"))
    };
    let (first, count) = match operands {
        [] => (0, 1),
        [first] => (number("index", first)?, 1),
        [first, count] => (number("index", first)?, number("count", count)?),
        _ => return Err(format!("{COMMAND} takes [<index> [<count>]]")),
    };
    if !(1..=MOST).contains(&count) {
        return Err(format!("The count is not in the range of 1 to {MOST}"));
    }
    match first.checked_add(count) {
        Some(end) if end <= 1 << 31 => Ok(first..end),
        _ => Err("The last index is above 2147483647".to_owned()),
    }
}

fn keys(
    wallet: &Wallet,
    index: u32,
    secrets: bool,
) -> Result<Zeroizing<String>, key_wallet::Error> {
    let owner = wallet.masternode_owner_key(index)?;
    let voting = wallet.masternode_voting_key(index)?;
    let operator = wallet.masternode_operator_key(index)?;
    let platform = wallet.masternode_platform_key(index)?;
    let mut text = Zeroizing::new(String::with_capacity(TEXT));
    let title = format!("Masternode keys {index}");
    line(&mut text, format_args!("{title}\n{}", "=".repeat(title.len())));
    for (role, key) in [("Owner", &owner), ("Voting", &voting)] {
        let public = key.public_key();
        let address = Address::p2pkh(&public, key.network);
        line(&mut text, format_args!("{role} address: {address}"));
        line(&mut text, format_args!("{role} public key: {public}"));
    }
    line(&mut text, format_args!("Operator public key: {}", Hex(operator.public_key().as_bytes())));
    let legacy = Hex(operator.public_key_legacy().as_bytes());
    line(&mut text, format_args!("Operator public key (legacy): {legacy}"));
    line(&mut text, format_args!("Platform node ID: {}", platform.node_id()));
    line(&mut text, format_args!("Platform public key: {}", Hex(platform.public_key().as_bytes())));
    if secrets {
        line(&mut text, format_args!("Owner secret key: {owner}"));
        line(&mut text, format_args!("Voting secret key: {voting}"));
        let operator = Hex(operator.secret_key().as_bytes());
        line(&mut text, format_args!("Operator secret key (masternodeblsprivkey): {operator}"));
        let secret = Hex(platform.secret_key().as_bytes());
        line(&mut text, format_args!("Platform secret key: {secret}"));
        let pair = platform.to_tenderdash_base64();
        line(&mut text, format_args!("Platform secret key (Tenderdash node_key.json): {}", *pair));
    }
    text.push('\n');
    Ok(text)
}

fn line(text: &mut String, line: std::fmt::Arguments<'_>) {
    writeln!(text, "{line}").expect("a string takes all");
}

/// Writes its bytes one by one, so that no copy of a secret's text is made.
struct Hex<'a>(&'a [u8]);

impl Display for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

#[cfg(test)]
mod tests {
    use dash_coreimport::wallet::phrase::from_phrase;
    use dash_params::{ChainParamsBuilder, Release};
    use dashd_wallet_api::{Birth, PhraseImport, SecretBytes};

    use super::*;

    const WORDS: &str =
        "enemy check owner stumble unaware debris suffer peanut good fabric bleak outside";

    /// What a wallet of `seed` stores, with `WORDS` and `passphrase` beside its master key.
    fn stored(seed: &[u8; 64], passphrase: &str) -> SeedImport {
        let phrase = PhraseImport {
            mnemonic: SecretBytes::new(WORDS.into()),
            passphrase: SecretBytes::new(passphrase.into()),
        };
        let params = ChainParamsBuilder::new(Chain::Regtest, Release::V24_0).build().unwrap();
        from_phrase(seed, phrase, Birth::Genesis, &params, None).unwrap().import.seed.unwrap()
    }

    #[test]
    fn a_phrase_counts_only_if_it_makes_the_master_key() {
        let mismatch = Err("has a recovery phrase that does not make its master key");
        assert_eq!(seed_of(&stored(&[7; 64], "")).map(drop), mismatch);
        let seed = core_seed(WORDS.as_bytes(), b"");
        assert_eq!(seed_of(&stored(&seed, "x")).map(drop), mismatch);
        let mut stored = stored(&seed, "");
        assert_eq!(seed_of(&stored).unwrap().as_bytes(), &*seed);
        stored.phrase = None;
        assert_eq!(seed_of(&stored).map(drop), Err(NO_SEED));
    }

    #[test]
    fn a_long_passphrase_is_taken_by_the_rule_that_made_the_wallet() {
        let long = "p".repeat(249);
        let core = core_seed(WORDS.as_bytes(), long.as_bytes());
        let bip39 = Mnemonic::from_phrase(WORDS).unwrap().to_seed(&long);
        assert_ne!(*core, *bip39);
        for seed in [core, bip39] {
            assert_eq!(seed_of(&stored(&seed, &long)).unwrap().as_bytes(), &*seed);
        }
    }
}
