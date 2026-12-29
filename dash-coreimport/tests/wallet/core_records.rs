//! A wallet's plan, written as Core's records again.

use dash_coreimport::wallet::core_records::{Encryption, RecordsError, core_records};
use dash_coreimport::wallet::plan::from_wallet;
use dashd_wallet_api::{DescriptorImport, RootImport, SecretBytes, WalletImport, WatchImport};

use super::migrate::{chain, key_io};
use super::*;

fn import(wallet: CoreWallet) -> WalletImport {
    from_wallet(wallet, &chain(), None).unwrap().import
}

fn written(import: &WalletImport, encryption: Option<&Encryption>) -> RawWallet {
    let chain = chain();
    let (raw, notes) = core_records(import, &chain, &key_io(&chain), encryption).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    raw
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The records but for what tells nothing of the wallet.
fn told(raw: &RawWallet) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut told = BTreeMap::new();
    for (key, value) in &raw.records {
        let (kind, mut value) = (type_name(key.expose()).unwrap(), value.expose().to_vec());
        match kind {
            // The version of the program that wrote it is the first of each.
            b"version" | b"bestblock" | b"bestblock_nomerkle" | b"pool" => {
                value.drain(..4);
            }
            b"cj_pending_obs" if value == [0] => continue,
            // The next index of an address, which has only the one: 1 if it was used.
            b"walletdescriptor" if value.windows(5).any(|part| part == b"addr(") => {
                let next = value.len() - 12;
                value[next..next + 4].fill(0);
            }
            _ => {}
        }
        told.insert(key.expose().to_vec(), value);
    }
    told
}

#[test]
fn a_wallet_has_the_records_that_core_wrote() {
    for name in DESCRIPTOR_WALLETS.into_iter().chain(LEGACY_WALLETS) {
        let (wallet, _) = load(name);
        if wallet.is_encrypted() {
            continue;
        }
        let (core, ours) = (dumped_records(name), written(&import(wallet), None));
        assert_eq!(ours.network_magic, core.network_magic, "{name}");
        let (core, ours) = (told(&core), told(&ours));
        let differ = |key: &&Vec<u8>| core.get(*key) != ours.get(*key);
        let differ: Vec<_> =
            core.keys().chain(ours.keys()).filter(differ).map(|key| hex(key)).collect();
        assert!(differ.is_empty(), "{name}: {differ:#?}");
    }
}

#[test]
fn an_encrypted_wallet_opens_with_its_passphrase_and_is_the_same() {
    let encryption = Encryption::new(b"new", &std::array::from_fn(|n| n as u8), 25_000);
    for name in DESCRIPTOR_WALLETS.into_iter().chain(LEGACY_WALLETS) {
        // Core does not encrypt a wallet without keys.
        if truth(name)["watch_only"] == true {
            continue;
        }
        let import = self::import(load(name).0);
        let plain = written(&import, None);
        let encrypted = written(&import, Some(&encryption));
        let mut wallet = CoreWallet::load(&encrypted).unwrap();
        assert_eq!(wallet.report.unmapped, [], "{name}");
        assert!(wallet.is_encrypted() && !wallet.is_unlocked(), "{name}");
        assert!(wallet.unlock(b"old").is_err(), "{name}");
        wallet.unlock(b"new").unwrap();
        assert!(written(&self::import(wallet), None) == plain, "{name}");

        // Nothing of a secret is left in clear.
        let secrets = secrets(&import, &plain);
        assert!(!secrets.is_empty(), "{name}");
        let shown = |raw: &RawWallet, secret: &[u8]| {
            let has = |value: &[u8]| value.windows(secret.len()).any(|part| part == secret);
            raw.records.iter().any(|(_, value)| has(value.expose()))
        };
        for secret in &secrets {
            assert!(shown(&plain, secret), "{name}");
            assert!(!shown(&encrypted, secret), "{name}");
        }
    }
}

/// The seed or the phrase, and every secret key.
fn secrets(import: &WalletImport, plain: &RawWallet) -> Vec<Vec<u8>> {
    let mut secrets: Vec<Vec<u8>> = import.keys.iter().map(|key| key.secret.to_vec()).collect();
    if let Some(seed) = &import.seed {
        if let RootImport::Seed(seed) = &seed.root {
            secrets.push(seed.as_bytes().to_vec());
        }
        let texts = seed.phrase.iter().flat_map(|phrase| [&phrase.mnemonic, &phrase.passphrase]);
        secrets.extend(texts.map(|text| text.as_bytes().to_vec()).filter(|text| !text.is_empty()));
    }
    for (key, value) in &plain.records {
        if type_name(key.expose()).unwrap() == b"walletdescriptorkey" {
            // The key is behind the size, and that is longer with a public key of 65 bytes.
            let at = match value.expose()[0] {
                0xfd => 12,
                _ => 9,
            };
            secrets.push(value.expose()[at..at + 32].to_vec());
        }
    }
    secrets
}

/// The keys below a hardened last step have no parent to derive them from, so the records have each
/// of them. dashd v24.0.7 has written these for the same descriptor, in a wallet of its own. As it
/// loads one, it takes a key of depth 0 for none and compares the first with the one it derives.
#[test]
fn keys_below_a_hardened_step_are_cached_as_core_does() {
    let mut wallet = import(load("desc-mnemonic").0);
    let (first, own) = wallet.descriptors.swap_remove(0);
    let text = &first.descriptor[first.descriptor.find("tprv").unwrap()..];
    let import = DescriptorImport {
        descriptor: format!("pkh({}/0'/*')", text.split('/').next().unwrap()),
        active: false,
        internal: false,
        range: Some((0, 3)),
        next_index: Some(0),
        timestamp: first.timestamp,
        label: None,
    };
    wallet.descriptors = vec![(import, own)];
    // The name ends with the key expression and the position.
    let cached: Vec<_> = written(&wallet, None)
        .records
        .iter()
        .filter(|(key, _)| type_name(key.expose()).unwrap() == b"walletdescriptorcache")
        .map(|(key, value)| (hex(key.expose().last_chunk::<8>().unwrap()), hex(value.expose())))
        .collect();
    let core = [
        (
            "0000000000000000",
            "4a02f99a31bb80000000c3c2d6a22908a4ec8b6d77b630b066ac76973062058aaa7b83e14a66af5df8a20\
             263dc0387b2456d375e8602cbd7dca8a1e59c76759a8c7e0655637c6a3dc5094d",
        ),
        (
            "0000000001000000",
            "4a02f99a31bb80000001a5ad52559785d86619270cf01667d32d522c8e40d376f0acc99aad941762ad330\
             2f63ca4ad85f5b2987f407656fefdd4d4ef3ec18440debdccdda1ef832105b6b2",
        ),
        (
            "0000000002000000",
            "4a02f99a31bb8000000296c4a9f3e2bf2c2715fb4f1cada41f3e55ba35670918a3d74dd053d7285444020\
             3cb27170305d62e0386c4771d8bfccda2d98ac67834fd7a4009c4f7fe8274861a",
        ),
    ];
    assert_eq!(cached, core.map(|(name, value)| (name.to_owned(), value.to_owned())));
}

/// The node keeps the seed of a phrase, where Core's wallet has the master key.
#[test]
fn a_seed_has_the_phrase_of_its_master_key() {
    // BIP39's first test vector.
    const SEED: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599\
                        d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";
    let mut wallet = import(load("desc-mnemonic").0);
    let whole = written(&wallet, None);
    let seed = SEED
        .as_bytes()
        .chunks(2)
        .map(|two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap());
    wallet.seed.as_mut().unwrap().root = RootImport::Seed(SecretBytes::new(seed.collect()));
    assert!(written(&wallet, None) == whole);
}

/// What Core has no place for.
#[test]
fn what_is_left_out_is_noted() {
    let chain = chain();
    let notes = |wallet: &WalletImport| -> Vec<String> {
        let (_, notes) = core_records(wallet, &chain, &key_io(&chain), None).unwrap();
        notes.iter().map(ToString::to_string).collect()
    };
    let mut wallet = import(load("desc-mnemonic").0);
    // The same descriptor, from two loads of the wallet.
    let (mut twice, own) = import(load("desc-mnemonic").0).descriptors.swap_remove(0);
    twice.label = Some("a label".to_owned());
    twice.next_index = Some(7);
    wallet.descriptors.truncate(1);
    wallet.descriptors.push((twice, own));
    let told = notes(&wallet);
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(told[0].ends_with(": its label is not written"), "{told:?}");
    assert!(told[1].starts_with("1 records: "), "{told:?}");
    wallet.descriptors.clear();
    assert_eq!(notes(&wallet).len(), 1);

    let mut wallet = import(load("bdb-watch").0);
    let scripts = wallet.watch.len();
    wallet.watch.retain(|watch| !matches!(watch, WatchImport::Script { .. }));
    assert!(wallet.watch.len() < scripts);
    let told = notes(&wallet);
    assert!(!told.is_empty());
    assert!(told.iter().all(|note| note.starts_with("public key ")), "{told:?}");
}

#[test]
fn a_range_that_is_none_is_refused() {
    let chain = chain();
    for (range, refused) in [((0, -1), true), ((-1, 1), true), ((3, 2), true), ((2, 2), false)] {
        let mut wallet = import(load("desc-mnemonic").0);
        wallet.descriptors[0].0.range = Some(range);
        let error = core_records(&wallet, &chain, &key_io(&chain), None).err();
        assert_eq!(error, refused.then_some(RecordsError::Underivable), "{range:?}");
    }
}

#[test]
fn a_key_that_is_none_is_refused() {
    let refused = |import: &WalletImport| {
        let chain = chain();
        let error = core_records(import, &chain, &key_io(&chain), None).err().unwrap();
        assert_eq!(error.to_string(), "a key of the wallet is not a secret key");
    };
    let mut legacy = import(load("bdb-nonhd").0);
    *legacy.keys[0].secret = [0; 32];
    refused(&legacy);
    let mut descriptors = import(load("desc-mnemonic").0);
    let Some(RootImport::MasterKey {
        secret,
        ..
    }) = descriptors.seed.as_mut().map(|seed| &mut seed.root)
    else {
        panic!("a master key")
    };
    **secret = [0; 32];
    refused(&descriptors);
}
