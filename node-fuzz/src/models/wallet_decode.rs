//! `wallet_decode` (WL1-7): what key-wallet reads from a file or a caller. No oracle: every
//! reader is total (a panic is libFuzzer's crash), and what it accepts it writes back.
//!
//! Input: byte 0 picks the reader, the rest is what it reads.
//! - 0: the record of an encrypted wallet's master key. The model reads its layout too.
//! - 1: a sealed record; the same.
//! - 2: a wallet file, whole and in the parts a database stores. The bytes an accepted wallet is
//!   written as read back to those bytes.
//! - 3: the same for a backup. The seeds are in the layout without a version.
//! - 4: a recovery phrase by Dash Core's rules; the standard check takes an accepted one too. Then
//!   the input as the entropy of a phrase, which reads back.
//! - 5: a signed message: address, signature and text, split at line feeds. Then the input as a
//!   signature, against an address nobody has the key of, and as a message signed by a fixed key,
//!   which no longer holds after a change.

use key_wallet::crypto::{MasterKeyRecord, RecordKind, SealedRecord};
use key_wallet::dashcore::PrivateKey;
use key_wallet::message::{MessageVerificationResult, sign_message, verify_message};
use key_wallet::mnemonic::{DashCoreMnemonic, Mnemonic};
use key_wallet::wallet::Wallet;
use key_wallet::{Address, Network};
use node_l1::Divergence;

/// Hash160 zero on testnet.
const NOBODY: &str = "yLKSrCjLQFsfVgX8RjdctZ797d54atPjnV";

fn ensure(ok: bool, field: &'static str) -> Result<(), Divergence> {
    if ok {
        Ok(())
    } else {
        Err(Divergence {
            field,
        })
    }
}

/// Base64 of a signature's 65 bytes, zero-padded.
fn base64(signature: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = [0; 66];
    let len = signature.len().min(65);
    bytes[..len].copy_from_slice(&signature[..len]);
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let bits = group.iter().fold(0, |bits, &byte| bits << 8 | usize::from(byte));
        text.extend([18, 12, 6, 0].map(|at| char::from(ALPHABET[bits >> at & 63])));
    }
    text.pop();
    text + "="
}

fn wallet_file(data: &[u8]) -> Result<(), Divergence> {
    let Ok(wallet) = Wallet::from_bytes(data) else {
        return Ok(());
    };
    let written = |wallet: &Wallet| {
        wallet.to_bytes().map_err(|_| Divergence {
            field: "wallet_write",
        })
    };
    let bytes = written(&wallet)?;
    let Ok(again) = Wallet::from_bytes(&bytes) else {
        return ensure(false, "wallet_reread");
    };
    ensure(written(&again)? == bytes, "wallet_bytes")?;
    let Ok(parts) = wallet.to_parts() else {
        return ensure(false, "wallet_parts");
    };
    let Ok(joined) = Wallet::from_parts(parts) else {
        return ensure(false, "wallet_parts_reread");
    };
    ensure(written(&joined)? == bytes, "wallet_parts_bytes")
}

/// The number at `at`, little-endian.
fn u32_at(data: &[u8], at: usize) -> u32 {
    data[at..at + 4].iter().rev().fold(0, |n, &byte| n << 8 | u32::from(byte))
}

fn master_key_record(data: &[u8]) -> Result<(), Divergence> {
    let known = data.len() == 106 && data.starts_with(b"KWMK\x01\x01");
    let Ok(record) = MasterKeyRecord::decode(data) else {
        return ensure(!known, "master_key_refused");
    };
    let kdf = record.kdf_params();
    ensure(known && record.as_bytes() == data, "master_key_record")?;
    ensure([kdf.m_kib, kdf.t, kdf.p] == [6, 10, 14].map(|at| u32_at(data, at)), "master_key_kdf")
}

fn sealed_record(data: &[u8]) -> Result<(), Divergence> {
    let kind = match data {
        _ if !(80..=80 + (1 << 20)).contains(&data.len()) || !data.starts_with(b"KWSR\x01") => None,
        [.., _] if data[6..8] != [0, 0] => None,
        _ => match data[5] {
            1 if data[8..40] == [0; 32] => Some(RecordKind::WalletSecret),
            2 => Some(RecordKind::ImportedKey),
            kind @ 128.. => Some(RecordKind::Application(kind)),
            _ => None,
        },
    };
    let Ok(record) = SealedRecord::decode(data) else {
        return ensure(kind.is_none(), "sealed_refused");
    };
    ensure(Some(record.kind()) == kind, "sealed_kind")?;
    ensure(record.id()[..] == data[8..40] && record.as_bytes() == data, "sealed_record")
}

fn backup(data: &[u8]) -> Result<(), Divergence> {
    let Ok(wallet) = Wallet::restore(data) else {
        return Ok(());
    };
    let Ok(bytes) = wallet.backup() else {
        return ensure(false, "backup_write");
    };
    let again = Wallet::restore(&bytes).and_then(|wallet| wallet.backup());
    ensure(again.is_ok_and(|again| again == bytes), "backup_bytes")
}

fn phrase(data: &[u8]) -> Result<(), Divergence> {
    let standard = || std::str::from_utf8(data).is_ok_and(Mnemonic::validate);
    ensure(DashCoreMnemonic::parse(data).is_err() || standard(), "phrase")?;
    match DashCoreMnemonic::from_entropy(data) {
        Ok(made) => {
            let read = DashCoreMnemonic::parse(made.phrase().expose());
            ensure(read.is_ok_and(|read| read.phrase() == made.phrase()), "phrase_reread")
        }
        Err(_) => ensure(![16, 20, 24, 28, 32].contains(&data.len()), "phrase_entropy"),
    }
}

fn message(data: &[u8]) -> Result<(), Divergence> {
    let mut fields = data.splitn(3, |&b| b == b'\n');
    let mut text = || String::from_utf8_lossy(fields.next().unwrap_or_default()).into_owned();
    let (address, signature) = (text(), text());
    let rest = fields.next().unwrap_or_default();
    for network in [Network::Mainnet, Network::Testnet] {
        let _ = verify_message(&address, &signature, rest, network);
    }
    let signature = base64(data);
    let result = verify_message(NOBODY, &signature, data, Network::Testnet);
    let refused =
        [MessageVerificationResult::PubkeyNotRecovered, MessageVerificationResult::NotSigned];
    ensure(refused.contains(&result), "message_forged")?;

    let key = PrivateKey::from_byte_array(&[1; 32], Network::Testnet).map_err(|_| Divergence {
        field: "message_key",
    })?;
    let address = Address::p2pkh(&key.public_key(), Network::Testnet).to_string();
    let signature = sign_message(&key.inner, key.compressed, data);
    let holds = |text: &[u8]| {
        verify_message(&address, &signature, text, Network::Testnet)
            == MessageVerificationResult::Ok
    };
    ensure(holds(data), "message_signed")?;
    ensure(!holds(&[data, b"."].concat()), "message_changed")
}

pub(crate) fn check(data: &[u8]) -> Result<(), Divergence> {
    let Some((&reader, data)) = data.split_first() else {
        return Ok(());
    };
    match reader % 6 {
        0 => master_key_record(data),
        1 => sealed_record(data),
        2 => wallet_file(data),
        3 => backup(data),
        4 => phrase(data),
        _ => message(data),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a failed read of a seed is the failure
mod tests {
    use std::path::PathBuf;

    use key_wallet::Passphrase;
    use key_wallet::account::{AccountType, StandardAccountType};
    use key_wallet::bip32::ChildIndex;
    use key_wallet::crypto::{KdfParams, KdfPolicy};
    use key_wallet::dashcore::ScriptBuf;
    use key_wallet::wallet::WalletType;
    use key_wallet::wallet::imported::ImportBirth;
    use key_wallet::wallet::initialization::WalletAccountCreationOptions;

    use key_wallet::mnemonic::MnemonicCompat;

    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon about";

    fn dir() -> PathBuf {
        [env!("CARGO_MANIFEST_DIR"), "seeds", "wallet_decode"].iter().collect()
    }

    /// Whether the reader an input picks accepts it.
    fn accepted(data: &[u8]) -> bool {
        let (reader, data) = (data[0], &data[1..]);
        match reader {
            0 => MasterKeyRecord::decode(data).is_ok(),
            1 => SealedRecord::decode(data).is_ok(),
            2 => Wallet::from_bytes(data).is_ok(),
            3 => Wallet::restore(data).is_ok(),
            4 => DashCoreMnemonic::parse(data).is_ok(),
            _ => {
                let text = String::from_utf8(data.to_vec()).unwrap();
                let [address, signature, message] =
                    text.splitn(3, '\n').collect::<Vec<_>>().try_into().unwrap();
                verify_message(address, signature, message.as_bytes(), Network::Testnet)
                    == MessageVerificationResult::Ok
            }
        }
    }

    /// Every seed holds, and is accepted unless its name says `refused`.
    #[test]
    fn seeds_hold() {
        let mut readers = [0; 6];
        for entry in std::fs::read_dir(dir()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let data = std::fs::read(entry.path()).unwrap();
            assert!(check(&data).is_ok(), "{name}");
            assert_eq!(accepted(&data), !name.starts_with("refused"), "{name}");
            // The library wrote these itself, so nothing in them may be lost on the way.
            let written = (data[0] == 2 && data[1] == 0xFF)
                .then(|| Wallet::from_bytes(&data[1..]).unwrap().to_bytes().unwrap());
            assert!(written.is_none_or(|written| written == data[1..]), "{name}");
            readers[usize::from(data[0])] += 1;
            // Damage of any one byte, and a cut anywhere in a short seed.
            for at in (0..data.len()).step_by(data.len() / 100 + 1) {
                let mut damaged = data.clone();
                damaged[at] ^= 0x41;
                assert!(check(&damaged).is_ok(), "{name}: byte {at}");
                assert!(check(&data[..at]).is_ok(), "{name}: cut at {at}");
            }
        }
        assert!(readers.iter().all(|&seeds| seeds > 0), "{readers:?}");
    }

    #[test]
    fn a_forged_message_has_65_bytes_of_signature() {
        let decode = key_wallet::message::decode_base64_core;
        let bytes: Vec<u8> = (190..=254).collect();
        assert_eq!(decode(&base64(&bytes)), Some(bytes));
        assert_eq!(decode(&base64(b"")), Some(vec![0; 65]));
    }

    /// Writes the seeds. Their keys are throwaway test keys.
    #[test]
    #[ignore = "writes node-fuzz/seeds/wallet_decode"]
    fn write_seeds() {
        let layouts =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../key-wallet/tests/data/wallet_layout_v0");
        let seed = |name: &str, reader: u8, data: &[u8]| {
            std::fs::write(dir().join(name), [&[reader], data].concat()).unwrap();
        };
        std::fs::create_dir_all(dir()).unwrap();
        for name in ["extended_priv_key", "external_signable", "mnemonic", "seed", "watch_only"] {
            let layout = std::fs::read(format!("{layouts}/{name}.bin")).unwrap();
            seed(&format!("file-v0-{name}"), 2, &layout);
            seed(&format!("backup-{name}"), 3, &layout);
        }
        let key = |byte| PrivateKey::from_byte_array(&[byte; 32], Network::Testnet).unwrap();
        let mut wallet = Wallet::from_mnemonic(
            Mnemonic::from_phrase(PHRASE).unwrap(),
            Network::Testnet,
            WalletAccountCreationOptions::Default,
        )
        .unwrap();
        wallet.import_private_key(&key(1), None, ImportBirth::Genesis).unwrap();
        let mut seedless = Wallet::new_seedless_with_id(Network::Testnet, [0x5A; 32]);
        seedless.import_private_key(&key(2), None, ImportBirth::Genesis).unwrap();
        // Every kind of entry, label and birth, in a wallet that keeps its ID.
        let mut kept = Wallet::new_seedless_with_id(Network::Testnet, [0x5A; 32]);
        let none = WalletAccountCreationOptions::None;
        kept.upgrade_to_hd(PHRASE, MnemonicCompat::DashCore, Passphrase::from_slice(b"\xFF"), none)
            .unwrap();
        let label = || Some("a label".to_string());
        kept.import_private_key(&key(4), label(), ImportBirth::Height(7)).unwrap();
        kept.import_public_key(key(5).public_key(), label(), ImportBirth::Time(1_700_000_000));
        let raw = ScriptBuf::from(vec![0x51]);
        kept.import_raw_script(raw, true, None, ImportBirth::Height(9));
        let bip44 = AccountType::Standard {
            index: ChildIndex::ZERO,
            standard_account_type: StandardAccountType::BIP44Account,
        };
        let xpub = wallet.accounts.account_of_type(bip44).unwrap().account_xpub;
        seedless.add_account(bip44, Some(xpub)).unwrap();
        let policy = KdfPolicy::allow_weak_for_tests();
        for (name, wallet) in
            [("mnemonic", &mut wallet), ("seedless", &mut seedless), ("kept-id", &mut kept)]
        {
            seed(&format!("file-imports-{name}"), 2, &wallet.to_bytes().unwrap());
            wallet.encrypt(b"pass", KdfParams::TEST, &policy).unwrap();
            seed(&format!("file-encrypted-{name}"), 2, &wallet.to_bytes().unwrap());
        }
        let WalletType::Encrypted(encrypted) = &wallet.wallet_type else {
            panic!("the wallet is encrypted");
        };
        seed("master-key-record", 0, encrypted.master_key_record().as_bytes());
        let _ = wallet.unlock(b"pass", key_wallet::crypto::UnlockMode::Full, &policy).unwrap();
        let record = wallet.seal_record(128, [7; 32], b"a contact's name").unwrap();
        seed("sealed-record", 1, record.as_bytes());
        let mut reserved = record.as_bytes().to_vec();
        reserved[6] = 1;
        seed("refused-sealed-record-reserved", 1, &reserved);

        seed("phrase", 4, PHRASE.as_bytes());
        seed("refused-phrase-two-spaces", 4, PHRASE.replacen(' ', "  ", 1).as_bytes());
        let key = key(3);
        let address = key_wallet::Address::p2pkh(&key.public_key(), Network::Testnet);
        let signature = sign_message(&key.inner, key.compressed, b"line\nfeed");
        seed("message", 5, format!("{address}\n{signature}\nline\nfeed").as_bytes());
    }
}
