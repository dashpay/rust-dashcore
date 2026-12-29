//! Wallets of the builds that wrote the key record in three layouts (`tests/data/layouts`): every
//! build reads all of them, and all builds write the same one.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{CreateOptions, LockState, SecretBytes, Wallet, WalletLoader as _};
use rusqlite::{Connection, OpenFlags};
use tempfile::TempDir;

use super::encrypt::{lock_state, unlock};
use super::legacy::new_address;
use super::recover::{recover, strings_of};
use super::{MNEMONIC, config, load};
use crate::db::tables::ALL;
use crate::db::{OsFs, Storage};
use crate::keys::Kdf;
use crate::keys::record::rewritten;
use crate::{HdDefaults, ServiceConfig, WalletService};

const LAYOUTS: [&str; 3] = ["neither", "bls", "both"];
const PASSPHRASE: &str = "pass";

/// The end of the record, with the places that the layouts differ in.
const ACCOUNTS_END: usize = 24;

fn file(layout: &str, encrypted: bool) -> PathBuf {
    let ending = if encrypted {
        "-encrypted.dat"
    } else {
        ".dat"
    };
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/layouts")
        .join(format!("{layout}{ending}"))
}

/// The key record.
fn core_of(file: &Path) -> Vec<u8> {
    let conn = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY).expect("opens");
    conn.query_row("SELECT core FROM keystore", (), |row| row.get(0)).expect("a row")
}

/// A service whose new wallets have the seed of the files, and which loads files of a real node.
fn rig() -> (TempDir, Arc<WalletService>) {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let config = ServiceConfig {
        cross_chain: true,
        hd: HdDefaults {
            mnemonic: SecretBytes::new(MNEMONIC.into()),
            ..HdDefaults::default()
        },
        ..config(dir.path())
    };
    let storage = Storage::new(&config.params, Arc::new(OsFs), ALL, config.unsafe_sync);
    let service = WalletService::with_storage(config, (storage, Kdf::released()), FakeChain::new());
    (dir, service)
}

/// That these are the keys and the next address of the wallet in the files.
fn check(wallet: &dyn Wallet, encrypted: bool) {
    if encrypted {
        assert_eq!(lock_state(wallet), LockState::Locked);
        unlock(wallet, PASSPHRASE).expect("unlocks");
    }
    let (_dir, service) = rig();
    let same = service.create("same", CreateOptions::default()).expect("creates").wallet;
    assert_eq!(strings_of(wallet), strings_of(&*same));
    new_address(&*same);
    assert_eq!(new_address(wallet), new_address(&*same));
}

fn each(encrypted: bool) {
    let written = core_of(&file("both", encrypted));
    for (left_out, layout) in [2, 1, 0].into_iter().zip(LAYOUTS) {
        let old = file(layout, encrypted);
        assert_eq!(core_of(&old).len(), written.len() - left_out, "{layout}");
        let (dir, service) = rig();
        fs::create_dir(dir.path().join("w")).expect("creates");
        fs::copy(&old, dir.path().join("w/wallet.dat")).expect("copies");

        let passphrase = encrypted.then_some(PASSPHRASE);
        let (new, notes) = recover(&service, passphrase).expect("recovers");
        assert_eq!(notes, [""; 0], "{layout}");
        let wallet = load(&service, "w");
        check(&*wallet, encrypted);
        assert_eq!(strings_of(&*new), strings_of(&*wallet));

        let copy = dir.path().join("copy");
        wallet.backup(&copy).expect("backs up");
        // Each unlock of these takes the time of a real one.
        let backups = [("of-the-file", &old), ("of-a-copy", &copy)];
        for (name, backup) in backups.iter().take(2 - usize::from(encrypted)) {
            let restored = service.restore(backup, name, None).expect("restores").wallet;
            if encrypted {
                unlock(&*restored, PASSPHRASE).expect("unlocks");
            }
            assert_eq!(strings_of(&*restored), strings_of(&*wallet), "{layout} {name}");
        }

        if !encrypted {
            service.create("made", CreateOptions::default()).expect("creates");
        }
        drop((new, wallet));
        service.shutdown().expect("closes");
        let core = |name: &str| core_of(&dir.path().join(name).join("wallet.dat"));
        let end = |core: &[u8]| core[core.len() - ACCOUNTS_END..].to_vec();
        assert_eq!(end(&core("new")), end(&written), "{layout}");
        if encrypted {
            assert_eq!(core("new").len(), written.len(), "{layout}");
        } else {
            assert!(core("made") == written, "the builds do not write the same record");
        }
    }
}

#[test]
fn a_wallet_of_every_older_build_is_read() {
    each(false);
}

#[test]
fn an_encrypted_wallet_of_every_older_build_is_read() {
    each(true);
}

/// Records with the accounts that only a build with `bls` and `eddsa` can have, and one with the
/// given key of a contact, whose first byte looks like such an account. No account is ever lost.
#[test]
fn a_record_with_accounts_is_read_or_refused() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../key-wallet/tests/data/layouts");
    for (name, left_out) in [("contact.bin", 2), ("operator.bin", 1), ("both.bin", 0)] {
        let bytes = fs::read(data.join(name)).expect("reads");
        match rewritten(&bytes) {
            Ok(written) => {
                assert_eq!(written.len(), bytes.len() + left_out, "{name}");
                assert!(rewritten(&written).expect("reads") == written, "{name}");
            }
            Err(error) => {
                assert_ne!(name, "contact.bin", "{error}");
                let expected = "this build does not have the keys of an account";
                assert!(error.contains(expected), "{name}: {error}");
            }
        }
    }
}
