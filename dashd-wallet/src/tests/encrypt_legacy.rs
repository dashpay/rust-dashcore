//! `encryptwallet` and the passphrase of legacy wallets.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dashd_wallet_api::{
    Birth, CreateOptions, LockState, SecretBytes, Wallet, WalletError, WalletLoader as _,
    WalletOps, flags, with_ops,
};
use rusqlite::Connection;

use super::encrypt::{CORRUPT, FIRST, NEEDED, SECOND, error, has, lock_state, secret, unlock};
use super::legacy::{
    Line, Notices, again, dump, key, legacy, new_address, no_chain, secrets, seeded, service_with,
};
use super::{KEYPOOL, hd, label, load, set_label};
use crate::spk::legacy::tests::{bytes, capture, list, text};
use crate::{HdDefaults, Result, WalletService};

const SEED: [u8; 32] = [9; 32];

fn blank() -> CreateOptions {
    CreateOptions {
        blank: true,
        ..legacy()
    }
}

fn with_passphrase(options: CreateOptions) -> CreateOptions {
    CreateOptions {
        passphrase: Some(secret(FIRST)),
        ..options
    }
}

/// An imported key and a redeem script.
fn import_some(wallet: &dyn Wallet) {
    let import = |ops: &mut dyn WalletOps| {
        ops.import_key(&key(1), Birth::Time(500))?;
        ops.add_redeem_script(&[0x51])
    };
    with_ops(wallet, import).expect("imports");
}

/// A legacy wallet with a seed that has no mnemonic, the keys of its pool and an imported one.
pub(super) fn create_seeded(service: &WalletService) -> Arc<dyn Wallet> {
    let wallet = service.create("w", blank()).expect("creates").wallet;
    let seed = SecretBytes::new(SEED.into());
    with_ops(&*wallet, |ops| ops.set_hd_seed(Some(&seed), true)).expect("sets");
    import_some(&*wallet);
    wallet
}

/// A legacy wallet without a seed: its encryption replaces the pool.
#[cfg(unix)]
pub(super) fn create_chainless(service: &WalletService) -> Arc<dyn Wallet> {
    let wallet = service.create("w", blank()).expect("creates").wallet;
    import_some(&*wallet);
    with_ops(&*wallet, |ops| ops.new_keypool()).expect("fills");
    wallet
}

fn dumped(wallet: &dyn Wallet) -> Vec<Line> {
    with_ops(wallet, |ops| Ok(dump(ops))).expect("reads")
}

/// What an unlocked wallet must not have in its files once it is encrypted: each secret key, and
/// the seed with its mnemonic.
pub(super) fn needles(wallet: &dyn Wallet) -> Vec<Vec<u8>> {
    let keys = dumped(wallet).into_iter().filter_map(|line| match line {
        Line::Key(.., secret) => secret,
        Line::Script(..) => None,
    });
    let seed = with_ops(wallet, |ops| Ok(secrets(ops))).expect("reads");
    let seed = seed.into_iter().flatten().filter(|secret| !secret.is_empty());
    keys.chain(seed).collect()
}

fn file(dir: &Path) -> Vec<u8> {
    fs::read(dir.join("w/wallet.dat")).expect("reads")
}

fn is_clean(dir: &Path, needles: &[Vec<u8>]) -> bool {
    let file = file(dir);
    !needles.iter().any(|needle| has(&file, needle))
}

fn pool(wallet: &dyn Wallet) -> [u32; 2] {
    let sizes = |ops: &mut dyn WalletOps| {
        let info = ops.info();
        Ok([info.key_pool_size, info.key_pool_size_internal])
    };
    with_ops(wallet, sizes).expect("reads")
}

fn is_same_key(one: &Line, other: &Line) -> bool {
    outside_pool(one) == outside_pool(other)
}

/// `line` without what a new pool changes.
fn outside_pool(line: &Line) -> Line {
    match line.clone() {
        Line::Key(birth, id, _, path, secret) => Line::Key(birth, id, false, path, secret),
        line => line,
    }
}

#[test]
fn an_encrypted_legacy_wallet_has_the_same_keys() {
    for options in [hd(), seeded("00112233"), no_chain()] {
        let is_hd = options.use_hd != Some(false);
        let (dir, service) = service_with(options);
        let mut wallet = service.create("w", legacy()).expect("creates").wallet;
        import_some(&*wallet);
        set_label(&*wallet, b"a", "one").expect("writes");
        let before = dumped(&*wallet);
        let seed = with_ops(&*wallet, |ops| Ok(secrets(ops))).expect("reads");
        assert_eq!(seed.is_some(), is_hd);
        let mut needles = needles(&*wallet);
        assert!(!is_clean(dir.path(), &needles), "the search finds them");
        let sizes = pool(&*wallet);

        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        let mut after = None;
        for (passphrase, next) in [(FIRST, FIRST), (FIRST, SECOND), (SECOND, SECOND)] {
            assert_eq!(lock_state(&*wallet), LockState::Locked);
            assert_eq!(pool(&*wallet), sizes);
            assert_eq!(label(&*wallet, b"a").as_deref(), Some("one"));
            let refused = (-13, NEEDED.to_owned());
            assert_eq!(error(with_ops(&*wallet, |ops| ops.dump(&mut |_| ()))), refused);
            if is_hd {
                let read = with_ops(&*wallet, |ops| ops.with_hd_secrets(&mut |_| ()));
                assert_eq!(error(read), refused);
            }
            unlock(&*wallet, passphrase).expect("unlocks");
            let lines = dumped(&*wallet);
            if is_hd {
                assert_eq!(lines, before);
            } else {
                let kept: Vec<_> = lines.iter().map(outside_pool).collect();
                assert!(before.iter().all(|line| kept.contains(&outside_pool(line))));
                assert_eq!(lines.len(), before.len() + KEYPOOL as usize, "a new pool");
                let was_clear = |line: &&Line| !before.iter().any(|old| is_same_key(old, line));
                let new = lines.iter().filter(was_clear);
                assert!(new.clone().all(|line| matches!(line, Line::Key(_, _, true, ..))));
                assert_eq!(new.count(), KEYPOOL as usize, "no key of it was in clear");
            }
            assert_eq!(*after.get_or_insert_with(|| dumped(&*wallet)), lines);
            assert_eq!(with_ops(&*wallet, |ops| Ok(secrets(ops))), Ok(seed.clone()));
            needles.extend(self::needles(&*wallet));
            if next != passphrase {
                let changed = wallet.change_passphrase(&secret(passphrase), &secret(next));
                changed.expect("changes");
            }
            service.unload(wallet, None).expect("unloads");
            assert!(is_clean(dir.path(), &needles));
            wallet = load(&service, "w");
        }
    }
}

/// Its file never has a secret in clear, and its pool is full from the start.
#[test]
fn a_legacy_wallet_made_with_a_passphrase() {
    for options in [hd(), seeded("00112233"), no_chain()] {
        let is_hd = options.use_hd != Some(false);
        let (dir, service) = service_with(options);
        let plain = service.create("plain", legacy()).expect("creates").wallet;
        let wallet = service.create("w", with_passphrase(legacy())).expect("creates").wallet;
        assert_eq!(lock_state(&*wallet), LockState::Locked);
        assert_eq!(pool(&*wallet), pool(&*plain));
        let addresses = [new_address(&*wallet), new_address(&*plain)];
        assert_eq!(addresses[0] == addresses[1], is_hd);
        unlock(&*wallet, FIRST).expect("unlocks");
        let needles = needles(&*wallet);
        service.unload(wallet, None).expect("unloads");
        assert!(is_clean(dir.path(), &needles));
        let wallet = load(&service, "w");
        unlock(&*wallet, FIRST).expect("unlocks");
        assert_eq!(self::needles(&*wallet), needles);
    }
}

/// Whatever comes of it, a command that brings the passphrase leaves the wallet locked, and the
/// relock time as it was.
#[test]
fn a_command_with_the_passphrase_ends_locked() {
    let descriptors = || CreateOptions {
        blank: true,
        ..CreateOptions::default()
    };
    for create in [blank, descriptors] {
        let (_dir, service) = service_with(no_chain());
        let plain = service.create("plain", create()).expect("creates").wallet;
        let done = with_ops(&*plain, |ops| ops.with_passphrase(&secret(FIRST), &mut |_| Ok(())));
        assert_eq!(error(done).0, -15);

        let wallet = service.create("w", with_passphrase(create())).expect("creates").wallet;
        unlock(&*wallet, FIRST).expect("unlocks");
        let state = || {
            let state = |ops: &mut dyn WalletOps| Ok((ops.unlocked_until(), ops.hd_enabled()));
            with_ops(&*wallet, state).expect("reads")
        };
        let (until, _) = state();
        assert_ne!(until, 0);
        let upgrade = |passphrase: &str| {
            let done = with_ops(&*wallet, |ops| {
                let mut upgrade = |ops: &mut dyn WalletOps| ops.upgrade_to_hd(None, None);
                Ok(ops.with_passphrase(&secret(passphrase), &mut upgrade))
            });
            assert_eq!(lock_state(&*wallet), LockState::Locked);
            done.expect("keeps what it wrote")
        };
        assert_eq!(error(upgrade(SECOND)).0, -14);
        assert_eq!(state(), (until, false));
        upgrade(FIRST).expect("upgrades");
        assert_eq!(state(), (until, true));
        let has = "Cannot upgrade a wallet to HD if it is already upgraded to HD";
        assert_eq!(error(upgrade(FIRST)), (-4, has.into()));
        unlock(&*wallet, FIRST).expect("unlocks");
    }
}

/// An encrypted wallet without a chain gets one, once it is fully unlocked.
#[test]
fn a_seed_for_an_encrypted_wallet() {
    let capture = capture();
    let (seed, external) = (text(&capture["hd"]["seed"]), list(&capture["hd"]["external"]));
    type Setup = fn(&mut dyn WalletOps, &[u8]) -> Result<()>;
    let set_seed: Setup = |ops, seed| ops.set_hd_seed(Some(&SecretBytes::new(seed.into())), true);
    let upgrade: Setup = |ops, _| {
        let hd = hd();
        ops.upgrade_to_hd(Some(&hd.mnemonic), Some(&hd.passphrase))
    };
    let descriptors = CreateOptions {
        blank: true,
        ..CreateOptions::default()
    };
    for (create, setup) in [
        (legacy(), set_seed),
        (legacy(), upgrade),
        (blank(), set_seed),
        (blank(), upgrade),
        (descriptors, upgrade),
    ] {
        let is_legacy = !create.descriptors;
        let (dir, service) = service_with(no_chain());
        let wallet = service.create("w", with_passphrase(create)).expect("creates").wallet;
        let set = |wallet: &dyn Wallet| with_ops(wallet, |ops| setup(ops, &bytes(seed)));
        assert_eq!(error(set(&*wallet)), (-13, NEEDED.into()));
        wallet.unlock(&secret(FIRST), 100, true).expect("unlocks");
        assert_eq!(error(set(&*wallet)), (-13, NEEDED.into()));

        unlock(&*wallet, FIRST).expect("unlocks");
        let mut needles = if is_legacy {
            needles(&*wallet)
        } else {
            Vec::new()
        };
        let watched = wallet.monitor_set().scripts.len();
        let undone = with_ops(&*wallet, |ops| {
            if is_legacy {
                ops.import_key(&key(2), Birth::Genesis)?;
            }
            setup(ops, &bytes(seed))?;
            if is_legacy {
                ops.import_key(&key(3), Birth::Genesis)?;
            }
            Err::<(), _>(WalletError::Misc("no".into()))
        });
        assert_eq!(undone, Err(WalletError::Misc("no".into())));
        assert_eq!(lock_state(&*wallet), LockState::Unlocked);
        assert_eq!(wallet.monitor_set().scripts.len(), watched);
        assert_eq!(with_ops(&*wallet, |ops| Ok(ops.hd_enabled())), Ok(false));
        set(&*wallet).expect("writes");
        assert_eq!(lock_state(&*wallet), LockState::Unlocked);
        assert_eq!(new_address(&*wallet), text(&external[0]));
        let found = with_ops(&*wallet, |ops| Ok(secrets(ops))).expect("reads");
        assert_eq!(found.is_some(), is_legacy);
        if is_legacy {
            needles.extend(self::needles(&*wallet));
        }
        needles.push(bytes(seed));
        service.unload(wallet, None).expect("unloads");
        assert!(is_clean(dir.path(), &needles));

        let service = again(dir.path(), HdDefaults::default());
        let wallet = load(&service, "w");
        assert_eq!(new_address(&*wallet), text(&external[1]));
        unlock(&*wallet, FIRST).expect("unlocks");
        assert_eq!(with_ops(&*wallet, |ops| Ok(secrets(ops))), Ok(found));
    }
}

/// As in Core, a wallet that is unlocked for mixing only makes keys for its pool.
#[test]
fn a_wallet_that_mixes_fills_its_pool() {
    for options in [seeded("00112233"), no_chain()] {
        let (dir, service) = service_with(options);
        let wallet = service.create("w", with_passphrase(legacy())).expect("creates").wallet;
        let full = pool(&*wallet);
        for _ in 0..KEYPOOL {
            new_address(&*wallet);
        }
        assert_eq!(pool(&*wallet)[0], 0);
        let ran_out = "Error: Keypool ran out, please call keypoolrefill first";
        let empty = with_ops(&*wallet, |ops| ops.new_destination("", None));
        assert_eq!(error(empty), (-12, ran_out.into()));

        // The first unlock after a load checks the keys, also one for mixing only.
        service.unload(wallet, None).expect("unloads");
        let wallet = load(&service, "w");
        wallet.unlock(&secret(FIRST), 100, true).expect("unlocks");
        assert_eq!(pool(&*wallet), full);
        let undone = with_ops(&*wallet, |ops| {
            ops.new_keypool()?;
            Err::<(), _>(WalletError::Misc("no".into()))
        });
        assert_eq!(undone, Err(WalletError::Misc("no".into())));
        with_ops(&*wallet, |ops| ops.new_keypool()).expect("writes");
        assert_eq!(pool(&*wallet), full);
        let import = with_ops(&*wallet, |ops| ops.import_key(&key(1), Birth::Genesis));
        assert_eq!(error(import), (-13, NEEDED.into()));

        unlock(&*wallet, FIRST).expect("unlocks");
        let lines = dumped(&*wallet);
        let needles = needles(&*wallet);
        service.unload(wallet, None).expect("unloads");
        assert!(is_clean(dir.path(), &needles));
        let wallet = load(&service, "w");
        unlock(&*wallet, FIRST).expect("unlocks");
        assert_eq!(dumped(&*wallet), lines);
    }
}

/// A key alone makes a wallet not blank only when it is encrypted.
// Core: wallet/scriptpubkeyman.cpp:903-910
#[test]
fn an_imported_key_is_sealed() {
    let (dir, service) = service_with(no_chain());
    let is_blank = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| Ok(ops.flags() & flags::BLANK_WALLET != 0)).expect("reads")
    };
    let import = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| ops.import_key(&key(1), Birth::Time(500))).map(drop)
    };
    let plain = service.create("plain", blank()).expect("creates").wallet;
    import(&*plain).expect("imports");
    assert!(is_blank(&*plain));

    let wallet = service.create("w", with_passphrase(blank())).expect("creates").wallet;
    assert!(is_blank(&*wallet));
    assert_eq!(error(import(&*wallet)), (-13, NEEDED.into()));
    unlock(&*wallet, FIRST).expect("unlocks");
    let undone = with_ops(&*wallet, |ops| {
        ops.import_key(&key(1), Birth::Time(500))?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert_eq!(undone, Err(WalletError::Misc("no".into())));
    assert!(is_blank(&*wallet) && dumped(&*wallet).is_empty());
    import(&*wallet).expect("imports");
    assert!(!is_blank(&*wallet));
    let lines = dumped(&*wallet);
    let needles = needles(&*wallet);
    assert_eq!(needles.len(), 1);
    service.unload(wallet, None).expect("unloads");
    assert!(is_clean(dir.path(), &needles));
    let wallet = load(&service, "w");
    // It is not blank any more, so the unlock fills its pool.
    unlock(&*wallet, FIRST).expect("unlocks");
    assert_eq!(pool(&*wallet), [KEYPOOL, 0]);
    let after = dumped(&*wallet);
    assert_eq!(after.len(), lines.len() + KEYPOOL as usize);
    assert!(lines.iter().all(|line| after.contains(line)));
}

/// Rows that are not those of the wallet are refused by the load, or by the first unlock where only
/// the keys tell.
#[test]
fn changed_rows_do_not_unlock() {
    let first = "(SELECT min(script) FROM imported)";
    let edits = [
        format!(
            "UPDATE imported SET sealed = (SELECT sealed FROM imported WHERE script > {first} \
             LIMIT 1) WHERE script = {first}"
        ),
        format!(
            "UPDATE imported SET sealed = CAST(substr(sealed, 1, length(sealed) - 2) || CASE substr(sealed, -2) \
             WHEN x'0000' THEN x'ffff' ELSE x'0000' END AS BLOB) WHERE script = {first}"
        ),
        format!("UPDATE imported SET sealed = zeroblob(99) WHERE script = {first}"),
        format!("UPDATE imported SET secret = zeroblob(32), sealed = NULL WHERE script = {first}"),
        "UPDATE sealed SET record = CAST(substr(record, 1, length(record) - 2) || CASE substr(record, -2) \
             WHEN x'0000' THEN x'ffff' ELSE x'0000' END AS BLOB)"
            .into(),
        "UPDATE sealed SET record = zeroblob(99)".into(),
        "UPDATE sealed SET record = NULL, secret = zeroblob(32)".into(),
        format!("UPDATE sealed SET record = NULL, secret = x'{}'", "09".repeat(32)),
        "DELETE FROM sealed".into(),
        "UPDATE meta SET value = zeroblob(32) WHERE key = 'hd_chain_id'".into(),
    ];
    for sql in edits {
        let (dir, service) = service_with(no_chain());
        let wallet = service.create("w", legacy()).expect("creates").wallet;
        let seed = SecretBytes::new(SEED.into());
        with_ops(&*wallet, |ops| ops.set_hd_seed(Some(&seed), true)).expect("sets");
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        service.unload(wallet, None).expect("unloads");
        let service = again(dir.path(), HdDefaults::default());
        let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
        assert_eq!(conn.execute(&sql, ()), Ok(1), "{sql}");
        drop(conn);
        match service.load("w", None) {
            Ok(loaded) => {
                let wallet = loaded.wallet;
                let changed = wallet.change_passphrase(&secret(FIRST), &secret(SECOND));
                assert_eq!(error(changed), (-1, CORRUPT.into()), "{sql}");
                for mixing_only in [true, false] {
                    let refused = wallet.unlock(&secret(FIRST), 100, mixing_only);
                    assert_eq!(error(refused), (-1, CORRUPT.into()), "{sql}");
                    assert_eq!(lock_state(&*wallet), LockState::Locked);
                }
            }
            Err(e) => assert!(e.to_string().ends_with("Wallet corrupted"), "{sql}: {e}"),
        }
    }
}

/// The new pool of a wallet without a chain is told, with its scripts.
#[test]
fn encryption_tells_of_the_new_pool() {
    for (options, replaced) in [(hd(), 0), (no_chain(), 1)] {
        let (_dir, service) = service_with(options);
        let wallet = service.create("w", legacy()).expect("creates").wallet;
        let notices = Arc::new(Notices::default());
        let _subscription = wallet.subscribe(notices.clone());
        let before = wallet.monitor_set().scripts;
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        assert_eq!(notices.replaced.load(Ordering::Relaxed), replaced);
        let new = wallet.monitor_set().scripts.into_iter().filter(|now| !before.contains(now));
        let mut new: Vec<_> = new.collect();
        let mut told: Vec<_> =
            crate::lock(&notices.added).iter().flat_map(|(scripts, _)| scripts.clone()).collect();
        new.sort_unstable();
        told.sort_unstable();
        assert_eq!(told, new);
        assert_eq!(new.is_empty(), replaced == 0);
    }
}
