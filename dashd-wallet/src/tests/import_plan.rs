//! The import of a whole wallet: the plan that describes a wallet gives that wallet.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::{fs, thread};

use dash_consensus::MAX_MONEY;
use dash_consensus::primitives::{BlockHash, OutPoint, TxHash, core_serialize};
use dash_signing::key_io::{
    ExtKey, Key, decode_ext_key, decode_secret, encode_ext_key, encode_secret, hash160,
    match_pay_to_pubkey,
};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressPurpose, Birth, CreateOptions, DescriptorImport, DumpEntry, ExtTable, HdCounter,
    ImportReport, KeyImport, KeyOrigin, KeyUse, LockState, MempoolRemovalReason, PhraseImport,
    Pool, PoolImport, PubKeyInfo, RootImport, SecretBytes, SeedImport, StoredTxState, TxImport,
    TxState, Wallet, WalletChain as _, WalletError, WalletImport, WalletKind, WalletLoader as _,
    WalletOps, WatchImport, flags, with_ops,
};
use rusqlite::{Connection, Row};
use serde_json::Value;

use super::encrypt::{FIRST, error, has, import_some, lock_state, names, secret, unlock};
use super::imports::{dashd, import, request, requests};
use super::keys::key_io;
use super::ledger::{OURS, THEIRS, brief, coinbase, pay, spend};
use super::legacy::{key, legacy, no_chain, seeded};
use super::{
    KEYPOOL, REQUEST, State, TABLE, blank, code_and_text, config, create_keyed, hd, load, open,
    service, service_with, set_label, state,
};
use crate::coins::mixing::SALT;
use crate::import::MAX_SCRIPTS;
use crate::spk::legacy::p2pkh;
use crate::stored::{FEATURE_LATEST, FEATURE_WALLETCRYPT};
use crate::wallet::LoadedWallet;
use crate::{HdDefaults, ServiceConfig, WalletService, lock};

/// A plan of a wallet with nothing in it.
pub(super) fn empty(kind: WalletKind) -> WalletImport {
    WalletImport {
        kind,
        flags: match kind {
            WalletKind::Descriptor => flags::DESCRIPTORS,
            WalletKind::Legacy => 0,
        },
        version: FEATURE_LATEST,
        birth_time: None,
        seed: None,
        hd_counters: Vec::new(),
        hd_key_times: Vec::new(),
        key_pool: Vec::new(),
        keys: Vec::new(),
        watch: Vec::new(),
        descriptors: Vec::new(),
        txs: Vec::new(),
        address_book: Vec::new(),
        dest_data: Vec::new(),
        locked_coins: Vec::new(),
        ext: Vec::new(),
        order_pos_next: 0,
        best_block: Vec::new(),
        encrypt_with: None,
    }
}

fn rows<T>(
    wallet: &LoadedWallet,
    sql: &str,
    f: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Vec<T> {
    let read = wallet.scope(|ops| {
        ops.state.sql(|conn| {
            let mut statement = conn.prepare(sql)?;
            let rows = statement.query_map((), f)?;
            rows.collect::<rusqlite::Result<Vec<T>>>()
        })
    });
    read.expect("reads")
}

/// The master key that an own descriptor starts with.
fn master_key(descriptor: &str) -> RootImport {
    let word = descriptor.split(['(', '/']).nth(1).expect("a key");
    let master = decode_ext_key(word, &key_io()).expect("a master key");
    RootImport::MasterKey {
        secret: Secure::from_slice(master.secret.bytes()),
        chain_code: Secure::from_slice(&master.neuter().encode()[9..41]),
    }
}

/// The plan that describes a wallet, which is not locked.
pub(super) fn plan_of(wallet: &LoadedWallet) -> WalletImport {
    let wallet_flags = with_ops(wallet, |ops| Ok(ops.flags())).expect("reads");
    let is_legacy = wallet_flags & flags::DESCRIPTORS == 0;
    let mut plan = empty(match is_legacy {
        true => WalletKind::Legacy,
        false => WalletKind::Descriptor,
    });
    plan.dest_data = rows(wallet, "SELECT script, key, value FROM dest_data", |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    });
    let next = "SELECT value FROM meta WHERE key = 'order_pos_next'";
    plan.order_pos_next = rows(wallet, next, |row| row.get(0)).pop().map_or(0, i64::from_le_bytes);
    if is_legacy {
        plan.hd_key_times = rows(wallet, "SELECT pubkeys, created FROM scripts", |row| {
            Ok((row.get(0)?, row.get(1)?))
        });
        let pool = "SELECT idx, internal, created, pubkey FROM keypool";
        plan.key_pool = rows(wallet, pool, |row| {
            Ok(PoolImport {
                index: row.get(0)?,
                internal: row.get(1)?,
                created: row.get(2)?,
                pubkey: row.get(3)?,
            })
        });
        plan.watch = rows(wallet, "SELECT script, created FROM watched", |row| {
            Ok(WatchImport::Script {
                script: row.get(0)?,
                birth: Birth::Time(row.get(1)?),
            })
        });
    }
    let metas = rows(wallet, "SELECT key_id, created FROM key_meta", |row| {
        Ok((row.get::<_, [u8; 20]>(0)?, row.get(1)?))
    });
    with_ops(wallet, |ops| {
        plan.flags = wallet_flags;
        plan.version = ops.version();
        let with_secrets = wallet_flags & flags::DISABLE_PRIVATE_KEYS == 0;
        let copy = |secret: &SecretBytes| SecretBytes::new(secret.as_bytes().to_vec());
        ops.with_hd_secrets(&mut |hd| {
            plan.seed = Some(SeedImport {
                root: RootImport::Seed(copy(&hd.seed)),
                phrase: (!hd.mnemonic.as_bytes().is_empty()).then(|| PhraseImport {
                    mnemonic: copy(&hd.mnemonic),
                    passphrase: copy(&hd.passphrase),
                }),
            });
        })?;
        ops.descriptors(with_secrets, &mut |info, mnemonic| {
            if let Some((words, passphrase)) = mnemonic {
                plan.seed = Some(SeedImport {
                    root: master_key(&info.descriptor),
                    phrase: Some(PhraseImport {
                        mnemonic: copy(words),
                        passphrase: copy(passphrase),
                    }),
                });
            }
            let import = DescriptorImport {
                descriptor: info.descriptor.clone(),
                active: info.active,
                internal: info.internal.unwrap_or(false),
                range: info.range,
                next_index: info.next_index,
                timestamp: Birth::Time(info.timestamp),
                label: None,
            };
            plan.descriptors.push((import, mnemonic.is_some()));
        })?;
        if is_legacy {
            let accounts = ops.hd_info().map(|hd| hd.accounts).unwrap_or_default();
            for (account, counters) in (0..).zip(accounts) {
                let counters = counters.expect("the first account");
                for (internal, next_index) in
                    [(false, counters.external_index), (true, counters.internal_index)]
                {
                    plan.hd_counters.push(HdCounter {
                        account,
                        internal,
                        next_index,
                    });
                }
            }
            add_legacy(ops, &mut plan, &metas)?;
        }
        ops.txs_ordered(&mut |tx| {
            plan.txs.push(TxImport {
                bytes: core_serialize(tx.tx.raw()),
                state: match tx.state {
                    TxState::Confirmed {
                        block,
                        pos,
                        ..
                    } => StoredTxState::Confirmed {
                        block,
                        pos,
                    },
                    TxState::Conflicted {
                        block,
                        ..
                    } => StoredTxState::Conflicted {
                        block,
                    },
                    TxState::InMempool => StoredTxState::Inactive {
                        abandoned: false,
                    },
                    TxState::Inactive {
                        abandoned,
                    } => StoredTxState::Inactive {
                        abandoned,
                    },
                },
                order_pos: Some(tx.order_pos),
                time_received: tx.time_received,
                time_smart: tx.time_smart,
                from_me: tx.from_me,
                values: tx.values.clone(),
                order_form: tx.order_form.clone(),
            });
            true
        });
        ops.address_book(&mut |entry| plan.address_book.push(entry.clone()));
        plan.locked_coins = ops.locked_coins();
        plan.best_block = ops.best_block_locator();
        for table in ExtTable::KNOWN.map(ExtTable) {
            ops.ext_scan(table, &[], &mut |key, value| {
                plan.ext.push((table, key.to_vec(), value.to_vec()));
                true
            })?;
        }
        Ok(())
    })
    .expect("reads");
    plan
}

/// The loose keys, what is known of others' keys, and the redeem scripts.
fn add_legacy(
    ops: &dyn WalletOps,
    plan: &mut WalletImport,
    metas: &[([u8; 20], i64)],
) -> crate::Result<()> {
    let hd_keys: HashSet<_> = plan.hd_key_times.iter().map(|(pubkey, _)| pubkey.clone()).collect();
    let mut own = HashSet::new();
    ops.dump(&mut |entry| match entry {
        DumpEntry::Key {
            id,
            key: Some(key),
            birth,
            ..
        } => {
            own.insert(id);
            if !hd_keys.contains(key.pubkey()) {
                plan.keys.push(KeyImport {
                    secret: key.secret().clone(),
                    compressed: key.compressed(),
                    origin: ops.address_info(&p2pkh(&id)).origin,
                    birth: Birth::Time(birth),
                });
            }
        }
        DumpEntry::Key {
            ..
        } => {}
        DumpEntry::Script {
            script,
            ..
        } => plan.watch.push(WatchImport::RedeemScript {
            script: script.to_vec(),
            birth: Birth::Genesis,
        }),
    })?;
    let watched: Vec<_> = plan
        .watch
        .iter()
        .filter_map(|watch| match watch {
            WatchImport::Script {
                script,
                birth,
            } => Some((match_pay_to_pubkey(script)?.to_vec(), *birth)),
            _ => None,
        })
        .filter(|(pubkey, _)| metas.iter().all(|(id, _)| *id != hash160(pubkey)))
        .collect();
    plan.watch.extend(watched.into_iter().map(|(pubkey, birth)| WatchImport::PubKey {
        pubkey,
        origin: None,
        birth,
    }));
    for (id, created) in metas.iter().filter(|(id, _)| !own.contains(id)) {
        let known = ops.pubkey(id).expect("a key that is watched");
        plan.watch.push(WatchImport::PubKey {
            pubkey: known.pubkey,
            origin: ops.address_info(&p2pkh(id)).origin,
            birth: Birth::Time(*created),
        });
    }
    Ok(())
}

/// All that a wallet has and says.
pub(super) fn shown(wallet: &dyn Wallet) -> State {
    let mut all = state(wallet);
    all.append(&mut said(wallet));
    all
}

/// What a wallet says of each of its scripts, and what it would give out next.
pub(super) fn said(wallet: &dyn Wallet) -> State {
    let mut all = State::new();
    let scripts = wallet.monitor_set().scripts;
    with_ops(wallet, |ops| {
        for script in &scripts {
            let text = format!("{:?} {:?}", ops.address_info(script), ops.solving_data(script));
            all.insert(format!("script {script:?}"), text);
        }
        all.insert("birth time".into(), format!("{:?}", ops.birth_time()));
        all.insert("salt".into(), format!("{:?}", ops.coinjoin_salt()));
        Ok(())
    })
    .expect("reads");
    for pool in [Pool::External, Pool::Internal, Pool::CoinJoin] {
        let mut next = None;
        let undone = with_ops(wallet, |ops| {
            let scripts = (0..KEYPOOL).map(|_| ops.reserve_destination(pool).map(|r| r.script));
            next = Some(scripts.collect::<Result<Vec<_>, _>>());
            Err::<(), _>(WalletError::Misc("undone".into()))
        });
        assert!(undone.is_err());
        all.insert(format!("next of {pool:?}"), format!("{next:?}"));
    }
    all
}

/// Fails with what differs.
pub(super) fn assert_same(what: &str, one: &State, other: &State) {
    let keys: BTreeSet<_> = one.keys().chain(other.keys()).collect();
    let differs = keys.into_iter().filter(|key| one.get(*key) != other.get(*key));
    let differs: Vec<_> = differs.map(|key| (key, one.get(key), other.get(key))).collect();
    assert!(differs.is_empty(), "{what}: {differs:#?}");
}

/// Some of all that a wallet can have beside its keys. The numbers of the payments are not those of
/// a test key, whose bytes the files are searched for.
pub(super) fn live(chain: &FakeChain, wallet: &dyn Wallet) {
    let sync = || wallet.sync_with_chain().expect("syncs");
    let first = wallet.monitor_set().scripts.first().expect("a script").clone();
    let (ours, change) = with_ops(wallet, |ops| {
        let ours = match ops.can_get_addresses(false) {
            true => ops.new_destination("received", None)?,
            false => first,
        };
        let change = match ops.can_get_addresses(true) {
            true => ops.new_change_destination()?,
            false => ours.clone(),
        };
        Ok((ours, change))
    })
    .expect("addresses");
    let (ours, change) = (&ours[..], &change[..]);
    let paid = pay(21, &[(ours, 100_000), (THEIRS, 5)]);
    let mined = coinbase(&[(ours, 50)]);
    chain.mine(vec![mined, paid.clone()]);
    let double = [7, 8].map(|value| pay(22, &[(ours, value)]));
    chain.add_to_mempool(double[0].clone());
    let given_up = pay(23, &[(ours, 9)]);
    chain.add_to_mempool(given_up.clone());
    sync();
    chain.set_time(chain.now() + 60);
    chain.mine(vec![double[1].clone()]);
    chain.remove_from_mempool(&given_up.txid(), MempoolRemovalReason::Expiry);
    sync();
    let sent = spend(&[(&paid, 0)], &[(THEIRS, 60_000), (change, 39_000)]);
    with_ops(wallet, |ops| {
        ops.abandon(&given_up.txid())?;
        let values = BTreeMap::from([("comment".to_owned(), "lunch".to_owned())]);
        ops.commit_transaction(sent, values, vec![("Message".into(), "hello".into())])?;
        ops.set_tx_value(&paid.txid(), "to", "me")?;
        ops.set_address_book(THEIRS, "payee", Some(AddressPurpose::Send))?;
        ops.set_dest_data(ours, "rr0", Some(REQUEST))?;
        ops.lock_coin(&OutPoint::new(double[1].txid(), 0), true)?;
        ops.lock_coin(&OutPoint::new(TxHash::from([5; 32]), 6), true)?;
        ops.set_flag(flags::AVOID_REUSE, true)?;
        ops.set_coinjoin_salt([7; 32])?;
        ops.ext_put(TABLE, b"k", REQUEST)
    })
    .expect("writes");
    sync();
    chain.add_to_mempool(pay(24, &[(ours, 11)]));
    sync();
}

/// A way to make the wallet `w`.
pub(super) struct Kind {
    pub name: &'static str,
    pub hd: HdDefaults,
    pub make: fn(&WalletService) -> Arc<dyn Wallet>,
}

fn made(service: &WalletService, options: CreateOptions) -> Arc<dyn Wallet> {
    service.create("w", options).expect("creates").wallet
}

/// Loose keys, a redeem script, and keys and scripts that are only watched.
fn add_loose(wallet: &dyn Wallet) {
    let origin = KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![5, 1 << 31],
    };
    with_ops(wallet, |ops| {
        ops.import_keys(&mut [(key(1), Birth::Time(500)), (key(2), Birth::Time(600))].into_iter())?;
        ops.set_key_origins(&[(key(1).key_id(), origin)])?;
        ops.add_redeem_script(&[0x51])
    })
    .expect("imports");
    add_watched(wallet, false);
}

fn add_watched(wallet: &dyn Wallet, to_pool: bool) {
    let pubkeys = [3, 4].map(|byte| PubKeyInfo {
        pubkey: key(byte).pubkey().to_vec(),
        origin: (byte == 3).then(|| KeyOrigin {
            fingerprint: [9; 4],
            path: vec![7],
        }),
    });
    with_ops(wallet, |ops| {
        let origins: Vec<_> = [3]
            .map(|byte| (key(byte).key_id(), pubkeys[0].origin.clone().expect("has one")))
            .into();
        ops.import_pubkeys(&pubkeys, to_pool, false, 700)?;
        ops.set_key_origins(&origins)?;
        let scripts = [3, 4].map(|byte| p2pkh(&key(byte).key_id()));
        let scripts = scripts.each_ref().map(Vec::as_slice);
        ops.import_script_pubkeys(Some("watched"), &scripts, true, 700)?;
        ops.import_script_pubkeys(None, &[&[0x52]], false, 800)
    })
    .expect("imports");
}

fn watching(descriptors: bool) -> CreateOptions {
    CreateOptions {
        disable_private_keys: true,
        descriptors,
        ..blank()
    }
}

/// Whether a descriptor has others' keys beside its secret one, so that it is not listed with that.
fn is_mixed(request: &Value) -> bool {
    request["desc"].as_str().is_some_and(|text| text.contains("multi"))
}

pub(super) fn kinds() -> Vec<Kind> {
    let kind = |name, hd, make| Kind {
        name,
        hd,
        make,
    };
    vec![
        kind("the own three", hd(), |service| create_keyed(service, "w")),
        kind("own and other descriptors", hd(), |service| {
            let wallet = create_keyed(service, "w");
            import_some(&*wallet);
            wallet
        }),
        kind("descriptors without a seed", hd(), |service| {
            let wallet = made(service, blank());
            for json in requests(&dashd(), "keys").iter().filter(|json| !is_mixed(json)) {
                import(&*wallet, json).expect("imports");
            }
            wallet
        }),
        kind("a legacy wallet", hd(), |service| {
            let wallet = made(service, legacy());
            add_loose(&*wallet);
            wallet
        }),
        kind("a legacy wallet with only a seed", seeded("00112233"), |service| {
            made(service, legacy())
        }),
        kind("a legacy wallet without a seed", no_chain(), |service| {
            let wallet = made(service, legacy());
            add_loose(&*wallet);
            wallet
        }),
        kind("a wallet that watches", hd(), |service| {
            let wallet = made(service, watching(true));
            for json in requests(&dashd(), "watch") {
                import(&*wallet, &json).expect("imports");
            }
            wallet
        }),
        kind("a legacy wallet that watches", hd(), |service| {
            let wallet = made(service, watching(false));
            add_watched(&*wallet, true);
            wallet
        }),
    ]
}

/// The wallet `w` of a kind, loaded from its file, in a service of its own.
pub(super) fn source(
    kind: Kind,
) -> (tempfile::TempDir, Arc<FakeChain>, Arc<WalletService>, Arc<dyn Wallet>) {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let config = ServiceConfig {
        hd: kind.hd,
        ..config(dir.path())
    };
    let service = WalletService::new(config, chain.clone());
    let wallet = (kind.make)(&service);
    live(&chain, &*wallet);
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    (dir, chain, service, wallet)
}

/// The secrets of a plan, as bytes and as the texts that have them.
pub(super) fn needles(plan: &WalletImport) -> Vec<Vec<u8>> {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    if let Some(seed) = &plan.seed {
        if let RootImport::MasterKey {
            secret,
            ..
        } = &seed.root
        {
            needles.push(secret.to_vec());
        }
        if let RootImport::Seed(seed) = &seed.root {
            needles.push(seed.as_bytes().to_vec());
            let master =
                ExtKey::from_seed(seed.as_bytes(), key_io().secret_memory).expect("a master key");
            needles.push(master.secret.bytes().to_vec());
        }
        if let Some(phrase) = &seed.phrase {
            needles.push(phrase.mnemonic.as_bytes().to_vec());
            needles.push(phrase.passphrase.as_bytes().to_vec());
        }
    }
    needles.extend(plan.keys.iter().map(|key| key.secret.to_vec()));
    for (import, _) in &plan.descriptors {
        for word in import.descriptor.split(|c: char| !c.is_ascii_alphanumeric()) {
            let master = decode_ext_key(word, &key_io()).map(|key| key.secret.bytes().to_vec());
            let single = decode_secret(word, &key_io()).map(|key| key.secret.bytes().to_vec());
            if let Some(bytes) = master.or(single) {
                needles.extend([bytes, word.as_bytes().to_vec()]);
            }
        }
    }
    needles.sort();
    needles.dedup();
    needles.retain(|needle| !needle.is_empty());
    needles
}

/// Loaded from its own file and from the file of its plan, a wallet is the same, also with a
/// passphrase.
#[test]
fn a_plan_gives_the_wallet_that_it_describes() {
    for kind in kinds() {
        let name = kind.name;
        let (dir, _chain, service, wallet) = source(kind);
        let plan = || plan_of(&service.loaded("w"));
        let needles = needles(&plan());
        let expected = shown(&*wallet);
        let has_secrets = plan().flags & flags::DISABLE_PRIVATE_KEYS == 0;
        assert_eq!(!needles.is_empty(), has_secrets, "{name}");
        let next = plan().order_pos_next;
        assert!(next > 5, "{name}");
        service.unload(wallet, None).expect("unloads");
        let file = |copy: &str| fs::read(dir.path().join(copy).join("wallet.dat")).expect("reads");

        let plan = || {
            let wallet = load(&service, "w");
            let plan = plan_of(&service.loaded("w"));
            service.unload(wallet, None).expect("unloads");
            plan
        };
        let report = service.import("copy", plan()).expect(name);
        assert_eq!((&report.name[..], &report.warnings[..]), ("copy", &[][..]), "{name}");
        assert_eq!(names(&dir.path().join("copy")), ["wallet.dat"]);
        assert!(service.wallets().is_empty(), "it stays unloaded");
        assert_eq!(needles.iter().any(|needle| has(&file("copy"), needle)), has_secrets, "{name}");
        for _ in 0..2 {
            let copy = load(&service, "copy");
            assert_same(name, &expected, &shown(&*copy));
            assert_eq!(plan_of(&service.loaded("copy")).order_pos_next, next, "{name}");
            service.unload(copy, None).expect("unloads");
        }

        // Without a seed, the encryption makes a new pool.
        if plan().seed.is_some() {
            let copy = load(&service, "copy");
            copy.encrypt(&secret(FIRST)).expect("encrypts");
            unlock(&*copy, FIRST).expect("unlocks");
            assert_same(name, &expected, &shown(&*copy));
            service.unload(copy, None).expect("unloads");
            // The unlock after a load looks at all that the encryption wrote.
            let copy = load(&service, "copy");
            unlock(&*copy, FIRST).expect("unlocks");
            assert_same(name, &expected, &shown(&*copy));
            service.unload(copy, None).expect("unloads");
            assert!(!needles.iter().any(|needle| has(&file("copy"), needle)), "{name}");
        }

        let mut plan = plan();
        plan.encrypt_with = Some(secret(FIRST));
        if !has_secrets {
            let text = "Passphrase provided but private keys are disabled. A passphrase is only \
                        used to encrypt private keys, so cannot be used for wallets with private \
                        keys disabled.";
            assert_eq!(error(service.import("sealed", plan)), (-4, text.into()));
            continue;
        }
        service.import("sealed", plan).expect(name);
        for _ in 0..2 {
            assert!(!needles.iter().any(|needle| has(&file("sealed"), needle)), "{name}");
            assert!(!has(&file("sealed"), FIRST.as_bytes()), "{name}");
            let sealed = load(&service, "sealed");
            assert_eq!(lock_state(&*sealed), LockState::Locked);
            unlock(&*sealed, FIRST).expect("unlocks");
            assert_same(name, &expected, &shown(&*sealed));
            service.unload(sealed, None).expect("unloads");
        }
    }
}

fn count(report: &ImportReport, what: &str) -> u64 {
    report.counts.get(what).copied().unwrap_or(0)
}

/// The report has what was written, by kind.
#[test]
fn a_report_counts_the_records() {
    let kind = kinds().swap_remove(3);
    assert_eq!(kind.name, "a legacy wallet");
    let (_dir, _chain, service, _wallet) = source(kind);
    let plan = plan_of(&service.loaded("w"));
    let hd_keys = plan.hd_key_times.len() as u64;
    let report = service.import("copy", plan).expect("imports");
    let counts = [
        ("hd keys", hd_keys),
        ("loose keys", 2),
        ("watched scripts", 5),
        ("redeem scripts", 1),
        ("pool keys", 2 * u64::from(KEYPOOL)),
        ("transactions", 7),
        ("address records", 2),
        ("locked coins", 2),
        ("platform_data", 1),
    ];
    for (what, n) in counts {
        assert_eq!(count(&report, what), n, "{what} in {report:?}");
    }

    let mut plan = plan_of(&service.loaded("w"));
    let twice = with_ops(&*service.wallets()[0], |ops| {
        let mut found = None;
        ops.dump(&mut |entry| {
            if let DumpEntry::Key {
                key: Some(key),
                path: Some([_, _, _, ..]),
                ..
            } = entry
            {
                found = Some(key.secret().clone());
            }
        })?;
        Ok(found.expect("an HD key"))
    });
    plan.keys.push(KeyImport {
        secret: twice.expect("reads"),
        compressed: true,
        origin: None,
        birth: Birth::Genesis,
    });
    let report = service.import("again", plan).expect("imports");
    assert_eq!(report.warnings, ["1 loose keys are HD keys of the wallet too"]);
    assert_eq!((count(&report, "hd keys"), count(&report, "loose keys")), (hd_keys, 2));
}

type Edit = fn(&mut WalletImport);

/// Each wrong part fails the import, which leaves the name free.
fn refuses(kind: usize, cases: &[(&str, Edit)]) {
    let kind = kinds().swap_remove(kind);
    let (dir, _chain, service, _wallet) = source(kind);
    for (text, edit) in cases {
        let mut plan = plan_of(&service.loaded("w"));
        edit(&mut plan);
        let (code, found) = match service.import("new", plan) {
            Ok(report) => panic!("{text}: {report:?}"),
            Err(e) => code_and_text(e),
        };
        assert!(found.contains(text), "{text}: {found}");
        assert!(found.starts_with("Wallet import failed. "), "{found}");
        assert_eq!(code, -4, "{found}");
        let left = dir.path().join("new");
        assert!(!left.exists() || names(&left).is_empty(), "{text}");
    }
    service.import("new", plan_of(&service.loaded("w"))).expect("the name is free");
    load(&service, "new");
}

fn loose(secret: [u8; 32]) -> KeyImport {
    KeyImport {
        secret: Secure::from_slice(&secret),
        compressed: true,
        origin: None,
        birth: Birth::Genesis,
    }
}

fn pool_key(byte: u8, index: i64, internal: bool) -> PoolImport {
    PoolImport {
        index,
        internal,
        created: 5,
        pubkey: key(byte).pubkey().to_vec(),
    }
}

/// What every wallet can have wrong.
const WRONG: &[(&str, Edit)] = &[
    ("The wallet's kind is not the one that its flags say", |plan| {
        plan.flags ^= flags::DESCRIPTORS;
    }),
    ("Private keys must be disabled when using an external signer", |plan| {
        plan.flags |= flags::EXTERNAL_SIGNER;
    }),
    ("There is no wallet version -1", |plan| plan.version = -1),
    ("There is no wallet version 120201", |plan| plan.version = FEATURE_LATEST + 1),
    // Only the load says these.
    ("Wallet requires newer version of Dash Core", |plan| plan.flags |= 1 << 62),
    ("Wallet files should not be reused across chains", |plan| {
        *plan.best_block.last_mut().expect("the genesis block") = BlockHash::from([3; 32]);
    }),
    ("The seed is empty", |plan| {
        plan.seed.as_mut().expect("a seed").root = RootImport::Seed(secret(""));
    }),
    ("The master key is not valid", |plan| {
        plan.seed.as_mut().expect("a seed").root = RootImport::MasterKey {
            secret: Secure::from_slice(&[0xff; 32]),
            chain_code: Secure::from_slice(&[1; 32]),
        };
    }),
    ("The seed and its phrase are too long", |plan| {
        let phrase = plan.seed.as_mut().and_then(|seed| seed.phrase.as_mut()).expect("a phrase");
        phrase.passphrase = SecretBytes::new(vec![b'a'; 1 << 20]);
    }),
    ("A transaction cannot be read", |plan| plan.txs[0].bytes.push(0)),
    ("A transaction cannot be read", |plan| plan.txs[0].bytes.clear()),
    ("The plan has the same transaction twice", |plan| {
        let again = plan.txs[0].clone();
        plan.txs[1].bytes = again.bytes;
    }),
    ("A transaction's output is out of range", |plan| {
        plan.txs[0].bytes = core_serialize(pay(1, &[(THEIRS, i64::MAX)]).raw());
    }),
    ("The outputs of all transactions together are out of range", |plan| {
        let most = usize::try_from(i64::MAX / MAX_MONEY).expect("a small number");
        plan.txs[0].bytes = core_serialize(pay(1, &vec![(THEIRS, MAX_MONEY); most + 1]).raw());
    }),
    ("An order position is out of range", |plan| plan.txs[0].order_pos = Some(i64::MAX)),
    ("An order position is out of range", |plan| plan.txs[0].order_pos = Some(-1)),
    ("The next order position is out of range", |plan| plan.order_pos_next = i64::MAX),
    ("The plan has the same address twice", |plan| {
        plan.address_book.push(plan.address_book[0].clone());
    }),
    ("The plan has the same address record twice", |plan| {
        plan.dest_data.push(plan.dest_data[0].clone());
    }),
    ("The plan has the same locked coin twice", |plan| {
        plan.locked_coins.push(plan.locked_coins[0]);
    }),
    ("The plan has the same row of a table twice", |plan| plan.ext.push(plan.ext[0].clone())),
    ("no wallet table other", |plan| plan.ext[0].0 = ExtTable("other")),
    ("The CoinJoin salt is not one", |plan| {
        plan.ext = vec![(ExtTable(SALT), SALT.into(), vec![1; 31])];
    }),
    ("The CoinJoin salt is not one", |plan| {
        plan.ext = vec![(ExtTable(SALT), b"key".to_vec(), vec![1; 32])];
    }),
    ("Cannot import private keys to a wallet with private keys disabled", |plan| {
        plan.flags |= flags::DISABLE_PRIVATE_KEYS;
    }),
];

#[test]
fn a_descriptor_plan_with_a_wrong_part_is_refused() {
    refuses(1, WRONG);
    refuses(
        1,
        &[
            ("A descriptor wallet has only descriptors", |plan| plan.keys.push(loose([1; 32]))),
            ("The wallet's own three descriptors go with its master key", |plan| {
                let own = plan.descriptors.iter().position(|(_, own)| *own);
                plan.descriptors.remove(own.expect("an own one"));
            }),
            ("The wallet's own three descriptors go with its master key", |plan| {
                plan.descriptors.iter_mut().for_each(|(_, own)| *own = false);
            }),
            ("An own descriptor needs the wallet's master key", |plan| plan.seed = None),
            ("An own descriptor is not one that the master key gives", |plan| {
                plan.seed.as_mut().expect("a seed").root = RootImport::Seed(secret("another"));
            }),
            ("An own descriptor is not one that the master key gives", |plan| {
                let other = plan.descriptors.iter_mut().find(|(_, own)| !own);
                other.expect("another descriptor").1 = true;
            }),
            ("The plan has the same descriptor twice", |plan| {
                let of = |(import, own): &(DescriptorImport, bool)| (copy(import), *own);
                let again = of(&plan.descriptors[3]);
                plan.descriptors.push(again);
            }),
            ("Two descriptors are the active one for the same addresses", |plan| {
                for (import, _) in &mut plan.descriptors {
                    if import.range.is_some() && !import.descriptor.starts_with("combo") {
                        (import.active, import.internal) = (true, false);
                    }
                }
            }),
            ("Active descriptors must be ranged", |plan| {
                let single = plan.descriptors.iter_mut().find(|(one, _)| one.range.is_none());
                single.expect("a single one").0.active = true;
            }),
            ("descriptor", |plan| plan.descriptors[3].0.descriptor = "pkh()".into()),
            ("descriptor", |plan| {
                plan.descriptors[3].0.descriptor = format!("pkh({}", "(".repeat(100_000));
            }),
            ("The descriptors have too many scripts", |plan| {
                let range = Some((0, i32::try_from(MAX_SCRIPTS).expect("fits")));
                plan.descriptors.iter_mut().for_each(|(import, _)| import.range = range);
            }),
            ("range", |plan| {
                let ranged = plan.descriptors.iter_mut().find(|(one, _)| one.range.is_some());
                ranged.expect("a range").0.range = Some((5, 1));
            }),
            ("range", |plan| {
                let ranged = plan.descriptors.iter_mut().find(|(one, _)| one.range.is_some());
                ranged.expect("a range").0.range = Some((-5, 1));
            }),
        ],
    );
}

fn copy(import: &DescriptorImport) -> DescriptorImport {
    DescriptorImport {
        descriptor: import.descriptor.clone(),
        active: import.active,
        internal: import.internal,
        range: import.range,
        next_index: import.next_index,
        timestamp: import.timestamp,
        label: import.label.clone(),
    }
}

#[test]
fn a_legacy_plan_with_a_wrong_part_is_refused() {
    refuses(3, WRONG);
    refuses(
        3,
        &[
            ("Descriptor support must be enabled when using an external signer", |plan| {
                plan.flags |= flags::EXTERNAL_SIGNER | flags::DISABLE_PRIVATE_KEYS;
            }),
            ("A legacy wallet has no descriptors", |plan| {
                let import = DescriptorImport {
                    descriptor: "raw(51)".into(),
                    active: false,
                    internal: false,
                    range: None,
                    next_index: None,
                    timestamp: Birth::Genesis,
                    label: None,
                };
                plan.descriptors.push((import, false));
            }),
            ("A legacy wallet needs its seed, not only the master key", |plan| {
                plan.seed.as_mut().expect("a seed").root = RootImport::MasterKey {
                    secret: Secure::from_slice(&[1; 32]),
                    chain_code: Secure::from_slice(&[1; 32]),
                };
            }),
            ("There are HD counters and no seed", |plan| plan.seed = None),
            ("The plan has the same HD counter twice", |plan| {
                plan.hd_counters.push(plan.hd_counters[0]);
            }),
            ("The HD counters are too high", |plan| {
                plan.hd_counters[0].next_index = u32::MAX;
                plan.hd_counters[1].next_index = u32::MAX;
            }),
            ("There is no HD account with that number", |plan| {
                plan.hd_counters[0].account = 1 << 31;
            }),
            ("An HD key is not one that the seed and the counters make", |plan| {
                plan.hd_counters[0].next_index -= 1;
            }),
            ("An HD key is not one that the seed and the counters make", |plan| {
                plan.seed.as_mut().expect("a seed").root = RootImport::Seed(secret("another"));
            }),
            ("An HD key is not one that the seed and the counters make", |plan| {
                plan.hd_key_times[0].0.truncate(10);
            }),
            ("A secret key is not valid", |plan| plan.keys.push(loose([0; 32]))),
            ("A secret key is not valid", |plan| plan.keys.push(loose([0xff; 32]))),
            ("The plan has the same loose key twice", |plan| plan.keys.push(loose([1; 32]))),
            ("A public key is not valid", |plan| {
                plan.watch.push(WatchImport::PubKey {
                    pubkey: vec![2; 34],
                    origin: None,
                    birth: Birth::Genesis,
                });
            }),
            ("redeemScripts > 520 bytes are invalid", |plan| {
                plan.watch.push(WatchImport::RedeemScript {
                    script: vec![0x51; 521],
                    birth: Birth::Genesis,
                });
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                plan.key_pool.push(pool_key(8, 1000, false));
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                plan.key_pool.push(pool_key(3, 1000, false));
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                plan.key_pool.push(plan.key_pool[0].clone());
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                let index = plan.key_pool[0].index;
                plan.key_pool.push(pool_key(1, index, false));
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                plan.key_pool[0].internal ^= true;
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                plan.key_pool.push(pool_key(1, -1, false));
            }),
            ("key pool is not the wallet's, or is there twice", |plan| {
                plan.key_pool.push(pool_key(1, i64::MAX, false));
            }),
        ],
    );
}

/// `-usehd` against the wallet is the load's to refuse.
#[test]
fn a_plan_that_use_hd_does_not_fit_is_refused() {
    let (_dir, _chain, service, _wallet) = source(kinds().swap_remove(3));
    let plan = plan_of(&service.loaded("w"));
    let (other_dir, other) = super::legacy::service_with(no_chain());
    let (code, text) = error(other.import("new", plan));
    assert_eq!(code, -4);
    assert!(text.contains("HD"), "{text}");
    assert!(!other_dir.path().join("new/wallet.dat").exists());
}

#[test]
fn a_name_that_is_taken_is_refused() {
    let (dir, chain, service, wallet) = source(kinds().swap_remove(0));
    let plan = || plan_of(&service.loaded("w"));
    let file = || fs::read(dir.path().join("w/wallet.dat")).expect("reads");
    let taken = |name: &str| error(service.import(name, plan()));
    let expected = (-36, "Wallet \"w\" already exists.".to_owned());
    assert_eq!(taken("w"), expected);

    let kept = plan();
    let late = plan();
    service.unload(wallet, None).expect("unloads");
    let before = file();
    let (code, text) = error(service.import("w", kept));
    let path = dir.path().join("w");
    let exists =
        format!("Failed to create database path '{}'. Database already exists.", path.display());
    assert_eq!((code, text), (-36, exists));
    assert!(before == file());

    // While it loads, which reads this block.
    chain.mine(vec![]);
    let found = Arc::new(Mutex::new(None));
    let (weak, late) = (Arc::downgrade(&service), Mutex::new(Some(late)));
    let told = found.clone();
    chain.on_read(move |_| {
        if let Some(plan) = lock(&late).take() {
            let service = weak.upgrade().expect("lives");
            let result = thread::spawn(move || service.import("w", plan)).join();
            *lock(&told) = Some(result.expect("no panic"));
        }
    });
    let wallet = load(&service, "w");
    assert_eq!(lock(&found).take().map(error), Some(expected));

    fs::write(dir.path().join("f"), "a file").expect("writes");
    for name in ["f", "f/x"] {
        let created = error(service.create(name, blank()).map(drop));
        let (_, text) = error(service.import(name, plan_of(&service.loaded("w"))));
        assert_eq!(text.rsplit("failed. ").next(), created.1.rsplit("failed. ").next(), "{name}");
    }
    drop(wallet);
}

/// Without a node: import, load, read, write and unload. A node that has moved on then finds what
/// it would have found.
#[test]
fn an_offline_service_imports_and_loads() {
    let (_dir, chain, service, wallet) = source(kinds().swap_remove(3));
    let plan = plan_of(&service.loaded("w"));
    let ours = plan.address_book[0].script.clone();
    let blocks: Vec<_> = plan.txs.iter().map(|tx| tx.state).collect();
    let locator = plan.best_block.clone();

    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let offline = WalletService::offline(config(dir.path()));
    offline.import("w", plan).expect("imports");
    for _ in 0..2 {
        let copy = load(&offline, "w");
        let stored = plan_of(&offline.loaded("w"));
        assert_eq!(stored.txs.iter().map(|tx| tx.state).collect::<Vec<_>>(), blocks);
        assert_eq!(stored.best_block, locator);
        let (seen, last) = with_ops(&*copy, |ops| {
            let mut seen = Vec::new();
            ops.txs_ordered(&mut |tx| {
                seen.push(brief(&tx.state));
                true
            });
            Ok((seen, ops.last_block()))
        })
        .expect("reads");
        assert_eq!(last, None);
        assert_eq!(seen.iter().filter(|state| *state == "confirmed -1/1").count(), 1, "{seen:?}");
        set_label(&*copy, &ours, "offline").expect("writes");
        offline.unload(copy, None).expect("unloads");
    }

    chain.mine(vec![pay(9, &[(&ours, 12)])]);
    chain.reorg(2, vec![vec![], vec![], vec![pay(10, &[(&ours, 13)])]]);
    set_label(&*wallet, &ours, "offline").expect("writes");
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    let online = service_with(dir.path(), chain);
    let copy = load(&online, "w");
    assert_same("the two", &shown(&*wallet), &shown(&*copy));
}

const START: i64 = 1_700_000_000;
const HOUR: i64 = 3600;

/// Where the first scan starts: at the locator, else at the birth of the wallet.
#[test]
fn the_first_scan_starts_where_the_plan_says() {
    let chain = FakeChain::new();
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_with(dir.path(), chain.clone());
    drop(create_keyed(&service, "w"));
    let mut blocks = Vec::new();
    for n in 1..=9 {
        chain.set_time(START + i64::from(n) * HOUR);
        blocks.push(chain.mine(vec![pay(n, &[(OURS, n.into())])]).hash);
    }
    let found = |name: &str, birth_time, best_block: Vec<BlockHash>, owes| {
        let mut plan = plan_of(&service.loaded("w"));
        (plan.txs, plan.birth_time, plan.best_block) = (Vec::new(), birth_time, best_block);
        // Later than the wallet says.
        for (import, _) in &mut plan.descriptors {
            import.timestamp = Birth::Time(START + 9 * HOUR);
        }
        service.import(name, plan).expect("imports");
        let conn = Connection::open(dir.path().join(name).join("wallet.dat")).expect("opens");
        let marks: i64 = conn
            .query_row("SELECT count(*) FROM meta WHERE key = 'scan_owed_time'", (), |row| {
                row.get(0)
            })
            .expect("reads");
        assert_eq!(marks == 1, owes, "{name}");
        drop(conn);
        let wallet = load(&service, name);
        let left = service.loaded(name).scope(|ops| Ok(ops.state.scan_owed()));
        assert_eq!(left, Ok(None));
        with_ops(&*wallet, |ops| Ok(ops.tx_count())).expect("reads")
    };
    let genesis = chain.block_hash(0).expect("a block");
    // Two hours earlier, as Core's.
    assert_eq!(found("birth", Some(START + 6 * HOUR), Vec::new(), true), 6);
    assert_eq!(found("early", Some(0), Vec::new(), true), 9);
    assert_eq!(found("neither", None, Vec::new(), false), 3);
    let at = vec![blocks[7], genesis];
    assert_eq!(found("both", Some(START), at, false), 2);
}

/// Core: wallet/wallet.cpp:964 ReorderTransactions.
#[test]
fn transactions_without_a_position_get_one() {
    let (_dir, service) = service();
    let positions = |given: &[(u32, Option<i64>)], next| {
        let mut plan = empty(WalletKind::Descriptor);
        for (n, (time_received, order_pos)) in (1..).zip(given) {
            plan.txs.push(TxImport {
                bytes: core_serialize(pay(n, &[(THEIRS, n.into())]).raw()),
                state: StoredTxState::Inactive {
                    abandoned: false,
                },
                order_pos: *order_pos,
                time_received: *time_received,
                time_smart: 0,
                from_me: false,
                values: BTreeMap::new(),
                order_form: Vec::new(),
            });
        }
        plan.order_pos_next = next;
        let name = format!("{given:?}{next}").replace(|c: char| !c.is_ascii_alphanumeric(), "");
        service.import(&name, plan).expect("imports");
        let wallet = load(&service, &name);
        let plan = plan_of(&service.loaded(&name));
        let mut found: Vec<_> =
            plan.txs.iter().map(|tx| (tx.time_received, tx.order_pos.expect("one"))).collect();
        found.sort_unstable();
        service.unload(wallet, None).expect("unloads");
        (found.into_iter().map(|(_, position)| position).collect::<Vec<_>>(), plan.order_pos_next)
    };
    assert_eq!(positions(&[], 0), (vec![], 0));
    assert_eq!(positions(&[(3, None), (1, None), (2, None)], 0), (vec![0, 1, 2], 3));
    assert_eq!(positions(&[(1, Some(4)), (2, Some(3))], 9), (vec![4, 3], 9));
    assert_eq!(positions(&[(1, Some(4)), (2, Some(3))], 0), (vec![4, 3], 5));
    let mixed = [(10, None), (20, Some(0)), (30, None), (40, Some(5))];
    assert_eq!(positions(&mixed, 0), (vec![0, 1, 2, 7], 8));
    assert_eq!(positions(&[(1, Some(4)), (2, Some(4))], 0), (vec![4, 4], 5));
    // Core gives this position twice as well.
    let mixed = [(10, None), (20, Some(0)), (30, None), (40, Some(1))];
    assert_eq!(positions(&mixed, 0), (vec![0, 1, 2, 2], 3));
}

/// A wallet here has the first HD account only. The keys of others stay, as loose ones.
#[test]
fn keys_of_other_accounts_are_loose() {
    let (dir, service) = service();
    let counter = |account, internal, next_index| HdCounter {
        account,
        internal,
        next_index,
    };
    let plan = || WalletImport {
        seed: Some(SeedImport {
            root: RootImport::Seed(SecretBytes::new(vec![1; 200])),
            phrase: None,
        }),
        hd_counters: vec![counter(0, false, 2), counter(2, true, 3)],
        ..empty(WalletKind::Legacy)
    };
    let report = service.import("w", plan()).expect("imports");
    assert_eq!(report.warnings, ["3 keys of other HD accounts than the first are loose keys now"]);
    let wallet = load(&service, "w");
    let keys = with_ops(&*wallet, |ops| {
        let mut keys = BTreeMap::new();
        ops.dump(&mut |entry| {
            if let DumpEntry::Key {
                key: Some(key),
                path: Some(path),
                ..
            } = entry
            {
                keys.insert(path[2..].to_vec(), key.secret().to_vec());
            }
        })?;
        Ok(keys)
    })
    .expect("reads");
    service
        .import("sealed", {
            let mut plan = plan();
            plan.encrypt_with = Some(secret(FIRST));
            plan
        })
        .expect("imports");
    let file = |name: &str| fs::read(dir.path().join(name).join("wallet.dat")).expect("reads");
    let hardened = 1 << 31;
    for index in 0..3 {
        let key = &keys[&vec![hardened | 2, 1, index]];
        assert!(has(&file("w"), key) && !has(&file("sealed"), key));
    }
    let hd = with_ops(&*wallet, |ops| Ok(ops.hd_info())).expect("reads").expect("a chain");
    assert_eq!(hd.accounts.len(), 1);
}

/// A descriptor wallet whose master key is known, and not the seed. The phrase beside it is kept,
/// and nothing derives from it.
#[test]
fn a_master_key_is_enough() {
    let (_dir, _chain, service, wallet) = source(kinds().swap_remove(0));
    let expected = shown(&*wallet);
    let mut plan = plan_of(&service.loaded("w"));
    let own = plan.descriptors.iter().find(|(_, own)| *own).expect("an own one");
    let own = own.0.descriptor.clone();
    let phrase = |passphrase: &str| PhraseImport {
        mnemonic: secret("any words"),
        passphrase: secret(passphrase),
    };
    let mut with = |root, phrase| {
        plan.seed = Some(SeedImport {
            root,
            phrase,
        });
        std::mem::replace(&mut plan, plan_of(&service.loaded("w")))
    };
    let bare = with(master_key(&own), None);
    let kept = with(master_key(&own), Some(phrase("p")));
    let seed = service
        .loaded("w")
        .scope(|ops| Ok(ops.state.keys().own_secrets(KeyUse::Export).expect("a mnemonic").seed));
    let seeded = with(RootImport::Seed(seed.expect("reads")), Some(phrase("p")));
    let mut sealed = with(master_key(&own), Some(phrase("p")));
    sealed.encrypt_with = Some(secret(FIRST));
    for (name, plan, words) in [
        ("bare", bare, None),
        ("kept", kept, Some("any words")),
        ("seeded", seeded, Some("any words")),
        ("sealed", sealed, Some("any words")),
    ] {
        service.import(name, plan).expect("imports");
        let copy = load(&service, name);
        if name == "sealed" {
            unlock(&*copy, FIRST).expect("unlocks");
        }
        let mut found = shown(&*copy);
        let mut told = None;
        with_ops(&*copy, |ops| {
            ops.descriptors(true, &mut |_, mnemonic| {
                told = mnemonic.map(|(words, _)| words.as_bytes().to_vec());
            })
        })
        .expect("reads");
        assert_eq!(told.as_deref(), words.map(str::as_bytes), "{name}");
        let mut expected = expected.clone();
        // It is told with each descriptor.
        for state in [&mut found, &mut expected] {
            for (key, text) in state.iter_mut() {
                if key.starts_with("descriptor ") {
                    text.truncate(text.rfind(") ").expect("the time") + 1);
                }
            }
        }
        assert_same(name, &expected, &found);
    }

    // An imported descriptor of the root key has the phrase too. One with only its secret key has
    // not: the phrase does not lead to it.
    let kept = service.get("kept").expect("is loaded");
    let root = own.split(['(', '/']).nth(1).expect("a key");
    let secret = decode_ext_key(root, &key_io()).expect("a master key").secret;
    let mut twin = ExtKey::from_seed(&[1; 32], key_io().secret_memory).expect("a master key");
    twin.secret = secret.clone();
    let twin = encode_ext_key(&twin, &key_io());
    let single = Key {
        secret,
        compressed: true,
    };
    let single = encode_secret(&single, &key_io());
    for (descriptor, expected) in [
        (format!("combo({root}/0/1)"), true),
        (format!("combo({}/0/1)", *twin), false),
        (format!("pkh({})", *single), false),
    ] {
        let import = DescriptorImport {
            descriptor: descriptor.clone(),
            active: false,
            internal: false,
            range: None,
            next_index: None,
            timestamp: Birth::Genesis,
            label: None,
        };
        with_ops(&*kept, |ops| ops.import_descriptor(&import)).expect("imports");
        let mut told = None;
        with_ops(&*kept, |ops| {
            ops.descriptors(true, &mut |info, mnemonic| {
                if info.descriptor.starts_with(&descriptor) {
                    told = Some(mnemonic.is_some());
                }
            })
        })
        .expect("reads");
        assert_eq!(told, Some(expected), "{descriptor}");
    }
}

/// The plan and `importdescriptors` do the same with it.
#[test]
fn a_descriptor_with_the_keys_of_others_is_imported() {
    let (_dir, service) = service();
    let mut json = requests(&dashd(), "keys").into_iter().find(is_mixed).expect("one");
    json.as_object_mut().expect("an object").remove("label");
    let wallet = service.create("w", blank()).expect("creates").wallet;
    import(&*wallet, &json).expect("imports");
    let mut plan = empty(WalletKind::Descriptor);
    plan.descriptors = vec![(request(&json), false)];
    let report = service.import("copy", plan).expect("imports");
    assert_eq!((count(&report, "descriptors"), count(&report, "descriptor keys")), (1, 1));
    let copy = load(&service, "copy");
    let descriptors = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| {
            let mut all = Vec::new();
            ops.descriptors(false, &mut |info, _| {
                all.push((info.descriptor.clone(), info.timestamp));
            })?;
            Ok(all)
        })
        .expect("reads")
    };
    assert_eq!(descriptors(&*wallet), descriptors(&*copy));
    let said = |wallet: &dyn Wallet| {
        let mut all = said(wallet);
        // It is random.
        all.remove("salt").expect("a salt");
        all
    };
    assert_same("mixed", &said(&*wallet), &said(&*copy));
}

/// Core: wallet/wallet.cpp:3697.
#[test]
fn an_old_wallet_is_upgraded() {
    let (dir, service) = service();
    let mut plan = empty(WalletKind::Legacy);
    plan.version = 61_000;
    service.import("w", plan).expect("imports");
    let wallet = load(&service, "w");
    let version = |wallet: &dyn Wallet| with_ops(wallet, |ops| Ok(ops.version())).expect("reads");
    assert_eq!(version(&*wallet), 61_000);
    let (code, _) = error(with_ops(&*wallet, |ops| ops.upgrade(60_000)));
    assert_eq!(code, -4);
    with_ops(&*wallet, |ops| ops.upgrade(70_000)).expect("has no newer feature");
    assert_eq!(version(&*wallet), 61_000);
    let undone = with_ops(&*wallet, |ops| {
        ops.upgrade(0)?;
        assert_eq!(ops.version(), FEATURE_LATEST);
        Err::<(), _>(WalletError::Misc("undone".into()))
    });
    assert!(undone.is_err());
    assert_eq!(version(&*wallet), 61_000);
    with_ops(&*wallet, |ops| ops.upgrade(0)).expect("upgrades");
    service.unload(wallet, None).expect("unloads");
    assert_eq!(version(&*open(dir.path(), "w", KEYPOOL)), FEATURE_LATEST);

    // Core: wallet/rpc/wallet.cpp:395
    let mut plan = empty(WalletKind::Legacy);
    plan.version = 61_000;
    service.import("hd", plan).expect("imports");
    let wallet = load(&service, "hd");
    with_ops(&*wallet, |ops| ops.upgrade_to_hd(None, None)).expect("upgrades");
    assert_eq!(version(&*wallet), FEATURE_LATEST);
}

/// Core: wallet/rpc/wallet.cpp:896, wallet/wallet.cpp:910.
#[test]
fn an_old_wallet_keeps_the_rules_of_its_version() {
    let (dir, service) = service();
    let version = |wallet: &dyn Wallet| with_ops(wallet, |ops| Ok(ops.version())).expect("reads");
    let mut plan = empty(WalletKind::Legacy);
    plan.version = FEATURE_LATEST - 1;
    service.import("w", plan).expect("imports");
    let wallet = load(&service, "w");
    let seed = SecretBytes::new(vec![7; 32]);
    for seed in [None, Some(&seed)] {
        let text = "Cannot set a HD seed on a non-HD wallet. Use the upgradewallet RPC in order to \
                    upgrade a non-HD wallet to HD";
        let set = with_ops(&*wallet, |ops| ops.set_hd_seed(seed, true));
        assert_eq!(error(set), (-4, text.into()));
    }
    wallet.encrypt(&secret(FIRST)).expect("encrypts");
    assert_eq!(version(&*wallet), FEATURE_LATEST - 1);

    for (name, encrypt_with) in [("later", None), ("at once", Some(secret(FIRST)))] {
        let at_once = encrypt_with.is_some();
        let mut plan = empty(WalletKind::Legacy);
        plan.version = 10_500;
        plan.encrypt_with = encrypt_with;
        service.import(name, plan).expect("imports");
        let wallet = load(&service, name);
        if !at_once {
            assert_eq!(version(&*wallet), 10_500);
            wallet.encrypt(&secret(FIRST)).expect("encrypts");
        }
        assert_eq!(version(&*wallet), FEATURE_WALLETCRYPT, "{name}");
        service.unload(wallet, None).expect("unloads");
        assert_eq!(version(&*open(dir.path(), name, KEYPOOL)), FEATURE_WALLETCRYPT, "{name}");
    }
}

/// What is known of where the master key came from is in one row, also when that is nothing. Only the
/// row says so: a wallet that lost it is not a right one.
#[test]
fn a_descriptor_wallet_without_its_seed_does_not_load() {
    let (dir, _chain, service, wallet) = source(kinds().swap_remove(0));
    let add = "INSERT INTO sealed (source, key_id, pubkey, secret, record)
               VALUES (x'', x'', x'', zeroblob(24), NULL)";
    let drop_row = "DELETE FROM sealed WHERE source = x''";
    for (name, has_phrase, is_encrypted) in
        [("bare", false, false), ("kept", true, false), ("sealed", true, true)]
    {
        let mut plan = plan_of(&service.loaded("w"));
        let seed = plan.seed.as_mut().expect("a seed");
        seed.phrase = seed.phrase.take().filter(|_| has_phrase);
        plan.encrypt_with = is_encrypted.then(|| secret(FIRST));
        service.import(name, plan).expect("imports");
        let conn = Connection::open(dir.path().join(name).join("wallet.dat")).expect("opens");
        assert_eq!(conn.execute(drop_row, ()), Ok(1), "{name}");
        drop(conn);
        let found = service.load(name, None).and_then(|loaded| unlock(&*loaded.wallet, FIRST));
        let (_, text) = error(found);
        assert!(text.contains("corrupt"), "{name}: {text}");
    }

    // The keystore has the mnemonic of a wallet that was made here.
    service.unload(wallet, None).expect("unloads");
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    assert_eq!(conn.execute(add, ()), Ok(1));
    drop(conn);
    let (_, text) = error(service.load("w", None));
    assert!(text.contains("corrupt"), "{text}");
}

#[test]
fn an_empty_passphrase_is_warned_of() {
    let (_dir, service) = service();
    let mut plan = empty(WalletKind::Descriptor);
    plan.encrypt_with = Some(secret(""));
    let report = service.import("w", plan).expect("imports");
    let text = "Empty string given as passphrase, wallet will not be encrypted.";
    assert_eq!(report.warnings, [text]);
    let wallet = load(&service, "w");
    assert_eq!(lock_state(&*wallet), LockState::Unencrypted);
}
