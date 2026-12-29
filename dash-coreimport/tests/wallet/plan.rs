//! The import plans of the wallets in `tests/data/wallet`, against what Core said of each.

use bitcoin_hashes::hash160;
use dash_coreimport::wallet::Descriptor;
use dash_coreimport::wallet::core_records::core_records;
use dash_coreimport::wallet::plan::{Plan, PlanError, from_dump, from_wallet};
use dash_coreimport::wallet::record::{ChainCounters, KeyMeta, KeyOrigin, PubKey};
use dash_params::{ChainParamsBuilder, ChainSetup, Network, Release};
use dash_primitives::{BlockHash, OutPoint};
use dashd_wallet_api::{
    AddressPurpose, Birth, ExtTable, KeyImport, RootImport, SecretBytes as ApiSecret,
    StoredTxState, WalletImport, WalletKind, WatchImport,
};

use super::*;

fn chain(network: Network) -> ChainSetup {
    ChainParamsBuilder::new(network, Release::V24_0).build().unwrap()
}

/// An encrypted wallet's plan has the new passphrase `new`.
fn plan(wallet: CoreWallet) -> Plan {
    let secret = wallet.is_encrypted().then(|| ApiSecret::new(b"new".to_vec()));
    from_wallet(wallet, &chain(Network::Regtest), secret).unwrap()
}

fn refusal(wallet: CoreWallet) -> PlanError {
    from_wallet(wallet, &chain(Network::Regtest), None).err().unwrap()
}

fn plan_dump(dump: WalletDump) -> Plan {
    from_dump(dump, &chain(Network::Regtest), None).unwrap()
}

fn has_note(plan: &Plan, text: &str) -> bool {
    notes(plan).iter().any(|note| note.contains(text))
}

fn pubkey(key: &KeyImport) -> Vec<u8> {
    KeyBytes::new(&key.secret[..]).unwrap().public_key(key.compressed)
}

/// Every script the import watches.
fn watched(import: &WalletImport) -> BTreeSet<&[u8]> {
    let scripts = import.watch.iter().filter_map(|w| match w {
        WatchImport::Script {
            script,
            ..
        } => Some(script.as_slice()),
        _ => None,
    });
    scripts.collect()
}

fn pool(import: &WalletImport) -> Vec<&[u8]> {
    import.key_pool.iter().map(|key| key.pubkey.as_slice()).collect()
}

fn all_wallets() -> impl Iterator<Item = &'static str> {
    DESCRIPTOR_WALLETS.into_iter().chain(LEGACY_WALLETS)
}

fn notes(plan: &Plan) -> Vec<String> {
    plan.notes.iter().map(ToString::to_string).collect()
}

fn ext(import: &WalletImport, table: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rows = import.ext.iter().filter(|(name, ..)| *name.0 == *table);
    rows.map(|(_, key, value)| (key.clone(), value.clone())).collect()
}

#[test]
fn every_wallet_plans_without_a_loss() {
    for name in all_wallets() {
        let (wallet, truth) = load(name);
        let raw = wallet.clone();
        let Plan {
            import,
            notes,
        } = plan(wallet);
        assert_eq!(notes, [], "{name}");
        assert_eq!(ext(&import, "imp_report"), [], "{name}");
        let kind = if raw.is_descriptor_wallet() {
            WalletKind::Descriptor
        } else {
            WalletKind::Legacy
        };
        assert_eq!((import.kind, import.flags), (kind, raw.flags), "{name}");
        let info = &truth["rpc"]["getwalletinfo"];
        assert_eq!(i64::from(import.version), info["walletversion"].as_i64().unwrap(), "{name}");
        assert_eq!(import.txs.len() as u64, info["txcount"].as_u64().unwrap(), "{name}");
        let coins = raw.locked_coins.iter();
        let coins = coins.map(|coin| OutPoint::new(coin.txid.into(), coin.vout));
        assert!(coins.eq(import.locked_coins.iter().copied()), "{name}");
        let locator = raw.best_block.iter().map(|&hash| BlockHash::from(hash));
        assert!(locator.eq(import.best_block.iter().copied()), "{name}");
        let salt = raw.coinjoin.salt.as_ref().unwrap().expose().to_vec();
        assert_eq!(ext(&import, "cj_salt"), [(b"cj_salt".to_vec(), salt)], "{name}");
        let secret = import.encrypt_with.as_ref().map(ApiSecret::as_bytes);
        assert_eq!(secret, raw.is_encrypted().then_some(&b"new"[..]), "{name}");
        assert!(import.ext.iter().all(|(table, ..)| ExtTable::KNOWN.contains(&table.0)));
    }
}

/// The transactions a wallet of each kind has, in `listtransactions`' words.
#[test]
fn transactions_keep_their_state_order_and_times() {
    for name in all_wallets() {
        let (wallet, truth) = load(name);
        let raw = wallet.clone();
        let import = plan(wallet).import;
        for (tx, stored) in import.txs.iter().zip(raw.txs.values()) {
            assert_eq!(tx.bytes, stored.raw, "{name}");
            assert!(tx.order_pos.unwrap() < import.order_pos_next, "{name}");
        }
        let by_time: BTreeSet<_> =
            import.txs.iter().map(|tx| (tx.time_smart, tx.time_received)).collect();
        let mut confirmed = 0;
        for listed in list(&truth["rpc"]["listtransactions"]) {
            let times = ["time", "timereceived"].map(|t| listed[t].as_u64().unwrap() as u32);
            assert!(by_time.contains(&times.into()), "{name}");
            let txid = text(&listed["txid"]);
            let at = raw.txs.keys().position(|id| hash_to_hex(id) == txid).unwrap();
            let state = match listed["blockhash"].as_str() {
                Some(block) => StoredTxState::Confirmed {
                    block: hash_from_hex(block).unwrap().into(),
                    pos: listed["blockindex"].as_u64().unwrap() as u32,
                },
                None => match conflicting_block(&truth, listed) {
                    Some(block) => StoredTxState::Conflicted {
                        block: block.into(),
                    },
                    None => StoredTxState::Inactive {
                        abandoned: listed["abandoned"] == true,
                    },
                },
            };
            assert_eq!(import.txs[at].state, state, "{name}");
            confirmed += usize::from(listed.get("blockhash").is_some());
        }
        assert!(confirmed > 0);
    }
}

#[test]
fn descriptors_come_with_the_keys_core_lists() {
    for name in DESCRIPTOR_WALLETS {
        let (wallet, truth) = load(name);
        let import = plan(wallet).import;
        let secret = !truth["watch_only"].as_bool().unwrap();
        let listing = if secret {
            "listdescriptors_secret"
        } else {
            "listdescriptors"
        };
        let listed = list(&truth["rpc"][listing]["descriptors"]);
        assert_eq!(import.descriptors.len(), listed.len(), "{name}");
        for want in listed {
            let (desc, _) = text(&want["desc"]).split_once('#').unwrap();
            let (found, own) = import
                .descriptors
                .iter()
                .find(|(found, _)| found.descriptor.replace('\'', "h") == desc.replace('\'', "h"))
                .unwrap_or_else(|| panic!("{name}: a descriptor is missing"));
            assert_eq!(found.active, want["active"] == true, "{name}");
            assert_eq!(found.internal, want["internal"] == true, "{name}");
            assert_eq!(found.timestamp, Birth::Time(want["timestamp"].as_i64().unwrap()), "{name}");
            let range = want.get("range").map(|range| {
                let at = |i: usize| range[i].as_i64().unwrap() as i32;
                (at(0), at(1) + 1)
            });
            assert_eq!(found.range, range, "{name}");
            let next = want.get("next").map(|next| next.as_i64().unwrap() as i32);
            assert_eq!(found.next_index, next, "{name}");
            assert_eq!(found.label, None);
            // What a wallet made itself is `pkh`, and it always has a phrase.
            let made = truth["mnemonic"].is_string() && desc.starts_with("pkh(");
            assert_eq!(*own, made && desc.contains("/*"), "{name}");
        }
        assert!(import.keys.is_empty() && import.watch.is_empty() && import.key_pool.is_empty());
        assert_eq!(import.seed.is_some(), import.descriptors.iter().any(|(_, own)| *own), "{name}");
        if let Some(seed) = import.seed {
            let RootImport::MasterKey {
                secret,
                chain_code,
            } = seed.root
            else {
                panic!("{name}: a master key")
            };
            // The master key that every descriptor of the wallet's own starts with.
            let own = import.descriptors.iter().find(|(_, own)| *own).unwrap();
            let master = own.0.descriptor.strip_prefix("pkh(").unwrap().split('/').next().unwrap();
            let payload = base58ck::decode_check(master).unwrap();
            assert_eq!((&payload[13..45], &payload[46..]), (&chain_code[..], &secret[..]));
            let phrase = seed.phrase.unwrap();
            assert_eq!(phrase.mnemonic.as_bytes(), text(&truth["mnemonic"]).as_bytes(), "{name}");
            let passphrase = text(&truth["mnemonic_passphrase"]).as_bytes();
            assert_eq!(phrase.passphrase.as_bytes(), passphrase, "{name}");
        }
    }
}

#[test]
fn a_legacy_wallet_keeps_its_seed_keys_and_pool() {
    for name in LEGACY_WALLETS {
        let (wallet, truth) = load(name);
        let legacy = wallet.legacy.clone();
        let import = plan(wallet).import;
        assert!(import.descriptors.is_empty());
        match (&import.seed, &legacy.hd_chain) {
            (Some(seed), Some(chain)) => {
                let RootImport::Seed(root) = &seed.root else {
                    panic!("{name}: a seed")
                };
                assert_eq!(root.as_bytes(), chain.seed.expose(), "{name}");
                let phrase = seed.phrase.as_ref().map(|phrase| phrase.mnemonic.as_bytes());
                assert_eq!(phrase, truth["mnemonic"].as_str().map(str::as_bytes), "{name}");
            }
            (None, None) => {}
            _ => panic!("{name}: only one has a seed"),
        }
        let accounts = list(&truth["rpc"]["getwalletinfo"]["hdaccounts"]);
        let counters: Vec<_> = import.hd_counters.iter().map(|c| u64::from(c.next_index)).collect();
        let want: Vec<_> = accounts
            .iter()
            .flat_map(|account| ["hdexternalkeyindex", "hdinternalkeyindex"].map(|i| &account[i]))
            .map(|n| n.as_u64().unwrap())
            .collect();
        assert_eq!(counters, want, "{name}");

        let hd: BTreeSet<_> = import.hd_key_times.iter().map(|(key, _)| key.as_slice()).collect();
        let rows: BTreeSet<_> = legacy.hd_pubkeys.iter().map(|row| row.pubkey.as_bytes()).collect();
        assert_eq!(hd, rows, "{name}: each key of the seed is derived again");
        let loose: BTreeMap<_, _> =
            import.keys.iter().map(|key| (pubkey(key), &key.secret[..])).collect();
        let keys: BTreeMap<_, _> = legacy
            .keys
            .iter()
            .map(|(pubkey, key)| (pubkey.as_bytes().to_vec(), &key.plain().unwrap().expose()[..]))
            .collect();
        assert_eq!(loose, keys, "{name}");
        assert_eq!(import.key_pool.len(), legacy.pool.len(), "{name}");
        // `getaddressinfo` has a time for each key.
        let times: BTreeMap<_, _> = import
            .hd_key_times
            .iter()
            .map(|(key, time)| (key.clone(), *time))
            .chain(import.keys.iter().map(|key| match key.birth {
                Birth::Time(time) => (pubkey(key), time),
                _ => (pubkey(key), 0),
            }))
            .collect();
        for info in list(&truth["rpc"]["getaddressinfo"]) {
            if let (Some(pubkey), Some(time)) =
                (info["pubkey"].as_str(), info["timestamp"].as_i64())
                && info["ismine"] == true
            {
                assert_eq!(times[&unhex(pubkey)[..]], time, "{name}");
            }
        }
    }
}

#[test]
fn labels_and_watched_scripts_name_the_scripts_core_shows() {
    for name in all_wallets() {
        let (wallet, truth) = load(name);
        let import = plan(wallet).import;
        let book: BTreeMap<_, _> =
            import.address_book.iter().map(|entry| (&entry.script, &entry.label)).collect();
        let watched = |script: &[u8]| {
            import
                .watch
                .iter()
                .any(|w| matches!(w, WatchImport::Script { script: s, .. } if s == script))
        };
        for info in list(&truth["rpc"]["getaddressinfo"]) {
            let script = unhex(text(&info["scriptPubKey"]));
            let label = list(&info["labels"]).first().map(|label| text(label).to_owned());
            assert_eq!(
                book.get(&script).and_then(|label| label.as_ref()),
                label.as_ref(),
                "{name}"
            );
            if info["iswatchonly"] == true {
                assert!(watched(&script), "{name}");
            }
        }
        assert!(import.address_book.iter().all(|entry| entry.purpose.is_some()), "{name}");
    }
    let import = plan(load("desc-mnemonic").0).import;
    assert!(
        import
            .dest_data
            .iter()
            .all(|(_, key, value)| (&key[..], &value[..]) == ("used", &b"1"[..]))
    );
    assert_eq!(import.dest_data.len(), 2);
}

/// Both ways out of one wallet give the same keys, and hand out the same next addresses.
#[test]
fn a_dump_plans_the_wallet_its_file_does() {
    let regtest = chain(Network::Regtest);
    for name in LEGACY_WALLETS.into_iter().filter(|name| !NOT_DUMPED.contains(name)) {
        let file = plan(load(name).0).import;
        let Plan {
            import,
            notes,
        } = from_dump(load_dump(name), &regtest, None).unwrap();
        assert_eq!(notes, [], "{name}");
        assert_eq!((import.kind, import.version), (file.kind, file.version), "{name}");
        let root = |import: &WalletImport| {
            import.seed.as_ref().map(|seed| match &seed.root {
                RootImport::Seed(seed) => seed.as_bytes().to_vec(),
                RootImport::MasterKey {
                    ..
                } => panic!("{name}: a seed"),
            })
        };
        assert_eq!(root(&import), root(&file), "{name}");
        assert_eq!(import.hd_counters, file.hd_counters, "{name}");
        let hd = |import: &WalletImport| {
            import.hd_key_times.iter().cloned().collect::<BTreeMap<Vec<u8>, i64>>()
        };
        assert_eq!(hd(&import), hd(&file), "{name}");
        let loose = |import: &WalletImport| {
            let keys = import.keys.iter();
            keys.map(|key| (pubkey(key), key.secret.to_vec())).collect::<BTreeMap<_, _>>()
        };
        assert_eq!(loose(&import), loose(&file), "{name}");
        for internal in [false, true] {
            let pool = |import: &WalletImport| {
                let mut pool: Vec<_> = import.key_pool.iter().collect();
                pool.retain(|key| key.internal == internal);
                pool.sort_by_key(|key| key.index);
                let mut pool: Vec<_> = pool.into_iter().map(|key| key.pubkey.clone()).collect();
                if import.seed.is_none() {
                    // A dump lists the loose keys of one second by their hash.
                    pool.sort();
                }
                pool
            };
            assert_eq!(pool(&import), pool(&file), "{name}");
        }
        assert_eq!(import.birth_time, file.birth_time, "{name}");
        assert!(import.txs.is_empty() && import.best_block.is_empty());
    }
}

#[test]
fn a_dumps_keys_are_checked_against_its_seed() {
    // A key's uncompressed form has another address, and Core imports it as it is.
    let mut dump = load_dump("bdb-hd");
    let labelled = |key: &dump::DumpKey| matches!(key.role, KeyRole::Labelled(_));
    let at = dump.keys.iter().position(|key| key.path.is_some() && labelled(key)).unwrap();
    dump.keys[at].compressed = false;
    // And one of the wallet's keys under the path of another.
    let others: Vec<_> = (0..dump.keys.len())
        .filter(|&other| other != at && dump.keys[other].path.is_some())
        .take(2)
        .collect();
    let path = dump.keys[others[0]].path.clone();
    let path = std::mem::replace(&mut dump.keys[others[1]].path, path);
    dump.keys[others[0]].path = path;
    let changed = [at, others[0], others[1]].map(|at| dump.keys[at].clone());
    let of_three = plan_dump(dump);
    for key in changed {
        let want = key.key.public_key(key.compressed);
        assert!(of_three.import.keys.iter().any(|key| pubkey(key) == want));
        assert!(of_three.import.hd_key_times.iter().all(|(key, _)| *key != want));
    }
    let kept = notes(&of_three);
    let kept = kept.iter().filter(|note| note.contains("not the key its path gives"));
    assert_eq!(kept.count(), 3);

    // Counters behind the keys, an account that has none, and a script older than every key.
    let whole = plan_dump(load_dump("bdb-hd")).import;
    let mut dump = load_dump("bdb-hd");
    dump.hd.as_mut().unwrap().accounts = vec![None];
    dump.scripts[0].created = 77;
    for key in &mut dump.keys {
        key.created = key.created.max(78);
    }
    let behind = plan_dump(dump);
    assert_eq!(behind.import.hd_counters, whole.hd_counters);
    assert_eq!(behind.import.birth_time, Some(77));
    assert_eq!(pool(&behind.import), pool(&whole));
    assert!(has_note(&behind, "HD account 0: missing"));
    assert!(has_note(&behind, "HD chain 0/0: its counter was behind"));

    // An uncompressed key's place in the chain is taken too.
    let mut dump = load_dump("bdb-hd");
    dump.hd.as_mut().unwrap().accounts = vec![Some(ChainCounters::default())];
    let coin = "m/44'/1'/0'/0/";
    dump.keys.retain(|key| key.path.as_ref().is_some_and(|path| path.starts_with(coin)));
    dump.keys.truncate(1);
    dump.keys[0].compressed = false;
    let index: u32 = dump.keys[0].path.as_ref().unwrap()[coin.len()..].parse().unwrap();
    assert_eq!(plan_dump(dump).import.hd_counters[0].next_index, index + 1);

    // Without the seed, every key is a loose one.
    let mut dump = load_dump("bdb-hd");
    dump.hd = None;
    let loose = plan_dump(dump).import;
    assert_eq!(loose.keys.len(), whole.keys.len() + whole.hd_key_times.len());
    assert_eq!(loose.key_pool.len(), whole.key_pool.len());

    // A seed alone: its keys may be of any age.
    let mut dump = load_dump("bdb-hd");
    dump.keys.clear();
    dump.scripts.clear();
    assert_eq!(plan_dump(dump).import.birth_time, Some(1));
}

#[test]
fn a_dumps_pool_has_no_key_twice_and_none_that_was_used() {
    let mut dump = load_dump("bdb-nonhd");
    let reserve: Vec<_> =
        dump.keys.iter().filter(|key| key.role == KeyRole::Reserve).cloned().collect();
    let whole = plan_dump(dump.clone()).import;
    assert_eq!(whole.key_pool.len(), reserve.len());
    let mut used = reserve[0].clone();
    used.role = KeyRole::Labelled(b"used".to_vec());
    dump.keys.extend([used, reserve[1].clone()]);
    let plan = plan_dump(dump);
    let gone = reserve[0].key.public_key(reserve[0].compressed);
    let want: Vec<_> = pool(&whole).into_iter().filter(|key| *key != gone).collect();
    assert_eq!(pool(&plan.import), want);
    assert!(has_note(&plan, "not one to hand out"));
    assert!(has_note(&plan, "twice in the key pool"));
}

#[test]
fn a_locked_wallet_and_another_networks_are_refused() {
    let locked = CoreWallet::load(&dumped_records("bdb-encrypted")).unwrap();
    assert_eq!(refusal(locked), PlanError::Locked);
    let on_main = |wallet| from_wallet(wallet, &chain(Network::Main), None).err();
    for name in ["desc-mnemonic", "bdb-hd", "bdb-nonhd", "bdb-watch"] {
        assert_eq!(on_main(load(name).0), Some(PlanError::OtherNetwork), "{name}");
    }
    // Without the network's name, by the extended keys.
    let (mut wallet, _) = load("desc-watch");
    wallet.network_magic = None;
    wallet.address_book.clear();
    assert_eq!(on_main(wallet), Some(PlanError::OtherNetwork));
    let dump = from_dump(load_dump("bdb-nonhd"), &chain(Network::Main), None);
    assert_eq!(dump.err().unwrap(), PlanError::OtherNetwork);

    let (mut wallet, _) = load("bdb-hd");
    wallet.legacy.hd_chain.as_mut().unwrap().accounts.get_mut(&0).unwrap().external = 2_000_000;
    assert!(matches!(refusal(wallet), PlanError::TooManyKeys(_)));
    let (mut wallet, _) = load("bdb-hd");
    wallet.descriptors = load("desc-watch").0.descriptors;
    assert_eq!(refusal(wallet), PlanError::MixedKinds);
}

#[test]
fn a_phrase_of_another_seed_is_left_out() {
    let words = SecretBytes::new(b"not the words of this wallet".to_vec());
    let (mut wallet, _) = load("bdb-hd");
    wallet.legacy.hd_chain.as_mut().unwrap().mnemonic = words.clone();
    let legacy = plan(wallet);
    let (mut wallet, _) = load("desc-mnemonic");
    for descriptor in wallet.descriptors.values_mut() {
        descriptor.keys[0].mnemonic = words.clone();
    }
    let descriptors = plan(wallet);
    let mut dump = load_dump("bdb-hd");
    dump.hd.as_mut().unwrap().mnemonic = words;
    let dump = from_dump(dump, &chain(Network::Regtest), None).unwrap();
    for plan in [&legacy, &descriptors, &dump] {
        let seed = plan.import.seed.as_ref().unwrap();
        assert!(seed.phrase.is_none());
        assert!(notes(plan)[0].starts_with("the recovery phrase: "), "{:?}", notes(plan));
        assert_eq!(ext(&plan.import, "imp_report").len(), plan.notes.len());
    }
}

#[test]
fn hd_keys_the_seed_does_not_make_are_only_watched() {
    let (mut wallet, _) = load("bdb-hd");
    let row = &mut wallet.legacy.hd_pubkeys[0];
    row.change ^= 1;
    let pubkey = row.pubkey.as_bytes().to_vec();
    // Of a multisig with the key, which Core counts as the wallet's own.
    let multisig = [&[0x51, 33][..], &pubkey, &[0x51, 0xae]].concat();
    wallet.legacy.scripts.push(multisig.clone());
    let highest = wallet.legacy.hd_pubkeys[1..].iter().filter(|row| row.change == 0);
    let highest = highest.map(|row| row.index()).max().unwrap();
    // And a counter behind the keys.
    let counters = wallet.legacy.hd_chain.as_mut().unwrap().accounts.get_mut(&0).unwrap();
    counters.external = 1;
    let plan = plan(wallet);
    assert!(plan.import.hd_key_times.iter().all(|(key, _)| *key != pubkey));
    let known = plan
        .import
        .watch
        .iter()
        .filter(|w| matches!(w, WatchImport::PubKey { pubkey: p, .. } if *p == pubkey));
    assert_eq!(known.count(), 1);
    let bare = [&[33][..], &pubkey, &[0xac]].concat();
    let p2sh = [&[0xa9, 20][..], &hash160::Hash::hash(&multisig).to_byte_array(), &[0x87]].concat();
    let p2pkh =
        [&[0x76, 0xa9, 20][..], &hash160::Hash::hash(&pubkey).to_byte_array(), &[0x88, 0xac]]
            .concat();
    for script in [&bare, &p2sh, &p2pkh] {
        assert!(watched(&plan.import).contains(&script[..]));
    }
    assert_eq!(plan.import.hd_counters[0].next_index, highest + 1);
    let notes = notes(&plan);
    assert!(notes.iter().any(|note| note.ends_with("it is only watched")));
    let raised = notes.iter().filter(|note| note.starts_with("HD chain 0/0: its counter"));
    assert_eq!(raised.count(), 1);
}

/// Core derives a key from its row, whatever its chain says of accounts.
#[test]
fn hd_rows_are_read_as_core_reads_them() {
    let whole = plan(load("bdb-hd").0).import;
    let (mut wallet, _) = load("bdb-hd");
    wallet.legacy.hd_chain.as_mut().unwrap().accounts.clear();
    for row in &mut wallet.legacy.hd_pubkeys {
        row.change *= 2;
    }
    let plan = plan(wallet);
    assert_eq!(plan.import.hd_key_times, whole.hd_key_times);
    assert_eq!(plan.import.hd_counters, whole.hd_counters);
    assert_eq!(pool(&plan.import), pool(&whole));

    let (mut wallet, _) = load("bdb-hd");
    wallet.legacy.hd_chain.as_mut().unwrap().accounts.clear();
    wallet.legacy.hd_pubkeys.clear();
    let counters = self::plan(wallet).import.hd_counters;
    assert_eq!(counters.iter().map(|c| (c.account, c.next_index)).collect::<Vec<_>>(), [(0, 0); 2]);
}

#[test]
fn the_pool_has_only_keys_to_hand_out() {
    let whole = plan(load("bdb-hd").0).import;
    assert!(whole.key_pool.len() > 3);
    let (mut wallet, _) = load("bdb-hd");
    let legacy = &mut wallet.legacy;
    // One the seed does not make, one the wallet does not have, and one twice.
    let row = legacy.hd_pubkeys.iter_mut().find(|row| row.pubkey == legacy.pool[0].pubkey);
    row.unwrap().change ^= 1;
    let (_, stranger) = (&legacy.pool[1], load("bdb-encrypted").0.legacy.pool.remove(0).pubkey);
    legacy.pool[1].pubkey = stranger;
    let mut again = legacy.pool[2].clone();
    again.index = 1_000_000;
    legacy.pool.push(again);
    let of_three = plan(wallet);
    assert_eq!(pool(&of_three.import), pool(&whole)[2..]);
    let out = notes(&of_three).iter().filter(|note| note.contains("not one to hand out")).count();
    assert_eq!(out, 2);
    assert!(has_note(&of_three, "twice in the key pool"));

    // A wallet without secret keys hands out what it watches, and no other does.
    let (mut wallet, _) = load("bdb-watch");
    let key = load("bdb-hd").0.legacy.pool.remove(0);
    let script = [&[33][..], key.pubkey.as_bytes(), &[0xac]].concat();
    wallet.legacy.watch_scripts.push(script);
    wallet.legacy.pool = vec![key];
    assert_eq!(plan(wallet.clone()).import.key_pool.len(), 1);
    wallet.flags &= !flags::DISABLE_PRIVATE_KEYS;
    assert_eq!(plan(wallet).import.key_pool.len(), 0);

    // One with a place that is none, and one that is said to be of the other chain.
    let (mut wallet, _) = load("bdb-hd");
    wallet.legacy.pool[0].index = -1;
    wallet.legacy.pool[1].internal ^= true;
    wallet.legacy.pool[2].index = 1 << 62;
    let of_three = plan(wallet);
    assert_eq!(pool(&of_three.import), pool(&whole)[3..]);
}

#[test]
fn a_wallet_that_contradicts_its_flags_is_refused() {
    for name in ["bdb-hdseed", "bdb-nonhd", "desc-mnemonic"] {
        let (mut wallet, _) = load(name);
        wallet.flags |= flags::DISABLE_PRIVATE_KEYS;
        assert_eq!(refusal(wallet), PlanError::NoSecrets, "{name}");
    }
}

#[test]
fn a_dumps_script_that_cannot_be_spent_is_left_out() {
    let mut dump = load_dump("bdb-hd");
    let scripts = |plan: &Plan| {
        let redeem = |w: &&WatchImport| matches!(w, WatchImport::RedeemScript { .. });
        plan.import.watch.iter().filter(redeem).count()
    };
    let before = scripts(&plan_dump(dump.clone()));
    for len in [520, 521] {
        dump.scripts.push(dump::DumpScript {
            line: len,
            script: vec![0x51; len],
            created: 0,
        });
    }
    let plan = plan_dump(dump);
    assert_eq!(scripts(&plan), before + 1);
    assert!(has_note(&plan, "line 521: a redeem script too long to be spent"));
}

#[test]
fn a_dump_without_its_last_line_says_so() {
    let mut dump = load_dump("bdb-hd");
    let note = "the file may be cut off";
    assert!(!has_note(&plan_dump(dump.clone()), note));
    dump.complete = false;
    assert!(has_note(&plan_dump(dump), note));
}

/// Core makes no such descriptor active, and takes none of them for active over RPC.
#[test]
fn only_a_descriptor_that_gives_addresses_is_active() {
    let (wallet, _) = load("desc-nomnemonic");
    let (&single, _) = wallet
        .descriptors
        .iter()
        .find(|(_, descriptor)| !descriptor.record.text.contains('*'))
        .unwrap();
    let active = |wallet: CoreWallet| {
        let plan = plan(wallet);
        let count = plan.import.descriptors.iter().filter(|(d, _)| d.active).count();
        (count, has_note(&plan, "it cannot be the one new addresses come from"))
    };
    assert_eq!(active(wallet.clone()), (2, false));
    let mut odd = wallet.clone();
    odd.active_external = Some(single);
    assert_eq!(active(odd), (1, true));
    let mut combo = wallet;
    let descriptor = combo.descriptors.get_mut(&combo.active_external.unwrap()).unwrap();
    descriptor.record.text = descriptor.record.text.replacen("pkh(", "combo(", 1);
    assert_eq!(active(combo), (1, true));
}

#[test]
fn a_wallet_with_a_transaction_that_does_not_read_is_scanned_from_its_birth() {
    let raw = dumped_records("bdb-hd");
    let whole = plan(CoreWallet::load(&raw).unwrap()).import;
    let damaged = change(&raw, b"tx", |bytes| bytes.truncate(100));
    let plan = plan(CoreWallet::load(&damaged).unwrap());
    assert_eq!(plan.import.txs.len(), whole.txs.len() - 1);
    assert_eq!(notes(&plan).len(), 1);
    assert!(!whole.best_block.is_empty() && plan.import.best_block.is_empty());
    assert_eq!(plan.import.birth_time, whole.birth_time);
}

/// As Core, which then takes the wallet to be as old as the chain.
#[test]
fn a_key_without_a_time_makes_the_wallet_old() {
    let (mut wallet, _) = load("bdb-hdseed");
    assert!(plan(wallet.clone()).import.birth_time.unwrap() > 1);
    // Metadata of a key that is not there.
    let meta = wallet.legacy.key_meta.values().next().unwrap().clone();
    let stranger = load("bdb-hd").0.legacy.pool.remove(0).pubkey;
    wallet.legacy.key_meta.insert(stranger, meta);
    assert_eq!(plan(wallet).import.birth_time, Some(1));
}

#[test]
fn a_loose_key_keeps_its_origin() {
    let mut wallet = load("bdb-nonhd").0;
    let [first, second] = [0, 1].map(|n| wallet.legacy.keys.keys().nth(n).unwrap().clone());
    wallet.legacy.key_meta.get_mut(&first).unwrap().origin = Some(KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![0x8000_0000, 7],
    });
    let import = plan(wallet).import;
    let origin = |want: &PubKey| {
        let key = import.keys.iter().find(|key| pubkey(key) == want.as_bytes()).unwrap();
        key.origin.as_ref().map(|origin| (origin.fingerprint, &origin.path[..]))
    };
    assert_eq!(origin(&first), Some(([1, 2, 3, 4], &[0x8000_0000, 7][..])));
    assert_eq!(origin(&second), None);
}

/// The multisig itself is not looked at: only `importmulti` gives an origin to another's key.
#[test]
fn a_key_of_a_multisig_keeps_its_origin() {
    let mut wallet = load("bdb-nonhd").0;
    // `importmulti` gives it no time.
    let meta = KeyMeta {
        created: 0,
        origin: Some(KeyOrigin {
            fingerprint: [1, 2, 3, 4],
            path: vec![0x8000_0000, 7],
        }),
    };
    let other = load("bdb-hd").0.legacy.pool.remove(0).pubkey;
    wallet.legacy.key_meta.insert(other.clone(), meta.clone());
    let import = plan(wallet).import;
    let wanted = WatchImport::Origin {
        pubkey: other.as_bytes().to_vec(),
        origin: dashd_wallet_api::KeyOrigin {
            fingerprint: [1, 2, 3, 4],
            path: vec![0x8000_0000, 7],
        },
    };
    assert_eq!(import.watch.iter().filter(|watch| **watch == wanted).count(), 1);

    let chain = chain(Network::Regtest);
    let (raw, notes) =
        core_records(&import, &chain, &super::migrate::key_io(&chain), None).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    let written = CoreWallet::load(&raw).unwrap();
    assert_eq!(written.legacy.key_meta[&other], meta);
}

/// `importmulti` of a multisig with a key of the chain gives that key the origin in its text.
#[test]
fn a_key_of_the_chain_keeps_an_imported_origin() {
    let own = |import: &WalletImport| {
        let own = import.watch.iter().filter_map(|watch| match watch {
            WatchImport::PubKey {
                pubkey,
                origin,
                ..
            } => Some((pubkey.clone(), origin.clone())),
            _ => None,
        });
        own.collect::<Vec<_>>()
    };
    let unchanged = load("bdb-hd").0;
    let before = own(&plan(unchanged.clone()).import);
    let pubkey = unchanged.legacy.hd_pubkeys[0].pubkey.clone();
    let made = unchanged.legacy.key_meta[&pubkey].clone();
    // The second has the key's own path, of another master key.
    for path in [Vec::new(), made.origin.unwrap().path] {
        let mut wallet = unchanged.clone();
        let meta = KeyMeta {
            created: made.created,
            origin: Some(KeyOrigin {
                fingerprint: [1, 2, 3, 4],
                path: path.clone(),
            }),
        };
        wallet.legacy.key_meta.insert(pubkey.clone(), meta.clone());
        let import = plan(wallet).import;
        let wanted = dashd_wallet_api::KeyOrigin {
            fingerprint: [1, 2, 3, 4],
            path,
        };
        let more: Vec<_> = own(&import).into_iter().filter(|key| !before.contains(key)).collect();
        assert_eq!(more, [(pubkey.as_bytes().to_vec(), Some(wanted))]);
        assert!(import.hd_key_times.iter().any(|(key, _)| key == pubkey.as_bytes()));

        let chain = chain(Network::Regtest);
        let (raw, notes) =
            core_records(&import, &chain, &super::migrate::key_io(&chain), None).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(CoreWallet::load(&raw).unwrap().legacy.key_meta[&pubkey], meta);
    }
}

/// Records Core writes seldom or never, and text that is no text.
#[test]
fn odd_records_carry_over_or_are_noted() {
    let raw = dumped_records("bdb-nonhd");
    let truth = truth("bdb-nonhd");
    let address = text(&truth["rpc"]["getaddressinfo"][0]["address"]).to_owned();
    // Not an address, so it is not quoted: it could be a secret.
    let raw = with_keyed_record(&raw, "purpose", &sized(b"XmainnetOrNot"), &sized(b"send"));
    let destination = [sized(address.as_bytes()), sized(b"rr7")].concat();
    let raw = with_keyed_record(&raw, "destdata", &destination, &sized(b"plain"));
    let destination = [sized(address.as_bytes()), sized(b"rr8")].concat();
    let raw = with_keyed_record(&raw, "destdata", &destination, &sized(&[0xff, 0xfe]));
    let destination = [sized(address.as_bytes()), sized(b"rr\xff")].concat();
    let raw = with_keyed_record(&raw, "destdata", &destination, &sized(b"no number"));
    let raw = with_keyed_record(&raw, "nonesuch", &[], &[]);
    let raw = with_keyed_record(&raw, "g_object", &[3; 32], b"object");
    let raw = with_keyed_record(&raw, "platform_data", &sized(b"name"), &sized(b"value"));
    let pending = [&[1][..], &[4; 32], &5u32.to_le_bytes(), &6i64.to_le_bytes()].concat();
    let raw = with_record(&raw, "cj_pending_obs", &pending);
    // A key that is watched by a pay-to-pubkey script is known.
    let pubkey = load("bdb-hd").0.legacy.pool[0].pubkey.as_bytes().to_vec();
    let script = [&[33][..], &pubkey, &[0xac]].concat();
    let raw = with_keyed_record(&raw, "watchs", &sized(&script), b"1");
    // Unless it is no point of the curve: no square is 5^3 + 7.
    let no_point = [&[2][..], &[0; 31], &[5]].concat();
    let no_key = [&[33][..], &no_point, &[0xac]].concat();
    let raw = with_keyed_record(&raw, "watchs", &sized(&no_key), b"1");

    let mut wallet = CoreWallet::load(&raw).unwrap();
    let entry = wallet.address_book.get_mut(address.as_bytes()).unwrap();
    entry.label = Some(b"caf\xe9".to_vec());
    entry.purpose = Some(b"nonesuch".to_vec());
    let tx = wallet.txs.values_mut().next().unwrap();
    tx.state = TxState::Unrecognized {
        block: [0; 32],
        index: 3,
    };
    let plan = plan(wallet);
    let import = &plan.import;

    let requests: Vec<_> =
        import.dest_data.iter().map(|(_, key, value)| (&key[..], &value[..])).collect();
    assert_eq!(requests, [("rr7", &b"plain"[..]), ("rr8", &[0xff, 0xfe])]);
    let entry =
        import.address_book.iter().find(|entry| entry.label.as_deref() == Some("caf\u{fffd}"));
    assert_eq!(entry.unwrap().purpose, None);
    assert!(import.address_book.iter().any(|entry| entry.purpose == Some(AddressPurpose::Receive)));
    assert_eq!(ext(import, "gov_objects"), [(vec![3; 32], b"object".to_vec())]);
    assert_eq!(ext(import, "platform_data"), [(b"name".to_vec(), b"value".to_vec())]);
    assert_eq!(ext(import, "cj_pending_obs"), [(b"cj_pending_obs".to_vec(), pending)]);
    let known: Vec<_> = import
        .watch
        .iter()
        .filter_map(|w| match w {
            WatchImport::PubKey {
                pubkey,
                ..
            } => Some(pubkey),
            _ => None,
        })
        .collect();
    assert_eq!(known, [&pubkey]);
    assert!(watched(import).is_superset(&[&script[..], &no_key].into()));
    assert_eq!(import.birth_time, Some(1), "a script without a time");

    let notes = notes(&plan);
    for want in [
        "a text is not UTF-8",
        "its purpose is none",
        "a saved payment request",
        "not an address of this network",
        "its state does not read",
        "an address book entry of 13 bytes",
        "(nonesuch): a record type",
    ] {
        assert_eq!(notes.iter().filter(|note| note.contains(want)).count(), 1, "{want}");
    }
    let report = ext(import, "imp_report");
    assert!(report.iter().map(|(_, text)| &text[..]).eq(notes.iter().map(String::as_bytes)));
    assert!(!notes.iter().any(|note| note.contains("Xmainnet")));
}

#[test]
fn descriptor_keys_go_where_their_public_keys_are() {
    // Of the three a wallet makes, one is gone: there is no root, and each keeps its key.
    let (mut wallet, _) = load("desc-mnemonic");
    let coinjoin = wallet.descriptors.values().find(|d| d.record.text.contains("/9h/")).unwrap();
    let id = coinjoin.record.id;
    let coinjoin = wallet.descriptors.remove(&id).unwrap();
    let plan_of_two = plan(wallet.clone());
    assert!(plan_of_two.import.seed.is_none());
    assert!(
        plan_of_two.import.descriptors.iter().all(|(d, own)| !own && d.descriptor.contains("tprv"))
    );
    assert!(
        notes(&plan_of_two).iter().all(|note| note.contains("its recovery phrase is left out"))
    );

    // A text that is not the id's, and a key that is not in the text.
    let mut other = coinjoin;
    other.record.text = "sh(multi(1,02aa,[01020304/1h]03bb))".to_owned();
    wallet.descriptors.insert(id, other);
    let notes = notes(&plan(wallet));
    assert!(notes.iter().any(|note| note.contains("its text is not the one")));
    assert!(notes.iter().any(|note| note.contains("a secret key that is not in its text")));
}

/// The wallet's own three stop being so when their key is not a master key.
#[test]
fn a_root_is_a_master_key() {
    let own = |wallet: &CoreWallet| {
        let import = plan(wallet.clone()).import;
        let own = import.descriptors.iter().filter(|(_, own)| *own).count();
        assert_eq!(import.seed.is_some(), own == 3);
        assert!(import.descriptors.iter().all(|(d, _)| d.descriptor.contains("tprv")));
        own
    };
    let (wallet, _) = load("desc-mnemonic");
    assert_eq!(own(&wallet), 3);

    // Another extended key with the same key: at depth 1, or with another chain code.
    let with_byte = |at: usize| {
        let mut wallet = wallet.clone();
        for descriptor in wallet.descriptors.values_mut() {
            let text = &mut descriptor.record.text;
            let xpub = text.split(['(', '/']).nth(1).unwrap().to_owned();
            let mut payload = base58ck::decode_check(&xpub).unwrap();
            payload[at] ^= 1;
            let changed = Base58CkString::encode(&payload).unwrap();
            *text = text.replace(&xpub, changed.as_str());
        }
        wallet
    };
    assert_eq!(own(&with_byte(4)), 0);
    let other_chain = with_byte(20);
    assert_eq!(own(&other_chain), 3);
    let plan = plan(other_chain);
    assert!(plan.import.seed.as_ref().unwrap().phrase.is_none(), "its phrase makes other keys");
    assert!(has_note(&plan, "the recovery phrase: it does not make"));
}

/// Of two wallets' descriptors in one, the active one's master key is the root.
#[test]
fn of_two_masters_the_active_one_is_the_root() {
    let (one, _) = load("desc-mnemonic");
    let (other, _) = load("desc-weak");
    let root = |external| {
        let mut both = one.clone();
        both.descriptors.extend(other.descriptors.clone());
        both.active_external = external;
        let plan = plan(both);
        assert!(has_note(&plan, "the seed: the wallet has a second one"));
        assert_eq!(plan.import.descriptors.iter().filter(|(_, own)| *own).count(), 3);
        plan.import.seed.unwrap().phrase.unwrap().mnemonic.as_bytes().to_vec()
    };
    for wallet in [&one, &other] {
        let phrase = plan(wallet.clone()).import.seed.unwrap().phrase.unwrap();
        assert!(root(wallet.active_external) == phrase.mnemonic.as_bytes());
    }
}

#[test]
fn a_descriptor_without_sound_numbers_or_keys_is_refused() {
    let (wallet, _) = load("desc-mnemonic");
    let id = wallet.active_external.unwrap();
    let with = |edit: &dyn Fn(&mut Descriptor)| {
        let mut wallet = wallet.clone();
        edit(wallet.descriptors.get_mut(&id).unwrap());
        wallet
    };
    for (range, next) in [((-1, 5), 0), ((0, 5), 6), ((3, 5), 2), ((5, 3), 5)] {
        let refusal = refusal(with(&|d| (d.record.range, d.record.next_index) = (range, next)));
        assert!(matches!(refusal, PlanError::Descriptor { .. }), "{range:?} {next}");
    }
    assert_eq!(refusal(with(&|d| d.record.range.1 = i32::MAX)), PlanError::TooManyScripts);
    // Without its secret key, a text with hardened steps gives no address.
    let refusal = refusal(with(&|d| d.keys.clear()));
    assert!(matches!(refusal, PlanError::Descriptor { .. }));
    // Every address used, and none made yet.
    for (range, next) in [((0, 7), 7), ((0, 0), 0)] {
        let import = plan(with(&|d| (d.record.range, d.record.next_index) = (range, next))).import;
        let (found, _) = import.descriptors.iter().find(|(d, _)| d.active && !d.internal).unwrap();
        assert_eq!((found.range, found.next_index), (Some(range), Some(next)));
    }
}

#[test]
fn a_long_list_is_cut_and_counted() {
    let mut text = std::fs::read(path("bdb-nonhd.dump")).unwrap();
    text.extend(b"x\n".repeat(10_005));
    let plan = plan_dump(dump::parse(&text).unwrap());
    assert_eq!(plan.notes.len(), 10_001);
    assert_eq!(plan.notes[10_000].to_string(), "this list: 5 more are left out");
}

#[test]
fn a_wallet_that_loses_its_encryption_says_so() {
    let plan = from_wallet(load("bdb-encrypted").0, &chain(Network::Regtest), None).unwrap();
    assert_eq!(notes(&plan), ["the wallet: it was encrypted, and the new one is not"]);
}

#[test]
fn the_new_passphrase_goes_along() {
    let secret = ApiSecret::new(b"new".to_vec());
    let plan = from_wallet(load("desc-watch").0, &chain(Network::Regtest), Some(secret)).unwrap();
    assert_eq!(plan.import.encrypt_with.unwrap().as_bytes(), b"new");
}
