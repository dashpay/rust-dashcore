//! The plan that a service gives of a wallet it has loaded.

use dash_signing::key_io::{ExtKey, decode_ext_key, encode_ext_key};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    Birth, CreateOptions, KeyOrigin, KeyUse, LockState, PhraseImport, RootImport, Wallet,
    WalletImport, WalletKind, WalletLoader as _, WatchImport, flags, with_ops,
};

use super::encrypt::{FIRST, lock_state, secret, unlock};
use super::import_plan::{assert_same, empty, kinds, plan_of, shown, source};
use super::imports::{dashd, import, requests};
use super::keys::key_io;
use super::ledger::{OURS, pay};
use super::legacy::{key, legacy};
use super::{
    State, blank, code_and_text, create_keyed, create_legacy, load, service, service_with,
};
use crate::WalletService;
use crate::spk::legacy::p2pkh;

/// Everything that both this and [`plan_of`] say. That gives the master key of a descriptor wallet
/// where this has the seed, and has no birth times of the wallet and of a redeem script.
fn facts(plan: &WalletImport) -> State {
    let mut facts = State::new();
    let mut add = |what: &str, text: String| {
        let before = facts.insert(format!("{what} {text}"), String::new());
        assert!(before.is_none(), "{what} {text} twice");
    };
    add("kind", format!("{:?} {} {}", plan.kind, plan.flags, plan.version));
    if let Some(seed) = &plan.seed {
        let words = |phrase: &PhraseImport| {
            [&phrase.mnemonic, &phrase.passphrase].map(|part| part.as_bytes().to_vec())
        };
        add("phrase", format!("{:?}", seed.phrase.as_ref().map(words)));
        add("master key", master_of(&seed.root));
    }
    plan.hd_counters.iter().for_each(|counter| add("counter", format!("{counter:?}")));
    plan.hd_key_times.iter().for_each(|time| add("time", format!("{time:?}")));
    plan.key_pool.iter().for_each(|key| add("pool", format!("{key:?}")));
    for key in &plan.keys {
        let secret = key.secret.to_vec();
        add("key", format!("{secret:?} {} {:?} {:?}", key.compressed, key.origin, key.birth));
    }
    for watch in &plan.watch {
        match watch {
            WatchImport::RedeemScript {
                script,
                ..
            } => add("redeem script", format!("{script:?}")),
            watch => add("watch", format!("{watch:?}")),
        }
    }
    for (import, own) in &plan.descriptors {
        let what = (import.active, import.internal, import.range, import.next_index);
        let rest = (import.timestamp, &import.label, own);
        add("descriptor", format!("{} {what:?} {rest:?}", import.descriptor));
    }
    plan.txs.iter().for_each(|tx| add("tx", format!("{tx:?}")));
    plan.address_book.iter().for_each(|entry| add("address", format!("{entry:?}")));
    plan.dest_data.iter().for_each(|record| add("record", format!("{record:?}")));
    plan.locked_coins.iter().for_each(|coin| add("lock", format!("{coin:?}")));
    plan.ext.iter().for_each(|row| add("row", format!("{row:?}")));
    add("next", plan.order_pos_next.to_string());
    add("best block", format!("{:?}", plan.best_block));
    facts
}

fn master_of(root: &RootImport) -> String {
    let master = match root {
        RootImport::Seed(seed) => {
            let master = ExtKey::from_seed(seed.as_bytes(), key_io().secret_memory);
            encode_ext_key(&master.expect("a master key"), &key_io()).to_string()
        }
        RootImport::MasterKey {
            secret,
            chain_code,
        } => return format!("{:?} {:?}", secret.to_vec(), chain_code.to_vec()),
    };
    let master = decode_ext_key(&master, &key_io()).expect("a master key");
    format!("{:?} {:?}", master.secret.bytes().to_vec(), &master.neuter().encode()[9..41])
}

fn export(service: &WalletService, name: &str) -> WalletImport {
    service.export(name).expect("exports")
}

/// The export says what the wallet's own calls and rows say, and gives the same wallet, as often as
/// it is done and with a passphrase too.
#[test]
fn an_export_is_the_plan_of_the_wallet() {
    for kind in kinds() {
        let name = kind.name;
        let (_dir, _chain, service, wallet) = source(kind);
        let plan = export(&service, "w");
        let expected = facts(&plan_of(&service.loaded("w")));
        assert_same(name, &expected, &facts(&plan));
        let is_seed = |plan: &WalletImport| {
            plan.seed.as_ref().map(|seed| matches!(seed.root, RootImport::Seed(_)))
        };
        assert_ne!(is_seed(&plan), Some(false), "{name}: it knows its seed");
        assert!(plan.encrypt_with.is_none());
        let has_secrets = plan.flags & flags::DISABLE_PRIVATE_KEYS == 0;
        let all = shown(&*wallet);

        service.import("copy", plan).expect(name);
        let copy = load(&service, "copy");
        assert_same(name, &all, &shown(&*copy));
        let again = export(&service, "copy");
        assert_same(name, &expected, &facts(&again));
        service.import("again", again).expect(name);
        assert_same(name, &all, &shown(&*load(&service, "again")));
        // The wallet is as it was.
        assert_same(name, &all, &shown(&*wallet));
        assert_same(name, &expected, &facts(&plan_of(&service.loaded("w"))));

        let mut sealed = export(&service, "w");
        sealed.encrypt_with = Some(secret(FIRST));
        if !has_secrets {
            continue;
        }
        service.import("sealed", sealed).expect(name);
        let sealed = load(&service, "sealed");
        let refused = Some((
            -13,
            "Error: Please enter the wallet passphrase with walletpassphrase first.".to_owned(),
        ));
        assert_eq!(service.export("sealed").err().map(code_and_text), refused, "{name}");
        sealed.unlock(&secret(FIRST), 100, true).expect("unlocks for mixing");
        assert_eq!(service.export("sealed").err().map(code_and_text), refused, "{name}");
        unlock(&*sealed, FIRST).expect("unlocks");
        let plan = export(&service, "sealed");
        assert!(plan.encrypt_with.is_none());
        assert_same(name, &expected, &facts(&plan));
        assert_eq!(lock_state(&*sealed), LockState::Unlocked, "{name}");
        service.import("open", plan).expect(name);
        assert_same(name, &all, &shown(&*load(&service, "open")));
    }
}

/// Only a loaded wallet has an export. One without a secret key needs no unlock.
#[test]
fn what_an_export_asks_for() {
    let (_dir, service) = service();
    let missing = (-18, "Requested wallet does not exist or is not loaded".to_owned());
    assert_eq!(service.export("w").err().map(code_and_text), Some(missing.clone()));
    let options = CreateOptions {
        passphrase: Some(secret(FIRST)),
        ..blank()
    };
    let wallet = service.create("w", options).expect("creates").wallet;
    assert_eq!(lock_state(&*wallet), LockState::Locked);
    let plan = export(&service, "w");
    assert_eq!((plan.flags, plan.birth_time), (flags::DESCRIPTORS | flags::BLANK_WALLET, None));
    service.unload(wallet, None).expect("unloads");
    assert_eq!(service.export("w").err().map(code_and_text), Some(missing));
}

/// A descriptor whose keys the wallet has only some of.
#[test]
fn a_descriptor_with_some_secret_keys() {
    let (_dir, service) = service();
    let wallet = service.create("w", blank()).expect("creates").wallet;
    let requests = requests(&dashd(), "keys");
    let mixed: Vec<_> = requests
        .iter()
        .filter(|json| json["desc"].as_str().is_some_and(|text| text.contains("multi")))
        .collect();
    assert!(!mixed.is_empty());
    for json in &mixed {
        import(&*wallet, json).expect("imports");
    }
    // Neither listing has the secret keys of such a one.
    let listed = with_ops(&*wallet, |ops| ops.descriptors(true, &mut |_, _| ()));
    assert_eq!(listed.map_err(code_and_text), Err((-4, "Can't get descriptor string.".into())));
    let signs = |name: &str| {
        let loaded = service.loaded(name);
        let keys = loaded.scope(|ops| {
            let keys = ops.state.keys();
            let of = |source: &crate::spk::registry::Source| {
                let ids = keys.imported_ids(source.descriptor.id());
                let ids: Vec<_> = ids.map(|id| (*id, keys.has_key(source, id))).collect();
                (source.descriptor.text().to_owned(), ids, source.descriptor.position())
            };
            Ok(ops.state.registry().sources().map(of).collect::<Vec<_>>())
        });
        keys.expect("reads")
    };
    let plan = export(&service, "w");
    let texts: Vec<_> = plan.descriptors.iter().map(|(one, _)| one.descriptor.clone()).collect();
    service.import("copy", plan).expect("imports");
    let copy = load(&service, "copy");
    let expected = signs("w");
    assert!(expected.iter().all(|(_, ids, _)| !ids.is_empty()));
    assert_eq!(signs("copy"), expected);
    assert_eq!(wallet.monitor_set().scripts.len(), copy.monitor_set().scripts.len());
    let again = export(&service, "copy");
    assert_eq!(
        again.descriptors.iter().map(|(one, _)| one.descriptor.clone()).collect::<Vec<_>>(),
        texts
    );
}

/// A lock of a coin that a load forgets is not part of the wallet.
#[test]
fn only_stored_locks_are_exported() {
    let (_dir, service) = service();
    let wallet = create_keyed(&service, "w");
    let coins = [1, 2]
        .map(|n| pay(n, &[(OURS, 1)]).txid())
        .map(|txid| dash_consensus::primitives::OutPoint::new(txid, 0));
    with_ops(&*wallet, |ops| {
        ops.lock_coin(&coins[0], true)?;
        ops.lock_coin(&coins[1], false)
    })
    .expect("locks");
    assert_eq!(export(&service, "w").locked_coins, coins[..1]);
}

/// What the plan says of a legacy wallet's own keys beside their times: an origin that an import
/// gave to an HD key, a pool key that is given out for now, and a loose key that the HD chain passed
/// over, which a copy has as an HD key.
#[test]
fn odd_keys_of_a_legacy_wallet() {
    let (_dir, service) = service();
    let wallet = create_legacy(&service, "w");
    let origin = KeyOrigin {
        fingerprint: [4; 4],
        path: vec![1, 2],
    };
    let first = with_ops(&*wallet, |ops| {
        let first = ops.new_destination("", None)?;
        let id = first[3..23].try_into().expect("an id");
        ops.set_key_origins(&[(id, origin.clone())])?;
        Ok(first)
    })
    .expect("writes");
    let reserved =
        with_ops(&*wallet, |ops| ops.reserve_destination(dashd_wallet_api::Pool::External))
            .expect("reserves");
    let plan = export(&service, "w");
    let pubkey = |script: &[u8]| {
        let id = script[3..23].try_into().expect("an id");
        with_ops(&*wallet, |ops| Ok(ops.pubkey(&id))).expect("reads").expect("a key").pubkey
    };
    assert!(plan.key_pool.iter().any(|key| key.pubkey == pubkey(&reserved.script)));
    service.import("copy", plan).expect("imports");
    let copy = load(&service, "copy");
    let said = with_ops(&*copy, |ops| Ok(ops.address_info(&first).origin));
    assert_eq!(said, Ok(Some(origin)));

    // The next key of the chain comes to the wallet as a loose one first.
    let next = export(&service, "copy");
    let counter = next.hd_counters.iter().find(|counter| !counter.internal).expect("a counter");
    let mut longer = export(&service, "w");
    for counter in &mut longer.hd_counters {
        counter.next_index += u32::from(!counter.internal);
    }
    service.import("longer", longer).expect("imports");
    let longer = load(&service, "longer");
    let passed = || {
        let key = service.loaded("longer").scope(|ops| {
            let path = [44 | 1 << 31, 1 | 1 << 31, 1 << 31, 0, counter.next_index];
            Ok(ops.state.keys().derived_key(&path, KeyUse::General))
        });
        key.expect("reads").expect("an HD key")
    };
    let script = p2pkh(&passed().key_id());
    assert!(longer.monitor_set().scripts.contains(&script));
    let loose = passed();
    // Which `importmulti` gives it.
    let told = KeyOrigin {
        fingerprint: [5; 4],
        path: Vec::new(),
    };
    with_ops(&*copy, |ops| {
        let id = loose.key_id();
        ops.import_keys(&mut [(loose, Birth::Time(77))].into_iter())?;
        ops.set_key_origins(&[(id, told.clone())])?;
        ops.top_up(Some(super::KEYPOOL + 2))
    })
    .expect("passes it over");
    let plan = export(&service, "copy");
    assert!(plan.hd_key_times.contains(&(passed().pubkey().to_vec(), 77)));
    let report = service.import("last", plan).expect("imports");
    assert_eq!(report.warnings, ["1 loose keys are HD keys of the wallet too"]);
    let last = load(&service, "last");
    let created = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| Ok(ops.address_info(&script).timestamp)).expect("reads")
    };
    assert_eq!((created(&*copy), created(&*last)), (Some(77), Some(77)));
    for wallet in [&copy, &last] {
        let said = with_ops(&**wallet, |ops| Ok(ops.address_info(&script).origin));
        assert_eq!(said, Ok(Some(told.clone())));
    }
    let (mut one, mut other) = (copy.monitor_set().scripts, last.monitor_set().scripts);
    one.sort();
    other.sort();
    assert_eq!(one, other);
}

pub(super) const START: i64 = 1_700_000_000;
const HOUR: i64 = 3600;

/// A chain with a payment to `script` in each of its blocks, which are an hour apart.
fn mine(chain: &FakeChain, script: &[u8], blocks: std::ops::RangeInclusive<u8>) {
    for n in blocks {
        chain.set_time(START + i64::from(n) * HOUR);
        chain.mine(vec![pay(n, &[(script, n.into())])]);
    }
}

/// The scan that a wallet owes when it is exported is made by the load of the copy, which finds
/// again what the wallet had of earlier blocks too.
#[test]
fn an_owed_scan_survives_the_export() {
    let chain = FakeChain::new();
    chain.set_time(START);
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_with(dir.path(), chain.clone());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let own = with_ops(&*wallet, |ops| ops.new_destination("own", None)).expect("an address");
    let late = p2pkh(&key(1).key_id());
    mine(&chain, &own, 1..=5);
    mine(&chain, &late, 8..=14);
    wallet.sync_with_chain().expect("syncs");
    let blocks = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| {
            let mut found = Vec::new();
            ops.txs_ordered(&mut |tx| {
                found.push(super::ledger::brief(&tx.state));
                true
            });
            found.sort();
            Ok(found)
        })
        .expect("reads")
    };
    assert_eq!(blocks(&*wallet).len(), 5);
    let reservation = wallet.reserve_rescan(false).expect("is free");
    let time = START + 9 * HOUR;
    with_ops(&*wallet, |ops| {
        ops.import_keys(&mut [(key(1), Birth::Time(time))].into_iter()).map(drop)
    })
    .expect("imports");
    // Such a scan does not come to the earlier payments.
    service.loaded("w").locked(|ops| ops.owe_scan(time)).expect("writes");
    let owed = |name: &str| service.loaded(name).locked(|ops| Ok(ops.state.scan_owed()));
    assert_eq!(owed("w"), Ok(Some(time)));
    let plan = export(&service, "w");
    assert!(plan.best_block.is_empty());
    assert_eq!(plan.birth_time, Some(START), "the birth of the wallet's own keys");
    service.import("copy", plan).expect("imports");
    let copy = load(&service, "copy");
    assert_eq!(owed("copy"), Ok(None));
    assert_eq!(blocks(&*copy).len(), 12);
    drop(reservation);
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    assert_eq!(blocks(&*wallet), blocks(&*copy)[..]);

    // The wallet's own birth is no better guide: this one's keys say that they are younger than its
    // payments.
    let mut young = export(&service, "copy");
    young.hd_key_times.iter_mut().for_each(|(_, created)| *created = time);
    young.keys.iter_mut().for_each(|key| key.birth = Birth::Time(time));
    service.import("young", young).expect("imports");
    let young = load(&service, "young");
    let reservation = young.reserve_rescan(false).expect("is free");
    service.loaded("young").locked(|ops| ops.owe_scan(time)).expect("writes");
    let plan = export(&service, "young");
    assert_eq!(plan.birth_time, Some(START + HOUR), "its first payment");
    service.import("old", plan).expect("imports");
    assert_eq!(blocks(&*load(&service, "old")), blocks(&*copy)[..]);
    drop(reservation);
}

/// Without a node nobody knows when a block was: the copy has to read all of them.
#[test]
fn an_owed_scan_without_a_node() {
    let chain = FakeChain::new();
    chain.set_time(START);
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_with(dir.path(), chain.clone());
    let wallet = create_keyed(&service, "w");
    let reservation = wallet.reserve_rescan(false).expect("is free");
    let own = with_ops(&*wallet, |ops| ops.new_destination("own", None)).expect("an address");
    mine(&chain, &own, 1..=3);
    wallet.sync_with_chain().expect("syncs");
    service.loaded("w").scope(|ops| ops.owe_scan(START + 3 * HOUR)).expect("writes");
    drop(reservation);
    service.unload(wallet, None).expect("unloads");
    let offline = WalletService::offline(super::config(dir.path()));
    load(&offline, "w");
    let plan = export(&offline, "w");
    assert_eq!((plan.best_block.len(), plan.birth_time), (0, Some(1)));
    let nothing = empty(WalletKind::Descriptor);
    offline.import("nothing", nothing).expect("imports");
    load(&offline, "nothing");
    assert_eq!(export(&offline, "nothing").birth_time, None);
}
