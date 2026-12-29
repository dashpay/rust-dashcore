//! Random plans, with parts that are right, wrong or do not go together: an import works or fails
//! cleanly, and what was imported loads.

use std::cell::Cell;

use dash_consensus::primitives::{BlockHash, OutPoint, TxHash, core_serialize};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressBookEntry, AddressPurpose, Birth, DescriptorImport, ExtTable, HdCounter, KeyImport,
    KeyOrigin, KeyUse, LockState, PhraseImport, PoolImport, RootImport, SecretBytes, SeedImport,
    StoredTxState, TxImport, WalletChain as _, WalletImport, WalletKind, WalletLoader as _,
    WatchImport, flags,
};
use proptest::collection::vec;
use proptest::option::{of, weighted};
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::TestRunner;

use super::encrypt::{FIRST, lock_state, names, secret, unlock};
use super::import_plan::{empty, kinds, plan_of, said, source};
use super::imports::{dashd, requests};
use super::ledger::{CHANGE, OURS, THEIRS, pay, spend};
use super::legacy::key;
use super::{MNEMONIC, service_with};
use crate::stored::FEATURE_LATEST;

const HARDENED: u32 = 1 << 31;

/// Mostly `good`, else one of `bad`.
fn mostly<T: Clone + std::fmt::Debug + 'static>(
    good: impl Strategy<Value = T> + 'static,
    bad: &[T],
) -> BoxedStrategy<T> {
    prop_oneof![40 => good, 1 => select(bad.to_vec())].boxed()
}

fn script() -> BoxedStrategy<Vec<u8>> {
    let known = [OURS, CHANGE, THEIRS, b"", &[0x51]].map(<[u8]>::to_vec).to_vec();
    prop_oneof![4 => select(known), 1 => vec(any::<u8>(), 0..600)].boxed()
}

fn time() -> BoxedStrategy<i64> {
    prop_oneof![0..2_000_000_000i64, select(vec![0, 1, -1, i64::MIN, i64::MAX])].boxed()
}

fn birth() -> BoxedStrategy<Birth> {
    prop_oneof![
        Just(Birth::Genesis),
        time().prop_map(Birth::Time),
        any::<i32>().prop_map(Birth::Height),
    ]
    .boxed()
}

fn origin() -> BoxedStrategy<Option<KeyOrigin>> {
    let path = vec(any::<u32>(), 0..4);
    of((any::<[u8; 4]>(), path).prop_map(|(fingerprint, path)| KeyOrigin {
        fingerprint,
        path,
    }))
    .boxed()
}

/// The parts that every wallet has.
#[derive(Clone, Debug)]
struct Common {
    flags: u64,
    version: i32,
    birth_time: Option<i64>,
    seed: Option<(Vec<u8>, bool, Option<Vec<u8>>)>,
    txs: Vec<TxImport>,
    next: i64,
    addresses: Vec<(Vec<u8>, Option<String>)>,
    dest_data: Vec<(Vec<u8>, String, Vec<u8>)>,
    locked: Vec<(u8, u32)>,
    ext: Vec<(&'static str, Vec<u8>, Vec<u8>)>,
    blocks: Vec<u8>,
    encrypted: bool,
}

fn tx() -> BoxedStrategy<TxImport> {
    let paid = |n| pay(n, &[(OURS, 100), (THEIRS, 1)]);
    let bytes = prop_oneof![
        20 => (0..12u8).prop_map(move |n| core_serialize(paid(n).raw())),
        20 => (0..12u8).prop_map(move |n| {
            core_serialize(spend(&[(&paid(n), 0)], &[(CHANGE, 90)]).raw())
        }),
        1 => vec(any::<u8>(), 0..80),
        1 => (0..60usize).prop_map(move |len| core_serialize(paid(1).raw())[..len].to_vec()),
        1 => Just(core_serialize(pay(1, &[(OURS, -1)]).raw())),
    ];
    let state = (0..4u8, 0..4u8, any::<u32>()).prop_map(|(kind, block, pos)| {
        let block = BlockHash::from([block; 32]);
        match kind {
            0 => StoredTxState::Confirmed {
                block,
                pos,
            },
            1 => StoredTxState::Conflicted {
                block,
            },
            kind => StoredTxState::Inactive {
                abandoned: kind == 2,
            },
        }
    });
    let position = weighted(0.7, mostly(0..1_000_000i64, &[-1, i64::MAX, i64::MIN]));
    let values = proptest::collection::btree_map(
        select(vec!["comment", "to", "n", "replaces_txid", ""]).prop_map(str::to_owned),
        any::<String>(),
        0..3,
    );
    let form = vec((any::<String>(), any::<String>()), 0..2);
    (bytes, state, position, any::<(u32, u32, bool)>(), values, form)
        .prop_map(|(bytes, state, order_pos, (received, smart, from_me), values, order_form)| {
            TxImport {
                bytes,
                state,
                order_pos,
                time_received: received,
                time_smart: smart,
                from_me,
                values,
                order_form,
            }
        })
        .boxed()
}

fn common() -> BoxedStrategy<Common> {
    let flags = mostly(
        select(vec![0, 0, 0, flags::AVOID_REUSE, flags::BLANK_WALLET, flags::DISABLE_PRIVATE_KEYS]),
        &[flags::DESCRIPTORS, 1 << 20, 1 << 50, u64::MAX],
    );
    let version =
        mostly(select(vec![0, 60_000, FEATURE_LATEST]), &[-1, FEATURE_LATEST + 1, i32::MAX]);
    let words = select(vec![MNEMONIC.as_bytes().to_vec(), b"\xff".to_vec(), Vec::new()]);
    let seed_bytes = mostly(vec(any::<u8>(), 1..70), &[Vec::new()]);
    let seed = of((seed_bytes, prop::bool::weighted(0.2), of(words)));
    let bytes = || vec(any::<u8>(), 0..40);
    let text = || select(vec!["", "a", "rr0", "\u{0}\u{1f600}"]).prop_map(str::to_owned);
    let table = select(vec![
        "platform_data",
        "platform_data",
        "platform_data",
        "gov_objects",
        "imp_report",
        "cj_pending_obs",
        "cj_salt",
        "none",
    ]);
    let first =
        (flags, version, of(time()), seed, vec(tx(), 0..6), mostly(0..100i64, &[-1, i64::MAX]));
    let second = (
        vec((script(), of(text())), 0..3),
        vec((script(), text(), bytes()), 0..3),
        vec((0..12u8, 0..3u32), 0..3),
        weighted(0.3, vec((table, bytes(), bytes()), 1..3)),
        vec(0..5u8, 0..3),
        prop::bool::weighted(0.2),
    );
    (first, second)
        .prop_map(|(first, second)| {
            let (flags, version, birth_time, seed, txs, next) = first;
            let (addresses, dest_data, locked, ext, blocks, encrypted) = second;
            Common {
                flags,
                version,
                birth_time,
                seed,
                txs,
                next,
                addresses,
                dest_data,
                locked,
                ext: ext.unwrap_or_default(),
                blocks,
                encrypted,
            }
        })
        .boxed()
}

#[derive(Clone, Debug)]
struct Legacy {
    counters: Vec<(u32, bool, u32)>,
    /// Of the key with this byte, or of these bytes.
    times: Vec<(Vec<u8>, i64)>,
    pool: Vec<(i64, bool, u8)>,
    keys: Vec<(u8, bool, Option<KeyOrigin>, Birth)>,
    watch: Vec<WatchImport>,
}

fn pubkey() -> BoxedStrategy<Vec<u8>> {
    let good = (1..6u8).prop_map(|byte| key(byte).pubkey().to_vec());
    mostly(good, &[Vec::new(), vec![2; 33], vec![4; 65], vec![2; 700]])
}

fn legacy() -> BoxedStrategy<Legacy> {
    let account = mostly(0..2u32, &[HARDENED - 1, HARDENED, u32::MAX]);
    let next = mostly(0..5u32, &[HARDENED, u32::MAX]);
    let counters = weighted(0.5, vec((account, any::<bool>(), next), 0..4));
    let times = weighted(0.1, vec((pubkey(), time()), 0..2));
    let index = mostly(0..20i64, &[-1, 1 << 62, i64::MAX]);
    let pool = weighted(0.3, vec((index, any::<bool>(), 1..5u8), 0..4));
    let keys = vec((mostly(1..5u8, &[0, 0xff]), any::<bool>(), origin(), birth()), 0..4);
    let watch = prop_oneof![
        (pubkey(), origin(), birth()).prop_map(|(pubkey, origin, birth)| WatchImport::PubKey {
            pubkey,
            origin,
            birth,
        }),
        (script(), birth()).prop_map(|(script, birth)| WatchImport::Script {
            script,
            birth,
        }),
        (script(), birth()).prop_map(|(script, birth)| WatchImport::RedeemScript {
            script,
            birth,
        }),
        (pubkey(), origin()).prop_filter_map("no origin", |(pubkey, origin)| {
            Some(WatchImport::Origin {
                pubkey,
                origin: origin?,
            })
        }),
        (1..6u8, birth()).prop_map(|(byte, birth)| WatchImport::Script {
            script: [&[33], key(byte).pubkey(), &[0xac]].concat(),
            birth,
        }),
    ];
    (counters, times, pool, keys, vec(watch, 0..5))
        .prop_map(|(counters, times, pool, keys, watch)| Legacy {
            counters: counters.unwrap_or_default(),
            times: times.unwrap_or_default(),
            pool: pool.unwrap_or_default(),
            keys,
            watch,
        })
        .boxed()
}

/// A descriptor's string, whether it is active and for change, its range, the next index, its
/// time, and whether it says to be the wallet's own.
type Descriptor = (String, (bool, bool), Option<(i32, i32)>, Option<i32>, Birth, bool);

fn descriptor() -> BoxedStrategy<Descriptor> {
    let dashd = dashd();
    let known = ["keys", "watch"].map(|name| requests(&dashd, name)).concat();
    let known: Vec<(String, bool)> = known
        .iter()
        .map(|json| (json["desc"].as_str().expect("text").to_owned(), json.get("range").is_some()))
        .collect();
    let bad = ["", "pkh()", "pkh(cMceq)", "raw(5)", "#", "sh(multi(1))"];
    let bad = bad.map(|text| (text.to_owned(), false));
    let range = mostly(
        (0..3i32, 0..9i32).prop_map(|(a, b)| (a, a + b)),
        &[(-1, 1), (5, 2), (i32::MAX - 1, i32::MAX), (0, i32::MAX), (i32::MIN, i32::MAX)],
    );
    let next = mostly(0..5i32, &[-1, i32::MAX, i32::MIN]);
    let is = |chance| prop::bool::weighted(chance);
    ((mostly(select(known), &bad), is(0.98)), (is(0.3), is(0.5)), range, next, birth(), is(0.02))
        .prop_map(|(((text, ranged), fits), use_, range, next, birth, own)| {
            let has_range = ranged == fits;
            let use_ = (use_.0 && (ranged || !fits), use_.1);
            (text, use_, has_range.then_some(range), has_range.then_some(next), birth, own)
        })
        .boxed()
}

/// Where each of the wallet's own three descriptors is: its range, the next index and its time.
type Positions = Vec<((i32, i32), i32, Birth)>;

fn positions() -> BoxedStrategy<Positions> {
    let place = (0..3i32, 1..9i32, 0..9i32)
        .prop_map(|(start, len, next)| ((start, start + len), start + next.min(len)));
    let place = mostly(place, &[((-1, 1), 0), ((5, 2), 3), ((0, 3), -1), ((2, 3), 1)]);
    vec((place, birth()).prop_map(|((range, next), birth)| (range, next, birth)), 3).boxed()
}

#[derive(Clone, Debug)]
enum Scripts {
    Legacy(Legacy),
    Descriptors(Vec<Descriptor>),
    /// Whether the wallet's root is its seed, its own three descriptors, and others.
    Own(bool, Positions, Vec<Descriptor>),
}

/// The seed of a wallet, its master key, and its three descriptors.
struct Own {
    seed: SecretBytes,
    master: (Secure<32>, Secure<32>),
    descriptors: Vec<DescriptorImport>,
}

impl Own {
    fn new() -> Own {
        let (_dir, _chain, service, _wallet) = source(kinds().swap_remove(0));
        let wallet = service.loaded("w");
        let seed = wallet.scope(|ops| {
            Ok(ops.state.keys().own_secrets(KeyUse::Export).expect("a mnemonic").seed)
        });
        let plan = plan_of(&wallet);
        let RootImport::MasterKey {
            secret,
            chain_code,
        } = plan.seed.expect("a seed").root
        else {
            panic!("a descriptor has the master key");
        };
        Own {
            seed: seed.expect("reads"),
            master: (secret, chain_code),
            descriptors: plan.descriptors.into_iter().map(|(descriptor, _)| descriptor).collect(),
        }
    }

    fn root(&self, is_seed: bool) -> RootImport {
        match is_seed {
            true => RootImport::Seed(SecretBytes::new(self.seed.as_bytes().to_vec())),
            false => RootImport::MasterKey {
                secret: self.master.0.clone(),
                chain_code: self.master.1.clone(),
            },
        }
    }
}

fn imported(all: Vec<Descriptor>) -> impl Iterator<Item = (DescriptorImport, bool)> {
    all.into_iter().map(|(descriptor, (active, internal), range, next_index, timestamp, own)| {
        let import = DescriptorImport {
            descriptor,
            active,
            internal,
            range,
            next_index,
            timestamp,
            label: None,
        };
        (import, own)
    })
}

fn plan(common: Common, scripts: Scripts, genesis: BlockHash, own: &Own) -> WalletImport {
    let kind = match scripts {
        Scripts::Legacy(_) => WalletKind::Legacy,
        Scripts::Descriptors(_) | Scripts::Own(..) => WalletKind::Descriptor,
    };
    let mut plan = empty(kind);
    plan.flags ^= common.flags;
    plan.version = common.version;
    plan.birth_time = common.birth_time;
    plan.seed = common.seed.map(|(seed, is_master, words)| SeedImport {
        root: match is_master {
            true => RootImport::MasterKey {
                secret: Secure::from_slice(&[seed.first().copied().unwrap_or(0); 32]),
                chain_code: Secure::from_slice(&[5; 32]),
            },
            false => RootImport::Seed(SecretBytes::new(seed)),
        },
        phrase: words.map(|words| PhraseImport {
            mnemonic: SecretBytes::new(words),
            passphrase: secret("p"),
        }),
    });
    plan.txs = common.txs;
    plan.order_pos_next = common.next;
    let addresses = common.addresses.into_iter();
    plan.address_book = addresses
        .map(|(script, label)| AddressBookEntry {
            script,
            purpose: label.is_some().then_some(AddressPurpose::Receive),
            label,
        })
        .collect();
    plan.dest_data = common.dest_data;
    plan.locked_coins = common
        .locked
        .iter()
        .map(|(n, vout)| OutPoint::new(TxHash::from([*n; 32]), *vout))
        .collect();
    let ext = common.ext.into_iter();
    plan.ext = ext.map(|(table, key, value)| (ExtTable(table), key, value)).collect();
    // Some are of another chain.
    plan.best_block = common.blocks.iter().map(|n| BlockHash::from([*n; 32])).collect();
    if common.blocks.first().is_some_and(|first| *first > 0) {
        plan.best_block.push(genesis);
    }
    plan.encrypt_with = common.encrypted.then(|| secret(FIRST));
    match scripts {
        Scripts::Legacy(legacy) => add_legacy(&mut plan, legacy),
        Scripts::Descriptors(all) => {
            // It goes with the own three only.
            plan.seed = plan.seed.filter(|seed| matches!(seed.root, RootImport::MasterKey { .. }));
            plan.descriptors = imported(all).collect();
        }
        Scripts::Own(is_seed, positions, others) => {
            plan.seed = Some(SeedImport {
                root: own.root(is_seed),
                phrase: plan.seed.and_then(|seed| seed.phrase),
            });
            let all = own.descriptors.iter().zip(positions);
            plan.descriptors = all
                .map(|(own, (range, next_index, timestamp))| {
                    let import = DescriptorImport {
                        descriptor: own.descriptor.clone(),
                        range: Some(range),
                        next_index: Some(next_index),
                        timestamp,
                        label: None,
                        ..*own
                    };
                    (import, true)
                })
                .collect();
            let others = imported(others).map(|(mut import, is_own)| {
                import.active = false;
                (import, is_own)
            });
            plan.descriptors.extend(others);
        }
    }
    plan
}

fn add_legacy(plan: &mut WalletImport, legacy: Legacy) {
    let counters = legacy.counters.into_iter();
    plan.hd_counters = counters
        .map(|(account, internal, next_index)| HdCounter {
            account,
            internal,
            next_index,
        })
        .collect();
    plan.hd_key_times = legacy.times;
    let pool = legacy.pool.into_iter();
    plan.key_pool = pool
        .map(|(index, internal, byte)| PoolImport {
            index,
            internal,
            created: 7,
            pubkey: key(byte).pubkey().to_vec(),
        })
        .collect();
    let keys = legacy.keys.into_iter();
    plan.keys = keys
        .map(|(byte, compressed, origin, birth)| KeyImport {
            secret: Secure::from_slice(&[byte; 32]),
            compressed,
            origin,
            birth,
        })
        .collect();
    plan.watch = legacy.watch;
}

#[test]
fn a_random_plan_works_or_fails_cleanly() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    chain.mine(vec![pay(1, &[(OURS, 100), (THEIRS, 1)])]);
    let genesis = chain.block_hash(0).expect("a block");
    let service = service_with(dir.path(), chain);
    let config = ProptestConfig {
        cases: 600,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let scripts = prop_oneof![
        2 => legacy().prop_map(Scripts::Legacy),
        2 => vec(descriptor(), 0..4).prop_map(Scripts::Descriptors),
        2 => (any::<bool>(), positions(), vec(descriptor(), 0..2))
            .prop_map(|(is_seed, positions, others)| Scripts::Own(is_seed, positions, others)),
    ];
    let own = Own::new();
    let outcomes = Cell::new([0; 6]);
    let next = Cell::new(0);
    let result = TestRunner::new(config).run(&(common(), scripts), |(common, scripts)| {
        let name = format!("w{}", next.replace(next.get() + 1));
        let kind = match scripts {
            Scripts::Legacy(_) => 0,
            Scripts::Descriptors(_) => 1,
            Scripts::Own(..) => 2,
        };
        let encrypted = common.encrypted;
        // One that has or makes its keys gives out addresses.
        let gives = match kind {
            0 => common.flags & (flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET) == 0,
            _ => kind == 2,
        };
        let result = service.import(&name, plan(common, scripts, genesis, &own));
        let mut counts = outcomes.get();
        counts[kind * 2 + usize::from(result.is_ok())] += 1;
        outcomes.set(counts);
        let left = dir.path().join(&name);
        if let Err(e) = result {
            prop_assert!(!left.exists() || names(&left).is_empty(), "{e}");
            return Ok(());
        }
        prop_assert_eq!(names(&left), ["wallet.dat"]);
        for _ in 0..2 {
            let loaded = service.load(&name, None);
            let wallet = loaded.map_err(|e| TestCaseError::fail(e.to_string()))?.wallet;
            if encrypted {
                prop_assert_eq!(lock_state(&*wallet), LockState::Locked);
                unlock(&*wallet, FIRST).map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            let said = said(&*wallet);
            let next = said.iter().filter(|(what, _)| what.starts_with("next of "));
            for (what, text) in next.filter(|_| gives) {
                prop_assert!(text.starts_with("Some(Ok("), "{what}: {text}");
            }
            service.unload(wallet, None).expect("unloads");
        }
        Ok(())
    });
    println!("refused and imported: {:?}", outcomes.get());
    result.expect("holds");
    // Refused and imported, of all kinds. The fewest are the legacy ones that are imported: about 28.
    assert!(outcomes.get().iter().all(|n| *n > 10), "{:?}", outcomes.get());
}
