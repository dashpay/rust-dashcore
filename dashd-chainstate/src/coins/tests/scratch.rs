//! VerifyDB's scratch layer (CH5-1a scope 1, DEC-981a): its reads below go through the parent
//! tip's fetching read on the `verifychain` path and to the database at startup; nothing else it
//! does reaches the tip; and the level-3 figure, Core's over the coins both hold (AD-CH5-1), and
//! its `<=` against the coins share.

use std::sync::{Arc, Mutex};

use dash_consensus::primitives::OutPoint;

use super::*;
use crate::coins::core_usage::{coin_usage, map_usage};
use crate::coins::{BlockOverlay, CoinSrc, CoinsBoundary};

/// A tip at block 5 whose database holds `db` and whose active layer holds `active` (dirty),
/// in a cell the scratch layer can take as its parent.
fn tip(db: &[(u8, i64)], active: &[(u8, i64)]) -> (World, Arc<Mutex<CoinsCache<ProbeEngine>>>) {
    let mut w = World::with_dbcache(4);
    for &(k, value) in db {
        w.db_set(&key(k), Some(&coin(value)));
    }
    w.cache.set_best_block(Some(block(5)));
    {
        let mut ov = BlockOverlay::new(&mut w.cache);
        for &(k, value) in active {
            let out = output(value);
            let src = CoinSrc::Output {
                out: &out,
                height: 5,
                coinbase: false,
            };
            ov.add(&key(k), src, false).unwrap();
        }
        ov.commit(block(5)).unwrap();
    }
    let cell = Arc::new(Mutex::new(std::mem::replace(
        &mut w.cache,
        CoinsCache::new(
            w.db.clone(),
            CoinsBudget::new(4 * MIB, 0, Ratio::HALF, 0),
            Salt::fixed(7),
            None,
        ),
    )));
    (w, cell)
}

fn key(n: u8) -> OutPointKey {
    OutPointKey::new(&OutPoint::new([n; 32].into(), u32::from(n)))
}

/// The tip's active flags at `k`, if it has an entry.
fn tip_flags(cell: &Mutex<CoinsCache<ProbeEngine>>, k: &OutPointKey) -> Option<Flags> {
    cell.lock().unwrap().active().get(k).map(|e| e.flags)
}

/// Core's parent `FetchCoin` (`coins.cpp:44-65`): a database hit read through the scratch layer
/// becomes a clean tip entry, the tip's own entries keep their flags, a miss leaves nothing, and
/// each read is the tip's, so a second one needs no database read.
#[test]
fn a_scratch_read_fills_the_tip_as_cores_parent_fetch_does() {
    let (w, cell) = tip(&[(1, 10), (2, 20)], &[(3, 30)]);
    let mut scratch = CoinsCache::scratch(&cell.lock().unwrap(), Some(cell.clone()));
    assert_eq!(scratch.best_block(), Some(block(5)));
    assert_eq!(tip_flags(&cell, &key(1)), None);

    // A database hit: clean in the tip and in the scratch layer.
    assert_eq!(scratch.fetch(&key(1)).unwrap().map(|c| c.value()), Some(10));
    assert_eq!(tip_flags(&cell, &key(1)), Some(Flags::NONE));
    assert!(cell.lock().unwrap().have_in_cache(&key(1)));
    let reads = w.db_reads();
    // The tip's dirty entry keeps its flags.
    assert_eq!(scratch.fetch(&key(3)).unwrap().map(|c| c.value()), Some(30));
    assert_eq!(tip_flags(&cell, &key(3)), Some(Flags::DIRTY | Flags::FRESH));
    // A miss stays absent.
    assert!(scratch.fetch(&key(9)).unwrap().is_none());
    assert_eq!(tip_flags(&cell, &key(9)), None);
    assert!(w.db_reads() > reads);

    // A shared read (an overlay's `have_coin`) fills the tip too.
    {
        let ov = BlockOverlay::new(&mut scratch);
        use dash_consensus::coins::CoinsView as _;
        assert!(ov.have_coin(&key(2).outpoint()).unwrap());
    }
    assert_eq!(tip_flags(&cell, &key(2)), Some(Flags::NONE));

    // Mutations stay in the scratch layer: a spend and an add, committed into it.
    let before: Vec<_> = (1..=4).map(|k| tip_flags(&cell, &key(k))).collect();
    {
        let mut ov = BlockOverlay::new(&mut scratch);
        ov.spend(&key(1)).unwrap().expect("unspent");
        let out = output(40);
        let src = CoinSrc::Output {
            out: &out,
            height: 6,
            coinbase: false,
        };
        ov.add(&key(4), src, false).unwrap();
        ov.commit(block(4)).unwrap();
    }
    let after: Vec<_> = (1..=4).map(|k| tip_flags(&cell, &key(k))).collect();
    assert_eq!(after, before);
    let tip = cell.lock().unwrap();
    assert_eq!(tip.best_block(), Some(block(5)));
    assert!(tip.have_in_cache(&key(1)));
    assert!(!tip.have_in_cache(&key(4)));
    assert!(tip.frozen().is_none());
    tip.sanity_check().unwrap();
}

/// A prefetched coin is consumed by the parent read and becomes a clean tip entry, as the tip's
/// own fetch would make it (the one sanctioned write besides the fills).
#[test]
fn a_scratch_read_takes_the_tips_prefetch_as_its_fetch_would() {
    let (_w, cell) = tip(&[(1, 10)], &[]);
    {
        let mut tip = cell.lock().unwrap();
        let batch = crate::coins::PrefetchBatch {
            fetch_gen: tip.released_gen(),
            epoch: tip.db().write_epoch(),
            entries: vec![(key(1), coin(10))],
        };
        assert_eq!(tip.admit_prefetch(batch, 0), 1);
    }
    let mut scratch = CoinsCache::scratch(&cell.lock().unwrap(), Some(cell.clone()));
    assert!(scratch.fetch(&key(1)).unwrap().is_some());
    let tip = cell.lock().unwrap();
    assert_eq!(tip.active().get(&key(1)).map(|e| e.flags), Some(Flags::NONE));
}

/// Startup's scratch layer reads the database at its durable block and fills nothing: the tip's
/// active layer is not its parent (`node/chainstate.cpp:437`).
#[test]
fn startups_scratch_reads_the_database_and_fills_nothing() {
    let (w, cell) = tip(&[(1, 10)], &[(3, 30)]);
    let tip = cell.lock().unwrap();
    // The database's best block, as a reopen would find it.
    let fresh = CoinsCache::new(
        w.db.clone(),
        CoinsBudget::new(4 * MIB, 0, Ratio::HALF, 0),
        Salt::fixed(7),
        Some(block(5)),
    );
    let mut scratch = CoinsCache::scratch(&fresh, None);
    assert_eq!(scratch.best_block(), Some(block(5)));
    assert!(scratch.fetch(&key(1)).unwrap().is_some());
    assert!(scratch.fetch(&key(3)).unwrap().is_none(), "the tip's unflushed coin is not read");
    assert_eq!(fresh.active().len(), 0);
    assert!(!fresh.have_in_cache(&key(1)));
    assert_eq!(tip.active().get(&key(1)).map(|e| e.flags), None);
}

/// The gate (`validation.cpp:5143` at v24.0.7) passes at equality and skips one byte over.
#[test]
fn the_level_3_gate_passes_at_equality_and_fails_one_byte_over() {
    let (_w, cell) = tip(&[(1, 10), (2, 20)], &[(3, 30)]);
    let mut scratch = CoinsCache::scratch(&cell.lock().unwrap(), Some(cell.clone()));
    scratch.fetch(&key(1)).unwrap();
    let mut tip = cell.lock().unwrap();
    let figure = tip.verify_usage(&scratch);
    // The tip's own coin and the one the scratch layer read through it, and that one again.
    assert_eq!(figure, map_usage(2) + map_usage(1));
    tip.resize(figure, false);
    assert!(tip.verify_fits(&scratch), "equality passes");
    tip.resize(figure - 1, false);
    assert!(!tip.verify_fits(&scratch), "one byte over skips");
    tip.resize(figure + 1, false);
    assert!(tip.verify_fits(&scratch));
}

/// The figure is Core's over the coins the two layers hold, whatever put them there: reads that
/// fill the layer, coins restored, spent coins that stay as entries, and FRESH ones that go but
/// leave their node in the pool. The running script total equals one taken over the entries.
#[test]
fn the_level_3_figure_follows_the_scratch_layer_s_coins_and_scripts() {
    let script = |len: usize| TxOut::from_duffs(1_000, vec![0x51; len].into());
    let mut w = World::with_dbcache(4);
    for n in 1..=4 {
        w.db_set(&key(n), Some(&coin(10)));
    }
    let long = PackedCoin::from_output(&script(105), 3, false).unwrap();
    w.db_set(&key(5), Some(&long));
    connect(&mut w, 1, 3);
    w.cache.add(&key(9), CoinSrc::Bytes(long.as_ref()), false).unwrap();
    let mut scratch = CoinsCache::scratch(&w.cache, None);
    let entries = |c: &CoinsCache<ProbeEngine>| -> u64 {
        c.active().iter().map(|(_, e)| coin_usage(e.coin)).sum()
    };
    assert_eq!(entries(&w.cache), 128, "the tip's one long script");
    let mut most = 0;
    let mut check = |w: &World, scratch: &CoinsCache<ProbeEngine>, scripts: u64, what: &str| {
        most = most.max(scratch.active().len());
        assert_eq!(entries(scratch), scripts, "{what}");
        let want = map_usage(4) + 128 + map_usage(most) + scripts;
        assert_eq!(w.cache.verify_usage(scratch), want, "{what}");
    };
    check(&w, &scratch, 0, "empty");
    scratch.fetch(&key(5)).unwrap();
    check(&w, &scratch, 128, "a long coin read");

    let restore = |scratch: &mut CoinsCache<ProbeEngine>, at: std::ops::Range<u32>, len| {
        let mut ov = BlockOverlay::new(scratch);
        for n in at {
            let k = OutPointKey::new(&OutPoint::new([0xaa; 32].into(), n));
            let src = CoinSrc::Output {
                out: &script(len),
                height: 2,
                coinbase: false,
            };
            ov.add(&k, src, false).unwrap();
        }
        ov.commit(block(4)).unwrap();
    };
    restore(&mut scratch, 0..40, 29);
    check(&w, &scratch, 128 + 40 * 48, "forty coins restored");
    {
        let mut ov = BlockOverlay::new(&mut scratch);
        for n in 0..30 {
            let k = OutPointKey::new(&OutPoint::new([0xaa; 32].into(), n));
            assert!(ov.spend(&k).unwrap().is_some());
        }
        for n in [1, 5] {
            assert!(ov.spend(&key(n)).unwrap().is_some());
        }
        ov.commit(block(3)).unwrap();
    }
    assert_eq!(scratch.active().len(), 12, "ten restored, two spent");
    check(&w, &scratch, 10 * 48, "thirty FRESH coins gone, two of the database's spent");
    restore(&mut scratch, 0..20, 67);
    check(&w, &scratch, 10 * 48 + 20 * 96, "restored again with other scripts");
}

/// The entries are the most Core's view had at once. Its disconnect works in that view itself, so a
/// coin restored and spent in one block takes a node there, and one an earlier block restored is
/// gone before the reads that follow its spend; the scratch layer sees both only at the merge.
#[test]
fn the_level_3_figure_counts_the_entries_inside_a_block() {
    let made = |n: u32| OutPointKey::new(&OutPoint::new([0xaa; 32].into(), n));
    let mut w = World::with_dbcache(4);
    for n in 1..=50 {
        w.db_set(&key(n), Some(&coin(10)));
    }
    connect(&mut w, 1, 3);
    let out = output(1_000);
    let add = |ov: &mut BlockOverlay<'_, ProbeEngine>, n: u32| {
        let src = CoinSrc::Output {
            out: &out,
            height: 2,
            coinbase: false,
        };
        ov.add(&made(n), src, false).unwrap();
    };

    let mut scratch = CoinsCache::scratch(&w.cache, None);
    let mut ov = BlockOverlay::new(&mut scratch);
    (0..2_521).for_each(|n| add(&mut ov, n));
    for n in 0..2_521 {
        assert!(ov.spend(&made(n)).unwrap().is_some());
    }
    ov.commit(block(4)).unwrap();
    assert!(scratch.active().is_empty());
    assert_eq!(w.cache.verify_usage(&scratch), map_usage(3) + map_usage(2_521));

    let mut scratch = CoinsCache::scratch(&w.cache, None);
    let mut ov = BlockOverlay::new(&mut scratch);
    (0..2_500).for_each(|n| add(&mut ov, n));
    ov.commit(block(4)).unwrap();
    let mut ov = BlockOverlay::new(&mut scratch);
    for n in 0..100 {
        assert!(ov.spend(&made(n)).unwrap().is_some());
    }
    for n in 1..=50 {
        assert!(ov.spend(&key(n)).unwrap().is_some());
    }
    ov.commit(block(3)).unwrap();
    assert_eq!(scratch.active().len(), 2_450);
    assert_eq!(w.cache.verify_usage(&scratch), map_usage(3) + map_usage(2_500));
    assert_ne!(map_usage(2_550), map_usage(2_500), "a chunk more");
}

/// A coin a `verifychain` walk reads through the tip stays there with its script, once the scratch
/// layer has spent its own copy too; one the tip had is counted once.
#[test]
fn the_level_3_figure_counts_the_scripts_a_walk_puts_into_the_tip() {
    use dash_consensus::coins::CoinsView as _;

    let long = TxOut::from_duffs(1_000, vec![0x51; 105].into());
    let long = PackedCoin::from_output(&long, 3, false).unwrap();
    let (w, cell) = tip(&[], &[(3, 30)]);
    w.db_set(&key(1), Some(&long));
    w.db_set(&key(2), Some(&long));
    cell.lock().unwrap().fetch(&key(2)).unwrap();
    let mut scratch = CoinsCache::scratch(&cell.lock().unwrap(), Some(cell.clone()));
    let figure = |scratch: &CoinsCache<ProbeEngine>| cell.lock().unwrap().verify_usage(scratch);
    assert_eq!(figure(&scratch), map_usage(2) + 128 + map_usage(0));
    for n in [1, 2, 1] {
        scratch.fetch(&key(n)).unwrap();
    }
    assert_eq!(figure(&scratch), map_usage(3) + 2 * 128 + map_usage(2) + 2 * 128);
    let mut ov = BlockOverlay::new(&mut scratch);
    for n in [1, 2] {
        assert!(ov.spend(&key(n)).unwrap().is_some());
    }
    ov.commit(block(4)).unwrap();
    assert_eq!(figure(&scratch), map_usage(3) + 2 * 128 + map_usage(2));

    w.db_set(&key(4), Some(&long));
    let outpoint = OutPoint::new([4; 32].into(), 4);
    assert!(
        BlockOverlay::new(&mut scratch).have_coin(&outpoint).unwrap(),
        "a read that keeps none"
    );
    assert_eq!(figure(&scratch), map_usage(4) + 3 * 128 + map_usage(2));
}

/// At startup neither layer holds a coin: the figure is Core's two empty maps, a chunk each, at
/// every `-dbcache` and `-maxmempool` and with any index, and the smallest `-dbcache` holds them
/// (AD-CH5-1).
#[test]
fn the_node_s_level_3_gate_passes_at_0_coins_with_every_dbcache() {
    use crate::caches::{CacheSizes, IndexArgs};

    let none = IndexArgs {
        txindex: false,
        ..IndexArgs::default()
    };
    let every = IndexArgs {
        txindex: true,
        addressindex: true,
        timestampindex: true,
        spentindex: true,
        filters: &["basic"],
    };
    for dbcache in [4, 5, 6, 40, 46, 300, 2_000] {
        for args in [none, IndexArgs::default(), every] {
            for max_mempool in [5_000_000, 300_000_000, 500_000_000] {
                let sizes = CacheSizes::calculate(dbcache, &args);
                let w = World::new(CoinsBudget::node(&sizes, max_mempool));
                let case = format!("{dbcache} {} {max_mempool}", sizes.coins);
                assert_eq!(gate(&w.cache), 524_480, "{case}");
                let scratch = CoinsCache::scratch(&w.cache, None);
                assert!(w.cache.verify_fits(&scratch), "{case}: {}", sizes.coins);
            }
        }
    }
}

/// A world with rdashd's budget at `-dbcache=<dbcache>`, `-txindex` (Dash's default) and a
/// `-maxmempool` of `max_mempool` bytes.
fn node_world(dbcache: i64, max_mempool: u64) -> World {
    use crate::caches::{CacheSizes, IndexArgs};

    let args = IndexArgs {
        txindex: true,
        ..IndexArgs::default()
    };
    World::new(CoinsBudget::node(&CacheSizes::calculate(dbcache, &args), max_mempool))
}

/// The level-3 figure a VerifyDB starting at this tip compares with the share at its first block.
fn gate(cache: &CoinsCache<ProbeEngine>) -> u64 {
    cache.verify_usage(&CoinsCache::scratch(cache, None))
}

/// Block `height` as V connects one, through an overlay: one transaction of `outputs` outputs to an
/// empty script, 9 bytes each.
fn connect(w: &mut World, height: u32, outputs: u32) {
    let out = output(1_000);
    let mut hash = [0; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    let mut ov = BlockOverlay::new(&mut w.cache);
    for index in 0..outputs {
        let k = OutPointKey::new(&OutPoint::new(hash.into(), index));
        let src = CoinSrc::Output {
            out: &out,
            height,
            coinbase: false,
        };
        ov.add(&k, src, false).unwrap();
    }
    ov.commit(block(height)).unwrap();
}

/// The tip's part counts its coins, not what its tables and the block overlay's emptied ones
/// allocate: at `-dbcache=9` under `-blocksonly` one block of 60,000 outputs takes the figure over
/// the share, and the freeze it calls for brings it back to that of an empty cache (DEC-1027 (4),
/// O2-2, DEC-1917), F in flight or released.
#[test]
fn level_3_runs_again_from_a_large_block_s_freeze() {
    let mut w = node_world(9, 5_000_000);
    let s = w.cache.budget().coins_share();
    assert_eq!(s, 3_612_672);
    connect(&mut w, 1, 2_501);
    assert_eq!(gate(&w.cache), 302_928 + 262_240);
    connect(&mut w, 2, 60_000 - 2_501);
    assert_eq!(gate(&w.cache), 6_974_848 + 262_240);
    assert!(gate(&w.cache) > s, "before the freeze");
    assert_eq!(w.cache.boundary_state(0, false), CoinsBoundary::Threshold);
    let f = w.cache.freeze(0);
    assert_eq!(gate(&w.cache), 524_480, "F in flight");
    w.release(f);
    assert_eq!(gate(&w.cache), 524_480, "F released");
    connect(&mut w, 3, 100);
    assert_eq!(gate(&w.cache), 263_248 + 262_240);
}

/// BL-982: a coins flush in flight leaves the level-3 figure where its release leaves it. Core
/// flushes under `cs_main` (`validation.cpp:2986`, `:3104` at v24.0.2), as `verifychain` verifies
/// (`rpc/blockchain.cpp:1436`), and its flushed tip keeps nothing it wrote (`coins.cpp:254-265`),
/// so F and R have no part in Core's figure. At the default `-dbcache` with `-txindex` and the
/// default 500 MB `-maxmempool` the figure is within S, and stays within it with F frozen.
#[test]
fn a_flush_in_flight_leaves_the_level_3_figure_as_its_release_does() {
    use crate::caches::{CacheSizes, IndexArgs};

    let args = IndexArgs {
        txindex: true,
        ..IndexArgs::default()
    };
    let mut w = World::new(CoinsBudget::node(&CacheSizes::calculate(300, &args), 500_000_000));
    let s = w.cache.budget().coins_share();
    connect(&mut w, 1, 2);
    let cold = gate(&w.cache);
    assert!(cold <= s, "{cold} {s}");
    let f = w.cache.freeze(0);
    let tip = w.cache.active().charged_bytes();
    let in_flight = gate(&w.cache);
    let scratch = CoinsCache::scratch(&w.cache, None);
    let u = w.cache.usage();
    assert!(w.cache.verify_fits(&scratch), "{in_flight} over {s} (cold {cold}): {u:?}");
    drop(scratch);
    let generation = f.generation();
    w.release(f);
    assert_eq!(w.cache.released_gen(), generation + 1);
    assert_eq!(w.cache.active().charged_bytes(), tip);
    let after = gate(&w.cache);
    assert!(after <= s, "{after} {s}");
    assert_eq!(in_flight, after);
}
