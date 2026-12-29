//! Reconstruction equality (EV2 §2.8, §2.10, §6.2; the §3.7 erratum's rebuild-equals-online
//! rule): a list `resolve_list` rebuilds from the stored records equals the list built online,
//! counter, internal ids, every state, the operator keys' stored form and unique slots and
//! `core_order()` included, with the same `CanonicalMNListHash` and snapshot-record bytes. Every
//! record reaches the store through the codec, as a node writes it. Each harness checks every
//! connected block and every disconnected one, each from every snapshot row at it or an
//! ancestor (one row visible at a time) and from none (the default list below DIP3), then
//! through one cache in two orders. The histories cover forks (disconnect, a sibling,
//! reconnect), a restart that writes a new store from the encoded records alone, and version-3
//! transitions.

use std::sync::{Arc, Mutex};

use dash_consensus::ctx::{Deployment, DeploymentView};
use dash_consensus::{BlockId, ChainAncestry};
use dash_dml::codec::{
    ContextFreeNetInfo, DmlRecord, canonical_mn_list_hash, decode_record, encode_diff_record,
    encode_snapshot_record,
};
use dash_dml::store::{
    CacheHint, INITIAL_SNAPSHOTS_KEPT, ListCache, LruListCache, NoListCache, resolve_list,
    resolve_list_traced,
};
use dash_dml::testkit::{MemChain, dmn, dmn_with, operator_key, pro_tx};
use dash_dml::{
    DmlDelta, DmlReader, EvoDelta, MemEvoStore, MnList, MnListDiffRecord, MnStateDiff, MnType,
    ProTxHash, SameRecord, StoreError, UniqueKey,
};
use dash_params::BuriedDeployment;
use dash_pkc::bls::BlsSchemeKind;
use dash_primitives::BlockHash;

const NET: ContextFreeNetInfo = ContextFreeNetInfo;

/// DIP3 active from `height` on.
struct Dip3From<'a> {
    chain: &'a MemChain,
    height: u32,
}

impl DeploymentView for Dip3From<'_> {
    fn active_after(&self, prev: Option<BlockId>, deployment: Deployment) -> bool {
        let next = prev.map_or(0, |p| self.chain.header(p).height + 1);
        deployment == Deployment::Buried(BuriedDeployment::Dip0003) && next >= self.height
    }
    fn active_at(&self, block: BlockId, deployment: Deployment) -> bool {
        self.active_after(self.chain.prev(block), deployment)
    }
}

/// A block's records as the node wrote them.
struct Written {
    block: BlockHash,
    height: u32,
    diff: Vec<u8>,
    snapshot: Option<Vec<u8>>,
}

impl Written {
    /// The block's delta, its records decoded from the written bytes.
    fn delta(&self) -> EvoDelta {
        let record = match decode_record(&self.diff, &NET).expect("decodable") {
            DmlRecord::Diff(decoded) => decoded,
            DmlRecord::Snapshot(_) => panic!("a diff record"),
        };
        let snapshot = self.snapshot.as_ref().map(|bytes| {
            match decode_record(bytes, &NET).expect("decodable") {
                DmlRecord::Snapshot(decoded) => decoded,
                DmlRecord::Diff(_) => panic!("a snapshot record"),
            }
        });
        EvoDelta {
            block: self.block,
            height: self.height,
            dml: Some(DmlDelta {
                block: self.block,
                height: self.height as i32,
                record: Arc::new(record),
                snapshot,
            }),
            mined_commitments: Vec::new(),
            credit_data: None,
            credit_pool: None,
            mnhf_signals: None,
            erased_mined: Vec::new(),
            evo_tip: None,
        }
    }
}

/// The store with one `mn_snapshot` row visible, or none: resolution must start from it.
struct ForcedBase<'a> {
    store: &'a MemEvoStore,
    base: Option<BlockHash>,
}

impl DmlReader for ForcedBase<'_> {
    fn mn_list_snapshot(&self, block: &BlockHash) -> Result<Option<Arc<MnList>>, StoreError> {
        if self.base == Some(*block) {
            self.store.mn_list_snapshot(block)
        } else {
            Ok(None)
        }
    }

    fn mn_list_diff(&self, block: &BlockHash) -> Result<Option<Arc<MnListDiffRecord>>, StoreError> {
        self.store.mn_list_diff(block)
    }

    fn has_dual_chainstate_marker(&self) -> Result<bool, StoreError> {
        self.store.has_dual_chainstate_marker()
    }
}

/// A chain whose blocks change the list online, block by block, and a store holding the records
/// a node writes (a diff for every DIP3 block, a snapshot at the first one and every `period`).
struct Harness {
    chain: MemChain,
    store: MemEvoStore,
    tip: BlockId,
    online: Vec<(BlockId, MnList)>,
    /// Disconnected blocks and their lists: their records stay, so they stay resolvable.
    stale: Vec<(BlockId, MnList)>,
    /// Every block's records, in the order they were first written.
    written: Vec<Written>,
    dip3: u32,
    period: i32,
}

impl Harness {
    fn new(dip3: u32, period: i32) -> Harness {
        let mut chain = MemChain::new();
        let tip = chain.extend(chain.genesis(), dip3 - 1);
        Harness {
            chain,
            store: MemEvoStore::new(),
            tip,
            online: Vec::new(),
            stale: Vec::new(),
            written: Vec::new(),
            dip3,
            period,
        }
    }

    fn last(&self) -> MnList {
        self.online.last().map_or_else(MnList::default_pre_dip3, |(_, list)| list.clone())
    }

    /// Connects a block whose list is the previous one changed by `f`.
    fn block(&mut self, f: impl FnOnce(&mut MnList)) {
        let prev = self.last();
        let id = self.chain.child(self.tip);
        let header = self.chain.header(id);
        let mut next = prev.clone().with_block_hash(header.hash).with_height(header.height as i32);
        f(&mut next);
        let record = MnListDiffRecord::build(&prev, &next);
        let first = header.height == self.dip3;
        let snapshot = first || next.height() % self.period == 0;
        let written = Written {
            block: header.hash,
            height: header.height,
            diff: encode_diff_record(&record, &NET).expect("encodable").as_bytes().to_vec(),
            snapshot: snapshot.then(|| {
                encode_snapshot_record(&next, &NET).expect("encodable").as_bytes().to_vec()
            }),
        };
        self.store.apply(&written.delta()).expect("a new block's records");
        self.written.push(written);
        next.check_invariants().expect("online invariants");
        self.online.push((id, next));
        self.tip = id;
    }

    /// Disconnects the tip. Its records stay.
    fn disconnect(&mut self) -> BlockId {
        let (id, list) = self.online.pop().expect("a connected block");
        let prev = self.chain.prev(id).expect("a parent");
        self.store.disconnect(&self.chain.hash(id), Some(self.chain.hash(prev))).expect("the tip");
        self.tip = prev;
        self.stale.push((id, list));
        id
    }

    /// Reconnects `id`, a disconnected child of the tip: its records are written again, equal.
    fn reconnect(&mut self, id: BlockId) {
        assert_eq!(self.chain.prev(id), Some(self.tip), "a child of the tip");
        let hash = self.chain.hash(id);
        let written = self.written.iter().find(|w| w.block == hash).expect("written before");
        self.store.apply(&written.delta()).expect("an equal rewrite");
        let at = self.stale.iter().position(|(s, _)| *s == id).expect("disconnected");
        let entry = self.stale.remove(at);
        self.online.push(entry);
        self.tip = id;
    }

    /// A restart: a new store, with no state carried over from the old one, written from the
    /// encoded records alone. (The old store already held records decoded from the same bytes;
    /// the restart shows nothing else, such as the evo tip or write order, is needed.)
    fn restart(&mut self) {
        let mut store = MemEvoStore::new();
        for written in &self.written {
            store.apply(&written.delta()).expect("the written records");
        }
        self.store = store;
    }

    fn deployments(&self) -> Dip3From<'_> {
        Dip3From {
            chain: &self.chain,
            height: self.dip3,
        }
    }

    fn resolve(&self, at: BlockId, cache: &dyn ListCache) -> Result<Arc<MnList>, StoreError> {
        resolve_list(at, &self.chain, &self.deployments(), &self.store, cache)
    }

    /// The rows a resolution of `at` can start from: none (the default list below DIP3), and
    /// each `mn_snapshot` row at `at` or an ancestor.
    fn bases(&self, at: BlockId) -> Vec<Option<BlockHash>> {
        let mut bases = vec![None];
        let mut cursor = Some(at);
        while let Some(id) = cursor {
            let hash = self.chain.hash(id);
            if self.store.mn_list_snapshot(&hash).expect("readable").is_some() {
                bases.push(Some(hash));
            }
            cursor = self.chain.prev(id);
        }
        bases
    }

    /// Every connected and disconnected block, rebuilt from each base without a cache, then
    /// through one cache in two orders, equals its online list.
    fn check_every_height(&self) {
        let all: Vec<_> = self.online.iter().chain(&self.stale).collect();
        for (id, online) in &all {
            for base in self.bases(*id) {
                let store = self.forced(base);
                let rebuilt =
                    resolve_list(*id, &self.chain, &self.deployments(), &store, &NoListCache);
                assert_same(online, &rebuilt.expect("resolvable"));
            }
        }
        let cache = LruListCache::new();
        for (id, online) in all.iter().chain(all.iter().rev()) {
            assert_same(online, &self.resolve(*id, &cache).expect("resolvable"));
        }
    }
}

fn assert_same(online: &MnList, rebuilt: &MnList) {
    rebuilt.check_invariants().expect("rebuilt invariants");
    assert!(online.same_record(rebuilt), "online {online:?}\nrebuilt {rebuilt:?}");
    assert!(online.is_equal(rebuilt), "Core's IsEqual");
    // Each list's operator-key slots are the other's (the unique map keys the captured bytes).
    for (a, b) in [(online, rebuilt), (rebuilt, online)] {
        for dmn in a.iter() {
            let slot = UniqueKey::operator_key(&dmn.cold.pub_key_operator);
            if a.unique_owner(&slot).is_some_and(|o| o.pro_tx_hash == dmn.pro_tx_hash) {
                let owner = b.unique_owner(&slot).map(|o| o.pro_tx_hash);
                assert_eq!(owner, Some(dmn.pro_tx_hash), "operator-key slot");
            }
        }
    }
    assert_eq!(online.core_order(), rebuilt.core_order());
    assert_eq!(canonical_mn_list_hash(online), canonical_mn_list_hash(rebuilt));
    let bytes =
        |l: &MnList| encode_snapshot_record(l, &NET).expect("encodable").as_bytes().to_vec();
    assert_eq!(bytes(online), bytes(rebuilt), "snapshot-record bytes");
    assert_eq!(online.counts(), rebuilt.counts());
    let ids = |l: &MnList| l.iter().map(|d| (d.internal_id, d.pro_tx_hash)).collect::<Vec<_>>();
    assert_eq!(ids(online), ids(rebuilt));
}

fn add(list: &mut MnList, n: u8) {
    list.try_add(dmn(n, MnType::Regular), true).expect("addable");
}

fn add_with_id(list: &mut MnList, n: u8, id: u64) {
    let d = dmn_with(n, MnType::Regular, |d, _| d.internal_id = id);
    list.try_add(d, true).expect("addable");
}

fn next_id(list: &MnList) -> u64 {
    u64::from(list.total_registered())
}

/// The cold state of `n`, changed by `f`.
fn set_cold(list: &mut MnList, pro_tx: ProTxHash, f: impl FnOnce(&mut dash_dml::MnCold)) {
    let old = Arc::clone(list.get(&pro_tx).expect("present"));
    let mut cold = (*old.cold).clone();
    f(&mut cold);
    list.update(&pro_tx, old.hot, Arc::new(cold.rebuilt())).expect("updatable");
}

trait Rebuilt {
    fn rebuilt(self) -> Self;
}

impl Rebuilt for dash_dml::MnCold {
    /// Drops the derived caches of a hand-edited state.
    fn rebuilt(self) -> Self {
        dash_dml::testkit::fresh(self)
    }
}

/// Below DIP3 the answer is the default list; the first DIP3 block starts from it.
#[test]
fn the_dip3_boundary() {
    let mut h = Harness::new(5, 576);
    h.block(|l| add(l, 1));
    let below = h.chain.prev(h.tip).expect("a parent");
    let default = h.resolve(below, &NoListCache).expect("resolvable");
    assert!((*default).same_record(&MnList::default_pre_dip3()));
    h.block(|_| {});
    h.check_every_height();
}

/// GPT F2: a register-and-spend in one block advances the counter, which Core's diff cannot
/// carry; the record's counter restores it.
#[test]
fn register_and_spend_in_one_block() {
    let mut h = Harness::new(3, 576);
    h.block(|l| add(l, 1));
    h.block(|l| {
        let id = next_id(l);
        add_with_id(l, 2, id);
        l.remove(&pro_tx(2)).expect("present");
    });
    assert_eq!(h.last().total_registered(), 3);
    h.block(|l| {
        let id = next_id(l);
        add_with_id(l, 3, id);
    });
    h.block(|l| l.remove(&pro_tx(3)).expect("present"));
    // Two replacements between snapshots, and a trailing registration that disappears while
    // another addition survives.
    h.block(|l| {
        l.remove(&pro_tx(1)).expect("present");
        let id = next_id(l);
        add_with_id(l, 4, id);
    });
    h.block(|l| {
        l.remove(&pro_tx(4)).expect("present");
        let id = next_id(l);
        add_with_id(l, 5, id);
        let id = next_id(l);
        add_with_id(l, 6, id);
        l.remove(&pro_tx(6)).expect("present");
    });
    assert_eq!(h.last().total_registered(), 7);
    h.check_every_height();
}

/// Operator key changes (the §3.7 erratum's tracked cases): an ordinary change of key, and
/// one point re-encoded under a new version. Rebuilt lists hold the same key in the same stored
/// form, and their unique slots.
#[test]
fn operator_key_changes_rebuild_equal() {
    let mut h = Harness::new(3, 4);
    h.block(|l| {
        let a = dmn_with(1, MnType::Regular, |_, c| {
            c.pub_key_operator = operator_key(1, BlsSchemeKind::Legacy)
        });
        l.try_add(a, true).expect("addable");
        add(l, 2);
    });
    h.block(|l| {
        set_cold(l, pro_tx(1), |c| c.pub_key_operator = operator_key(2, BlsSchemeKind::Legacy))
    });
    // The same point, re-encoded: version 2 stores it under the basic scheme.
    h.block(|l| {
        set_cold(l, pro_tx(1), |c| {
            c.version = 2;
            c.pub_key_operator = operator_key(2, BlsSchemeKind::Basic);
        });
    });
    let record = h.store_record(h.tip);
    let (_, state) = &record.diff.updated[0];
    assert_ne!(state.fields & MnStateDiff::PUB_KEY_OPERATOR, 0, "the re-encoding is recorded");
    assert_ne!(state.fields & MnStateDiff::VERSION, 0);
    // The revocation-style reset to the default key.
    h.block(|l| set_cold(l, pro_tx(1), |c| c.reset_operator_fields(BlsSchemeKind::Basic)));
    h.block(|l| {
        set_cold(l, pro_tx(2), |c| c.pub_key_operator = operator_key(2, BlsSchemeKind::Legacy))
    });
    h.block(|_| {});
    h.check_every_height();
}

/// Collision buckets: order-only changes (a hot update that `BuildDiff` drops because the state
/// is equal, sets in an order the diff does not replay) are restored from the trailer.
#[test]
fn collision_order_rebuilds_equal() {
    let colliding = |n: u8, id: u64| {
        dmn_with(n, MnType::Regular, |d, _| {
            let mut bytes = [9u8; 32];
            bytes[31] = n;
            d.pro_tx_hash = ProTxHash::from(bytes);
            d.internal_id = id;
        })
    };
    let key = |n: u8| colliding(n, 0).pro_tx_hash;
    let mut h = Harness::new(3, 576);
    h.block(|l| {
        for (n, id) in [(1, 0), (2, 1), (3, 2)] {
            l.try_add(colliding(n, id), true).expect("addable");
        }
    });
    // Updates in descending id order: Core's apply order (ascending) gives another sequence.
    h.block(|l| {
        for n in [3, 2, 1] {
            let old = Arc::clone(l.get(&key(n)).expect("present"));
            let mut hot = old.hot;
            hot.last_paid_height = 10;
            l.update_hot(&key(n), hot).expect("present");
        }
    });
    // A set with an unchanged state: no diff entry, only the order moves.
    h.block(|l| {
        let old = Arc::clone(l.get(&key(2)).expect("present"));
        l.update_hot(&key(2), old.hot).expect("present");
    });
    let record = h.store_record(h.tip);
    assert!(!record.diff.has_changes());
    assert_eq!(record.collision_buckets_after.len(), 1);
    h.block(|l| l.remove(&key(1)).expect("present"));
    h.block(|l| l.remove(&key(3)).expect("present"));
    h.check_every_height();
}

/// A store with no records for the first DIP3 block (3), as one written before `-dip3params`
/// moved DIP3 under it has none: the blocks after it are written over the empty list Core's
/// initial snapshot gives there, and no snapshot row is written (none is at height 3 or a
/// 576-multiple). Returns the harness and the skipped block.
fn without_records_at_dip3() -> (Harness, BlockId) {
    let mut h = Harness::new(3, 576);
    let skipped = h.chain.child(h.tip);
    h.tip = skipped;
    h.block(|l| add(l, 1));
    h.block(|l| add(l, 2));
    (h, skipped)
}

/// BL-650 (DEC-1064): with no dual-chainstate marker, a DIP3-active block with neither a
/// snapshot nor a diff is Core's initial snapshot, the empty list at its hash and height with
/// counter 0, and joins the initial-snapshot blocks; the diffs after it apply over it, so its
/// descendants rebuild equal to their online lists. Nothing enters the cache (OD-CP-46).
// Core: evo/deterministicmns.cpp:882-889
#[test]
fn a_missing_diff_without_the_marker_is_the_initial_snapshot() {
    let (h, skipped) = without_records_at_dip3();
    let hash = h.chain.hash(skipped);
    assert!(!h.store.has_dual_chainstate_marker().expect("readable"));
    let cache = LruListCache::new();
    let traced = resolve_list_traced(skipped, &h.chain, &h.deployments(), &h.store, &cache)
        .expect("the initial snapshot");
    assert!(traced.over_initial_snapshot);
    let initial = traced.list;
    assert_same(&MnList::new(hash, 3, 0), &initial);
    assert_eq!((*initial.block_hash(), initial.height()), (hash, 3));
    assert!(cache.is_empty(), "the fallback list is never cached");
    assert!(cache.is_initial_snapshot(&hash));
    for (id, online) in &h.online {
        let fresh = LruListCache::new();
        assert_same(online, &h.resolve(*id, &fresh).expect("resolvable over it"));
        assert!(fresh.is_initial_snapshot(&hash), "the walk reached it");
        assert!(fresh.is_empty(), "a walk over the fallback offers nothing");
    }
}

/// BL-650 (DEC-1064) past DIP3: a DIP3-active block whose records are gone is Core's initial
/// snapshot, the empty list, so the next block's diff updates a masternode registered before it
/// that the list lacks. The walk fails with Core's ApplyDiff text, the one the node reports as an
/// EvoDB inconsistency before it stops.
// Core: evo/deterministicmns.cpp:389, :882-889
#[test]
fn a_diff_over_the_initial_snapshot_updates_a_masternode_it_lacks() {
    let mut h = Harness::new(3, 576);
    h.block(|l| add(l, 1));
    let id = h.last().get(&pro_tx(1)).expect("registered").internal_id;
    let skipped = h.chain.child(h.tip);
    h.tip = skipped;
    h.block(|l| set_cold(l, pro_tx(1), |c| c.key_id_voting = [0x31; 20].into()));
    let next = h.chain.hash(h.tip);
    let e = h.resolve(h.tip, &LruListCache::new()).expect_err("the update names a missing entry");
    assert_eq!(
        e.to_string(),
        format!(
            "Found EvoDB inconsistency, you must reindex: mn_diff row for block {next}: \
             ApplyDiff: can't find an updated masternode, id={id}"
        )
    );
}

/// OD-CP-46 (D6, CH7 §3.7): a hit and a miss give the same answer, because there is never a
/// hit. Reading the fallback block and a descendant twice through one cache gives equal
/// answers each time, and the cache holds no entry after either read; a cache-less read agrees.
#[test]
fn reading_over_the_initial_snapshot_twice_caches_nothing() {
    let (h, skipped) = without_records_at_dip3();
    let cache = LruListCache::new();
    for at in [skipped, h.tip] {
        let first = h.resolve(at, &cache).expect("resolvable");
        assert!(cache.is_empty());
        let second = h.resolve(at, &cache).expect("resolvable");
        assert!(cache.is_empty());
        assert!(!Arc::ptr_eq(&first, &second), "built twice, not a hit");
        assert_same(&first, &second);
        assert_same(&first, &h.resolve(at, &NoListCache).expect("resolvable"));
    }
}

/// OD-CP-46: the initial-snapshot blocks are a set, where Core keeps only the last
/// (`m_initial_snapshot_index`). Fall back at the first DIP3 block X, then at its sibling Y,
/// then at X again: both stay in the set, so connecting a child of X and a child of Y each
/// writes a snapshot row, a superset of Core's rows. Core's third read of X finds the fallback
/// list it cached for X (`deterministicmns.cpp:843-848`, `:886`) and stops there, so its index
/// stays at Y and only Y's child gets a snapshot row; had that entry been evicted, the walk would
/// set the index back to X and only X's child would get one. Ours writes both either way.
#[test]
fn the_initial_snapshot_blocks_are_a_set() {
    let mut h = Harness::new(3, 576);
    let parent = h.tip;
    let x = h.chain.child(parent);
    let y = h.chain.child(parent);
    assert_ne!(h.chain.hash(x), h.chain.hash(y));
    let cache = LruListCache::new();
    for at in [x, y, x] {
        let list = h.resolve(at, &cache).expect("the initial snapshot");
        assert_same(&MnList::new(h.chain.hash(at), 3, 0), &list);
    }
    assert!(cache.is_initial_snapshot(&h.chain.hash(x)));
    assert!(cache.is_initial_snapshot(&h.chain.hash(y)));
    assert!(!cache.is_initial_snapshot(&h.chain.hash(parent)), "below DIP3: the default list");
    assert!(cache.is_empty());

    let dml = dash_dml::DmlParams::new(
        &dash_params::ChainParamsBuilder::new(
            dash_params::Network::Regtest,
            dash_params::Release::V24_0,
        )
        .build()
        .expect("Core's parameters"),
    );
    let coinbase_only = coinbase_only_block();
    for at in [x, y] {
        let prev = h.resolve(at, &cache).expect("the initial snapshot");
        let child = h.chain.child(at);
        let child_hash = h.chain.hash(child);
        // The node's condition (dashd-chainstate evo/node.rs), the first DIP3 block aside.
        let extra_snapshot = cache.is_initial_snapshot(&h.chain.hash(at));
        assert!(extra_snapshot, "{at:?} is in the set");
        let new_list = (*prev).clone().with_height(4);
        let processed = dash_dml::process_block(
            &coinbase_only,
            (child_hash, 4),
            &prev,
            new_list,
            &dml,
            extra_snapshot,
            &mut Vec::<dash_evo::Effect>::new(),
        )
        .expect("processed");
        let snapshot = processed.delta.snapshot.expect("the child of an initial snapshot");
        assert_eq!((*snapshot.block_hash(), snapshot.height()), (child_hash, 4));
    }
}

/// A block of one coinbase-shaped transaction and nothing else.
fn coinbase_only_block() -> dash_consensus::primitives::Block {
    use dash_consensus::primitives::{core_serialize, decode_block};
    let mut raw = vec![0; 80];
    raw.push(1);
    raw.extend(core_serialize(&dash_primitives::Transaction::new(
        1,
        dash_primitives::TxType::Spend,
        vec![],
        vec![],
        0,
        vec![],
    )));
    decode_block(&mut &raw[..]).expect("a block").into_value()
}

/// OD-CP-51 (Opus F3): a walk over the initial snapshot that crosses a 32-height mini-snapshot
/// point offers no mini-snapshot: forty heights above the fallback at 3, the replay passes 32 and
/// the cache stays empty, and the answer says it stood on the initial snapshot. A walk over real
/// rows offers the mini-snapshot at 32 (the control).
#[test]
fn a_long_walk_over_the_initial_snapshot_offers_no_mini_snapshot() {
    let (mut h, _) = without_records_at_dip3();
    for n in 3..=40u8 {
        h.block(|l| add(l, n));
    }
    assert_eq!(h.chain.header(h.tip).height, 43);
    let cache = LruListCache::new();
    let traced = resolve_list_traced(h.tip, &h.chain, &h.deployments(), &h.store, &cache)
        .expect("resolvable over the initial snapshot");
    assert!(traced.over_initial_snapshot);
    assert_same(&h.last(), &traced.list);
    assert!(cache.is_empty(), "no mini-snapshot at 32, no result");

    let mut real = Harness::new(3, 576);
    for n in 1..=41u8 {
        real.block(|l| add(l, n));
    }
    let control = LruListCache::new();
    let traced =
        resolve_list_traced(real.tip, &real.chain, &real.deployments(), &real.store, &control)
            .expect("resolvable");
    assert!(!traced.over_initial_snapshot);
    let at32 = real.online.iter().find(|(_, l)| l.height() == 32).expect("height 32").0;
    assert!(control.get(&real.chain.hash(at32)).is_some(), "the control offers the mini at 32");
}

/// OD-CP-51: the initial-snapshot blocks are bounded to the most recent
/// [`INITIAL_SNAPSHOTS_KEPT`] (Core's `MAX_CACHED_LISTS`, `deterministicmns.h:769`). Core's index
/// is the most recent fallback, so the newest stays and keeps its child's snapshot rule; past the
/// bound the oldest goes, and a block added again becomes the newest.
#[test]
fn the_initial_snapshot_blocks_keep_the_most_recent() {
    let mut chain = MemChain::new();
    let parent = chain.extend(chain.genesis(), 2);
    let ids: Vec<BlockId> = (0..=INITIAL_SNAPSHOTS_KEPT).map(|_| chain.child(parent)).collect();
    let blocks: Vec<BlockHash> = ids.iter().map(|id| chain.hash(*id)).collect();
    let cache = LruListCache::new();
    let store = MemEvoStore::new();
    let deployments = Dip3From {
        chain: &chain,
        height: 3,
    };
    for id in &ids {
        let traced = resolve_list_traced(*id, &chain, &deployments, &store, &cache)
            .expect("the initial snapshot");
        assert!(traced.over_initial_snapshot);
    }
    let (oldest, newest) = (blocks[0], blocks[INITIAL_SNAPSHOTS_KEPT]);
    assert!(!cache.is_initial_snapshot(&oldest), "65 adds drop the oldest");
    assert!(blocks[1..].iter().all(|b| cache.is_initial_snapshot(b)));
    // The newest's child takes the snapshot rule, as Core's `pprev == m_initial_snapshot_index`.
    assert!(cache.is_initial_snapshot(&newest));
    // Added again, the second oldest becomes the newest and survives the next add.
    cache.add_initial_snapshot(blocks[1]);
    cache.add_initial_snapshot(BlockHash::from([7; 32]));
    assert!(cache.is_initial_snapshot(&blocks[1]));
    assert!(!cache.is_initial_snapshot(&blocks[2]), "now the oldest, it went");
}

/// The store with one `mn_diff` row that does not decode, as the node's reader reports it
/// ([`StoreError::Read`]), and the dual-chainstate marker as given.
struct Undecodable<'a> {
    store: &'a MemEvoStore,
    at: BlockHash,
    marker: bool,
}

impl DmlReader for Undecodable<'_> {
    fn mn_list_snapshot(&self, block: &BlockHash) -> Result<Option<Arc<MnList>>, StoreError> {
        self.store.mn_list_snapshot(block)
    }

    fn mn_list_diff(&self, block: &BlockHash) -> Result<Option<Arc<MnListDiffRecord>>, StoreError> {
        if *block == self.at {
            Err(StoreError::read("an mn_diff record the canonical reader refuses"))
        } else {
            self.store.mn_list_diff(block)
        }
    }

    fn has_dual_chainstate_marker(&self) -> Result<bool, StoreError> {
        Ok(self.marker)
    }
}

/// DEC-1073 (OD-CP-51 #3): a diff row that does not decode is the reader's
/// [`StoreError::Read`], with or without the marker: never the initial snapshot, and with the
/// marker never [`StoreError::ListUnavailable`] either, since the walk stops on the read before
/// it asks for the marker. Core's `CDBWrapper::Read` returns false for such bytes
/// (`dbwrapper.h:322-326`): without the marker Core takes the initial snapshot, with it Core
/// throws `BlockDataUnavailableError`; the node fail-stops on both (a declared deviation).
/// dashd-chainstate's evo tests pin the same through the node's own decoder.
#[test]
fn an_undecodable_diff_is_a_read_fault_with_or_without_the_marker() {
    let (h, skipped) = without_records_at_dip3();
    let at = h.chain.hash(h.chain.prev(h.tip).expect("a parent"));
    for marker in [false, true] {
        let store = Undecodable {
            store: &h.store,
            at,
            marker,
        };
        let cache = LruListCache::new();
        let got = resolve_list(h.tip, &h.chain, &h.deployments(), &store, &cache);
        assert!(matches!(got, Err(StoreError::Read { .. })), "marker {marker}: {got:?}");
        assert!(!cache.is_initial_snapshot(&h.chain.hash(skipped)), "the walk stopped above it");
        assert!(!cache.is_initial_snapshot(&at));
    }
}

/// BL-650 (DEC-1064): with the dual-chainstate marker the same block is Core's
/// `BlockDataUnavailableError`, whose text carries the sentinel a serving path does not score;
/// nothing is cached and no initial-snapshot block is recorded.
// Core: evo/deterministicmns.cpp:865-881
#[test]
fn a_missing_diff_with_the_marker_is_list_unavailable() {
    let (mut h, skipped) = without_records_at_dip3();
    let hash = h.chain.hash(skipped);
    h.store.set_dual_chainstate_marker(true);
    assert!(h.store.has_dual_chainstate_marker().expect("readable"));
    for at in [skipped, h.tip] {
        let cache = LruListCache::new();
        let err = h.resolve(at, &cache).expect_err("no list in a dual-chainstate run");
        assert_eq!(err, StoreError::ListUnavailable(hash));
        let text = err.to_string();
        assert!(text.starts_with("CDeterministicMNManager::GetListForBlockInternal"), "{text}");
        assert!(text.ends_with("is not available (pruned or below an unvalidated snapshot base)"));
        assert!(cache.is_empty());
        assert!(!cache.is_initial_snapshot(&hash));
    }
    h.store.set_dual_chainstate_marker(false);
    assert!(!h.store.has_dual_chainstate_marker().expect("readable"));
    h.resolve(h.tip, &NoListCache).expect("the initial snapshot again");
}

/// BL-650, OD-CP-46 condition 4(c): the initial-snapshot blocks are in memory only, as Core's
/// `m_initial_snapshot_index` (`deterministicmns.h:780`): a restart (a new cache and a store
/// from the written records) starts with none, and the first walk that reaches the block takes
/// the initial snapshot again and adds it. (dashd-node's
/// `the_initial_snapshot_block_s_child_writes_a_snapshot` covers the node's restart.)
#[test]
fn a_restart_takes_the_initial_snapshot_again() {
    let (mut h, skipped) = without_records_at_dip3();
    let hash = h.chain.hash(skipped);
    let before = LruListCache::new();
    let tip = h.resolve(h.tip, &before).expect("resolvable");
    assert!(before.is_initial_snapshot(&hash));
    h.restart();
    let after = LruListCache::new();
    assert!(!after.is_initial_snapshot(&hash));
    assert_same(&tip, &h.resolve(h.tip, &after).expect("resolvable after the restart"));
    assert!(after.is_initial_snapshot(&hash));
}

/// The cache is offered the result and the mini-snapshots, never changes an answer, and keeps
/// the tip's list over its cap.
#[test]
fn the_cache_is_not_observable() {
    let mut h = Harness::new(3, 1_000);
    for n in 1..=80u8 {
        h.block(|l| add(l, n));
    }
    struct Spy(std::sync::Mutex<Vec<(i32, CacheHint)>>);
    impl ListCache for Spy {
        fn get(&self, _: &dash_primitives::BlockHash) -> Option<Arc<MnList>> {
            None
        }
        fn holds(&self, _: &dash_primitives::BlockHash) -> bool {
            false
        }
        fn offer(&self, list: &Arc<MnList>, hint: CacheHint) {
            self.0.lock().unwrap().push((list.height(), hint));
        }
        fn discard(&self, _: &[dash_primitives::BlockHash]) {}
        fn is_initial_snapshot(&self, _: &dash_primitives::BlockHash) -> bool {
            false
        }
        fn add_initial_snapshot(&self, _: dash_primitives::BlockHash) {}
    }
    let spy = Spy(Default::default());
    h.resolve(h.tip, &spy).expect("resolvable");
    let offers = spy.0.into_inner().unwrap();
    let minis: Vec<_> =
        offers.iter().filter(|(_, hint)| *hint == CacheHint::Mini).map(|(h, _)| *h).collect();
    assert_eq!(minis, [32, 64]);
    assert_eq!(offers.last(), Some(&(82, CacheHint::Built)));

    let cache = LruListCache::new();
    let tip_hash = h.chain.header(h.tip).hash;
    cache.set_tip(Some(tip_hash));
    let tip = h.resolve(h.tip, &cache).expect("resolvable");
    for (id, _) in &h.online {
        h.resolve(*id, &cache).expect("resolvable");
    }
    assert!(cache.len() <= LruListCache::MAX_CACHED_LISTS);
    assert!(Arc::ptr_eq(&cache.get(&tip_hash).expect("the tip is pinned"), &tip));
    h.check_every_height();
}

/// A discard drops the cached lists after the blocks it names in one step, and the next lookup of
/// each reads the stored records (`v24.0.6 src/evo/deterministicmns.cpp:776-783`): a cached list
/// numbered differently from them no longer answers.
#[test]
fn a_discard_drops_the_cached_lists_for_the_stored_records() {
    let mut h = Harness::new(3, 1_000);
    for n in 1..=4u8 {
        h.block(|l| add(l, n));
    }
    let cache = LruListCache::new();
    let (tip, parent) = (h.tip, h.chain.prev(h.tip).expect("a parent"));
    let renumbered = |at: BlockId| {
        let header = h.chain.header(at);
        Arc::new(MnList::new(header.hash, header.height as i32, 99))
    };
    for at in [parent, tip] {
        cache.offer(&renumbered(at), CacheHint::Tip);
        assert_eq!(h.resolve(at, &cache).expect("resolvable").total_registered(), 99);
    }
    let other = Arc::new(MnList::new(BlockHash::from([9; 32]), 1, 0));
    cache.offer(&other, CacheHint::Tip);
    cache.discard(&[h.chain.header(parent).hash, h.chain.header(tip).hash]);
    assert!(cache.get(&h.chain.header(parent).hash).is_none());
    assert!(cache.get(&h.chain.header(tip).hash).is_none());
    assert!(cache.get(other.block_hash()).is_some(), "an unnamed block's stays");
    let stored = h.resolve(tip, &NoListCache).expect("resolvable");
    assert!(h.resolve(tip, &cache).expect("resolvable").is_equal(&stored));
    assert_eq!(stored.total_registered(), h.last().total_registered());
}

/// Forks and a restart: a block disconnected and reconnected (its records written again,
/// equal), a sibling branch that registers and is then abandoned, registrations after the
/// reconnect, and a new store written from the encoded records alone. Snapshots every 5 blocks
/// give each height several bases, and put rows on the disconnected block and its sibling (both
/// at height 5), so a stale block's row is a base and a reconnect rewrites a row.
#[test]
fn forks_and_restarts_rebuild_equal() {
    let mut h = Harness::new(3, 5);
    h.block(|l| {
        add(l, 1);
        add(l, 2);
    });
    h.block(|l| set_cold(l, pro_tx(1), |c| c.key_id_voting = [0x31; 20].into()));
    h.block(|l| l.remove(&pro_tx(2)).expect("present"));
    let a = h.disconnect();
    assert!(h.store.mn_list_snapshot(&h.chain.hash(a)).expect("readable").is_some());
    // A sibling of `a` registers two masternodes, then loses to `a`.
    h.block(|l| {
        let id = next_id(l);
        add_with_id(l, 3, id);
        let id = next_id(l);
        add_with_id(l, 4, id);
    });
    let sibling = h.disconnect();
    assert!(h.store.mn_list_snapshot(&h.chain.hash(sibling)).expect("readable").is_some());
    h.reconnect(a);
    // Registrations after the reconnect take the ids the sibling used.
    h.block(|l| {
        let id = next_id(l);
        add_with_id(l, 5, id);
    });
    assert_eq!(h.last().get(&pro_tx(5)).expect("present").internal_id, 3);
    let b = h.disconnect();
    h.reconnect(b);
    h.block(|l| {
        let id = next_id(l);
        add_with_id(l, 6, id);
    });
    h.check_every_height();

    h.restart();
    h.check_every_height();
    // The restarted store takes new blocks, and a sibling's records stay readable.
    for n in 7..=9 {
        h.block(|l| {
            let id = next_id(l);
            add_with_id(l, n, id);
        });
    }
    assert!(h.stale.iter().any(|(id, _)| *id == sibling));
    h.check_every_height();
}

/// `OP_DUP OP_HASH160 <n…> OP_EQUALVERIFY OP_CHECKSIG`.
fn p2pkh(n: u8) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &[n; 20], &[0x88, 0xac]].concat()
}

/// A payout share of `reward` to `script`.
fn payout(script: &[u8], reward: u16) -> dash_primitives::PayoutShare {
    use dash_types::codec::BaseCodec;
    let bytes = [&[script.len() as u8][..], script, &reward.to_le_bytes()].concat();
    dash_primitives::PayoutShare::decode(&mut bytes.as_slice()).expect("a payout share")
}

/// `SetStateVersion(ExtAddr)` (`specialtxman.cpp` v24:51-105) on a version-2 state: the payout
/// script moves into the payout list, the network info becomes extended, and the platform ports
/// are cleared.
fn to_ext_addr(c: &mut dash_dml::MnCold) {
    use dash_primitives::{NetInfo, NetInfoV2};
    if c.payouts.is_empty() && !c.script_payout.is_empty() {
        c.payouts = vec![payout(&c.script_payout, 10_000)];
        c.script_payout.clear();
    }
    c.net_info = Arc::new(NetInfo::Extended(NetInfoV2::new(1, Vec::new())));
    c.platform_p2p_port = 0;
    c.platform_http_port = 0;
    c.version = 3;
}

/// Version-3 transitions, each as Core writes it (EV2a fix r1, R1-M2): version-2 states and a
/// version-1 one (its legacy key re-encoded) raised to version 3 by `SetStateVersion`, a
/// version-3 registration with shares and early-period fields, a revocation's
/// `ResetOperatorFields` followed by `SetStateVersion` back to 3 in the same block, an operator
/// change, and new payout and early-period values. The fields a version does not serialize stay
/// at their defaults, and network info takes the version's form.
#[test]
fn version_3_transitions_rebuild_equal() {
    let mut h = Harness::new(3, 4);
    h.block(|l| {
        for (n, mn_type) in [(1, MnType::Regular), (2, MnType::Evo)] {
            let d = dmn_with(n, mn_type, |_, c| {
                c.version = 2;
                c.pub_key_operator = operator_key(n, BlsSchemeKind::Basic);
                c.script_payout = p2pkh(n);
                if mn_type == MnType::Evo {
                    c.platform_p2p_port = 26656;
                    c.platform_http_port = 443;
                }
            });
            l.try_add(d, true).expect("addable");
        }
    });
    h.block(|l| {
        set_cold(l, pro_tx(1), to_ext_addr);
        set_cold(l, pro_tx(2), to_ext_addr);
    });
    let record = h.store_record(h.tip);
    assert_eq!(record.diff.updated.len(), 2, "both states change");
    h.block(|l| {
        let id = next_id(l);
        let d = dmn_with(3, MnType::Regular, |d, c| {
            d.internal_id = id;
            c.pub_key_operator = operator_key(3, BlsSchemeKind::Basic);
            to_ext_addr(c);
            c.payouts = vec![payout(&p2pkh(3), 6_000), payout(&p2pkh(4), 4_000)];
            c.shares = vec![dash_primitives::CollateralShare::new(
                1_000,
                payout(&p2pkh(6), 0).script_payout().clone(),
                payout(&p2pkh(7), 0).script_payout().clone(),
                [0x36; 20].into(),
            )];
            c.early_period_blocks = 100;
            c.early_penalty = 50;
        });
        l.try_add(d, true).expect("addable");
        // A version-1 state with a legacy key, raised straight to 3 below.
        let id = next_id(l);
        let d = dmn_with(4, MnType::Regular, |d, c| {
            d.internal_id = id;
            c.pub_key_operator = operator_key(4, BlsSchemeKind::Legacy);
            c.script_payout = p2pkh(4);
        });
        l.try_add(d, true).expect("addable");
    });
    // `SetStateVersion(ExtAddr)` from version 1: the same point, re-encoded under the basic
    // scheme, and the version-3 fields.
    h.block(|l| {
        set_cold(l, pro_tx(4), |c| {
            c.pub_key_operator = operator_key(4, BlsSchemeKind::Basic);
            to_ext_addr(c);
        })
    });
    // A revocation after v24: `ResetOperatorFields`, then `SetStateVersion` back to 3.
    h.block(|l| {
        set_cold(l, pro_tx(1), |c| {
            c.reset_operator_fields(BlsSchemeKind::Basic);
            to_ext_addr(c);
        })
    });
    // An operator change (`ProUpRegTx`): the reset, the new key, the version restored.
    h.block(|l| {
        set_cold(l, pro_tx(2), |c| {
            c.reset_operator_fields(BlsSchemeKind::Basic);
            c.pub_key_operator = operator_key(9, BlsSchemeKind::Basic);
            to_ext_addr(c);
        })
    });
    h.block(|l| {
        set_cold(l, pro_tx(3), |c| {
            c.payouts = vec![payout(&p2pkh(5), 10_000)];
            c.early_period_blocks = 0;
        });
    });
    for dmn in h.last().iter() {
        assert_eq!(dmn.cold.version, 3);
        assert!(dmn.cold.script_payout.is_empty() && !dmn.cold.payouts.is_empty());
    }
    h.check_every_height();
    h.restart();
    h.check_every_height();
}

impl Harness {
    fn store_record(&self, at: BlockId) -> Arc<MnListDiffRecord> {
        use dash_dml::DmlReader;
        self.store.mn_list_diff(&self.chain.header(at).hash).expect("readable").expect("present")
    }

    /// The store with only `base`'s snapshot row visible.
    fn forced(&self, base: Option<BlockHash>) -> ForcedBase<'_> {
        ForcedBase {
            store: &self.store,
            base,
        }
    }

    /// The online block at `height`.
    fn at(&self, height: i32) -> BlockId {
        self.online.iter().find(|(_, l)| l.height() == height).expect("connected").0
    }
}

/// A chain written under DIP3 at 3: block 3 registers masternode 1, 4 registers 2, 5 updates 1,
/// 6 registers 3. Then DIP3 moves to 5, as a regtest restart with a higher DIP3 height moves it:
/// blocks 3 and 4 are now below DIP3 and keep their rows.
fn dip3_moved_to_5() -> Harness {
    let mut h = Harness::new(3, 576);
    h.block(|l| add(l, 1));
    h.block(|l| add(l, 2));
    h.block(|l| set_cold(l, pro_tx(1), |c| c.key_id_voting = [0x31; 20].into()));
    h.block(|l| add(l, 3));
    h.dip3 = 5;
    h
}

/// BL-651: rows below a DIP3 that moved later are read and applied, as Core's walk reads them
/// (no DIP3 test on a row it finds): the tip rebuilds equal to its online list with or without
/// the snapshot row at 3, the walk to the bottom takes no initial snapshot, and the result is
/// cached.
// Core: evo/deterministicmns.cpp:842-899
#[test]
fn a_later_dip3_reads_the_rows_below_it() {
    let h = dip3_moved_to_5();
    let online = h.last();
    for base in h.bases(h.tip) {
        let got = resolve_list(h.tip, &h.chain, &h.deployments(), &h.forced(base), &NoListCache);
        assert_same(&online, &got.expect("the rows below DIP3 apply"));
    }
    let bottom = h.chain.prev(h.at(3)).expect("block 2");
    let store = h.forced(None);
    let cache = LruListCache::new();
    let first =
        resolve_list_traced(h.tip, &h.chain, &h.deployments(), &store, &cache).expect("resolvable");
    assert!(!first.over_initial_snapshot);
    assert_same(&online, &first.list);
    assert!(!cache.is_initial_snapshot(&h.chain.hash(bottom)), "below DIP3: the default list");
    let second =
        resolve_list_traced(h.tip, &h.chain, &h.deployments(), &store, &cache).expect("resolvable");
    assert!(Arc::ptr_eq(&first.list, &second.list), "a cache hit");
}

/// BL-651: the same move with rows that only register: the walk misses no masternode
/// registered below the new DIP3.
// Core: evo/deterministicmns.cpp:842-899
#[test]
fn a_later_dip3_misses_no_masternode_silently() {
    let mut h = Harness::new(3, 576);
    for n in 1..=4 {
        h.block(|l| add(l, n));
    }
    h.dip3 = 5;
    let store = h.forced(None);
    let got =
        resolve_list(h.tip, &h.chain, &h.deployments(), &store, &NoListCache).expect("resolvable");
    assert!(got.get(&pro_tx(1)).is_some(), "masternode 1, registered below the new DIP3");
    assert_same(&h.last(), &got);
}

/// BL-651: a snapshot row below the new DIP3 is the walk's base, as Core reads it whatever the
/// block's DIP3 state (`:850-853`).
// Core: evo/deterministicmns.cpp:850-853
#[test]
fn a_snapshot_below_a_later_dip3_is_the_base() {
    let mut h = Harness::new(3, 5);
    h.block(|l| add(l, 1));
    h.block(|l| add(l, 2));
    h.block(|l| add(l, 3));
    h.block(|l| set_cold(l, pro_tx(1), |c| c.key_id_voting = [0x31; 20].into()));
    h.block(|l| add(l, 4));
    h.block(|l| set_cold(l, pro_tx(2), |c| c.key_id_voting = [0x32; 20].into()));
    h.block(|l| add(l, 5));
    assert_eq!(h.chain.header(h.tip).height, 9);
    h.dip3 = 8;
    let at5 = h.chain.hash(h.at(5));
    let store = h.forced(Some(at5));
    let cache = LruListCache::new();
    let got = resolve_list(h.tip, &h.chain, &h.deployments(), &store, &cache).expect("resolvable");
    assert_same(&h.last(), &got);
    assert!(cache.get(&at5).is_some(), "the walk read the snapshot at 5");
}

/// BL-651: the DIP3 test comes before the dual-chainstate marker test, as in Core (`:865`): a
/// walk that reaches a block below DIP3 with no row takes the default list there, marker or not.
// Core: evo/deterministicmns.cpp:863-889
#[test]
fn a_later_dip3_ignores_the_marker() {
    let mut h = dip3_moved_to_5();
    h.store.set_dual_chainstate_marker(true);
    let store = h.forced(None);
    let got = resolve_list(h.tip, &h.chain, &h.deployments(), &store, &NoListCache);
    assert_same(&h.last(), &got.expect("no ListUnavailable below DIP3"));
    assert_same(&h.last(), &h.resolve(h.tip, &NoListCache).expect("resolvable"));
}

/// BL-651: a walk over rows below a later DIP3 offers the mini-snapshots it passes there, as
/// Core's replay does (`:902-916`): the one at 32, a block now below DIP3.
// Core: evo/deterministicmns.cpp:902-916
#[test]
fn a_later_dip3_offers_minis_below_it() {
    let mut h = Harness::new(3, 576);
    for n in 1..=40u8 {
        h.block(|l| add(l, n));
    }
    assert_eq!(h.chain.header(h.tip).height, 42);
    h.dip3 = 36;
    let at32 = h.chain.hash(h.at(32));
    let cache = LruListCache::new();
    let traced = resolve_list_traced(h.tip, &h.chain, &h.deployments(), &h.store, &cache)
        .expect("resolvable");
    assert!(!traced.over_initial_snapshot);
    assert_same(&h.last(), &traced.list);
    assert!(cache.get(&at32).is_some(), "the mini at 32");
}

/// Guard: the normal bottom (no rows below DIP3) is the default list, not the initial snapshot:
/// the result is cached and the block below DIP3 joins no initial-snapshot set.
#[test]
fn the_normal_bottom_is_not_the_initial_snapshot() {
    let mut h = Harness::new(3, 576);
    h.block(|l| add(l, 1));
    h.block(|l| add(l, 2));
    let store = h.forced(None);
    let cache = LruListCache::new();
    let traced =
        resolve_list_traced(h.tip, &h.chain, &h.deployments(), &store, &cache).expect("resolvable");
    assert!(!traced.over_initial_snapshot);
    assert_same(&h.last(), &traced.list);
    assert!(cache.get(&h.chain.hash(h.tip)).is_some(), "the result is offered");
    let below = h.chain.prev(h.at(3)).expect("block 2");
    assert!(!cache.is_initial_snapshot(&h.chain.hash(below)));
}

/// Guard: a block below a later DIP3 queried directly is the default list, though it has rows,
/// and the cache is not touched (`:830-832`).
// Core: evo/deterministicmns.cpp:830-832
#[test]
fn a_block_below_a_later_dip3_is_the_default_list() {
    let h = dip3_moved_to_5();
    let at4 = h.at(4);
    h.store_record(at4);
    let cache = LruListCache::new();
    let got = resolve_list_traced(at4, &h.chain, &h.deployments(), &h.store, &cache)
        .expect("the default list");
    assert!(!got.over_initial_snapshot);
    assert!((*got.list).same_record(&MnList::default_pre_dip3()));
    assert!(cache.is_empty());
    assert!(!cache.is_initial_snapshot(&h.chain.hash(at4)));
}

/// Guard: DIP3 moved to the block after the stored tip. The new first DIP3 block is written over
/// the empty list with its first-block snapshot; walks stop at that snapshot, so the old rows
/// below it never reach its descendants' lists. Core differs here after a restart: it writes no
/// snapshot at that block unless its height is a multiple of 576 (`:722`), so its walk reads the
/// old rows below it and returns their masternodes too, or throws on a duplicate internal id
/// (`:446-448`). This pins the node's behaviour, not Core's (CH7 D24).
#[test]
fn a_new_first_dip3_snapshot_hides_the_old_rows() {
    let mut h = Harness::new(3, 576);
    h.block(|l| add(l, 1));
    h.block(|l| add(l, 2));
    h.dip3 = 5;
    // The new first DIP3 block builds over the empty list, not the old rows' list.
    h.online.clear();
    h.block(|l| add(l, 3));
    let at5 = h.chain.hash(h.tip);
    assert!(h.store.mn_list_snapshot(&at5).expect("readable").is_some());
    h.block(|l| add(l, 4));
    let online = h.last();
    assert!(online.get(&pro_tx(1)).is_none());
    let store = h.forced(Some(at5));
    let got = resolve_list(h.tip, &h.chain, &h.deployments(), &store, &NoListCache);
    assert_same(&online, &got.expect("resolvable"));
    assert_same(&online, &h.resolve(h.tip, &LruListCache::new()).expect("resolvable"));
}

/// The store with one block's `mn_diff` row read back at another height.
struct WrongHeight<'a> {
    inner: ForcedBase<'a>,
    block: BlockHash,
}

impl DmlReader for WrongHeight<'_> {
    fn mn_list_snapshot(&self, block: &BlockHash) -> Result<Option<Arc<MnList>>, StoreError> {
        self.inner.mn_list_snapshot(block)
    }

    fn mn_list_diff(&self, block: &BlockHash) -> Result<Option<Arc<MnListDiffRecord>>, StoreError> {
        let row = self.inner.mn_list_diff(block)?;
        Ok(row.map(|r| {
            if *block != self.block {
                return r;
            }
            let mut r = (*r).clone();
            r.height += 1;
            Arc::new(r)
        }))
    }

    fn has_dual_chainstate_marker(&self) -> Result<bool, StoreError> {
        self.inner.has_dual_chainstate_marker()
    }
}

/// BL-651: a row below a later DIP3 gets the same height check as any other (A1 I5).
#[test]
fn a_row_below_a_later_dip3_at_the_wrong_height_is_inconsistent() {
    let h = dip3_moved_to_5();
    let store = WrongHeight {
        inner: h.forced(None),
        block: h.chain.hash(h.at(4)),
    };
    let got = resolve_list(h.tip, &h.chain, &h.deployments(), &store, &NoListCache);
    let Err(StoreError::Inconsistent {
        what,
    }) = got
    else {
        panic!("expected the height check, got {got:?}");
    };
    assert!(what.contains("has height"), "{what}");
}

/// `peek` and `holds` answer what `get` would, and leave the cache, its clock included, as it was; `get`
/// does not.
#[test]
fn a_peek_is_no_use() {
    let cache = LruListCache::new();
    let list = Arc::new(MnList::new(BlockHash::from([1; 32]), 3, 0));
    cache.offer(&list, CacheHint::Built);
    let before = format!("{cache:?}");
    let peeked = cache.peek(list.block_hash()).expect("cached");
    assert!(Arc::ptr_eq(&peeked, &list));
    assert!(cache.peek(&BlockHash::from([2; 32])).is_none());
    assert!(cache.holds(list.block_hash()) && !cache.holds(&BlockHash::from([2; 32])));
    assert_eq!(format!("{cache:?}"), before);
    assert!(cache.get(list.block_hash()).is_some());
    assert_ne!(format!("{cache:?}"), before);
}

/// The store, noting the diffs a walk announces and those it reads.
struct Announced<'a> {
    store: &'a MemEvoStore,
    announced: Mutex<Vec<Vec<BlockHash>>>,
    read: Mutex<Vec<BlockHash>>,
}

impl DmlReader for Announced<'_> {
    fn mn_list_snapshot(&self, block: &BlockHash) -> Result<Option<Arc<MnList>>, StoreError> {
        self.store.mn_list_snapshot(block)
    }

    fn mn_list_diff(&self, block: &BlockHash) -> Result<Option<Arc<MnListDiffRecord>>, StoreError> {
        self.read.lock().unwrap().push(*block);
        self.store.mn_list_diff(block)
    }

    fn warm_list_diffs(&self, blocks: &[BlockHash]) {
        let read = self.read.lock().unwrap().len();
        let mut announced = self.announced.lock().unwrap();
        assert_eq!(announced.concat().len(), read, "announced before the last ones were read");
        announced.push(blocks.to_vec());
    }

    fn has_dual_chainstate_marker(&self) -> Result<bool, StoreError> {
        self.store.has_dual_chainstate_marker()
    }
}

/// BL-1386: a walk announces each diff before it reads it, all at once and in order, down to a
/// cached list or to a height with a stored snapshot. The first DIP3 block's snapshot is at no
/// such height: a walk that ends there has announced the blocks below it too. A walk that goes on
/// where a list should have ended it announces the next ones.
#[test]
fn a_walk_announces_the_diffs_it_reads_next() {
    let [h, sparse] = [576, 1_000].map(|period| {
        let mut h = Harness::new(3, period);
        for n in 1..=5 {
            h.block(|l| add(l, n));
        }
        while h.last().height() < 620 {
            h.block(|_| {});
        }
        h
    });
    let (none, cache) = (NoListCache, LruListCache::new());
    for height in [100, 590] {
        h.resolve(h.at(height), &cache).expect("resolvable");
    }
    cache.discard(&[h.chain.hash(h.at(96)), h.chain.hash(h.at(100))]);
    for (h, height, read, spans, lists) in [
        (&h, 576, 0, &[][..], &none as &dyn ListCache),
        (&h, 577, 1, &[1], &none),
        (&h, 620, 44, &[44], &none),
        (&h, 570, 567, &[570], &none),
        (&h, 590, 0, &[], &cache),
        (&h, 591, 1, &[1], &cache),
        (&h, 570, 506, &[506], &cache),
        (&sparse, 620, 617, &[44, 576], &none),
    ] {
        let store = Announced {
            store: &h.store,
            announced: Mutex::default(),
            read: Mutex::default(),
        };
        let at = h.at(height);
        let got = resolve_list(at, &h.chain, &h.deployments(), &store, lists);
        let online = h.online.iter().find(|(id, _)| *id == at).expect("connected");
        assert_same(&online.1, &got.expect("resolvable"));
        let reads = store.read.into_inner().unwrap();
        let announced = store.announced.into_inner().unwrap();
        assert_eq!(reads.len(), read, "the diffs read at {height}");
        let lens: Vec<_> = announced.iter().map(Vec::len).collect();
        assert_eq!(lens, spans, "the diffs announced at {height}");
        assert_eq!(announced.concat()[..read], reads);
    }
}
