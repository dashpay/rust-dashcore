//! BL-1073 (DEC-2377): `GetQuorum`'s `HasQuorum` from the mined-block map, as Core's
//! `HasMinedCommitment` answers it (`llmq/blockprocessor.cpp:662-685` at v24.0.2), and the
//! decoded commitments by quorum and mining block. Over the node's evo store: a hit reads no row,
//! a rebuild decodes none, a block the bound chain does not hold answers from neither cache, a miss
//! is never kept, a cached decode equals a fresh one, the build's scheme is the view's, and no
//! cache mutex is held across the row read or the members call.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use dash_consensus::primitives::P2pCommitment;
use dash_consensus::{BlockId, BlsCtx, ChainAncestry};
use dash_dml::blockprocessor::BlockLookup;
use dash_dml::store::MinedCommitmentRecord;
use dash_dml::testkit::{operator_key, operator_sig};
use dash_dml::{MnList, StoreError};
use dash_evo::Effect;
use dash_evo::cbtx::CoinbaseFacts;
use dash_evo::llmq::{
    LlmqCtx, LlmqSource, MinedCommitment, MinedCommitmentReader, MinedFamily, MinedIndexEntry,
    QuorumMaterializer as _,
};
use dash_evo::testkit::MemChain;
use dash_params::{ChainParamsBuilder, LlmqType, Network, Release};
use dash_pkc::bls::{BlsEagerPk, BlsSchemeKind};
use dash_primitives::{BlockHash, QuorumHash, QuorumVvecHash};
use dashd_store::MemoryEngine;

use super::llmq_members::{Fixture, Source, TEST, TIP, in_attempt, on_v, world};
use super::mineable::bits;
use crate::evo::codec::encode_mined;
use crate::evo::testkit;
use crate::evo::{EvoLayer, RocksEvoStore};
use crate::llmq::facade::{AttemptHandle, MembersFacade};
use crate::llmq::quorum::{Materializer, NoQuorumHook, QuorumBuildHook, QuorumPtr};

/// `LookupBlockIndex` over every block of a tree that the given tips reach.
pub(super) struct TreeIndex(BTreeMap<BlockHash, (BlockId, u32)>);

impl TreeIndex {
    pub(super) fn of(chain: &MemChain, tips: &[BlockId]) -> TreeIndex {
        let mut index = BTreeMap::new();
        for &tip in tips {
            let mut at = Some(tip);
            while let Some(id) = at {
                index.insert(chain.hash(id), (id, chain.header(id).height));
                at = chain.prev(id);
            }
        }
        TreeIndex(index)
    }
}

impl BlockLookup for TreeIndex {
    fn lookup(&self, hash: &BlockHash) -> Option<(BlockId, u32)> {
        self.0.get(hash).copied()
    }
}

/// A view's `GetMinedCommitment` reads, each checking that neither the mined caches nor the
/// quorum caches are held.
struct Counted<'a> {
    inner: &'a dyn MinedCommitmentReader<Error = StoreError>,
    facade: &'a MembersFacade,
    reads: AtomicUsize,
    under_lock: AtomicUsize,
}

impl<'a> Counted<'a> {
    fn new(
        inner: &'a dyn MinedCommitmentReader<Error = StoreError>,
        facade: &'a MembersFacade,
    ) -> Self {
        Counted {
            inner,
            facade,
            reads: AtomicUsize::new(0),
            under_lock: AtomicUsize::new(0),
        }
    }

    fn reads(&self) -> usize {
        self.reads.load(SeqCst)
    }
}

impl MinedCommitmentReader for Counted<'_> {
    type Error = StoreError;

    fn chain(&self) -> &dyn ChainAncestry {
        self.inner.chain()
    }

    fn mined_commitment(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        at: BlockId,
    ) -> Result<Option<MinedCommitment>, StoreError> {
        self.reads.fetch_add(1, SeqCst);
        if self.facade.test_mined_caches().is_none() || self.facade.test_quorums().is_none() {
            self.under_lock.fetch_add(1, SeqCst);
        }
        self.inner.mined_commitment(llmq_type, quorum_hash, at)
    }

    fn mined_index(
        &self,
        llmq_type: LlmqType,
        family: MinedFamily,
        chain_end: BlockId,
        max_mined_height: u32,
        limit: usize,
    ) -> Result<Vec<MinedIndexEntry>, StoreError> {
        self.inner.mined_index(llmq_type, family, chain_end, max_mined_height, limit)
    }
}

/// The fixture's source, counting the member reads it serves while the mined caches are held.
struct Watched<'a> {
    src: &'a Source<'a>,
    facade: &'a MembersFacade,
    under_lock: Cell<usize>,
}

impl LlmqSource<MnList> for Watched<'_> {
    type Error = StoreError;

    fn mn_list(&self, at: BlockId) -> Result<Option<Arc<MnList>>, StoreError> {
        if self.facade.test_mined_caches().is_none() {
            self.under_lock.set(self.under_lock.get() + 1);
        }
        self.src.mn_list(at)
    }

    fn coinbase_facts(&self, at: BlockId) -> Result<Option<CoinbaseFacts>, StoreError> {
        self.src.coinbase_facts(at)
    }
}

/// The hook's schemes, one per build.
#[derive(Default)]
struct Schemes(std::cell::RefCell<Vec<BlsSchemeKind>>);

impl QuorumBuildHook for Schemes {
    fn built(&self, _: &QuorumPtr, _: bool, scheme: BlsSchemeKind) -> Result<(), StoreError> {
        self.0.borrow_mut().push(scheme);
        Ok(())
    }
}

/// LLMQ_TEST's commitment of `version` for the quorum based at `base`, its BLS fields real
/// objects of `salt`, written under the version's scheme.
fn commitment(fx: &Fixture, base: u32, version: u16, salt: u8) -> P2pCommitment {
    let scheme = if version >= 3 {
        BlsSchemeKind::Basic
    } else {
        BlsSchemeKind::Legacy
    };
    P2pCommitment::with_objects(
        version,
        TEST,
        testkit::quorum_hash(&fx.hash(base)),
        matches!(version, 2 | 4).then_some(0),
        bits(3, 3),
        bits(3, 3),
        BlsEagerPk::new(operator_key(salt, scheme).get(), scheme),
        QuorumVvecHash::from([salt; 32]),
        operator_sig(salt, &[1; 32]),
        operator_sig(salt.wrapping_add(1), &[2; 32]),
    )
}

/// An evo store and its committed layer holding `rows`, each a commitment mined at a block, one
/// delta per block.
struct Rows {
    store: RocksEvoStore<MemoryEngine>,
    layer: EvoLayer,
}

impl Rows {
    fn new(fx: &Fixture, rows: &[(BlockId, &P2pCommitment)]) -> Rows {
        let store = testkit::memory_store();
        let mut layer = EvoLayer::new();
        let mut by_block: BTreeMap<u32, Vec<MinedCommitmentRecord>> = BTreeMap::new();
        for (mined, qc) in rows {
            let base = BlockHash::from(*qc.quorum_hash().as_bytes());
            let base_height = (0..=TIP).find(|&h| fx.hash(h) == base).expect("a main-chain base");
            by_block.entry(mined.0).or_default().push(MinedCommitmentRecord {
                llmq_type: qc.llmq_type(),
                quorum_hash: qc.quorum_hash(),
                base_height,
                rotation_index: qc.quorum_index(),
                commitment: Arc::new((*qc).clone()),
            });
        }
        for (mined, records) in by_block {
            let mut d = testkit::delta(fx.chain(), BlockId(mined));
            d.mined_commitments = records;
            store.commit(&mut layer, &d).expect("a block's mined rows");
        }
        Rows {
            store,
            layer,
        }
    }

    fn flush(&mut self) {
        testkit::flush(&self.store, &mut self.layer);
    }
}

/// `GetQuorum(TEST, base, chain ending at tip, populate_cache)` through `mined`.
#[allow(clippy::too_many_arguments)]
fn lookup(
    h: &AttemptHandle<'_>,
    ctx: &LlmqCtx<'_, StoreError>,
    src: &dyn LlmqSource<MnList, Error = StoreError>,
    mined: &dyn MinedCommitmentReader<Error = StoreError>,
    index: &dyn BlockLookup,
    log: &mut Vec<Effect>,
    hook: &dyn QuorumBuildHook,
    (tip, base): (BlockId, BlockId),
) -> Option<QuorumPtr> {
    let mut mat = Materializer {
        cap: h,
        ctx,
        src,
        mined,
        index,
        tip,
        effects: log,
        hook,
    };
    mat.get_quorum(TEST, base, true).expect("no fault")
}

/// `mapQuorumsCache` emptied of LLMQ_TEST, as truncation evicts, so the next lookup rebuilds.
fn evict(facade: &MembersFacade) {
    facade.test_quorums().expect("free").objects.clear(TEST);
}

/// F1 and F3: after the first lookup reads the row, an object-cache hit reads none, and a
/// rebuild takes the decoded commitment, the same object, without a read. With the decoded
/// commitments gone too, a rebuild reads the row once more. Fails with `HasQuorum` read from the
/// view on every lookup (the 2.33M a lookup paid at `eea4a2d1fa`), or with no decoded cache.
#[test]
fn a_hit_reads_no_row_and_a_rebuild_decodes_none() {
    on_v(|v| {
        let fx = Fixture::rotated();
        let qc = commitment(&fx, 48, 1, 1);
        let rows = Rows::new(&fx, &[(fx.at(58), &qc)]);
        let w = world(&fx.params);
        let main = fx.at(TIP);
        let index = TreeIndex::of(fx.chain(), &[main]);
        let view = rows.store.view(&rows.layer, fx.chain());
        let counted = Counted::new(&view, &w.facade);
        fx.ctx(|ctx| {
            let src = fx.source();
            in_attempt(v, &w, |h, log| {
                let mut quorum = || {
                    let at = (main, fx.at(48));
                    lookup(h, ctx, &src, &counted, &index, log, &NoQuorumHook, at)
                };
                let first = quorum().expect("mined at 58");
                assert_eq!(counted.reads(), 1, "the first lookup reads the row");
                assert_eq!(first.mined_block, fx.hash(58));
                let hit = quorum().expect("cached");
                assert!(Arc::ptr_eq(&hit.0, &first.0));
                assert_eq!(counted.reads(), 1, "a hit reads no row");
                evict(&w.facade);
                let rebuilt = quorum().expect("rebuilt");
                assert!(!Arc::ptr_eq(&rebuilt.0, &first.0), "a new object");
                assert!(Arc::ptr_eq(&rebuilt.commitment, &first.commitment), "the decoded one");
                assert_eq!(rebuilt.mined_block, fx.hash(58));
                assert_eq!(counted.reads(), 1, "a rebuild decodes no row");
                evict(&w.facade);
                w.facade.test_mined_caches().expect("free").decoded.clear(TEST);
                let reread = quorum().expect("rebuilt");
                assert_eq!(counted.reads(), 2, "without its decode, the rebuild reads the row");
                assert_eq!((reread.mined_block, &*reread.commitment), (fx.hash(58), &qc));
            })
        })
        .expect("released");
        assert_eq!(counted.under_lock.load(SeqCst), 0, "no row read under a cache mutex");
    });
}

/// DEC-2377 (3): a decoded commitment the cache serves equals the stored row decoded afresh, for
/// each commitment version (legacy 1 and 2, basic 3 and 4; 2 and 4 carry a quorum index), with
/// the rows in the active index and with them durable, and its bytes re-encode to the row's. The
/// four are mined in one block and all read before any is served from the cache, so a cache keyed
/// by the block alone serves the wrong one.
#[test]
fn a_cached_decode_equals_a_fresh_decode_for_every_version() {
    for flushed in [false, true] {
        on_v(move |v| {
            let fx = Fixture::rotated();
            let bases = [24, 48, 72, 96];
            let qcs: Vec<P2pCommitment> = (1..=4)
                .zip(bases)
                .map(|(version, base)| {
                    commitment(&fx, base, version, u8::try_from(version).unwrap())
                })
                .collect();
            let mined: Vec<(BlockId, &P2pCommitment)> =
                qcs.iter().map(|qc| (fx.at(106), qc)).collect();
            let mut rows = Rows::new(&fx, &mined);
            if flushed {
                rows.flush();
            }
            let w = world(&fx.params);
            let main = fx.at(TIP);
            let index = TreeIndex::of(fx.chain(), &[main]);
            let view = rows.store.view(&rows.layer, fx.chain());
            let counted = Counted::new(&view, &w.facade);
            fx.ctx(|ctx| {
                let src = fx.source();
                in_attempt(v, &w, |h, log| {
                    let firsts: Vec<_> = bases
                        .iter()
                        .map(|base| {
                            let at = (main, fx.at(*base));
                            lookup(h, ctx, &src, &counted, &index, log, &NoQuorumHook, at)
                                .expect("mined")
                        })
                        .collect();
                    evict(&w.facade);
                    for ((base, qc), first) in bases.iter().zip(&qcs).zip(firsts) {
                        let at = (main, fx.at(*base));
                        let reads = counted.reads();
                        let cached = lookup(h, ctx, &src, &counted, &index, log, &NoQuorumHook, at);
                        let cached = cached.expect("rebuilt");
                        assert_eq!(counted.reads(), reads, "v{}: from the cache", qc.version());
                        assert!(Arc::ptr_eq(&cached.commitment, &first.commitment));
                        let (fresh, block) = view
                            .mined_commitment(TEST, &qc.quorum_hash(), main)
                            .expect("a read")
                            .expect("mined");
                        assert!(!Arc::ptr_eq(&fresh, &cached.commitment), "a fresh decode");
                        assert_eq!(*cached.commitment, *fresh, "v{}", qc.version());
                        assert_eq!(*cached.commitment, *qc, "v{}", qc.version());
                        assert_eq!(cached.mined_block, block);
                        let bytes = |c: &P2pCommitment| encode_mined(c, &block, 0);
                        assert_eq!(bytes(&cached.commitment), bytes(&fresh), "v{}", qc.version());
                        let scheme = cached.commitment.bls().quorum_public_key.scheme();
                        assert_eq!(scheme, fresh.bls().quorum_public_key.scheme());
                    }
                })
            })
            .expect("released");
        });
    }
}

/// DEC-2377 (1)-(3), fail-first: a quorum mined in another block, or whose mining block the bound
/// chain no longer holds, is never served from the mined-block map or the decoded commitments.
/// The quorum based at 48 is mined at the main chain's 58 in one store, and in another at 56 on a
/// fork from 52 with another commitment; a third store, on a second fork from 52, mines it
/// nowhere. Each lookup but the last starts with the object cache evicted, so it rebuilds:
/// - the main chain's, then the fork's: the map holds 58, off the fork, so the fork's view
///   answers (fails with the active-chain test removed);
/// - the main chain's again: the map's 58 is on it, and the decoded commitment keyed by 58 is the
///   main chain's (fails with the decoded cache keyed without the mining block);
/// - the second fork's, with the main chain's object cached: `HasQuorum` is false, so the cached
///   object is not served (fails with the active-chain test removed).
#[test]
fn a_quorum_mined_elsewhere_or_disconnected_is_never_served() {
    on_v(|v| {
        let mut fx = Fixture::rotated();
        let fork = fx.fork(52, 8);
        let bare = fx.fork(52, 8);
        let at56 = fx.chain().ancestor(fork, 56).expect("on the fork");
        let (main_qc, fork_qc) = (commitment(&fx, 48, 1, 1), commitment(&fx, 48, 1, 2));
        assert_ne!(main_qc, fork_qc);
        let main_rows = Rows::new(&fx, &[(fx.at(58), &main_qc)]);
        let fork_rows = Rows::new(&fx, &[(at56, &fork_qc)]);
        let bare_rows = Rows::new(&fx, &[]);
        let w = world(&fx.params);
        let main = fx.at(TIP);
        let index = TreeIndex::of(fx.chain(), &[main, fork, bare]);
        let views =
            [&main_rows, &fork_rows, &bare_rows].map(|r| r.store.view(&r.layer, fx.chain()));
        fx.ctx(|ctx| {
            let src = fx.source();
            in_attempt(v, &w, |h, log| {
                let mut quorum = |view: usize, tip: BlockId| {
                    let at = (tip, fx.at(48));
                    lookup(h, ctx, &src, &views[view], &index, log, &NoQuorumHook, at)
                };
                let mined = |q: &QuorumPtr| (q.mined_block, P2pCommitment::clone(&q.commitment));
                let on_main = quorum(0, main).expect("mined at 58");
                assert_eq!(mined(&on_main), (fx.hash(58), main_qc.clone()));

                evict(&w.facade);
                let on_fork = quorum(1, fork).expect("mined at the fork's 56");
                assert_eq!(mined(&on_fork), (fx.chain().hash(at56), fork_qc.clone()));

                evict(&w.facade);
                let again = quorum(0, main).expect("mined at 58");
                assert_eq!(mined(&again), (fx.hash(58), main_qc.clone()));

                assert!(quorum(2, bare).is_none(), "not mined on the second fork");
            })
        })
        .expect("released");
        let caches = w.facade.test_mined_caches().expect("free");
        assert_eq!(caches.blocks.peek(TEST, &main_qc.quorum_hash()), Some(&fx.hash(58)));
    });
}

/// Core never keeps a miss (`blockprocessor.cpp:676-680` at v24.0.2): a lookup through a view that
/// mined nothing leaves no entry, so a later view that holds the row answers it.
#[test]
fn a_miss_is_never_kept() {
    on_v(|v| {
        let fx = Fixture::rotated();
        let qc = commitment(&fx, 48, 3, 3);
        let (empty, held) = (Rows::new(&fx, &[]), Rows::new(&fx, &[(fx.at(58), &qc)]));
        let w = world(&fx.params);
        let main = fx.at(TIP);
        let index = TreeIndex::of(fx.chain(), &[main]);
        let views = [&empty, &held].map(|r| r.store.view(&r.layer, fx.chain()));
        fx.ctx(|ctx| {
            let src = fx.source();
            in_attempt(v, &w, |h, log| {
                let at = (main, fx.at(48));
                assert!(lookup(h, ctx, &src, &views[0], &index, log, &NoQuorumHook, at).is_none());
                let caches = w.facade.test_mined_caches().expect("free");
                assert!(caches.blocks.peek(TEST, &qc.quorum_hash()).is_none(), "no miss kept");
                drop(caches);
                let found = lookup(h, ctx, &src, &views[1], &index, log, &NoQuorumHook, at);
                assert_eq!(found.expect("mined at 58").mined_block, fx.hash(58));
            })
        })
        .expect("released");
    });
}

/// The per-quorum BLS scheme still comes from the view (QM1a-4a Q1): a rebuild from the decoded
/// commitment hands its hook the scheme of the context it runs under, not the first build's.
#[test]
fn a_rebuild_from_a_decoded_commitment_takes_the_views_scheme() {
    on_v(|v| {
        let fx = Fixture::rotated();
        let qc = commitment(&fx, 48, 1, 1);
        let rows = Rows::new(&fx, &[(fx.at(58), &qc)]);
        let w = world(&fx.params);
        let main = fx.at(TIP);
        let index = TreeIndex::of(fx.chain(), &[main]);
        let view = rows.store.view(&rows.layer, fx.chain());
        let counted = Counted::new(&view, &w.facade);
        let hook = Schemes::default();
        for bls in [BlsCtx::BASIC, BlsCtx::LEGACY] {
            fx.ctx_with(bls, |ctx| {
                let src = fx.source();
                in_attempt(v, &w, |h, log| {
                    let at = (main, fx.at(48));
                    assert!(lookup(h, ctx, &src, &counted, &index, log, &hook, at).is_some());
                })
            })
            .expect("released");
            evict(&w.facade);
        }
        assert_eq!(counted.reads(), 1, "the second build took the decoded commitment");
        assert_eq!(*hook.0.borrow(), [BlsSchemeKind::Basic, BlsSchemeKind::Legacy]);
    });
}

/// The mined caches' mutex is a leaf: neither the row read nor the members call runs under it,
/// nor the row read under the quorum caches (D90, `quorumsman.cpp:539-540` at v24.0.0).
#[test]
fn no_cache_mutex_is_held_across_the_row_read_or_the_members_call() {
    on_v(|v| {
        let fx = Fixture::rotated();
        let qc = commitment(&fx, 48, 1, 1);
        let rows = Rows::new(&fx, &[(fx.at(58), &qc)]);
        let w = world(&fx.params);
        let main = fx.at(TIP);
        let index = TreeIndex::of(fx.chain(), &[main]);
        let view = rows.store.view(&rows.layer, fx.chain());
        let counted = Counted::new(&view, &w.facade);
        let under = fx.ctx(|ctx| {
            let src = fx.source();
            let watched = Watched {
                src: &src,
                facade: &w.facade,
                under_lock: Cell::new(0),
            };
            in_attempt(v, &w, |h, log| {
                let at = (main, fx.at(48));
                assert!(
                    lookup(h, ctx, &watched, &counted, &index, log, &NoQuorumHook, at).is_some()
                );
                w.facade.test_mined_caches().expect("free").decoded.clear(TEST);
                evict(&w.facade);
                assert!(
                    lookup(h, ctx, &watched, &counted, &index, log, &NoQuorumHook, at).is_some()
                );
            })
            .expect("released");
            assert!(src.reads() > 0, "built");
            watched.under_lock.get()
        });
        assert_eq!(counted.reads(), 2, "the map's hit, then the decode's miss");
        assert_eq!(under, 0, "members read under the mined caches");
        assert_eq!(counted.under_lock.load(SeqCst), 0, "a row read under a cache mutex");
    });
}

/// The two caches' sizes per type: the map `keepOldConnections`, as Core's `Init(consensus)`
/// sizes `mapMinedCommitmentBlockCache` (`blockprocessor.cpp:89`, `llmq/cache.h:45-50` at
/// v24.0.2), the decoded commitments `keepOldKeys`, as `mapQuorumsCache`; on regtest and testnet.
#[test]
fn the_mined_caches_are_sized_per_type() {
    let regtest = Fixture::rotated().params;
    let testnet =
        ChainParamsBuilder::new(Network::Testnet3, Release::V24_0).build().expect("testnet");
    for p in [regtest, testnet] {
        let w = world(&p);
        let caches = w.facade.test_mined_caches().expect("free");
        for (t, llmq) in p.consensus.llmq_params() {
            let blocks = caches.blocks.cache(t).expect("configured").max_size();
            let decoded = caches.decoded.cache(t).expect("configured").max_size();
            assert_eq!(blocks, usize::from(llmq.keep_old_connections), "{t:?}");
            assert_eq!(decoded, usize::from(llmq.keep_old_keys), "{t:?}");
        }
    }
}
