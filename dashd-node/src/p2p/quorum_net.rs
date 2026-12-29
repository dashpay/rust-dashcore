//! Core's `NetQuorum` in the node (QM1b-7): the handler step 7c registers, its tip listener on
//! V's signals, and, with `-watchquorums` and no masternode key, the observer's `NetDKG`.
// Core: v24.0.0 src/init.cpp:2152-2172, :2201-2224

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use dash_clock::Clock;
use dash_evo::spork::SporkId;
use dash_evo::types::ProTxHash;
use dash_p2p::NetCore;
use dash_params::ChainSetup;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{AbortSink, ChainHandle};
use dashd_masternode::active::ActiveMasternode;
use dashd_masternode::active::worker::ListForBlock;
use dashd_masternode::sporks::SporkManager;
use dashd_masternode::sync::MasternodeSync;
use dashd_p2p::NetHandler;
use dashd_quorums::net_quorum::{NetQuorum, NetQuorumParts, QuorumPeers, RecoveryEnv};
use dashd_quorums::observer::ObserverNetDkg;
use dashd_quorums::source::ChainQuorumData;
#[cfg(not(feature = "dkg-runtime"))]
use dashd_quorums::source::NoEncryptedContributions;
use dashd_quorums::tip::{NetQuorumTip, QuorumConnectionsCheck, RecoverySteps, Tip, TipWorker};
use dashd_quorums::{RecoveryPool, Role, SyncMode, TipRef, default_worker_count};

use crate::chain::MnStartup;
use crate::init::quorums::{NodeQuorumManager, NodeQuorums, QCacheThread, WeakQuorumDb};

/// The quorum manager's `GetEncryptedContributions`: the dkgdb step 7c connects.
#[cfg(feature = "dkg-runtime")]
pub type NodeContributions = crate::init::quorums::DkgManagers;

/// No DKG runtime, no dkgdb: Core's null `m_qdkgsman`.
#[cfg(not(feature = "dkg-runtime"))]
pub type NodeContributions = NoEncryptedContributions;

/// The node's `NetQuorum`.
pub type NodeNetQuorum =
    NetQuorum<ChainQuorumData, NodeContributions, WeakQuorumDb, Arc<QCacheThread>>;

/// What step 7c's quorum options and roles give `NetQuorum`.
pub struct QuorumOptions {
    /// `m_role`'s kind.
    pub role: Role,
    /// `quorums_recovery` (`-llmq-data-recovery`).
    pub recovery: bool,
    /// `sync_map` (`-llmq-qvvec-sync`).
    pub sync: Vec<(dash_params::LlmqType, SyncMode)>,
}

/// `GetListForBlock(block).GetValidMNsList()`'s proTxHashes, from V's lists.
struct NodeValidMns {
    v: ChainHandle,
    lists: dashd_masternode::active::worker::CheckedListForBlock<super::active_mn::NodeLists>,
}

impl dashd_quorums::ValidMnsAt for NodeValidMns {
    // Core: v24.0.0 src/llmq/net_quorum.cpp:691-695 GetQuorumRecoveryStartOffset
    fn valid_pro_tx_hashes(&self, block: &BlockHash) -> Option<Vec<ProTxHash>> {
        let id = self.v.view_handle().lookup(block)?;
        let list = self.lists.list_for_block(id).ok()?;
        Some(list.iter_valid().map(|mn| mn.pro_tx_hash).collect())
    }
}

/// `GetTime()` and `m_mn_sync.IsBlockchainSynced()` for the recovery jobs and the data request
/// cleanup. The time is the network core's clock, the one the message processor gives its
/// handlers (`HandlerCx::now_us`), so `qgetdata`'s registrations and their expiry read one
/// `GetTime()`.
struct NodeEnv {
    clock: Arc<dyn Clock>,
    sync: Arc<MasternodeSync>,
}

impl NodeEnv {
    fn new(clock: Arc<dyn Clock>, sync: &Arc<MasternodeSync>) -> Self {
        Self {
            clock,
            sync: Arc::clone(sync),
        }
    }
}

impl RecoveryEnv for NodeEnv {
    // Core: v24.0.0 src/util/time.cpp GetTime
    fn now(&self) -> i64 {
        self.clock.node_now_micros().div_euclid(1_000_000)
    }

    fn blockchain_synced(&self) -> bool {
        self.sync.is_blockchain_synced()
    }
}

/// The handler and what the node keeps of it.
pub struct QuorumNet {
    /// The handle the node keeps for `Start`, `Schedule` and the tip listener.
    pub net_quorum: NodeNetQuorum,
    /// The registry's handlers in Core's order: `NetQuorum`, then the observer's `NetDKG`.
    pub handlers: Vec<Box<dyn NetHandler>>,
    /// The handler's quorum reads, for the recovery scan: one claim set per node, as
    /// `fQuorumDataRecoveryThreadRunning` is one flag per object.
    pub source: ChainQuorumData,
    /// An active masternode's `NetDKG`, which step 7c gives its intake.
    #[cfg(feature = "dkg-runtime")]
    pub net_dkg: Option<Arc<super::net_dkg::NetDkgSlot>>,
}

/// Core's `NetQuorum` constructor at step 7c over the node's quorums: the quorum manager's reads
/// through route B, a handle on its database that does not keep it open ([`WeakQuorumDb`]), its
/// `q-cache` thread as the warm executor, its own `workerPool` of `DEFAULT_WORKER_COUNT` workers
/// (started only with a role), the active masternode's operator key, V's lists for the start
/// offset, and the network core. Its encrypted contributions are the quorum manager's, the
/// dkgdb step 7c connects to it. An observer also gets `NetDKG`'s observer handler; with
/// `dkg-runtime` a masternode gets its `NetDKG` over the intake step 7c installs, and without it
/// keeps the stub.
// Core: v24.0.0 src/init.cpp:2201-2224
#[allow(clippy::too_many_arguments)]
pub fn quorum_net(
    params: &Arc<ChainSetup>,
    quorums: &NodeQuorums,
    chain: &ChainHandle,
    core: &Arc<NetCore>,
    sync: &Arc<MasternodeSync>,
    sporks: &Arc<SporkManager>,
    active: Option<Arc<ActiveMasternode>>,
    role: Role,
) -> QuorumNet {
    let source = ChainQuorumData::new(Arc::clone(params), Arc::clone(quorums.chain_quorums()));
    let net_quorum = NetQuorum::new(NetQuorumParts {
        role,
        source: source.clone(),
        contributions: node_contributions(quorums),
        operator: active.map(|a| a as _),
        valid_mns: Arc::new(NodeValidMns {
            v: chain.clone(),
            lists: super::active_mn::node_lists(chain.clone()),
        }),
        store: quorums.store().downgrade(),
        warm: Arc::clone(quorums.qcache()),
        peers: Arc::clone(core) as Arc<dyn QuorumPeers>,
        env: Arc::new(NodeEnv::new(Arc::clone(core.clock()), sync)),
        pool: RecoveryPool::new(default_worker_count()),
    });
    let mut handlers: Vec<Box<dyn NetHandler>> = vec![Box::new(net_quorum.clone())];
    if role == Role::Observer {
        let sporks = Arc::clone(sporks);
        handlers.push(Box::new(ObserverNetDkg::new(Arc::new(move || {
            sporks.is_active(SporkId::SPORK_17_QUORUM_DKG_ENABLED)
        }))));
    }
    #[cfg(feature = "dkg-runtime")]
    let net_dkg = matches!(role, Role::Masternode { .. }).then(|| {
        let slot = Arc::new(super::net_dkg::NetDkgSlot::default());
        handlers.push(Box::new(super::net_dkg::MnNetDkg(Arc::clone(&slot))));
        slot
    });
    QuorumNet {
        net_quorum,
        handlers,
        source,
        #[cfg(feature = "dkg-runtime")]
        net_dkg,
    }
}

#[cfg(feature = "dkg-runtime")]
fn node_contributions(quorums: &NodeQuorums) -> NodeContributions {
    quorums.dkg_managers().clone()
}

#[cfg(not(feature = "dkg-runtime"))]
fn node_contributions(_: &NodeQuorums) -> NodeContributions {
    NoEncryptedContributions
}

/// `NetQuorum`'s tip listener over `net_quorum`, on its `d-q-tip` worker, with `check` as its
/// `CheckQuorumConnections`: the only caller of the check, once per type per tip at Core's two
/// points. It reads the role at each event: a masternode's proTxHash is known once its `Init`
/// has run. On a masternode it ignores startup's first `InitializeCurrentBlockTip` until
/// [`ArmAfterInit`] arms it; elsewhere it is armed from the start, so the startup broadcast
/// reaches it once either way.
// Core: v24.0.0 src/init.cpp:2452-2466, :2538-2547; src/llmq/net_quorum.cpp:377-404
#[allow(clippy::too_many_arguments)]
pub fn spawn_tip_listener(
    params: &Arc<ChainSetup>,
    quorums: &NodeQuorums,
    net_quorum: &NodeNetQuorum,
    source: ChainQuorumData,
    chain: &ChainHandle,
    sync: &Arc<MasternodeSync>,
    active: Option<Arc<ActiveMasternode>>,
    options: &QuorumOptions,
    check: Arc<dyn QuorumConnectionsCheck>,
    abort: Arc<dyn AbortSink>,
) -> std::io::Result<(Arc<TipWorker>, JoinHandle<()>, Arc<AtomicBool>)> {
    let base = options.role;
    let role = Arc::new(move || match base {
        Role::Masternode {
            watching,
            ..
        } => Role::Masternode {
            pro_tx: active.as_ref().and_then(|a| a.pro_tx_hash()).map(ProTxHash::from),
            watching,
        },
        other => other,
    });
    let synced = {
        let sync = Arc::clone(sync);
        Arc::new(move || sync.is_blockchain_synced())
    };
    let llmqs: Vec<_> = params.consensus.llmq_params().map(|(t, p)| (t, *p)).collect();
    let steps = RecoverySteps {
        net: net_quorum.clone(),
        scan: source,
        cleanup: Arc::clone(&quorums.manager) as Arc<NodeQuorumManager>,
        enabled: options.recovery,
        sync: options.sync.clone(),
        llmqs: params
            .consensus
            .llmq_params()
            .map(|(t, p)| (t, usize::from(p.keep_old_connections)))
            .collect(),
    };
    let tip = NetQuorumTip::new(role, synced, llmqs, steps).with_connections_check(check);
    let reads = chain.view_handle();
    let resolve = Box::new(move |id| {
        reads.entry(id).map(|e| Tip {
            id,
            at: TipRef {
                height: i32::try_from(e.height).unwrap_or(i32::MAX),
                hash: e.hash,
            },
        })
    });
    let armed = Arc::new(AtomicBool::new(!matches!(base, Role::Masternode { .. })));
    let on_panic = Box::new(move |what: String| {
        abort.abort_node(&format!("a validation interface listener panicked: {what}"), None);
    });
    let (worker, handle) = TipWorker::spawn(tip, resolve, Arc::clone(&armed), on_panic)?;
    Ok((worker, handle, armed))
}

/// `NetQuorum::Schedule`: the expired data request cleanup every minute on the node's scheduler.
// Core: v24.0.0 src/init.cpp:2365, src/llmq/net_quorum.cpp:72-75
pub fn schedule(net_quorum: &NodeNetQuorum, scheduler: &crate::scheduler::Scheduler) {
    net_quorum.schedule(|f, every: Duration| scheduler.schedule_every(f, every));
}

/// The active masternode's startup `Init`, then the quorum tip listener hears the deferred
/// broadcast.
pub struct ArmAfterInit {
    pub inner: Box<dyn MnStartup>,
    pub armed: Arc<AtomicBool>,
}

impl MnStartup for ArmAfterInit {
    fn init(&self) {
        self.inner.init();
        self.armed.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use dash_clock::MockClock;
    use dashd_masternode::sync::NodeSyncNotifier;

    use super::*;
    use crate::p2p::MasternodeRole;

    struct Quiet;

    impl NodeSyncNotifier for Quiet {
        fn sync_reset(&self) {}
        fn sync_finished(&self) {}
    }

    /// Addendum 4: the recovery env reads the message processor's clock, mock time included,
    /// so a `qgetdata` registered at `cx.now_us` expires on the same `GetTime()`.
    #[test]
    fn the_recovery_env_reads_the_processors_mockable_clock() {
        let clock = Arc::new(MockClock::at(1_700_000_123));
        let sync = Arc::new(MasternodeSync::new(Arc::clone(&clock) as _, Box::new(Quiet)));
        let env = NodeEnv::new(Arc::clone(&clock) as _, &sync);
        assert_eq!(env.now(), 1_700_000_123);
        clock.set_mocktime(1_700_000_456);
        assert_eq!(env.now(), clock.node_now_micros() / 1_000_000);
        assert!(!env.blockchain_synced());

        let source = include_str!("quorum_net.rs");
        assert!(source.contains("env: Arc::new(NodeEnv::new(Arc::clone(core.clock()), sync)),"));
    }

    /// QM1b-8b-0: the node's `NetQuorum` reads its encrypted contributions from the dkgdb step
    /// 7c connects to the quorum manager.
    #[cfg(feature = "dkg-runtime")]
    mod contributions {
        use dash_consensus::primitives::{TxHash, write_bytes};
        use dash_kv::{
            Cf, Commit, DbSchema, ErrorKind, GlobalFailStop, KvEngine, KvRead, MemoryEngine,
            RecordingSink, Result as KvResult, StoreError,
        };
        use dash_llmq::dkg::bls::{BlsIesMultiBlobs, BlsSchemeKind, IES_SCHEME};
        use dash_llmq::dkg::reference::{Network, StoreRow, seeded_rng};
        use dash_llmq::dkg::rng::SeededRng;
        use dash_llmq::dkg::session::DkgStore as _;
        use dash_llmq::dkg::wire::{QuorumDataError, QuorumDataRequest, QuorumHash};
        use dash_llmq::qdata::fakes::{FakeQuorum, FakeQuorumState, FakeSource};
        use dash_llmq::qdata::serve::{ServeCx, ServeError, ServeOut, serve};
        use dash_llmq::qdata::source::EncryptedContributions;
        use dash_llmq::qdata::tracker::{Request, Tracker};
        use dash_p2p::policy::DBWRAPPER_ERROR;
        use dash_params::LlmqType;
        use dash_types::Numeric;
        use dashd_quorums::net_quorum::CaughtException;
        use dashd_quorums::{DKGDB_SCHEMA, DkgChain, DkgDb, DkgDbError};

        use super::*;
        use crate::init::quorums::tests::connect_managers::quorums;

        const T: LlmqType = LlmqType::LlmqTest;
        const BASE: [u8; 32] = [0x8b; 32];
        const VALID: [bool; 3] = [true, false, true];

        /// A memory engine whose reads fail as an I/O error while `fail` is set.
        struct ReadFails {
            inner: MemoryEngine,
            fail: Arc<AtomicBool>,
        }

        impl ReadFails {
            fn check(&self) -> KvResult<()> {
                if self.fail.load(Ordering::SeqCst) {
                    return Err(StoreError::engine("test", ErrorKind::Io, "injected read failure"));
                }
                Ok(())
            }
        }

        impl KvRead for ReadFails {
            fn get(&self, cf: Cf, key: &[u8]) -> KvResult<Option<Vec<u8>>> {
                self.check()?;
                self.inner.get(cf, key)
            }

            fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> KvResult<Vec<Option<Vec<u8>>>> {
                self.check()?;
                self.inner.multi_get(cf, keys)
            }

            fn iter_prefix<'a>(
                &'a self,
                cf: Cf,
                prefix: &[u8],
            ) -> impl Iterator<Item = KvResult<(Vec<u8>, Vec<u8>)>> + 'a {
                self.check().err().map(Err).into_iter().chain(self.inner.iter_prefix(cf, prefix))
            }
        }

        impl KvEngine for ReadFails {
            type Batch = <MemoryEngine as KvEngine>::Batch;
            type Snapshot<'a> = <MemoryEngine as KvEngine>::Snapshot<'a>;

            fn schema(&self) -> &'static DbSchema {
                self.inner.schema()
            }

            fn batch(&self) -> Self::Batch {
                self.inner.batch()
            }

            fn write(&self, batch: Self::Batch, commit: Commit) -> KvResult<()> {
                self.inner.write(batch, commit)
            }

            fn sync_wal(&self) -> KvResult<()> {
                self.inner.sync_wal()
            }

            fn flush_memtables(&self) -> KvResult<()> {
                self.inner.flush_memtables()
            }

            fn snapshot(&self) -> Self::Snapshot<'_> {
                self.inner.snapshot()
            }

            fn approximate_size(&self, cf: Cf) -> KvResult<u64> {
                self.inner.approximate_size(cf)
            }
        }

        /// `GetAllQuorumMembers` at `BASE`: the reference round's members.
        struct RoundChain(Vec<ProTxHash>);

        impl DkgChain for RoundChain {
            fn members(
                &self,
                _: LlmqType,
                base: &BlockHash,
            ) -> Result<Vec<ProTxHash>, dash_dml::StoreError> {
                assert_eq!(*base.as_bytes(), BASE);
                Ok(self.0.clone())
            }

            fn height(&self, _: &BlockHash) -> Option<u32> {
                None
            }

            fn active_height(&self) -> Option<i32> {
                None
            }
        }

        type Db = DkgDb<ReadFails, RoundChain>;

        /// The `qdkg_E` rows member 0's session wrote in a reference round of three `LLMQ_TEST`
        /// members, one per contributor, with the members in quorum order.
        fn reference_round() -> (Vec<ProTxHash>, Vec<BlsIesMultiBlobs>) {
            let chain = crate::chain::tests::regtest();
            let params = *chain.consensus.llmq(T).unwrap();
            let weights = || Box::new(SeededRng::new(0x8b0)) as _;
            let mut net = Network::new(T, &params, 3, 0x8b0, weights, seeded_rng);
            for i in 0..3 {
                net.contribute(i).expect("a contribution");
            }
            net.drain(|_, _| 8);
            net.verify_pending();
            let members: Vec<_> = net.members.iter().map(|m| m.pro_tx_hash).collect();
            let mut rows = Vec::new();
            for (_, _, row) in &net.nodes[0].store.rows {
                if let StoreRow::Encrypted {
                    who,
                    blobs,
                } = row
                {
                    assert_eq!(*who, members[rows.len()]);
                    rows.push(blobs.clone());
                }
            }
            assert_eq!(rows.len(), 3);
            (members, rows)
        }

        /// A dkgdb holding the round's rows at `BASE` but `skip`'s, and its read switch.
        fn dkgdb(
            members: &[ProTxHash],
            rows: &[BlsIesMultiBlobs],
            skip: Option<usize>,
        ) -> (Arc<Db>, Arc<AtomicBool>) {
            let fail = Arc::new(AtomicBool::new(false));
            let engine = ReadFails {
                inner: MemoryEngine::new(&DKGDB_SCHEMA),
                fail: Arc::clone(&fail),
            };
            let db = DkgDb::open(
                engine,
                false,
                crate::chain::tests::regtest(),
                RoundChain(members.to_vec()),
                GlobalFailStop::new(),
                Arc::new(RecordingSink::default()),
            )
            .unwrap();
            let base = QuorumHash::from(BASE);
            for (i, blobs) in rows.iter().enumerate().filter(|&(i, _)| Some(i) != skip) {
                (&db).write_encrypted(T, &base, &members[i], blobs);
            }
            (Arc::new(db), fail)
        }

        /// Core's `qgetdata` answer on a masternode for `pro`'s encrypted contributions of the
        /// round's quorum at `BASE`, member 1 invalid, read from `contributions`.
        fn ask(
            contributions: &NodeContributions,
            members: &[ProTxHash],
            pro: &ProTxHash,
        ) -> Result<ServeOut, ServeError<dash_llmq::qdata::fakes::FakeReadError, DkgDbError>>
        {
            let base = BlockHash::from(BASE);
            let quorum = FakeQuorum::from(FakeQuorumState {
                threshold: 2,
                members: members.to_vec(),
                valid: VALID.to_vec(),
                ..FakeQuorumState::default()
            });
            let mut source = FakeSource::default();
            source.registered.insert(T.to_base());
            source.active.insert(base);
            source.quorums.insert((T.to_base(), base), quorum);
            let req = QuorumDataRequest::new(
                T,
                QuorumHash::from(BASE),
                Request::ENCRYPTED_CONTRIBUTIONS,
                TxHash::from(*pro.as_bytes()),
            );
            serve(
                ServeCx {
                    source: &source,
                    tracker: &mut Tracker::new(),
                    requester: ProTxHash::from([0x0a; 32]),
                    now: 1_700_000_000,
                    local_mn: true,
                    contributions,
                    scheme: BlsSchemeKind::Basic,
                },
                &req,
            )
        }

        fn error(out: &ServeOut) -> QuorumDataError {
            out.reply.as_ref().expect("a reply").error()
        }

        /// Before step 7c connects the dkgdb a member answers ENCRYPTED_CONTRIBUTIONS_MISSING, as
        /// Core's null `m_qdkgsman`; after, the handle `quorum_net` gives `NetQuorum` answers each
        /// valid member's stored blob for the requested member, byte for byte as DK1's reader
        /// reads it.
        // Core: v24.0.2 src/llmq/quorumsman.cpp:57-65; src/llmq/net_quorum.cpp:186, :273-301;
        // src/llmq/dkgsessionmgr.cpp:205-236
        #[test]
        fn the_node_serves_the_connected_dkgdbs_encrypted_contributions() {
            let (members, rows) = reference_round();
            let quorums = quorums();
            let contributions = node_contributions(&quorums);
            let out = ask(&contributions, &members, &members[0]).unwrap();
            assert_eq!(error(&out), QuorumDataError::EncryptedContributionsMissing);

            let (db, _) = dkgdb(&members, &rows, None);
            quorums.dkg_managers().connect(Arc::clone(&db) as _, None);
            let base = BlockHash::from(BASE);
            for (j, pro) in members.iter().enumerate() {
                let out = ask(&contributions, &members, pro).unwrap();
                assert_eq!((error(&out), out.scores.clone()), (QuorumDataError::None, vec![]));
                let read = db.encrypted_contributions(T, &base, &VALID, pro).unwrap().unwrap();
                let mut body = vec![2];
                let valid_rows = rows.iter().zip(VALID).filter(|(_, v)| *v).map(|(r, _)| r);
                for (blob, stored) in read.iter().zip(valid_rows) {
                    assert_eq!(*blob, stored.get(j).unwrap(), "member {j}");
                    body.extend_from_slice(&blob.ephemeral.to_bytes(IES_SCHEME));
                    body.extend_from_slice(&blob.iv_seed);
                    write_bytes(&blob.data, &mut body);
                }
                assert_eq!(out.reply.unwrap().data(), &body, "member {j}");
            }
        }

        /// Not a member and a valid member's missing row are Core's `false`, so the reply is
        /// ENCRYPTED_CONTRIBUTIONS_MISSING; a read failure is Core's `dbwrapper_error`, thrown
        /// out of the handler with no reply.
        // Core: v24.0.2 src/llmq/dkgsessionmgr.cpp:220-231; src/dbwrapper.h:292-298;
        // src/dbwrapper.cpp:261-269; src/llmq/net_quorum.cpp:293-296
        #[test]
        fn not_a_member_a_missing_row_and_a_read_failure_map_as_core() {
            let (members, rows) = reference_round();
            let base = BlockHash::from(BASE);
            let quorums = quorums();
            let contributions = node_contributions(&quorums);
            let (db, fail) = dkgdb(&members, &rows, Some(2));
            quorums.dkg_managers().connect(Arc::clone(&db) as _, None);

            let stranger = ProTxHash::from([0x99; 32]);
            assert_eq!(contributions.get(T, &base, &VALID, &stranger, IES_SCHEME).unwrap(), None);
            assert_eq!(contributions.get(T, &base, &VALID, &members[0], IES_SCHEME).unwrap(), None);
            let out = ask(&contributions, &members, &members[0]).unwrap();
            assert_eq!(error(&out), QuorumDataError::EncryptedContributionsMissing);

            fail.store(true, Ordering::SeqCst);
            match ask(&contributions, &members, &members[0]) {
                Err(ServeError::Contributions(e)) => {
                    let status = StoreError::engine("test", ErrorKind::Io, "injected read failure");
                    assert!(matches!(&e, DkgDbError::Thrown(_)), "{e:?}");
                    assert_eq!(e.to_string(), format!("Fatal LevelDB error: {status}"));
                    assert_eq!(e.type_name(), DBWRAPPER_ERROR);
                }
                other => panic!("not the dkgdb's throw: {other:?}"),
            }
        }
    }

    /// `m_role` per init.cpp:2156-2172: the active context (with `quorums_watch`), else the
    /// observer context with `-watchquorums`, else none.
    #[test]
    fn the_quorum_role_follows_the_contexts() {
        let none = MasternodeRole::default();
        assert_eq!(none.quorum_role(), Role::None);
        assert!(!none.observer());
        assert_eq!(none.watching(true).quorum_role(), Role::Observer);
        assert!(none.watching(true).observer());
        for watching in [false, true] {
            let mn = none.with_active(true).watching(watching);
            assert!(!mn.observer());
            assert_eq!(
                mn.quorum_role(),
                Role::Masternode {
                    pro_tx: None,
                    watching,
                }
            );
        }
    }
}
