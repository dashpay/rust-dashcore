//! GV1b-S5a: governance in the node, on by default (BL-423). The default node, the three load
//! cases, the disabled node, the shutdown store, the injected index and V, and the order of the
//! binding, the registrations and the init callback.
// Core: init.cpp v24.0.2:2149, :2242, :2260-2273; governance/governance.cpp v24.0.2:91-112

use dash_chain::BlockId;
use dash_consensus::ctx::{Deployment, DeploymentView};
use dash_coreimport::netstate::governance as core_gov;
use dash_governance::manager::StoreState;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{
    AttemptOrigin, ChainLockSig, ChainLockView, ConnectCx, Fatal, GuardScope, NoWaitGuard,
};
use dashd_chainstate::connect::{BlockAt, ChainHelper as _, SuperblockTemplate};
use dashd_governance::store;
use dashd_governance::{GovExec as _, net};
use dashd_indexes::testing::MemTxIndex;
use dashd_masternode::flatdb::{self, FlatObject, ReadError};
use dashd_p2p::NetHandler as _;

use super::txindex::started;
use super::*;
use crate::governance::NodeGovernance;
use crate::governance::tests::Event;

const ON: &str = "-disablegovernance=0";

/// Runs loadblk's queued genesis `UpdatedBlockTip`, whose IBD flag resets an earlier switch out
/// of BLOCKCHAIN once it runs.
// Core: v24.0.2 src/masternode/sync.cpp:133-140
pub(super) fn drain_signals(node: &Node) {
    let signals = node.steps.chain().expect("V runs").signals();
    signals.sync(&mut dashd_chainstate::chain::Blocking).expect("startup signals ran");
}
const OFF: &str = "-disablegovernance";

fn gov(node: &Node) -> &Arc<NodeGovernance> {
    node.steps.governance.as_ref().expect("made before the load")
}

/// No ChainLock.
struct NoChainLocks;

impl ChainLockView for NoChainLocks {
    fn has_chainlock(&self, _: u32, _: &BlockHash) -> Result<bool, Fatal> {
        Ok(false)
    }

    fn has_conflicting_chainlock(&self, _: u32, _: &BlockHash) -> Result<bool, Fatal> {
        Ok(false)
    }

    fn best_height(&self) -> i32 {
        -1
    }

    fn best_chainlock(&self) -> Option<Arc<ChainLockSig>> {
        None
    }
}

/// No deployment active.
struct NoDeployments;

impl DeploymentView for NoDeployments {
    fn active_after(&self, _: Option<BlockId>, _: Deployment) -> bool {
        false
    }

    fn active_at(&self, _: BlockId, _: Deployment) -> bool {
        false
    }
}

fn dat(dir: &Path) -> PathBuf {
    dir.join("regtest").join(store::FILE)
}

fn message_start(node: &Node) -> [u8; 4] {
    node.params.chain.message_start
}

/// R9's `governance.dat` as Core stored it, imported.
fn r9_state() -> StoreState {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../dashd-governance/tests/fixtures/dashd-v24.0.0/R9.governance.dat");
    let bytes = std::fs::read(&path).unwrap();
    let loaded = core_gov::parse(&bytes, dash_network::Network::Regtest).expect("Core's file");
    dashd_governance::from_core(loaded.value).expect("R9 imports")
}

/// A node through init whose start failed, with its error lines.
fn refused(dir: &Path, argv: &[&str]) -> Vec<String> {
    let (mut node, _, stderr) = start(dir, argv);
    assert!(node.app_init_early());
    assert!(!node.app_init_main(), "the start is refused");
    node.shutdown();
    stderr.lock().unwrap().clone()
}

/// The default node (BL-423): governance runs without the option, as in Core, with no warning.
/// The store is loaded, so `GovernanceSync` is valid and the helper's `gov_valid` is true; governance
/// is ready once mnsync's blockchain is synced; a clean shutdown writes `governance.dat`.
// Core: init.cpp v24.0.2:414, :1443-1449, :2260-2266; governance/governance.cpp v24.0.2:91-112,
// :629
#[test]
fn a_default_node_runs_governance() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, _, stderr) = start(dir.path(), &[]);
    assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
    assert!(node.steps.join_import(), "loadblk ends");
    let warned = stderr.lock().unwrap().clone();
    assert!(warned.is_empty(), "{warned:?}");
    let g = Arc::clone(gov(&node));
    assert!(g.enabled());
    assert!(g.handle().published().is_loaded);
    assert!(g.sync_seam().is_valid(), "GovernanceSync reports valid");
    let parts = "NodeHelper { superblocks: true, mn_synced: true }";
    assert_eq!(format!("{:?}", g.helper()), parts, "governance and SP1's sync state: no G2");
    assert!(g.helper().gov_valid().unwrap(), "the helper's gov_valid");
    assert!(!g.ready(), "mnsync's blockchain is not synced yet");
    drain_signals(&node);
    g.sync().switch_to_next_asset();
    assert!(g.ready(), "loaded and blockchain-synced");
    std::fs::remove_file(dat(dir.path())).unwrap();
    let ms = message_start(&node);
    node.shutdown();
    let stored = std::fs::read(dat(dir.path())).expect("stored at shutdown");
    assert!(store::decode(&stored, ms).unwrap().state.objects.is_empty());
}

/// `-disablegovernance`: the manager is unloaded and inert everywhere it is wired.
/// `GovernanceSync` is invalid, `NetGovernance` has every governance inventory, the helper
/// carries the unloaded manager and SP1's sync state with `gov_valid` false (Core's
/// `masternode/payments.cpp:355`, `:404` at v24.0.6) and `IsSuperblockValidationRequired`
/// following the node's sync (`evo/chainhelper.cpp:47-58`), and an existing `governance.dat` is
/// never read or written. The handler's messages return unread at `!IsValid()` (S3b's
/// `the_gate_leaves_malformed_messages_unread_while_disabled_or_unsynced`, over the same seam).
// Core: init.cpp v24.0.2:2260-2273; governance/net_governance.cpp v24.0.2:80-84, :273-282
#[test]
fn disabled_governance_is_inert_and_leaves_its_file_alone() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("regtest")).unwrap();
    let junk = b"neither read nor written".to_vec();
    std::fs::write(dat(dir.path()), &junk).unwrap();
    for _ in 0..2 {
        let mut node = started(dir.path(), &[OFF]);
        let g = Arc::clone(gov(&node));
        assert!(!g.enabled());
        assert!(!g.sync_seam().is_valid(), "GovernanceSync reports invalid");
        assert!(!g.ready());
        assert!(!g.handle().published().is_loaded);
        let mut helper = g.helper();
        let parts = "NodeHelper { superblocks: true, mn_synced: true }";
        assert_eq!(format!("{helper:?}"), parts, "the unloaded manager and SP1's sync state");
        assert!(!helper.gov_valid().unwrap(), "the helper's gov_valid");
        let chain = node.steps.chain().expect("V runs").handle();
        let cx = ConnectCx {
            params: &node.params.chain,
            reader: chain.reader(),
            deployments: &NoDeployments,
            best_header: chain.view().snap.tip.best_header,
            min_chain_work: chain.reader().min_chain_work(),
            is_ibd: false,
            chainlocks: &NoChainLocks,
            guard: GuardScope::Live,
            origin: AttemptOrigin::Tip,
        };
        let at = BlockAt {
            hash: BlockHash::from([1; 32]),
            height: 1,
            prev: None,
            id: None,
        };
        assert!(!helper.sb_required(&cx, &at).unwrap(), "SP1 unsynced: NoCheck");
        drain_signals(&node);
        g.sync().switch_to_next_asset();
        g.sync().switch_to_next_asset();
        assert!(g.sync().is_synced());
        assert!(helper.sb_required(&cx, &at).unwrap(), "SP1 synced: checked");
        let handler = node.net.as_ref().unwrap().governance_handler().expect("registered");
        assert!(handler.already_have(&net::object_inv([1; 32])));
        assert!(handler.already_have(&net::vote_inv([2; 32])));
        node.shutdown();
        assert_eq!(std::fs::read(dat(dir.path())).unwrap(), junk, "byte for byte");
    }
}

/// Three numbered masternodes.
fn three_masternodes() -> dash_dml::MnList {
    let mut list = dash_dml::MnList::new(BlockHash::from([0; 32]), 0, 0);
    for n in 1..=3 {
        list.insert_for_tests(dash_dml::testkit::numbered(n));
    }
    list
}

/// A loaded store holding [`signed_trigger`] for `height` with one funding vote, over `list`.
fn funded_trigger_store(node: &Node, list: &dash_dml::MnList, height: i32) -> StoreState {
    use dashd_governance::exec::fakes::{FakeChain, FakeEnv, NoNotify, RecordingSink, SerialExec};
    let now = 1_417_715_856;
    let handle = dashd_governance::GovernanceHandle::new(
        dash_governance::manager::Manager::new(),
        Arc::new(SerialExec::new(FakeChain::new(100, list.clone()))),
        Arc::new(FakeEnv::new(dash_governance::manager::GovClock::new(now, now))),
        Arc::new(RecordingSink::default()),
        Arc::new(MemTxIndex::default()),
        Arc::new(NoNotify),
        gov(node).params().clone(),
    );
    handle.tip(height).wait().unwrap();
    let trigger = signed_trigger(height);
    assert!(handle.admit(trigger.clone()).wait().unwrap().outcome.held);
    let funding = signed_vote(
        dash_governance::object::hash(&trigger),
        now,
        dash_governance::vote::SIGNAL_FUNDING,
    );
    assert_eq!(handle.process_vote(&funding, list).0.result, Ok(true));
    handle.set_loaded(true);
    handle.stored_state().expect("loaded")
}

/// Governance init registers the template's superblock answers on the chainstate's slot, enabled
/// or disabled: a superblock height with no trigger is not triggered, never refused. With a
/// funded trigger loaded into the node's governance, the enabled node's answer pays it and the
/// disabled node's stays not triggered.
// Core: src/masternode/payments.cpp:445-475
#[test]
fn governance_answers_the_template_enabled_or_disabled() {
    for argv in [&[][..], &[OFF]] {
        let dir = tempfile::tempdir().unwrap();
        let mut node = started(dir.path(), argv);
        assert!(node.steps.chainstate().template_governance_slot().get().is_some(), "{argv:?}");
        let p = gov(&node).params();
        let h = dash_governance::trigger::nearest_superblock_heights(p.superblock_start() - 1, p).1;
        let h = u32::try_from(h).expect("a height");
        let answer = (node.steps.chain().expect("V runs").handle())
            .query_or_stop(move |q| {
                let list = q.evo_view().dmn_list().map_err(|e| Fatal::new(e.to_string()))?;
                q.superblock_for_template(h, &list)
            })
            .recv()
            .expect("V answers");
        assert!(matches!(answer, Ok(SuperblockTemplate::NotTriggered)), "{argv:?}");

        let list = three_masternodes();
        let store = funded_trigger_store(&node, &list, i32::try_from(h).unwrap());
        gov(&node).handle().load_cache(store, i32::try_from(h).unwrap(), &list);
        let slot = node.steps.chainstate().template_governance_slot();
        let answer = slot.get().expect("registered").superblock_for_template(h, &list);
        match (argv.is_empty(), answer) {
            (true, Ok(SuperblockTemplate::Triggered(outs))) => {
                assert_eq!(outs.iter().map(|o| o.value()).collect::<Vec<_>>(), [110_000_000]);
            }
            (false, Ok(SuperblockTemplate::NotTriggered)) => {}
            _ => panic!("{argv:?}: the wrong back end"),
        }
        node.shutdown();
    }
}

/// The scheduler holds the two governance jobs only while governance is valid: by default, and
/// with `-disablegovernance=0`.
// Core: governance/net_governance.cpp v24.0.2:39-78
#[test]
fn the_jobs_are_scheduled_only_while_governance_is_valid() {
    let count = |argv: &[&str]| {
        let dir = tempfile::tempdir().unwrap();
        let mut node = started(dir.path(), argv);
        let tasks = node.scheduler.as_ref().unwrap().queue_info().0;
        node.shutdown();
        tasks
    };
    assert_eq!(count(&[]), count(&[OFF]) + 2, "maintenance and the relay flush");
    assert_eq!(count(&[ON]), count(&[]));
}

/// Case 2, clear: a datadir with no tip, or `-reindex`, writes the empty store and is loaded
/// when the write succeeds; a write that fails leaves it unloaded and refuses the start.
// Core: init.cpp v24.0.2:2242, :2260-2266; governance/governance.cpp v24.0.2:102-110
#[test]
fn clearing_writes_the_empty_store_and_loads_on_its_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    assert!(gov(&node).handle().published().is_loaded, "a new datadir clears");
    let ms = message_start(&node);
    let state = store::decode(&std::fs::read(dat(dir.path())).unwrap(), ms).unwrap().state;
    assert!(state.objects.is_empty());
    node.shutdown();
    std::fs::write(dat(dir.path()), store::encode(r9_state(), ms)).unwrap();
    let mut node = started(dir.path(), &[ON, "-reindex"]);
    assert!(gov(&node).handle().published().is_loaded);
    let state = store::decode(&std::fs::read(dat(dir.path())).unwrap(), ms).unwrap().state;
    assert!(state.objects.is_empty(), "-reindex wrote the empty store");
    assert!(gov(&node).handle().stored_state().unwrap().objects.is_empty());
    node.shutdown();

    let fresh = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dat(fresh.path())).unwrap();
    let path = dat(fresh.path());
    assert_eq!(
        refused(fresh.path(), &[ON]),
        [format!("Error: Failed to clear governance cache at {}\n", path.display())]
    );
}

/// Case 1, load: a valid store is imported, cleaned and indexed at the active height, and a
/// clean shutdown stores it back; a recreating error gives the empty store; any other refuses
/// the start and leaves the file as it was.
// Core: init.cpp v24.0.2:2261-2264; governance/governance.cpp v24.0.2:99-112;
// flat-database.h v24.0.2:158-190
#[test]
fn loading_imports_a_valid_store_recreates_a_bad_body_and_refuses_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    let ms = message_start(&node);
    node.shutdown();
    let r9 = r9_state();
    let keys: Vec<_> = r9.objects.keys().copied().collect();
    assert!(!keys.is_empty());
    std::fs::write(dat(dir.path()), store::encode(r9, ms)).unwrap();
    let mut node = started(dir.path(), &[ON]);
    let g = Arc::clone(gov(&node));
    assert!(g.handle().published().is_loaded);
    assert!(g.events().contains(&Event::Loaded));
    let loaded = g.handle().stored_state().unwrap();
    assert_eq!(loaded.objects.keys().copied().collect::<Vec<_>>(), keys);
    node.shutdown();
    let stored = store::decode(&std::fs::read(dat(dir.path())).unwrap(), ms).unwrap().state;
    assert_eq!(stored.objects.keys().copied().collect::<Vec<_>>(), keys, "stored back");

    /// A well-formed envelope around a body that is not a store.
    #[derive(Default)]
    struct NotAStore;
    impl FlatObject for NotAStore {
        const FILE: &'static str = store::FILE;
        const MAGIC: &'static str = store::MAGIC;
        fn write(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(b"\x05other");
        }
        fn read(&mut self, _: &mut &[u8]) -> Result<(), ReadError> {
            unreachable!()
        }
        fn clear(&mut self) {}
        fn summary(&self) -> String {
            String::new()
        }
    }
    std::fs::write(dat(dir.path()), flatdb::encode(&NotAStore, ms)).unwrap();
    let mut node = started(dir.path(), &[ON]);
    assert!(gov(&node).handle().published().is_loaded, "recreated");
    assert!(gov(&node).handle().stored_state().unwrap().objects.is_empty());
    node.shutdown();

    std::fs::write(dat(dir.path()), b"cut").unwrap();
    let path = dat(dir.path());
    assert_eq!(
        refused(dir.path(), &[ON]),
        [format!("Error: Failed to load governance cache from {}\n", path.display())]
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"cut");
}

/// A clean shutdown stores a loaded store once the network and V have stopped; a killed node,
/// or one an assert stopped (DEC-1156), writes nothing.
// Core: init.cpp v24.0.2:414; governance/governance.cpp v24.0.2:91-97
#[test]
fn only_a_clean_shutdown_stores_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    std::fs::remove_file(dat(dir.path())).unwrap();
    node.shutdown();
    assert!(dat(dir.path()).exists(), "stored at shutdown");

    let mut node = started(dir.path(), &[ON]);
    std::fs::remove_file(dat(dir.path())).unwrap();
    node.steps.kill();
    node.shutdown();
    assert!(!dat(dir.path()).exists(), "a killed node stores nothing");

    let (mut node, _, _, _) = settled_with(dir.path(), &[ON]);
    assert!(gov(&node).handle().published().is_loaded, "a missing file loads empty");
    assert!(!dat(dir.path()).exists(), "and the load writes nothing");
    node.steps.chainstate().trip_latch(V_PANIC_SITE, "the chain actor panicked");
    node.abort.abort_node("V panicked: x", None);
    node.shutdown();
    assert!(!dat(dir.path()).exists(), "an assert stores nothing");
}

/// The processor's overlay reads governance's own readiness: false while blockchain sync is
/// pending, true once an enabled, loaded node is blockchain-synced (by default or with
/// `-disablegovernance=0`), and false on a disabled one.
// Core: governance/net_governance.cpp v24.0.2:273-282; governance/governance.cpp v24.0.2:629
#[test]
fn the_overlay_reads_governance_ready_once_loaded_and_blockchain_synced() {
    let ready = |argv: &[&str]| {
        let dir = tempfile::tempdir().unwrap();
        let mut node = started(dir.path(), argv);
        let overlay = Arc::clone(node.net.as_ref().unwrap().overlay().expect("attached"));
        let before = overlay.governance_ready();
        drain_signals(&node);
        gov(&node).sync().switch_to_next_asset();
        let after = overlay.governance_ready();
        node.shutdown();
        (before, after)
    };
    assert_eq!(ready(&[]), (false, true), "the default: loaded, then blockchain-synced");
    assert_eq!(ready(&[ON]), (false, true), "enabled");
    assert_eq!(ready(&[OFF]), (false, false), "disabled");
}

/// A shutdown store that fails to write logs `CoreWrite`'s error line and leaves no file.
// Core: flat-database.h v24.0.2:56, :65; governance/governance.cpp v24.0.2:91-97
#[test]
fn a_failed_shutdown_store_logs_core_write_s_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    std::fs::remove_file(dat(dir.path())).unwrap();
    std::fs::create_dir(dat(dir.path()).with_extension("dat.new")).unwrap();
    let ((), traced) = crate::test_log::logged(|| node.shutdown());
    let errors: Vec<_> = traced.iter().filter(|(l, _)| *l == tracing::Level::ERROR).collect();
    assert!(
        errors.iter().any(|(_, m)| m.starts_with("CoreWrite: Serialize or I/O error - ")),
        "the write's error is logged: {errors:?}"
    );
    assert!(!dat(dir.path()).exists());
}

/// V is bound before the listener registers, the listener registers after SP1's mnsync
/// listener and the DSTX listener, and the init callback's tip command runs after all three,
/// after the load: on a restart whose tip is recent, its effects reach the worker last.
// Core: init.cpp v24.0.2:2225-2228, :2260-2264, :2456-2470; dsnotificationinterface.cpp
// v24.0.2:31-35, :55-72
#[test]
fn v_binds_before_the_listener_which_follows_mnsync_and_precedes_the_init_tip() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    generate(&node, dir.path(), 1);
    node.shutdown();
    let mut node = started(dir.path(), &[ON]);
    let after_tip = {
        let _marked = NoWaitGuard::set();
        node.steps.chain().expect("V runs").handle().query(|_| ())
    };
    after_tip.recv().expect("V served the query behind the init tip command");
    let (events, submitted) = (gov(&node).events(), gov(&node).effects_submitted());
    node.shutdown();
    assert_eq!(submitted, 0, "both are empty and stay off the worker (BL-1396)");
    assert_eq!(
        events,
        [
            Event::Bound,
            Event::Registered {
                after_sync: true,
                after_dstx: true,
            },
            Event::Effects,
            Event::Loaded,
            Event::Effects,
        ],
        "the load's clean, then the init callback's tip"
    );
}

/// The injected index and V: a collateral located inside a command on V through the node's
/// executor, over an index that still finds it after its block was invalidated, has one
/// confirmation at the tip and none once the block left the active chain.
// Core: governance/object.cpp v24.0.2:798-801, :855-860
#[test]
fn a_collateral_in_an_invalidated_block_has_no_confirmations() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    let mined = generate(&node, dir.path(), 2);
    let block: BlockHash = mined[1].parse().unwrap();
    let txid = dashd_indexes::Txid::from_hex(&"07".repeat(32)).unwrap();
    let tx = dash_primitives::Transaction::new(
        1,
        dash_primitives::TxType::new(0),
        vec![],
        vec![],
        0,
        vec![],
    );
    let mut index = MemTxIndex::default();
    index.entries.insert(txid, (Arc::new(tx), block));
    let index = Arc::new(index);
    let exec = gov(&node).exec().clone();
    let locate = move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let index = Arc::clone(&index);
        exec.post(Box::new(move |chain| {
            let found = dashd_governance::locate(&*index, chain, &txid);
            tx.send(found.map(|l| l.confirmations)).unwrap();
        }));
        rx.recv().expect("the command ran on V")
    };
    assert_eq!(locate(), Some(1));
    let v = node.steps.chain().unwrap().handle().clone();
    v.invalidate_block(block).recv().unwrap().unwrap();
    assert_eq!(locate(), Some(0), "found, off the active chain");
    node.shutdown();
}

/// A governance notification: its kind, hash and bytes.
type Heard = (&'static str, [u8; 32], Vec<u8>);

/// Records the governance notifications V's signals hand it.
#[derive(Default)]
struct GovHeard(std::sync::Mutex<Vec<Heard>>);

impl dashd_chainstate::chain::ValidationInterface for GovHeard {
    fn notify_governance_object(&self, hash: &[u8; 32], object: &Arc<[u8]>) {
        self.0.lock().unwrap().push(("object", *hash, object.to_vec()));
    }

    fn notify_governance_vote(&self, hash: &[u8; 32], vote: &Arc<[u8]>) {
        self.0.lock().unwrap().push(("vote", *hash, vote.to_vec()));
    }
}

/// A trigger for `height` signed by `testkit::numbered(1)`'s operator key.
fn signed_trigger(height: i32) -> dash_primitives::GovObject {
    use dash_types::Numeric as _;
    use dash_types::codec::BaseCodec as _;
    let masternode = dash_dml::testkit::numbered(1).collateral;
    let data = format!(
        r#"{{"event_block_height": {height}, "payment_addresses": "ySdjJ6TqxnBYa5V22N3kSPZtf6QRXZywzs", "payment_amounts": "1.10000000", "proposal_hashes": "0101010101010101010101010101010101010101010101010101010101010101", "type":2}}"#
    );
    let data = data.as_bytes();
    let object = |sig: &[u8]| {
        let mut b = vec![0u8; 32];
        b.extend(1i32.to_le_bytes());
        b.extend(1_417_715_841i64.to_le_bytes());
        b.extend([0; 32]);
        b.push(u8::try_from(data.len()).unwrap());
        b.extend_from_slice(data);
        b.extend(dash_governance::object::TRIGGER.to_le_bytes());
        b.extend(masternode.txid().to_lendian());
        b.extend(masternode.index().to_le_bytes());
        b.push(u8::try_from(sig.len()).unwrap());
        b.extend_from_slice(sig);
        dash_primitives::GovObject::decode(&mut b.as_slice()).unwrap()
    };
    let hash = dash_governance::object::signature_hash(&object(&[]));
    object(&operator_key(1).sign_with(&hash, dash_pkc::bls::BlsSigId::Basic).to_bytes())
}

fn operator_key(n: u32) -> dash_pkc::bls::BlsSecretKey<dash_pkc::bls::BlsScIetf> {
    dash_pkc::bls::BlsSecretKey::from_ikm(&dash_dml::testkit::numbered_operator_ikm(n)).unwrap()
}

/// A yes vote with `signal` on `parent` by `testkit::numbered(2)`.
fn signed_vote(parent: [u8; 32], time: i64, signal: i32) -> dash_primitives::GovVote {
    use dash_governance::vote;
    use dash_primitives::{GovVote, TxHash, VoteOutcome, VoteSignal};
    use dash_types::Numeric as _;
    let vote = |sig| {
        GovVote::new(
            dash_dml::testkit::numbered(2).collateral,
            TxHash::from_lendian(parent),
            VoteOutcome::new(vote::OUTCOME_YES as u32),
            VoteSignal::new(signal as u32),
            time,
            sig,
        )
    };
    let hash = vote::signature_hash(&vote(Vec::new()));
    vote(operator_key(2).sign_with(&hash, dash_pkc::bls::BlsSigId::Basic).to_bytes().to_vec())
}

/// ZQ1-8b: the node binds its governance notifications to V's signals. An object a handle over
/// the node's seam admits, and then a vote on it, reach a listener on those signals as
/// `NotifyGovernanceObject` and `NotifyGovernanceVote`, in that order, after a sync, each with
/// `GetHash()` and the `core_serialize` bytes.
// Core: v24.0.3 src/governance/governance.cpp:378-379; src/governance/object.cpp:476-478;
// src/validationinterface.cpp:296-308
#[test]
fn governance_notifications_reach_a_listener_on_v_s_signals_in_order() {
    use dash_consensus::core_serialize;
    use dashd_governance::exec::fakes::{FakeChain, FakeEnv, RecordingSink, SerialExec};

    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &[ON]);
    let signals = node.steps.chain().unwrap().signals().clone();
    let heard = Arc::new(GovHeard::default());
    signals.register(Arc::clone(&heard) as _);

    let mut list = dash_dml::MnList::new(
        <dash_primitives::BlockHash as dash_types::Numeric>::from_lendian([0; 32]),
        0,
        0,
    );
    for n in 1..=3 {
        list.insert_for_tests(dash_dml::testkit::numbered(n));
    }
    let now = 1_417_715_856;
    let params = dash_governance::GovParams::from_chain_params(&node.params.chain).unwrap();
    let first = dash_governance::trigger::nearest_superblock_heights(0, &params).1;
    let handle = dashd_governance::GovernanceHandle::new(
        dash_governance::manager::Manager::new(),
        Arc::new(SerialExec::new(FakeChain::new(100, list.clone()))),
        Arc::new(FakeEnv::new(dash_governance::manager::GovClock::new(now, now))),
        Arc::new(RecordingSink::default()),
        Arc::new(MemTxIndex::default()),
        gov(&node).notify(),
        params,
    );
    assert!(std::ptr::addr_eq(
        Arc::as_ptr(gov(&node).handle().notify_seam()),
        Arc::as_ptr(&gov(&node).notify()),
    ));
    handle.tip(first).wait().unwrap();
    let trigger = signed_trigger(first);
    assert!(handle.admit(trigger.clone()).wait().unwrap().outcome.held);
    let parent = dash_governance::object::hash(&trigger);
    let vote = signed_vote(parent, now, dash_governance::vote::SIGNAL_VALID);
    assert_eq!(handle.process_vote(&vote, &list).0.result, Ok(true));

    signals.sync(&mut dashd_chainstate::chain::Blocking).unwrap();
    let heard_now = std::mem::take(&mut *heard.0.lock().unwrap());
    assert_eq!(
        heard_now,
        [
            ("object", parent, core_serialize(&trigger)),
            ("vote", dash_governance::vote::hash(&vote), core_serialize(&vote)),
        ]
    );
    signals.unregister(&(heard as Arc<dyn dashd_chainstate::chain::ValidationInterface>));
    node.shutdown();
}
