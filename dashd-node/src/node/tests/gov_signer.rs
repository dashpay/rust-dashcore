//! The governance signer on a masternode's `am1-tip` worker, over a started node's V: one command
//! per tip runs the signer's steps, then governance's tip work, after the masternode manager and
//! the EHF handler and before the DKG. The signer's governance is a handle over the node's V whose
//! commands read `testkit::numbered(1..=3)` as the DMN-tip list, with a `find_tx` fake; the node's
//! own governance stays as it is.
// Core: active/context.cpp:93-113; validationinterface.cpp:215-227; init.cpp:2196, :2223,
// :2483-2496, :2583-2592 at v24.0.6

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use dash_chain::BlockId;
use dash_dml::{MnList, StoreError};
use dash_governance::GovParams;
use dash_governance::manager::{Effects, GovClock, Manager};
use dash_params::ChainSetup;
use dash_primitives::{BlockHash, GovObject, OutPoint};
use dash_types::Numeric as _;
use dashd_chainstate::chain::{
    Blocking, COMMAND_CAPACITY, ChainHandle, ChainViewHandle, NoWaitGuard, Queued, RecordingAbort,
    ValidationInterface, ValidationSignals, no_wait_marked,
};
use dashd_governance::exec::fakes::{FakeEnv, NoNotify};
use dashd_governance::sync::DmnTip;
use dashd_governance::{
    ChainExec, EffectsSink, GovChain, GovCommand, GovExec, GovOperator, GovSigner,
    GovernanceHandle, GovernanceListener,
};
use dashd_indexes::testing::MemTxIndex;
use dashd_masternode::active::ActiveMasternode;
use dashd_masternode::active::state::LocalFacts;
use dashd_masternode::active::worker::TipEvent;

use super::txindex::started;
use super::*;
use crate::governance::SignerTip;
use crate::logging::CoreSubscriber;
use crate::p2p::active_mn::{
    ActiveDuties, ActiveTip, ActiveWiring, CollectFacts, TipEntries, node_lists, wire,
};

/// What the threads did, in order.
#[derive(Clone, Default)]
struct Seq(Arc<Mutex<Vec<String>>>);

impl Seq {
    fn push(&self, s: String) {
        self.0.lock().unwrap().push(s);
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }

    fn has(&self, s: &str) -> bool {
        self.0.lock().unwrap().iter().any(|l| l == s)
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Holds `scheduler`'s thread in a task until the returned sender sends or drops, so none of its
/// tasks runs meanwhile.
fn hold_scheduler(scheduler: &crate::scheduler::Scheduler) -> mpsc::Sender<()> {
    let ((entered, paused), (release, released)) = (mpsc::channel(), mpsc::channel::<()>());
    scheduler.schedule_from_now(
        move || {
            entered.send(()).unwrap();
            let _ = released.recv();
        },
        Duration::ZERO,
    );
    paused.recv_timeout(Duration::from_secs(120)).expect("the scheduler runs");
    release
}

type Handle = GovernanceHandle<Arc<RecExec>>;

/// A height `am1 h` stops at: it signals the sender, then waits on the receiver.
type Hold = Arc<Mutex<Option<(u32, mpsc::Sender<()>, mpsc::Receiver<()>)>>>;

/// The handle, once made, for the recorders to read its cached height outside its commands.
#[derive(Clone, Default)]
struct Late(Arc<OnceLock<Weak<Handle>>>);

impl Late {
    fn cached(&self) -> i32 {
        let handle = self.0.get().and_then(Weak::upgrade).expect("the handle");
        handle.read(Manager::cached_height)
    }
}

/// The node's V for the signer's governance: each post records its thread and lane, each run
/// V's tip height and the cached height as it starts; its commands read the testkit list. Once
/// on V's lane, a command's id goes to `queued`; while `paused` is set, marked posts stay there.
struct RecExec {
    inner: ChainExec,
    list: Arc<MnList>,
    seq: Seq,
    next: AtomicU64,
    late: Late,
    queued: Seq,
    paused: Mutex<Option<Vec<GovCommand>>>,
}

impl RecExec {
    /// Posts the paused commands from this thread, unmarked.
    fn release_held(&self) {
        for command in self.paused.lock().unwrap().take().unwrap() {
            self.inner.post(command);
        }
    }
}

impl GovExec for RecExec {
    fn post(&self, command: GovCommand) {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let thread = std::thread::current().name().unwrap_or_default().to_owned();
        self.seq.push(format!("post {id} {thread} marked={}", no_wait_marked()));
        let (list, seq, late) = (Arc::clone(&self.list), self.seq.clone(), self.late.clone());
        let command: GovCommand = Box::new(move |chain| {
            seq.push(format!("run {id} tip={} cached={}", chain.tip_height(), late.cached()));
            command(&WithList {
                chain,
                list,
            });
        });
        if no_wait_marked()
            && let Some(paused) = self.paused.lock().unwrap().as_mut()
        {
            paused.push(command);
            return;
        }
        self.inner.post(command);
        self.queued.push(id.to_string());
    }
}

struct WithList<'a> {
    chain: &'a dyn GovChain,
    list: Arc<MnList>,
}

impl GovChain for WithList<'_> {
    fn active_height(&self, block: &BlockHash) -> Option<u32> {
        self.chain.active_height(block)
    }

    fn tip_height(&self) -> u32 {
        self.chain.tip_height()
    }

    fn dmn_list(&self) -> Arc<MnList> {
        Arc::clone(&self.list)
    }

    fn tip_payee(&self) -> Result<Option<[u8; 32]>, StoreError> {
        self.chain.tip_payee()
    }

    fn fatal(&self, what: String) {
        self.chain.fatal(what);
    }

    fn assert_failed(&self, what: String) {
        self.chain.assert_failed(what);
    }
}

/// Records each delivery with its NO/YES votes and the cached height as it arrives.
struct RecSink {
    seq: Seq,
    late: Late,
}

impl EffectsSink for RecSink {
    fn submit(&self, effects: Effects) {
        let votes = effects.relay_votes.len();
        self.seq.push(format!("effects votes={votes} cached={}", self.late.cached()));
    }
}

/// `testkit::numbered(n)` signing with its operator key; it can hold the signer's steps or fail
/// `sign_basic`.
struct RecOperator {
    n: u32,
    seq: Seq,
    hold: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    invalid: AtomicBool,
}

impl GovOperator for RecOperator {
    fn identity(&self) -> (Option<[u8; 32]>, OutPoint) {
        self.seq.push("signer".to_owned());
        if let Some((entered, release)) = self.hold.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(120)).unwrap();
        }
        let dmn = dash_dml::testkit::numbered(self.n);
        (Some(*dmn.pro_tx_hash.as_bytes()), dmn.collateral)
    }

    fn sign_basic(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        if self.invalid.load(Ordering::SeqCst) {
            return None;
        }
        Some(
            operator_key(self.n)
                .sign_with(hash, dash_pkc::bls::BlsSigId::Basic)
                .to_bytes()
                .to_vec(),
        )
    }
}

fn operator_key(n: u32) -> dash_pkc::bls::BlsSecretKey<dash_pkc::bls::BlsScIetf> {
    dash_pkc::bls::BlsSecretKey::from_ikm(&dash_dml::testkit::numbered_operator_ikm(n)).unwrap()
}

/// The masternode manager's reads of the index, as `am1 <height>`; it can hold the worker at a
/// height.
struct RecEntries {
    view: ChainViewHandle,
    seq: Seq,
    hold: Hold,
}

impl TipEntries for RecEntries {
    fn entry(&self, id: BlockId) -> Option<(u32, Option<BlockId>)> {
        let e = self.view.entry(id)?;
        self.seq.push(format!("am1 {}", e.height));
        let paused = self.hold.lock().unwrap().take_if(|(h, ..)| *h == e.height);
        if let Some((_, entered, release)) = paused {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(120)).unwrap();
        }
        Some((e.height, e.prev))
    }

    fn tip(&self) -> Option<BlockId> {
        TipEntries::tip(&self.view)
    }
}

/// The EHF handler's or the DKG's tip, as `<name> <height>`.
struct Named(&'static str, ChainViewHandle, Seq);

impl ActiveDuties for Named {
    fn updated_block_tip(&self, new: BlockId, _: bool) {
        let height = self.1.entry(new).expect("indexed").height;
        self.2.push(format!("{} {height}", self.0));
    }
}

/// Never asked before DIP0003 is enforced.
struct NoFacts;

impl CollectFacts for NoFacts {
    fn collect_facts(&self, _: &dyn Fn(&LocalFacts) -> Option<dash_p2p::Service>) -> LocalFacts {
        unreachable!("the manager returns before DIP0003 is enforced")
    }
}

/// The node, the signer's governance over its V, and the masternode's tip parts.
struct Rig {
    v: ChainHandle,
    signals: ValidationSignals,
    seq: Seq,
    handle: Arc<Handle>,
    exec: Arc<RecExec>,
    operator: Arc<RecOperator>,
    hold: Hold,
    params: Arc<ChainSetup>,
}

/// The fixed clock the signer's governance reads, as the governance tests' objects are dated.
const NOW: i64 = 1_417_715_856;

impl Rig {
    /// Over `node`'s V, the signer `testkit::numbered(n)`.
    fn new(node: &Node, n: u32) -> Rig {
        let chain = node.steps.chain().expect("V runs");
        let (v, signals) = (chain.handle().clone(), chain.signals().clone());
        let seq = Seq::default();
        let late = Late::default();
        let mut list = MnList::default_pre_dip3();
        for i in 1..=3 {
            list.insert_for_tests(dash_dml::testkit::numbered(i));
        }
        let inner = ChainExec::default();
        assert!(inner.bind(v.clone()));
        let exec = Arc::new(RecExec {
            inner,
            list: Arc::new(list),
            seq: seq.clone(),
            next: AtomicU64::new(0),
            late: late.clone(),
            queued: Seq::default(),
            paused: Mutex::default(),
        });
        let mut manager = Manager::new();
        manager.set_loaded(true);
        let handle = GovernanceHandle::new(
            manager,
            Arc::clone(&exec),
            Arc::new(FakeEnv::new(GovClock::new(NOW, NOW))),
            Arc::new(RecSink {
                seq: seq.clone(),
                late: late.clone(),
            }),
            Arc::new(MemTxIndex::default()),
            Arc::new(NoNotify),
            GovParams::from_chain_params(&node.params.chain).unwrap(),
        );
        assert!(late.0.set(Arc::downgrade(&handle)).is_ok());
        let view = v.view_handle();
        let height = view.entry(TipEntries::tip(&view).expect("a tip")).expect("indexed").height;
        handle.tip(height as i32).wait().expect("ran");
        seq.take();
        let operator = Arc::new(RecOperator {
            n,
            seq: seq.clone(),
            hold: Mutex::default(),
            invalid: AtomicBool::new(false),
        });
        Rig {
            v,
            signals,
            seq,
            handle,
            exec,
            operator,
            hold: Arc::default(),
            params: Arc::new(node.params.chain.clone()),
        }
    }

    /// `ActiveContext::UpdatedBlockTip`'s parts: the manager reading the recorded index, the EHF
    /// handler, the signer over this rig's governance, the DKG.
    fn tip(&self) -> ActiveTip {
        let view = self.v.view_handle();
        let duty = |name| -> Option<Arc<dyn ActiveDuties>> {
            Some(Arc::new(Named(name, view.clone(), self.seq.clone())))
        };
        let args = dash_args::ArgsManager::new();
        args.force_set_arg("-masternodeblsprivkey", &"01".repeat(32));
        let key = dashd_masternode::active::parse(&args).unwrap().unwrap();
        ActiveTip {
            active: Arc::new(ActiveMasternode::new(key)),
            lists: Box::new(node_lists(self.v.clone())),
            entries: Box::new(RecEntries {
                view: view.clone(),
                seq: self.seq.clone(),
                hold: Arc::clone(&self.hold),
            }),
            params: Arc::clone(&self.params),
            local: Box::new(NoFacts),
            abort: Arc::new(RecordingAbort::default()),
            ehf: duty("ehf"),
            gov: Some(Arc::new(SignerTip {
                signer: GovSigner::new(Arc::clone(&self.handle), Arc::clone(&self.operator) as _),
                index: view.clone(),
            })),
            duties: duty("dkg"),
        }
    }

    /// The `am1-tip` worker over [`Self::tip`], its listener on the node's signals.
    fn wire(&self) -> ActiveWiring {
        self.signals.sync(&mut Blocking).unwrap();
        let wiring = wire(self.tip(), Arc::default()).unwrap();
        self.signals.register(Arc::clone(&wiring.listener));
        wiring
    }

    /// A paired governance listener over this rig's handle, reading `armed`.
    fn paired(&self, armed: &Arc<AtomicBool>) -> Arc<dyn ValidationInterface> {
        struct Fixed(Arc<MnList>);
        impl DmnTip for Fixed {
            fn dmn_tip_list(&self) -> Arc<MnList> {
                Arc::clone(&self.0)
            }
        }
        let dmn = Arc::new(Fixed(Arc::clone(&self.exec.list)));
        let listener = GovernanceListener::new(Arc::clone(&self.handle), dmn, self.v.view_handle());
        Arc::new(listener.paired(Arc::clone(armed)))
    }

    fn unwire(&self, wiring: ActiveWiring) {
        self.signals.unregister(&wiring.listener);
        drop(wiring.listener);
        drop(wiring.startup);
        wiring.worker.join().unwrap();
    }

    fn cached(&self) -> i32 {
        self.handle.read(Manager::cached_height)
    }

    fn height(&self) -> u32 {
        let view = self.v.view_handle();
        view.entry(TipEntries::tip(&view).expect("a tip")).expect("indexed").height
    }

    /// Holds the `am1-tip` worker as the manager reads the block at `h`: the returned channels
    /// say it is paused and release it.
    fn hold_at(&self, h: u32) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let ((entered, paused), (release, released)) = (mpsc::channel(), mpsc::channel());
        *self.hold.lock().unwrap() = Some((h, entered, released));
        (paused, release)
    }

    /// Holds the signer's next steps, as [`Self::hold_at`].
    fn hold_signer(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let ((entered, paused), (release, released)) = (mpsc::channel(), mpsc::channel());
        *self.operator.hold.lock().unwrap() = Some((entered, released));
        (paused, release)
    }

    fn clean(&self) {
        self.handle.clean(self.handle.read(Manager::cached_height)).wait().expect("ran");
    }
}

/// One masternode tip at `h` posted by the `am1-tip` worker as command `id`.
fn masternode_tip(h: u32, id: u64) -> Vec<String> {
    let before = h - 1;
    [
        format!("am1 {h}"),
        format!("ehf {h}"),
        format!("post {id} am1-tip marked=false"),
        format!("run {id} tip={h} cached={before}"),
        "signer".to_owned(),
        format!("effects votes=0 cached={before}"),
        format!("effects votes=0 cached={h}"),
        format!("dkg {h}"),
    ]
    .into()
}

/// A started node out of IBD at height 1.
fn node(dir: &Path, argv: &[&str]) -> Node {
    let node = started(dir, argv);
    generate(&node, dir, 1);
    node
}

/// (0) Each tip: the masternode manager, the EHF handler, the signer's one command on V's
/// bounded lane from `am1-tip` (the signer's steps, then governance's tip work), then the DKG;
/// governance's tip at `h - 1` before the signer's at `h`. The snapshot gate is always open: a
/// tip past the IBD and disconnect-only filter reaches every duty. (4) In IBD, and on a fork
/// equal to the new tip, nothing runs.
// Core: active/context.cpp:93-113; validationinterface.cpp:215-227 at v24.0.6
#[test]
fn a_masternode_tip_runs_the_manager_the_ehf_the_signer_s_command_then_the_dkg() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    for h in [2, 3] {
        generate(&node, dir.path(), 1);
        wait_until("the tip", || rig.seq.has(&format!("dkg {h}")));
    }
    let want: Vec<String> = [masternode_tip(2, 1), masternode_tip(3, 2)].concat();
    assert_eq!(rig.seq.take(), want);
    assert_eq!(rig.cached(), 3);
    rig.unwire(wiring);

    let tip = rig.tip();
    let new = TipEntries::tip(&rig.v.view_handle()).unwrap();
    for (fork, ibd) in [(None, true), (Some(new), false)] {
        tip.updated_block_tip(TipEvent {
            new,
            fork,
            ibd,
        });
    }
    assert_eq!(rig.seq.take(), Vec::<String>::new());
    tip.updated_block_tip(TipEvent {
        new,
        fork: None,
        ibd: false,
    });
    let thread = std::thread::current().name().unwrap().to_owned();
    let mut want = masternode_tip(3, 3);
    want[2] = format!("post 3 {thread} marked=false");
    want[3] = "run 3 tip=3 cached=3".to_owned();
    want[5] = "effects votes=0 cached=3".to_owned();
    assert_eq!(rig.seq.take(), want);
    node.shutdown();
}

/// (0) A clean due across a block disconnect: posted while `am1-tip` has not yet taken the
/// invalidation's tip, it reads the cached height the last tip left; once the signer's command
/// for the new tip ran, the new tip's.
// Core: governance/net_governance.cpp:44-66; governance/governance.cpp:404-432;
// validationinterface.cpp:215-227 at v24.0.6
#[test]
fn a_clean_across_a_disconnect_reads_the_height_the_last_tip_command_left() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    let mined = generate(&node, dir.path(), 2);
    wait_until("the tip at 3", || rig.seq.has("dkg 3"));
    rig.seq.take();
    let (paused, release) = rig.hold_at(2);
    rig.v.invalidate_block(mined[1].parse().unwrap()).recv().unwrap().unwrap();
    paused.recv_timeout(Duration::from_secs(120)).unwrap();
    rig.clean();
    release.send(()).unwrap();
    wait_until("the tip at 2", || rig.seq.has("dkg 2"));
    rig.clean();
    assert_eq!(
        rig.seq.take(),
        [
            "am1 2",
            "post 3 gov_signer marked=false",
            "run 3 tip=2 cached=3",
            "effects votes=0 cached=3",
            "ehf 2",
            "post 4 am1-tip marked=false",
            "run 4 tip=2 cached=3",
            "signer",
            "effects votes=0 cached=3",
            "effects votes=0 cached=2",
            "dkg 2",
            "post 5 gov_signer marked=false",
            "run 5 tip=2 cached=2",
            "effects votes=0 cached=2",
        ]
        .map(|s| s.replace("gov_signer", &test_thread()))
    );
    rig.unwire(wiring);
    node.shutdown();
}

fn test_thread() -> String {
    std::thread::current().name().unwrap().to_owned()
}

/// (0) A clean posted while the signer's steps for `h` run waits for the whole command: the
/// manager is at `h` when it starts, whatever height its timer saw.
// Core: validationinterface.cpp:215-227; governance/net_governance.cpp:44-66 at v24.0.6
#[test]
fn a_clean_posted_while_the_signer_runs_waits_for_the_whole_command() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    let (paused, release) = rig.hold_signer();
    generate(&node, dir.path(), 1);
    paused.recv_timeout(Duration::from_secs(120)).unwrap();
    let handle = Arc::clone(&rig.handle);
    let clean = std::thread::spawn(move || handle.clean(1).wait().expect("ran"));
    wait_until("the clean is on V's lane", || rig.exec.queued.has("2"));
    release.send(()).unwrap();
    clean.join().unwrap();
    wait_until("the tip at 2", || rig.seq.has("dkg 2"));
    let seq = rig.seq.take();
    let at = |s: &str| seq.iter().position(|l| l == s).unwrap_or_else(|| panic!("{s}: {seq:?}"));
    let clean_run = seq.iter().position(|l| l.starts_with("run 2 ")).unwrap();
    assert_eq!(seq[clean_run], "run 2 tip=2 cached=2", "{seq:?}");
    assert!(at("signer") < at("effects votes=0 cached=1"));
    assert!(at("effects votes=0 cached=2") < clean_run, "{seq:?}");
    rig.unwire(wiring);
    node.shutdown();
}

/// (1) On a masternode's startup the first kick is governance's tip alone, posted from V on the
/// marked lane; after `Init` the broadcast reaches `am1-tip`, whose one command runs the signer
/// at the tip, then governance's second tip there. Whichever lane V serves first, Core's order
/// holds: governance's tip, the signer, governance's tip, each once. The thread that sends the
/// kicks waits on neither command.
// Core: init.cpp:2483-2496, :2583-2592; active/context.cpp:88-91 at v24.0.6
#[test]
fn masternode_startup_tips_governance_alone_then_the_signer_s_command() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    generate(&node, dir.path(), 1);
    rig.signals.sync(&mut Blocking).unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let listener = rig.paired(&armed);
    rig.signals.register(Arc::clone(&listener));
    let wiring = wire(rig.tip(), Arc::clone(&armed)).unwrap();
    rig.signals.register(Arc::clone(&wiring.listener));
    let (paused, release) = rig.hold_signer();
    let v = rig.v.clone();
    let startup = wiring.startup;
    let loadblk = std::thread::Builder::new()
        .name("loadblk".into())
        .spawn(move || {
            v.initialize_current_block_tip().recv().unwrap();
            startup.init();
            v.initialize_current_block_tip().recv().unwrap();
            startup
        })
        .unwrap();
    paused.recv_timeout(Duration::from_secs(120)).unwrap();
    let startup = loadblk.join().unwrap();
    release.send(()).unwrap();
    let ran = |id: &str| rig.seq.0.lock().unwrap().iter().any(|l| l.starts_with(id));
    wait_until("the tip at 2 and the kick", || rig.seq.has("dkg 2") && ran("run 1 "));
    rig.v.query(|_| ()).recv().unwrap();
    let (am1, seq): (Vec<_>, Vec<_>) = rig.seq.take().into_iter().partition(|l| l == "am1 2");
    assert_eq!(am1.len(), 2, "`Init`, then the broadcast's tip");
    let lines = |p: &str| seq.iter().filter(|l| l.starts_with(p)).cloned().collect::<Vec<_>>();
    let posts = ["post 1 dashd-v marked=true", "post 2 am1-tip marked=false"];
    assert_eq!(lines("post "), posts, "{seq:?}");
    assert_eq!(lines("run ").len(), 2, "{seq:?}");
    let work: Vec<_> = seq
        .iter()
        .filter(|l| !["post ", "run ", "ehf "].iter().any(|p| l.starts_with(p)))
        .collect();
    let want = [
        "effects votes=0 cached=2",
        "signer",
        "effects votes=0 cached=2",
        "effects votes=0 cached=2",
        "dkg 2",
    ];
    assert_eq!(work, want, "{seq:?}");
    rig.signals.unregister(&listener);
    rig.signals.unregister(&wiring.listener);
    drop(wiring.listener);
    drop(startup);
    wiring.worker.join().unwrap();
    node.shutdown();
}

/// (1) A paired listener posts startup's kick only before AM1's `Init`: when the first kick
/// carried no tip, or the listener never heard it, the broadcast after `Init` reaches governance
/// through the signer's command alone, which runs governance's tip once, after the signer.
// Core: init.cpp:2483-2496, :2583-2592; dsnotificationinterface.cpp:31-35 at v24.0.6
#[test]
fn a_null_or_unheard_first_kick_leaves_the_init_tip_to_the_signer_s_command() {
    for null in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut node = node(dir.path(), &[]);
        let rig = Rig::new(&node, 3);
        generate(&node, dir.path(), 1);
        rig.signals.sync(&mut Blocking).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let listener = rig.paired(&armed);
        let wiring = wire(rig.tip(), Arc::clone(&armed)).unwrap();
        rig.signals.register(Arc::clone(&wiring.listener));
        if null {
            rig.signals.register(Arc::clone(&listener));
            listener.initialize_current_block_tip(None, false);
        } else {
            rig.v.initialize_current_block_tip().recv().unwrap();
            rig.signals.register(Arc::clone(&listener));
        }
        wiring.startup.init();
        rig.v.initialize_current_block_tip().recv().unwrap();
        wait_until("the tip at 2", || rig.seq.has("dkg 2"));
        let seq: Vec<_> = rig.seq.take().into_iter().filter(|l| l != "am1 2").collect();
        let want = [
            "ehf 2",
            "post 1 am1-tip marked=false",
            "run 1 tip=2 cached=1",
            "signer",
            "effects votes=0 cached=1",
            "effects votes=0 cached=2",
            "dkg 2",
        ];
        assert_eq!(seq, want, "null first kick: {null}");
        rig.signals.unregister(&listener);
        rig.unwire(wiring);
        node.shutdown();
    }
}

/// (1) When V runs the signer's command before startup's governance-only kick, the command runs
/// that kick's tip work first, so the signer reads the cached height at the tip; the kick's own
/// command, run late, does nothing.
// Core: init.cpp:2483-2496, :2583-2592 at v24.0.6
#[test]
fn a_signer_s_command_ahead_of_startup_s_kick_runs_its_tip_work_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    generate(&node, dir.path(), 1);
    rig.signals.sync(&mut Blocking).unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let listener = rig.paired(&armed);
    rig.signals.register(Arc::clone(&listener));
    let wiring = wire(rig.tip(), Arc::clone(&armed)).unwrap();
    rig.signals.register(Arc::clone(&wiring.listener));
    *rig.exec.paused.lock().unwrap() = Some(Vec::new());
    rig.v.initialize_current_block_tip().recv().unwrap();
    wiring.startup.init();
    rig.v.initialize_current_block_tip().recv().unwrap();
    wait_until("the tip at 2", || rig.seq.has("dkg 2"));
    rig.exec.release_held();
    wait_until("the kick's command", || {
        rig.seq.0.lock().unwrap().iter().any(|l| l.starts_with("run 1 "))
    });
    rig.v.query(|_| ()).recv().unwrap();
    let seq: Vec<_> = rig.seq.take().into_iter().filter(|l| l != "am1 2").collect();
    let want = [
        "post 1 dashd-v marked=true",
        "ehf 2",
        "post 2 am1-tip marked=false",
        "run 2 tip=2 cached=1",
        "effects votes=0 cached=2",
        "signer",
        "effects votes=0 cached=2",
        "effects votes=0 cached=2",
        "dkg 2",
        "run 1 tip=2 cached=2",
    ];
    assert_eq!(seq, want);
    assert_eq!(rig.cached(), 2);
    rig.signals.unregister(&listener);
    rig.unwire(wiring);
    node.shutdown();
}

/// The governance signer is built before the listener, which then knows whether to pair: built
/// after it, a debug build stops.
#[cfg(debug_assertions)]
#[test]
fn the_governance_signer_is_built_before_the_listener() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let gov = Arc::clone(node.steps.governance.as_ref().unwrap());
    let v = node.steps.chain().unwrap().handle().clone();
    let args = dash_args::ArgsManager::new();
    args.force_set_arg("-masternodeblsprivkey", &"01".repeat(32));
    let key = dashd_masternode::active::parse(&args).unwrap().unwrap();
    let active = Arc::new(ActiveMasternode::new(key));
    let late = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        gov.signer(active, Default::default(), &v, Arc::default());
    }));
    assert!(late.is_err());
    assert!(!gov.paired());
    node.shutdown();
}

/// A trigger for `height` paying a proposal, signed by `testkit::numbered(n)`.
fn signed_trigger(n: u32, height: u32) -> GovObject {
    use dash_types::codec::BaseCodec as _;
    let masternode = dash_dml::testkit::numbered(n).collateral;
    let data = format!(
        r#"{{"event_block_height": {height}, "payment_addresses": "ySdjJ6TqxnBYa5V22N3kSPZtf6QRXZywzs", "payment_amounts": "1.10000000", "proposal_hashes": "0101010101010101010101010101010101010101010101010101010101010101", "type":2}}"#
    );
    let data = data.as_bytes();
    let object = |sig: &[u8]| {
        let mut b = vec![0u8; 32];
        b.extend(1i32.to_le_bytes());
        b.extend((NOW - 15).to_le_bytes());
        b.extend([0; 32]);
        b.push(u8::try_from(data.len()).unwrap());
        b.extend_from_slice(data);
        b.extend(dash_governance::object::TRIGGER.to_le_bytes());
        b.extend(masternode.txid().to_lendian());
        b.extend(masternode.index().to_le_bytes());
        b.push(u8::try_from(sig.len()).unwrap());
        b.extend_from_slice(sig);
        GovObject::decode(&mut b.as_slice()).unwrap()
    };
    let hash = dash_governance::object::signature_hash(&object(&[]));
    object(&operator_key(n).sign_with(&hash, dash_pkc::bls::BlsSigId::Basic).to_bytes())
}

/// (2) A trigger for the superblock at `h` that arrives between the tips at `h - 1` and `h` gets
/// this masternode's NO vote at `h`, which the signer casts while governance's cached height is
/// still `h - 1`: the node's log shows `VoteGovernanceTriggers -- Voting NO-FUNDING`. Had
/// governance's tip at `h` come first, the same trigger would be outdated.
// Core: governance/signing.cpp:230-288, :316-329; active/context.cpp:110-112;
// validationinterface.cpp:215-227; init.cpp:2196, :2223 at v24.0.6
#[test]
fn vote_governance_triggers_votes_no_on_a_trigger_that_arrived_before_its_tip() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, log, _) = start(dir.path(), &["-budgetparams=10:10:20", "-debug=gobject"]);
    assert!(node.app_init_early() && node.app_init_main());
    assert!(node.steps.join_import(), "loadblk ends");
    let _tap = crate::test_log::tap(CoreSubscriber::new(Arc::clone(node.ui.logger())));
    generate(&node, dir.path(), 1);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    let ours = dash_dml::testkit::numbered(3).collateral;
    let mut voted = Vec::new();
    for (sb, n, governance_first) in [(20, 1, false), (40, 2, true)] {
        generate(&node, dir.path(), sb - 1 - rig.height());
        wait_until("the tip before the superblock", || rig.cached() == (sb - 1) as i32);
        let trigger = signed_trigger(n, sb);
        let admitted = rig.handle.admit(trigger.clone()).wait().expect("ran");
        assert!(admitted.outcome.held, "{admitted:?}");
        let hash = dash_governance::object::hash(&trigger);
        if governance_first {
            rig.handle.tip(sb as i32).wait().expect("ran");
        }
        generate(&node, dir.path(), 1);
        wait_until("the superblock's tip", || rig.seq.has(&format!("dkg {sb}")));
        let vote = rig.handle.read(|m| m.current_mn_votes(&hash, &ours).cloned());
        voted.push((hash, vote.map(|v| v[&dash_governance::vote::SIGNAL_FUNDING].outcome)));
    }
    rig.unwire(wiring);
    node.shutdown();
    let [(no, Some(outcome)), (outdated, None)] = voted[..] else {
        panic!("{voted:?}");
    };
    assert_eq!(outcome, dash_governance::vote::OUTCOME_NO);
    let hex = dash_governance::strings::hash_hex;
    let lines = log.lock().unwrap().clone();
    let line = |text: String| lines.iter().any(|l| l.contains(&text));
    assert!(
        line(format!(
            "VoteGovernanceTriggers -- Voting NO-FUNDING for trigger:{} success",
            hex(&no)
        )),
        "{lines:?}"
    );
    assert!(
        line(format!(
            "VoteGovernanceTriggers -- Not voting NO-FUNDING for outdated trigger:{}",
            hex(&outdated)
        )),
        "{lines:?}"
    );
}

/// (3) A node without an operator key builds no signer: no `am1-tip` worker, and its
/// governance listener takes each tip on the signals thread. With one, the signer's command
/// carries governance's tip: the listener posts none.
// Core: init.cpp:2180-2196, :2220-2223 at v24.0.6
#[test]
fn only_a_masternode_builds_the_signer_and_pairs_its_listener() {
    for masternode in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let key = format!("-masternodeblsprivkey={}", "01".repeat(32));
        let argv: &[&str] = if masternode {
            &[&key]
        } else {
            &[]
        };
        let mut node = node(dir.path(), argv);
        assert_eq!(node.net.as_ref().unwrap().parts().active_registered, masternode);
        let gov = Arc::clone(node.steps.governance.as_ref().unwrap());
        assert_eq!(gov.paired(), masternode);
        generate(&node, dir.path(), 2);
        let cached = || gov.handle().read(Manager::cached_height);
        wait_until("governance's tip", || cached() == 3);

        let listener = gov.listener(node.steps.chain().unwrap().handle()).unwrap();
        let tip = TipEntries::tip(&node.steps.chain().unwrap().handle().view_handle()).unwrap();
        gov.handle().tip(2).wait().unwrap();
        let v = node.steps.chain().unwrap().handle().clone();
        let drained = std::thread::spawn(move || {
            let _marked = NoWaitGuard::set();
            listener.updated_block_tip(tip, None, false);
            v.query(|_| ())
        });
        drained.join().unwrap().recv().unwrap();
        assert_eq!(
            cached(),
            if masternode {
                2
            } else {
                3
            }
        );
        node.shutdown();
    }
}

/// (5) The signals thread and V never wait on `am1-tip`: with V busy and its bounded lane full,
/// the signals thread hands its tips on and returns, `am1-tip` waits to post, and once V is free
/// the signer's commands run in order. The node's two schedulers are paused meanwhile, so neither
/// the ChainLock handler's 5 s task nor a main scheduler task takes a slot of the fill.
// Core: validationinterface.cpp:215-227 at v24.0.6
#[test]
fn a_full_bounded_lane_delays_only_am1_tip() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    let view = rig.v.view_handle();
    let tip = TipEntries::tip(&view).unwrap();
    let parent = view.entry(tip).unwrap().prev;
    let schedulers = [node.scheduler.as_ref(), node.cl_scheduler.as_ref()]
        .map(|scheduler| hold_scheduler(scheduler.expect("started")));
    let ((entered, busy), (release, released)) = (mpsc::channel(), mpsc::channel::<()>());
    let gate = rig.v.query(move |_| {
        entered.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(120)).unwrap();
    });
    busy.recv_timeout(Duration::from_secs(120)).unwrap();
    let filled = Arc::new(AtomicUsize::new(0));
    let (v, count) = (rig.v.clone(), Arc::clone(&filled));
    let filler = std::thread::spawn(move || {
        let replies: Vec<_> = (0..COMMAND_CAPACITY)
            .map(|_| {
                let reply = v.query(|_| ());
                count.fetch_add(1, Ordering::SeqCst);
                reply
            })
            .collect();
        replies
    });
    wait_until("the lane is full", || filled.load(Ordering::SeqCst) == COMMAND_CAPACITY);
    for _ in 0..2 {
        rig.signals.enqueue(Queued::UpdatedBlockTip {
            new: tip,
            fork: parent,
            ibd: false,
        });
    }
    rig.signals.sync(&mut Blocking).unwrap();
    wait_until("am1-tip posts", || rig.seq.has("post 1 am1-tip marked=false"));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(rig.seq.take(), ["am1 1", "ehf 1", "post 1 am1-tip marked=false"]);
    release.send(()).unwrap();
    gate.recv().unwrap();
    drop(schedulers);
    for reply in filler.join().unwrap() {
        reply.recv().unwrap();
    }
    let dkgs = || rig.seq.0.lock().unwrap().iter().filter(|l| *l == "dkg 1").count();
    wait_until("both tips", || dkgs() == 2);
    let mut want = masternode_tip(1, 1);
    want[3] = "run 1 tip=1 cached=1".to_owned();
    want[5] = "effects votes=0 cached=1".to_owned();
    let mut second = masternode_tip(1, 2);
    second[3] = "run 2 tip=1 cached=1".to_owned();
    second[5] = "effects votes=0 cached=1".to_owned();
    want.extend(second);
    assert_eq!(rig.seq.take(), want[3..]);
    rig.unwire(wiring);
    node.shutdown();
}

/// (6) A block connected while the signer's command for `h` waits behind the manager is the tip
/// the command reads, as a scheduler task that lags behind the chain: the cached height still
/// moves to `h`, then to the new tip with its own command.
// Core: validationinterface.cpp:215-227; governance/governance.cpp:1137 at v24.0.6
#[test]
fn a_block_connected_before_the_signer_s_command_is_the_tip_it_reads() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    let (paused, release) = rig.hold_at(2);
    generate(&node, dir.path(), 1);
    paused.recv_timeout(Duration::from_secs(120)).unwrap();
    generate(&node, dir.path(), 1);
    assert_eq!(rig.height(), 3, "V connected while am1-tip was paused");
    release.send(()).unwrap();
    wait_until("the tip at 3", || rig.seq.has("dkg 3"));
    let mut want = masternode_tip(2, 1);
    want[3] = "run 1 tip=3 cached=1".to_owned();
    want.extend(masternode_tip(3, 2));
    assert_eq!(rig.seq.take(), want);
    rig.unwire(wiring);
    node.shutdown();
}

/// `syncwithvalidationinterfacequeue` returns once the masternode's duties at the last tip have
/// run, as Core runs them in the queue's own callback.
// Core: validationinterface.cpp:165-174; active/context.cpp:93-113 at v24.0.7
#[test]
fn the_validation_queue_s_sync_waits_for_the_masternode_s_duties() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    node.rpc_chain.attach_active_tips(wiring.tips.clone());
    let (paused, release) = rig.hold_at(2);
    generate(&node, dir.path(), 1);
    paused.recv_timeout(Duration::from_secs(120)).unwrap();
    let (rpc, (done, synced)) = (Arc::clone(&node.rpc_chain), mpsc::channel());
    let caller = std::thread::spawn(move || {
        rpc.chainman().expect("attached").sync_validation_queue();
        done.send(()).unwrap();
    });
    assert!(synced.recv_timeout(Duration::from_millis(300)).is_err(), "the duties are held");
    release.send(()).unwrap();
    synced.recv_timeout(Duration::from_secs(120)).unwrap();
    assert_eq!(rig.seq.take(), masternode_tip(2, 1));
    caller.join().unwrap();
    rig.unwire(wiring);
    node.rpc_chain.chainman().expect("attached").sync_validation_queue();
    node.shutdown();
}

/// What a callback of the queue posts to V, as governance's does with its tip work, has run too
/// when `syncwithvalidationinterfacequeue` returns.
// Core: dsnotificationinterface.cpp:55-72 at v24.0.7
#[test]
fn the_validation_queue_s_sync_waits_for_what_its_callbacks_post_to_v() {
    struct Posts(ChainHandle, Arc<AtomicBool>);
    impl ValidationInterface for Posts {
        fn updated_block_tip(&self, _: BlockId, _: Option<BlockId>, _: bool) {
            let ran = Arc::clone(&self.1);
            drop(self.0.query(move |_| {
                std::thread::sleep(Duration::from_millis(300));
                ran.store(true, Ordering::SeqCst);
            }));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(dir.path(), &[]);
    let chain = node.steps.chain().unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let posts: Arc<dyn ValidationInterface> =
        Arc::new(Posts(chain.handle().clone(), Arc::clone(&ran)));
    let signals = chain.signals().clone();
    signals.register(Arc::clone(&posts));
    generate(&node, dir.path(), 1);
    node.rpc_chain.chainman().expect("attached").sync_validation_queue();
    assert!(ran.load(Ordering::SeqCst));
    signals.unregister(&posts);
    node.shutdown();
}

/// A failed `SignBasic` in the governance signer stops V as Core's failed `assert`, so shutdown
/// does not write `governance.dat`.
// Core: active/masternode.cpp:300; governance/signing.cpp:303; init.cpp:414;
// governance/governance.cpp:125-133 at v24.0.7
#[test]
fn a_failed_signer_signature_stops_v_as_an_assert_and_skips_the_governance_store() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, _, _) = start(dir.path(), &["-budgetparams=10:10:20"]);
    assert!(node.app_init_early() && node.app_init_main());
    assert!(node.steps.join_import(), "loadblk ends");
    let store_path = dir.path().join("regtest").join(dashd_governance::store::FILE);
    std::fs::remove_file(&store_path).unwrap();
    generate(&node, dir.path(), 1);
    let rig = Rig::new(&node, 3);
    let wiring = rig.wire();
    let sb = 20;
    generate(&node, dir.path(), sb - 1 - rig.height());
    wait_until("the tip before the superblock", || rig.cached() == (sb - 1) as i32);
    let admitted = rig.handle.admit(signed_trigger(1, sb)).wait().expect("ran");
    assert!(admitted.outcome.held, "{admitted:?}");
    rig.operator.invalid.store(true, Ordering::SeqCst);
    let table = command_table(&node, dir.path());
    let _ = crate::chain::tests::rpc(
        &table,
        "generatetoaddress",
        r#"[1, "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6"]"#,
    );
    let v = node.steps.chain().expect("V runs").handle().clone();
    wait_until("V stops", || v.shutdown_requested());
    let reports: Vec<_> = (0..node.abort.reports()).filter_map(|n| node.abort.report(n)).collect();
    assert!(
        reports.iter().any(|r| r.log.contains(dashd_governance::signer::SIGN_BASIC_ASSERT)),
        "{reports:?}"
    );
    assert!(node.steps.chainstate().asserted(), "V stopped as an assert");
    rig.unwire(wiring);
    node.shutdown();
    assert!(!store_path.exists(), "an assert skips writing governance.dat");
}
