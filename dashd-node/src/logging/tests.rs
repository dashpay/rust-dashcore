//! Core v24.0.0-rc.3 `src/test/logging_tests.cpp`, ported (the expected lines are Core's), and
//! the DEC-200 routing of `tracing` events.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use tempfile::TempDir;

use super::*;
use crate::InitFailure;

/// Core's `LogSetup` on a started `BasicTestingSetup` logger: lines go to a fresh file, without
/// timestamps, threads or source locations, at the `Debug` level, with every category on but
/// `libevent` and `leveldb` (`-debug -debugexclude=libevent -debugexclude=leveldb`).
fn log_setup() -> (TempDir, Arc<Logger>, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let logger = Arc::new(Logger::new());
    assert!(logger.start_logging());
    let path = dir.path().join("tmp_debug.log");
    logger.set_options(LogOptions {
        print_to_file: true,
        file_path: path.clone(),
        log_timestamps: false,
        ..LogOptions::default()
    });
    logger.request_reopen();
    logger.set_log_level(Level::Debug);
    logger.enable_category(LogFlags::ALL);
    logger.disable_category(LogFlags::LIBEVENT);
    logger.disable_category(LogFlags::LEVELDB);
    (dir, logger, path)
}

fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path).unwrap_or_default().lines().map(str::to_owned).collect()
}

pub(crate) fn with_tracing(logger: &Arc<Logger>, f: impl FnOnce()) {
    // BL-479: never the only registered dispatcher, or a thread without one that registers a
    // callsite first caches `Interest::never` for it (dashd-store's `keep_callsites_registered`).
    static KEEP: OnceLock<tracing::Dispatch> = OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    tracing::subscriber::with_default(CoreSubscriber::new(Arc::clone(logger)), f);
}

/// Core's `LogPrint(category, …)`: logged when the category is on at `Debug`.
fn log_print(logger: &Logger, category: LogFlags, s: &str) {
    if logger.will_log_category_level(category, Level::Debug) {
        logger.log_print_str(s, "", "", 0, category, Level::Debug);
    }
}

#[test]
fn logging_log_printf_() {
    let (_dir, logger, path) = log_setup();
    let mut opts = logger.options();
    opts.log_sourcelocations = true;
    logger.set_options(opts);
    let calls = [
        ("fn1", "src1", 1, LogFlags::NET, Level::Debug, "foo1: bar1\n"),
        ("fn2", "src2", 2, LogFlags::NET, Level::Info, "foo2: bar2\n"),
        ("fn3", "src3", 3, LogFlags::ALL, Level::Debug, "foo3: bar3\n"),
        ("fn4", "src4", 4, LogFlags::ALL, Level::Info, "foo4: bar4\n"),
        ("fn5", "src5", 5, LogFlags::NONE, Level::Debug, "foo5: bar5\n"),
        ("fn6", "src6", 6, LogFlags::NONE, Level::Info, "foo6: bar6\n"),
    ];
    for (function, file, line, category, level, s) in calls {
        logger.log_print_str(s, function, file, line, category, level);
    }
    assert_eq!(
        lines(&path),
        [
            "[src1:1] [fn1] [net] foo1: bar1",
            "[src2:2] [fn2] [net:info] foo2: bar2",
            "[src3:3] [fn3] [debug] foo3: bar3",
            "[src4:4] [fn4] foo4: bar4",
            "[src5:5] [fn5] [debug] foo5: bar5",
            "[src6:6] [fn6] foo6: bar6",
        ]
    );
}

#[test]
fn logging_log_print_macros_deprecated() {
    let (_dir, logger, path) = log_setup();
    with_tracing(&logger, || {
        tracing::info!("foo5: {}", "bar5"); // LogPrintf
        tracing::debug!(target: "net", "foo6: {}", "bar6"); // LogPrint(NET)
        tracing::trace!(target: "net", "foo4: {}", "bar4"); // not logged
        tracing::debug!(target: "net", "foo7: {}", "bar7");
        tracing::info!(target: "net", "foo8: {}", "bar8");
        tracing::warn!(target: "net", "foo9: {}", "bar9");
        tracing::error!(target: "net", "foo10: {}", "bar10");
        tracing::info!(target: "validation", "foo11: {}", "bar11"); // LogPrintfCategory
    });
    assert_eq!(
        lines(&path),
        [
            "foo5: bar5",
            "[net] foo6: bar6",
            "[net] foo7: bar7",
            "[net:info] foo8: bar8",
            "[net:warning] foo9: bar9",
            "[net:error] foo10: bar10",
            "[validation:info] foo11: bar11",
        ]
    );
}

/// dash-spv's network lines and its event mirror are logged only with `-debug=net`, but for their
/// warnings; its other modules' INFO lines always are.
#[test]
fn dash_spv_network_lines_need_the_net_category() {
    let (_dir, logger, path) = log_setup();
    let log = || {
        with_tracing(&logger, || {
            tracing::info!(target: "dash_spv::network::router::supervisor", "peer");
            tracing::info!(target: "dash_spv::client::event_handler", "event");
            tracing::warn!(target: "dash_spv::network", "warning");
            tracing::info!(target: "dash_spv::sync::chainlock::manager", "chainlock");
            tracing::info!(target: "dash_spv::client::lifecycle", "started");
        });
    };
    log();
    let always = ["[net:warning] warning", "[chainlocks:info] chainlock", "started"];
    assert_eq!(lines(&path), [&["[net] peer", "[net] event"], &always[..]].concat());
    for mask in [LogFlags::NET, LogFlags::ALL] {
        logger.disable_category(mask);
        std::fs::write(&path, "").unwrap();
        log();
        assert_eq!(lines(&path), always);
    }
}

#[test]
fn logging_log_print_macros() {
    let (_dir, logger, path) = log_setup();
    with_tracing(&logger, || {
        tracing::trace!(target: "net", "foo6: {}", "bar6"); // LogTrace: not logged
        tracing::debug!(target: "net", "foo7: {}", "bar7"); // LogDebug
        tracing::info!("foo8: {}", "bar8"); // LogInfo
        tracing::warn!("foo9: {}", "bar9"); // LogWarning
        tracing::error!("foo10: {}", "bar10"); // LogError
    });
    assert_eq!(
        lines(&path),
        ["[net] foo7: bar7", "foo8: bar8", "[warning] foo9: bar9", "[error] foo10: bar10"]
    );
}

#[test]
fn logging_log_print_macros_category_name() {
    let (_dir, logger, path) = log_setup();
    logger.enable_category(LogFlags::ALL);
    let mut expected = Vec::new();
    for name in logger.log_categories_string(false).split(',') {
        let name = name.trim();
        let category = get_log_category(name).unwrap();
        // A `tracing` target naming the category is logged under it (DEC-200).
        assert_eq!(category_of_target(name), Some(category));
        log_print(&logger, category, "foo: bar\n");
        expected.push(format!("[{name}] foo: bar"));
    }
    assert_eq!(lines(&path), expected);
}

#[test]
fn logging_severity_levels() {
    let (_dir, logger, path) = log_setup();
    logger.enable_category(LogFlags::ALL);
    logger.set_log_level(Level::Debug);
    assert!(logger.set_category_log_level_str("net", "info"));
    with_tracing(&logger, || {
        // The global level.
        tracing::info!(target: "http", "foo1: {}", "bar1");
        tracing::trace!(target: "mempool", "foo2: {}. This log level is lower than the global one.", "bar2");
        tracing::warn!(target: "validation", "foo3: {}", "bar3");
        tracing::error!(target: "rpc", "foo4: {}", "bar4");
        // The category's level.
        tracing::warn!(target: "net", "foo5: {}", "bar5");
        tracing::debug!(target: "net", "foo6: {}. Below the category's level, which wins.", "bar6");
        tracing::error!(target: "net", "foo7: {}", "bar7");
    });
    assert_eq!(
        lines(&path),
        [
            "[http:info] foo1: bar1",
            "[validation:warning] foo3: bar3",
            "[rpc:error] foo4: bar4",
            "[net:warning] foo5: bar5",
            "[net:error] foo7: bar7",
        ]
    );
}

fn dashd_args(argv: &[&str]) -> dash_args::ArgsManager {
    let args = dash_args::ArgsManager::new();
    dash_args::Program::Dashd.setup_args(&args);
    let mut full = vec!["dashd"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    args
}

#[test]
fn logging_conf() {
    // The global level.
    let logger = Logger::new();
    set_logging_level(&logger, &dashd_args(&["-loglevel=debug"])).unwrap();
    assert_eq!(logger.log_level(), Level::Debug);

    // A category's level.
    let logger = Logger::new();
    set_logging_level(&logger, &dashd_args(&["-loglevel=net:trace"])).unwrap();
    assert_eq!(logger.log_level(), Level::DEFAULT);
    assert_eq!(logger.category_levels().get(&LogFlags::NET), Some(&Level::Trace));

    // Both.
    let logger = Logger::new();
    let args = dashd_args(&["-loglevel=debug", "-loglevel=net:trace", "-loglevel=http:info"]);
    set_logging_level(&logger, &args).unwrap();
    assert_eq!(logger.log_level(), Level::Debug);
    let levels = logger.category_levels();
    assert_eq!(levels.len(), 2);
    assert_eq!(levels.get(&LogFlags::NET), Some(&Level::Trace));
    assert_eq!(levels.get(&LogFlags::HTTP), Some(&Level::Info));
}

#[test]
fn bad_logging_options_give_core_s_init_errors() {
    let level = |arg: &str| set_logging_level(&Logger::new(), &dashd_args(&[arg])).unwrap_err();
    let categories =
        |arg: &str| set_logging_categories(&Logger::new(), &dashd_args(&[arg])).unwrap_err();
    assert_eq!(
        level("-loglevel=warning"),
        InitFailure::Error(
            "Unsupported global logging level -loglevel=warning. Valid values: info, debug, trace."
                .into()
        )
    );
    // `find_first_of(':', 3)`: a colon before the fourth byte is part of a global level.
    assert_eq!(
        level("-loglevel=ne:x"),
        InitFailure::Error(
            "Unsupported global logging level -loglevel=ne:x. Valid values: info, debug, trace."
                .into()
        )
    );
    let InitFailure::Error(text) = level("-loglevel=net:error") else {
        panic!()
    };
    let categories_list = Logger::new().log_categories_string(false);
    assert_eq!(
        text,
        format!(
            "Unsupported category-specific logging level -loglevel=net:error. Expected \
             -loglevel=<category>:<loglevel>. Valid categories: {categories_list}. Valid \
             loglevels: info, debug, trace."
        )
    );
    assert_eq!(
        categories("-debug=nosuch"),
        InitFailure::Error("Unsupported logging category -debug=nosuch.".into())
    );
    assert_eq!(
        categories("-debugexclude=lock"),
        InitFailure::Error("Unsupported logging category -debugexclude=lock.".into())
    );
}

#[test]
fn debug_categories_follow_debug_and_debugexclude() {
    let logger = Logger::new();
    set_logging_categories(&logger, &dashd_args(&["-debug=net", "-debug=llmq"])).unwrap();
    assert_eq!(logger.category_mask(), LogFlags(LogFlags::NET.0 | LogFlags::LLMQ.0));
    assert!(!logger.default_shrink_debug_file());

    let logger = Logger::new();
    let args = dashd_args(&["-debug", "-debugexclude=net"]);
    set_logging_categories(&logger, &args).unwrap();
    assert_eq!(logger.category_mask(), LogFlags(!LogFlags::NET.0));

    // `-debug=0` or `-debug=none` among the values turns every `-debug` off; the bad name then
    // goes unchecked, as in Core.
    let logger = Logger::new();
    set_logging_categories(&logger, &dashd_args(&["-debug=nosuch", "-debug=none"])).unwrap();
    assert_eq!(logger.category_mask(), LogFlags::NONE);
    assert!(logger.default_shrink_debug_file());
}

#[test]
fn other_targets_debug_only_under_every_category() {
    let (_dir, logger, path) = log_setup();
    // `log_setup` excludes two categories: not `-debug=1`.
    with_tracing(&logger, || tracing::debug!("hidden while a category is off"));
    logger.enable_category(LogFlags::ALL);
    with_tracing(&logger, || {
        tracing::debug!("shown under -debug=1");
        tracing::trace!("below the global level");
    });
    logger.set_log_level(Level::Trace);
    with_tracing(&logger, || tracing::trace!("at the global level"));
    assert_eq!(lines(&path), ["[debug] shown under -debug=1", "[trace] at the global level"]);
}

/// Core's `LogPrint(BCLog::ALL, …)` logs while any category is on, without a name in its prefix.
#[test]
fn the_all_target_logs_under_any_category() {
    let (_dir, logger, path) = log_setup();
    logger.disable_category(LogFlags::ALL);
    let line = || tracing::debug!(target: "all", "a line of every category");
    with_tracing(&logger, line);
    assert!(lines(&path).is_empty());
    logger.enable_category(LogFlags::TOR);
    with_tracing(&logger, line);
    assert_eq!(lines(&path), ["[debug] a line of every category"]);
    logger.set_log_level(Level::Info);
    with_tracing(&logger, line);
    assert_eq!(lines(&path).len(), 1, "below the global level");
    assert!(logger.set_category_log_level_str("all", "debug"));
    let mut opts = logger.options();
    opts.always_print_category_level = true;
    logger.set_options(opts);
    with_tracing(&logger, line);
    assert_eq!(lines(&path)[1..], ["[all:debug] a line of every category"]);
}

#[test]
fn fields_follow_the_message_and_control_bytes_are_escaped() {
    let (_dir, logger, path) = log_setup();
    with_tracing(&logger, || {
        tracing::info!(height = 7, hash = "00ab", "UpdateTip: new best");
        tracing::info!("bell\x07 tab\t del\x7f é");
        tracing::info!("trailing newline is not doubled\n");
    });
    assert_eq!(
        lines(&path),
        [
            "UpdateTip: new best height=7 hash=00ab",
            "bell\\x07 tab\\x09 del\\x7f é",
            "trailing newline is not doubled",
        ]
    );
}

#[test]
fn a_line_s_prefix_goes_only_on_its_first_piece() {
    let (_dir, logger, path) = log_setup();
    let mut opts = logger.options();
    opts.always_print_category_level = true;
    logger.set_options(opts);
    logger.log_print_str("part one, ", "", "", 0, LogFlags::NET, Level::Debug);
    logger.log_print_str("part two\n", "", "", 0, LogFlags::NET, Level::Debug);
    logger.log_printf("plain\n");
    assert_eq!(lines(&path), ["[net:debug] part one, part two", "[all:info] plain"]);
}

#[test]
fn lines_buffer_until_start_and_the_file_gets_five_newlines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("debug.log");
    std::fs::write(&path, "previous run\n").unwrap();
    let logger = Logger::new();
    logger.set_options(LogOptions {
        print_to_file: true,
        file_path: path.clone(),
        log_timestamps: false,
        log_threadnames: true,
        ..LogOptions::default()
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    logger.push_back_callback(move |s| sink.lock().unwrap().push(s.to_owned()));
    std::thread::Builder::new()
        .name("unnamed-by-core".into())
        .spawn({
            let logger = Arc::new(logger);
            let path = path.clone();
            let seen = Arc::clone(&seen);
            move || {
                set_thread_name("init");
                logger.log_printf("before\n");
                assert!(std::fs::read_to_string(&path).unwrap() == "previous run\n");
                assert!(seen.lock().unwrap().is_empty());
                assert!(logger.start_logging());
                set_thread_name("");
                logger.log_printf("after\n");
            }
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "previous run\n\n\n\n\n\n[      init] before\n[unnamed-by-core] after\n"
    );
    assert_eq!(*seen.lock().unwrap(), ["[      init] before\n", "[unnamed-by-core] after\n"]);
}

/// A thread named only for the OS, as the script-check pool's (`d-scriptch.N`) and the DKG
/// phase threads (`d-llmq-<type>-<index>`) are, shows
/// Core's internal name, without `ThreadRename`'s `d-`. Any other `d-` name shows whole.
#[test]
fn an_os_named_thread_shows_core_s_internal_name() {
    let (_dir, logger, path) = log_setup();
    let mut opts = logger.options();
    opts.log_threadnames = true;
    logger.set_options(opts);
    let names = ["d-scriptch.3", "d-llmq-100-0", "d-other"].map(|os| {
        let logger = Arc::clone(&logger);
        std::thread::Builder::new()
            .name(os.into())
            .spawn(move || {
                logger.log_printf("checked\n");
                thread_name()
            })
            .unwrap()
            .join()
            .unwrap()
    });
    assert_eq!(names, ["scriptch.3", "llmq-100-0", "d-other"]);
    assert_eq!(
        lines(&path),
        ["[scriptch.3] checked", "[llmq-100-0] checked", "[   d-other] checked"]
    );
}

#[test]
fn the_mock_time_follows_the_stamp() {
    let (_dir, logger, path) = log_setup();
    let clock = Arc::new(dash_clock::MockClock::new());
    logger.set_clock(Arc::clone(&clock));
    let mut opts = logger.options();
    opts.log_timestamps = true;
    logger.set_options(opts);
    logger.log_printf("real\n");
    clock.set_mocktime(1_600_000_000);
    logger.log_printf("mocked\n");
    let lines = lines(&path);
    assert!(lines[0].ends_with("Z real"), "{}", lines[0]);
    assert!(lines[1].ends_with("Z (mocktime: 1600000000) mocked"), "{}", lines[1]);
}

/// A started logger that keeps its options from before the start, as a node's does.
fn started(print_to_file: bool, path: &Path) -> Arc<Logger> {
    let logger = Arc::new(Logger::new());
    logger.set_options(LogOptions {
        print_to_file,
        file_path: path.to_owned(),
        log_timestamps: false,
        always_print_category_level: true,
        ..LogOptions::default()
    });
    assert!(logger.start_logging());
    logger
}

/// Runs `body` while another thread that logs "busy" holds the logger.
fn while_busy(logger: &Logger, body: impl FnOnce()) {
    let (busy, is_busy) = mpsc::channel();
    let (go, may_go) = mpsc::channel::<()>();
    let may_go = Mutex::new(may_go);
    logger.push_back_callback(move |_| {
        busy.send(()).unwrap();
        let _ = may_go.lock().unwrap().recv();
    });
    std::thread::scope(|s| {
        s.spawn(|| logger.log_printf("busy\n"));
        is_busy.recv().unwrap();
        body();
        drop(go);
    });
}

#[test]
fn a_crash_passes_a_busy_logger() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("debug.log");
    let logger = started(false, &path);
    while_busy(&logger, || logger.log_crash("crash\n"));
    assert!(!path.exists(), "no log file is asked for");

    let logger = started(true, &path);
    while_busy(&logger, || {
        logger.log_crash("crash\nframes\n");
        // On a loaded machine the write can take longer than the call waits.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::fs::read_to_string(&path).unwrap().contains("frames\n") {
            assert!(Instant::now() < deadline, "no crash in the file");
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let log = std::fs::read_to_string(&path).unwrap();
    let log = log.trim_start_matches('\n');
    assert_eq!(log, "[all:info] crash\nframes\n[all:info] busy\n");
}

/// Calls `log_crash` on a thread of its own, so that one that hangs fails the test.
fn crash_returns(logger: &Arc<Logger>) -> bool {
    let (done, is_done) = mpsc::channel();
    let logger = Arc::clone(logger);
    std::thread::spawn(move || {
        logger.log_crash("crash\n");
        done.send(()).unwrap();
    });
    is_done.recv_timeout(Duration::from_secs(30)).is_ok()
}

/// A pipe nobody reads stands for a file on a stalled disk: its open does not return.
#[cfg(unix)]
#[test]
fn a_stalled_file_does_not_keep_a_crash_past_a_busy_logger() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("debug.log");
    let logger = started(true, &path);
    std::fs::remove_file(&path).unwrap();
    assert!(std::process::Command::new("mkfifo").arg(&path).status().unwrap().success());
    while_busy(&logger, || assert!(crash_returns(&logger)));
}

#[test]
fn a_stalled_output_does_not_keep_a_crash() {
    let logger = started(false, Path::new(""));
    let (_never, may_go) = mpsc::channel::<()>();
    let may_go = Mutex::new(may_go);
    logger.push_back_callback(move |_| {
        let _ = may_go.lock().unwrap().recv();
    });
    assert!(crash_returns(&logger));
}

#[test]
fn a_reopen_request_moves_to_the_new_file() {
    let (dir, logger, path) = log_setup();
    logger.log_printf("one\n");
    let rotated = dir.path().join("rotated.log");
    std::fs::rename(&path, &rotated).unwrap();
    logger.log_printf("two\n");
    logger.request_reopen();
    logger.log_printf("three\n");
    assert_eq!(lines(&rotated), ["one", "two"]);
    assert_eq!(lines(&path), ["three"]);
}

#[test]
fn shrinking_keeps_the_last_ten_megabytes_of_a_file_over_eleven() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("debug.log");
    let logger = Logger::new();
    logger.set_options(LogOptions {
        file_path: path.clone(),
        ..LogOptions::default()
    });

    let small = vec![b'a'; 11_000_000];
    std::fs::write(&path, &small).unwrap();
    logger.shrink_debug_file();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 11_000_000);

    let mut big = vec![b'a'; 1_000_001];
    big.extend(std::iter::repeat_n(b'b', 10_000_000));
    std::fs::write(&path, &big).unwrap();
    logger.shrink_debug_file();
    let kept = std::fs::read(&path).unwrap();
    assert_eq!(kept.len(), 10_000_000);
    assert!(kept.iter().all(|&b| b == b'b'));
}

#[test]
fn the_category_lists_are_core_s() {
    let logger = Logger::new();
    logger.enable_category(LogFlags::NET);
    logger.enable_category(LogFlags::CHAINLOCKS);
    assert_eq!(logger.log_categories_string(true), "chainlocks, net");
    assert_eq!(Logger::log_levels_string(), "info, debug, trace");
    let list = logger.log_categories_list(false);
    assert!(list.contains(&("net", true)) && list.contains(&("mempool", false)));
}

#[test]
fn without_debug_only_info_and_above_log() {
    let (_dir, logger, path) = log_setup();
    logger.disable_category(LogFlags::ALL);
    logger.set_log_level(Level::Trace);
    with_tracing(&logger, || {
        tracing::debug!(target: "net", "net debug");
        tracing::trace!("other trace");
        tracing::info!(target: "net", "net info");
        tracing::info!("other info");
    });
    assert_eq!(lines(&path), ["[net:info] net info", "other info"]);
}

fn core_logger(flags: LogFlags) -> (Arc<Logger>, Arc<Mutex<Vec<String>>>) {
    let logger = Arc::new(Logger::new());
    logger.set_options(LogOptions {
        log_timestamps: false,
        ..LogOptions::default()
    });
    logger.set_log_level(Level::Debug);
    logger.enable_category(flags);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    logger.push_back_callback(move |s| sink.lock().unwrap().push(s.to_owned()));
    assert!(logger.start_logging());
    (logger, captured)
}

fn spend_tx(parent: dash_consensus::primitives::TxHash) -> Arc<dash_consensus::Tx> {
    use dash_consensus::Tx;
    use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxType};

    let input = OutPoint::new(parent, 0);
    Arc::new(Tx::new(Transaction::new(
        1,
        TxType::new(0),
        vec![TxIn::new(input, Default::default(), u32::MAX)],
        vec![],
        0,
        vec![],
    )))
}

struct GateCountingTxs {
    parents: Mutex<HashMap<dash_consensus::primitives::TxHash, Option<dash_primitives::BlockHash>>>,
    bodies: Mutex<HashMap<dash_consensus::primitives::TxHash, dash_consensus::TxRef>>,
    get_transaction_calls: AtomicU64,
    wait_synced_calls: AtomicU64,
}

impl Default for GateCountingTxs {
    fn default() -> Self {
        Self {
            parents: Mutex::default(),
            bodies: Mutex::default(),
            get_transaction_calls: AtomicU64::new(0),
            wait_synced_calls: AtomicU64::new(0),
        }
    }
}

impl dashd_locks::signing::TxSource for GateCountingTxs {
    fn get_transaction(
        &self,
        txid: &dash_consensus::primitives::TxHash,
    ) -> dash_kv::Result<Option<Option<dash_primitives::BlockHash>>> {
        self.get_transaction_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.parents.lock().unwrap().get(txid).copied())
    }
}

impl dashd_locks::is::signer::IsTxSource for GateCountingTxs {
    fn get_tx(
        &self,
        txid: &dash_consensus::primitives::TxHash,
    ) -> dash_kv::Result<Option<(dash_consensus::TxRef, Option<dash_primitives::BlockHash>)>> {
        let block = self.parents.lock().unwrap().get(txid).copied();
        Ok(self.bodies.lock().unwrap().get(txid).cloned().zip(block))
    }

    fn wait_synced(&self) {
        self.wait_synced_calls.fetch_add(1, Ordering::SeqCst);
    }
}

struct GateCountingReads {
    synced_calls: AtomicU64,
    heights: Mutex<HashMap<dash_primitives::BlockHash, i32>>,
}

impl Default for GateCountingReads {
    fn default() -> Self {
        Self {
            synced_calls: AtomicU64::new(0),
            heights: Mutex::default(),
        }
    }
}

impl dashd_locks::is::signer::IsReads for GateCountingReads {
    fn blockchain_synced(&self) -> bool {
        self.synced_calls.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn mempool_signing_enabled(&self) -> bool {
        true
    }

    fn block_height(&self, hash: &dash_primitives::BlockHash) -> Option<i32> {
        self.heights.lock().unwrap().get(hash).copied()
    }

    fn has_chain_lock(&self, _height: i32, _hash: &dash_primitives::BlockHash) -> bool {
        false
    }

    fn ancestor_hash(
        &self,
        _hash: &dash_primitives::BlockHash,
        _height: i32,
    ) -> Option<dash_primitives::BlockHash> {
        None
    }
}

struct GateNoSink;

impl dashd_locks::is::signer::IsLockSink for GateNoSink {
    fn try_emplace_pending(
        &self,
        _hash: dashd_locks::is::IsLockHash,
        _lock: dashd_locks::is::LockedTx,
    ) -> dash_kv::Result<()> {
        Ok(())
    }
}

struct GateNoFaults;

impl dashd_locks::is::listener::IsFaults for GateNoFaults {
    fn failed(&self, _site: &str, _error: &dash_kv::StoreError) {}
}

struct GateNoTracked;

impl dashd_locks::is::lock_fee::IsSignerTracked for GateNoTracked {
    fn is_mined_non_locked(&self, _txid: &dash_consensus::primitives::TxHash) -> bool {
        false
    }

    fn remove_pending_retry(&self, _txid: &dash_consensus::primitives::TxHash) {}

    fn unmined_non_locked_txs(&self) -> Vec<dash_consensus::TxRef> {
        Vec::new()
    }
}

struct GateNoUnlocks;

impl dashd_locks::is::unlock_check::IsUnlockCheck for GateNoUnlocks {
    fn check(
        &self,
        _tx: &dash_consensus::Tx,
    ) -> Result<dashd_locks::is::unlock_check::UnlockLock, dashd_locks::is::unlock_check::UnlockFault>
    {
        unreachable!("the gate tests lock no asset unlock")
    }
}

struct SignerGateRig {
    signer: Arc<dashd_locks::is::signer::IsSigner>,
    view: Arc<dashd_locks::signing_fake::FakeIsLockView>,
    signing: Arc<dashd_locks::signing_fake::FakeSignShares>,
    txs: Arc<GateCountingTxs>,
    reads: Arc<GateCountingReads>,
    llmq: dash_params::LlmqType,
}

impl SignerGateRig {
    fn new() -> Self {
        use dash_params::{ChainParamsBuilder, Network, Release};
        use dashd_locks::is::IsTipCache;
        use dashd_locks::is::lock_fee::MempoolLockFee;
        use dashd_locks::is::seams::InMemoryIsStore;
        use dashd_locks::is::signer::{IsSigner, IsSignerParts};
        use dashd_locks::signing_fake::{FakeIsLockView, FakeSignShares};

        let setup = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        let llmq = setup.consensus.llmq_type_dip0024_instant_send;
        let view = FakeIsLockView::new();
        let store = Arc::new(InMemoryIsStore::default());
        let signing = FakeSignShares::new();
        let txs = Arc::new(GateCountingTxs::default());
        let reads = Arc::new(GateCountingReads::default());
        let tip = IsTipCache::new();
        tip.set(100);
        let signer = Arc::new(IsSigner::new(
            &setup,
            IsSignerParts {
                view: view.clone(),
                store,
                signing: signing.clone(),
                txs: txs.clone(),
                reads: reads.clone(),
                sink: Arc::new(GateNoSink),
                tip,
                faults: Arc::new(GateNoFaults),
                abort: Arc::new(|_| {}),
                on_task: || false,
                pool: Arc::new(MempoolLockFee::default()),
                tracked: Arc::new(GateNoTracked),
                unlocks: Arc::new(GateNoUnlocks),
            },
        ));
        Self {
            signer,
            view,
            signing,
            txs,
            reads,
            llmq,
        }
    }
}

/// `IsManager::should_report_timing` records and logs lock timings only when `instantsend` is on.
// Core: v24.0.7 instantsend/instantsend.cpp:25
#[test]
fn should_report_timing_follows_instantsend_category() {
    use std::time::Duration;

    use dash_consensus::primitives::{OutPoint, TxHash};
    use dash_evo::locks::isdlock_hash;
    use dash_primitives::BlockHash;
    use dashd_locks::is::manager::IsManager;
    use dashd_locks::is::seams::InMemoryIsStore;
    use dashd_locks::is::{IsGate, LockedTx};
    use dashd_p2p::sim::VirtualClock;

    let clock = VirtualClock::at(1_700_000_000);
    let manager = IsManager::new(
        Arc::new(InMemoryIsStore::default()),
        Arc::new(|| IsGate::new(true, false, false)),
        Arc::clone(&clock) as _,
    );
    let make = |tag: u8| {
        let parent = TxHash::from([tag; 32]);
        let tx = spend_tx(parent);
        let lock = Arc::new(LockedTx::new(
            1,
            vec![OutPoint::new(parent, 0)],
            tx.txid(),
            BlockHash::from([0; 32]),
            [0; 96].into(),
        ));
        let hash = isdlock_hash(&lock);
        (tx, lock, hash)
    };

    let (logger, captured) = core_logger(LogFlags::NONE);
    let (tx_off, lock_off, hash_off) = make(1);
    with_tracing(&logger, || {
        manager.add_non_locked_tx(&tx_off, None);
        clock.advance(Duration::from_millis(50));
        assert!(manager.enqueue_instant_send_lock(1, hash_off, Arc::clone(&lock_off), false));
    });
    assert!(
        captured.lock().unwrap().iter().all(|l| !l.contains("islock took")),
        "{:?}",
        captured.lock().unwrap()
    );

    logger.enable_category(LogFlags::INSTANTSEND);
    captured.lock().unwrap().clear();
    let (tx_on, lock_on, hash_on) = make(2);
    with_tracing(&logger, || {
        assert!(!manager.enqueue_instant_send_lock(1, hash_off, Arc::clone(&lock_off), false));
        manager.add_non_locked_tx(&tx_on, None);
        clock.advance(Duration::from_millis(50));
        assert!(manager.enqueue_instant_send_lock(1, hash_on, Arc::clone(&lock_on), false));
    });
    let on_lines = captured.lock().unwrap().clone();
    assert!(
        on_lines.iter().any(|l| l.contains(&format!("txid={}, islock took 0ms", tx_off.txid()))),
        "{on_lines:?}"
    );
    assert!(
        on_lines.iter().any(|l| l.contains(&format!("txid={}, islock took 50ms", tx_on.txid()))),
        "{on_lines:?}"
    );
}

/// `IsSigner::process_pending_retry` skips the extra check with `instantsend` off and runs it
/// before `ProcessTx` (skipping unready txs) with `instantsend` on.
// Core: v24.0.7 instantsend/signing.cpp:172-182
#[test]
fn pending_retry_second_check_follows_instantsend_category() {
    use dash_consensus::primitives::TxHash;
    use dash_primitives::BlockHash;

    let parent_mined = TxHash::from([0x11; 32]);
    let parent_mempool = TxHash::from([0x22; 32]);
    let block = BlockHash::from([0xb1; 32]);
    let lockable_tx = spend_tx(parent_mined);
    let unready_tx = spend_tx(parent_mempool);

    let rig_off = SignerGateRig::new();
    rig_off.reads.heights.lock().unwrap().insert(block, 1);
    rig_off.txs.parents.lock().unwrap().insert(parent_mined, Some(block));
    rig_off.txs.parents.lock().unwrap().insert(parent_mempool, None);
    let (logger, captured) = core_logger(LogFlags::NONE);
    with_tracing(&logger, || {
        rig_off.signer.process_pending_retry(&[Arc::clone(&lockable_tx), Arc::clone(&unready_tx)]);
    });
    assert_eq!(rig_off.txs.get_transaction_calls.load(Ordering::SeqCst), 2);
    assert_eq!(rig_off.reads.synced_calls.load(Ordering::SeqCst), 2);
    assert_eq!(rig_off.signing.sign_requests().len(), 1);
    assert!(
        captured
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.contains("retrying to lock") && !l.contains("retried")),
        "{:?}",
        captured.lock().unwrap()
    );

    let rig_on = SignerGateRig::new();
    rig_on.reads.heights.lock().unwrap().insert(block, 1);
    rig_on.txs.parents.lock().unwrap().insert(parent_mined, Some(block));
    rig_on.txs.parents.lock().unwrap().insert(parent_mempool, None);
    logger.enable_category(LogFlags::INSTANTSEND);
    captured.lock().unwrap().clear();
    with_tracing(&logger, || {
        rig_on.signer.process_pending_retry(&[Arc::clone(&lockable_tx), Arc::clone(&unready_tx)]);
    });
    assert_eq!(rig_on.txs.get_transaction_calls.load(Ordering::SeqCst), 3);
    assert_eq!(rig_on.reads.synced_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rig_on.signing.sign_requests().len(), 1);
    let on_lines = captured.lock().unwrap().clone();
    assert!(
        on_lines.iter().any(|l| l.contains(&format!(
            "ProcessPendingRetryLockTxs -- txid={}: retrying to lock",
            lockable_tx.txid()
        ))),
        "{on_lines:?}"
    );
    assert!(
        on_lines.iter().any(|l| l.contains("ProcessPendingRetryLockTxs -- retried 1 TXs.")),
        "{on_lines:?}"
    );
    assert!(
        on_lines.iter().all(|l| !l.contains(&format!("txid={}", unready_tx.txid()))),
        "{on_lines:?}"
    );
}

/// `IsSigner::handle_input_lock_sig` logs the recovered input signature only with `instantsend` on.
// Core: v24.0.7 instantsend/signing.cpp:137-148
#[test]
fn input_lock_sig_log_follows_instantsend_category() {
    use dash_consensus::primitives::{OutPoint, TxHash};
    use dash_evo::locks::wire::RecoveredSig;
    use dash_llmq::signing::api::RecoveredSigListener as _;
    use dash_primitives::QuorumHash;
    use dashd_locks::is::listener::input_lock_request_id;

    let rig = SignerGateRig::new();
    let parent = TxHash::from([0x33; 32]);
    let tx = spend_tx(parent);
    let outpoint = OutPoint::new(parent, 0);
    rig.view.lock(parent);
    rig.txs.parents.lock().unwrap().insert(tx.txid(), None);
    rig.txs.bodies.lock().unwrap().insert(tx.txid(), Arc::clone(&tx));
    rig.signer.process_tx(&tx, false);
    let sig = RecoveredSig {
        llmq_type: rig.llmq,
        quorum_hash: QuorumHash::from([1; 32]),
        id: input_lock_request_id(&outpoint),
        msg_hash: tx.txid().into(),
        sig: [0; 96],
    };

    let (logger, captured) = core_logger(LogFlags::NONE);
    with_tracing(&logger, || {
        rig.signer.handle_new_recovered_sig(&sig);
    });
    assert_eq!(rig.txs.wait_synced_calls.load(Ordering::SeqCst), 1);
    assert!(
        captured.lock().unwrap().iter().all(|l| !l.contains("HandleNewInputLockRecoveredSig")),
        "{:?}",
        captured.lock().unwrap()
    );

    logger.enable_category(LogFlags::INSTANTSEND);
    captured.lock().unwrap().clear();
    with_tracing(&logger, || {
        rig.signer.handle_new_recovered_sig(&sig);
    });
    assert_eq!(rig.txs.wait_synced_calls.load(Ordering::SeqCst), 2);
    let on_lines = captured.lock().unwrap().clone();
    assert!(
        on_lines.iter().any(|l| l.contains(&format!(
            "HandleNewInputLockRecoveredSig -- txid={}: got recovered sig for input {parent}-0",
            tx.txid()
        ))),
        "{on_lines:?}"
    );
}

/// `handle_few_unconnecting_headers` logs its `getheaders` debug line only with `net` on.
// Core: v24.0.7 net_processing.cpp:3143-3160
#[test]
fn unconnecting_headers_log_follows_net_category() {
    use dash_consensus::{BlockId, Header};
    use dash_p2p::ConnectionType;
    use dash_p2p::conn::Permissions;
    use dash_p2p_core::Headers;
    use dash_params::{ChainParamsBuilder, Network, Release};
    use dash_types::codec::BaseCodec as _;
    use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
    use dashd_p2p::processing::seams::{EntryFacts, Work};
    use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimChain};
    use dashd_p2p::{ProcessorOptions, Registry, Seams};

    let params =
        Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let id = local_identity(&params, &IdentityOptions::new()).unwrap();
    let mut sim = Sim::with(
        params,
        id,
        ProcessorOptions::default(),
        Registry::new(),
        Seams::default(),
        |_| {},
    );
    let peer = sim.connect(1, ConnectionType::OutboundFullRelay, Permissions::NONE);
    sim.handshake(&peer, PeerVersionMsg::v24(SIM_START));
    sim.pass();
    sim.sent(&peer);

    let g = sim.chain.genesis();
    let lost = SimChain::build(&g, 1, 150, 0xee)[0];
    let base = EntryFacts {
        id: BlockId(u32::MAX),
        hash: Header::new(lost).hash(),
        prev: None,
        height: 1,
        time: lost.time(),
        chain_work: Work::ONE,
        header: lost,
    };
    let encode_headers = |salt: u8| {
        let mut buf = Vec::new();
        Headers::new(SimChain::build(&base, 1, 150, salt)).encode(&mut buf);
        buf
    };

    let (logger, captured) = core_logger(LogFlags::NONE);
    sim.deliver(&peer, &[("headers", encode_headers(1))]);
    with_tracing(&logger, || {
        sim.pass();
    });
    let sent_off: Vec<_> =
        sim.sent(&peer).into_iter().map(|(c, _)| c.as_str().to_owned()).collect();
    assert_eq!(sent_off, ["getheaders2"]);
    assert!(
        captured.lock().unwrap().iter().all(|l| !l.contains("missing prev block")),
        "{:?}",
        captured.lock().unwrap()
    );

    logger.enable_category(LogFlags::NET);
    captured.lock().unwrap().clear();
    sim.deliver(&peer, &[("headers", encode_headers(2))]);
    with_tracing(&logger, || {
        sim.pass();
    });
    let sent_on: Vec<_> = sim.sent(&peer).into_iter().map(|(c, _)| c.as_str().to_owned()).collect();
    assert_eq!(sent_on, ["getheaders2"]);
    let on_lines = captured.lock().unwrap().clone();
    assert!(
        on_lines.iter().any(|l| {
            l.contains("[net] received header ")
                && l.contains("missing prev block")
                && l.contains("nUnconnectingHeaders=2")
        }),
        "{on_lines:?}"
    );
}
