//! Failed starts and failing tests keep their node directories under `DASHD_TEST_RETAIN_DIR`, as
//! dash-spv's harness keeps its datadirs. One test per binary: it sets process environment.
#![cfg(unix)]

use std::path::Path;

use dash_testkit::{
    DashCoreConfig, DashCoreNode, MixedNetwork, NodeImpl, RustNode, RustNodeConfig, StartError,
    TestDir, find_available_port,
};

/// Runs `case` on a thread named `name`, as the test harness names a test's thread; the
/// retained directories are under `<retain>/<name>`.
fn on_thread<T: Send + 'static, F: Future<Output = T>>(
    name: &str,
    case: impl FnOnce() -> F + Send + 'static,
) -> std::thread::Result<T> {
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(case())
        })
        .unwrap()
        .join()
}

#[test]
fn failed_starts_and_failing_tests_retain_their_directories() {
    let retain = tempfile::tempdir().unwrap();
    // SAFETY: the only test in this binary, and no other thread is running yet.
    unsafe { std::env::set_var("DASHD_TEST_RETAIN_DIR", retain.path()) };

    a_panicking_test_retains_its_node(retain.path());
    a_refused_rdashd_retains_the_network_without_a_panic(retain.path());
    a_dash_spv_start_that_panics_retains_its_datadir(retain.path());
}

fn a_panicking_test_retains_its_node(retain: &Path) {
    let failed = on_thread("failing_case", || async {
        let dir = TestDir::new("retained").unwrap();
        let _node =
            RustNode::start(RustNodeConfig::new(dir.subdir("node").unwrap())).await.unwrap();
        panic!("the test fails with its node running");
    });
    assert!(failed.is_err());

    let node = retain.join("failing_case").join("retained").join("node");
    let log = std::fs::read_to_string(node.join("regtest").join("debug.log")).unwrap();
    assert!(log.contains("init message: Done loading"), "{log}");
    assert!(node.join("rdashd.stderr").exists());
}

fn a_refused_rdashd_retains_the_network_without_a_panic(retain: &Path) {
    let err = on_thread("refused_case", || async {
        MixedNetwork::builder().rdashd(1).rdashd_args(["-maxmempool=1"]).start().await.err()
    })
    .unwrap()
    .expect("the refused rdashd fails the start");
    assert!(matches!(err.error, StartError::Exited { .. }), "{err}");
    let dir = retain.join("refused_case").join("mixed-network");
    assert_eq!(err.retained.as_deref(), Some(dir.as_path()));
    let stderr = std::fs::read_to_string(dir.join("rdashd-0").join("rdashd.stderr")).unwrap();
    assert!(stderr.contains("-maxmempool must be at least 5 MB"), "{stderr}");
}

/// dash-spv's harness panics when its node does not start.
fn a_dash_spv_start_that_panics_retains_its_datadir(retain: &Path) {
    let failed = on_thread("dash_spv_case", || async {
        let dir = tempfile::tempdir().unwrap();
        let rdashd = NodeImpl::Rdashd.binary().unwrap_or_else(|missing| panic!("{missing}"));
        let (p2p, rpc) = (find_available_port(), find_available_port());
        let config = DashCoreConfig {
            node_impl: NodeImpl::Rdashd,
            ..DashCoreConfig::new(rdashd, dir.path().to_path_buf(), p2p, rpc)
        };
        let args = vec!["-maxmempool=1".to_string()];
        DashCoreNode::with_config(config.with_extra_args(args)).start().await;
    });
    assert!(failed.is_err(), "rdashd started with -maxmempool=1");

    let entries: Vec<_> = std::fs::read_dir(retain.join("dash_spv_case"))
        .expect("the failed start was retained")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let [name] = entries.as_slice() else {
        panic!("expected one dashd-<port> directory, got {entries:?}");
    };
    assert!(name.starts_with("dashd-"), "{name}");
    assert!(retain.join("dash_spv_case").join(name).join("regtest").exists());
}
