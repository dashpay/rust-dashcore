//! US-INT-14: `rpc-client/tests/suite`, the calls of the Rust RPC client's tests, against dashd
//! v24.0.7 (`DASHD_V24_PATH`, else setup-dashd's cache) and against rdashd (`RDASHD_PATH`). dashd's
//! run shows that a failure is rdashd's and not the suite's. The evo half's network is
//! `DASHD_PATH`'s with `DASHD_MN_DATADIR`.
#![cfg(unix)]

#[path = "../../rpc-client/tests/suite/mod.rs"]
mod suite;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use dash_spv::test_utils::MasternodeTestContext;
use dashcore_rpc::jsonrpc::serde_json::{Value, json};
use dashcore_rpc::{Auth, Client, RpcApi};
use node_test_ports::free_port;

/// A node process that is stopped when the test ends.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn dashd() -> PathBuf {
    let cached = || {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        home.join(".rust-dashcore-test/dashcore-24.0.7/bin/dashd")
    };
    let path = std::env::var_os("DASHD_V24_PATH").map_or_else(cached, PathBuf::from);
    let hint = "DASHVERSION=24.0.7 python3 contrib/setup-dashd.py installs it";
    assert!(path.exists(), "no dashd at {}: {hint}", path.display());
    path
}

fn rdashd() -> PathBuf {
    std::env::var_os("RDASHD_PATH").expect("RDASHD_PATH is not set").into()
}

fn start(binary: &Path, datadir: &Path, args: &[String]) -> Process {
    std::fs::create_dir_all(datadir).unwrap();
    let log = std::fs::File::create(datadir.join("stderr")).unwrap();
    let mut command = Command::new(binary);
    command.args(["-regtest", "-printtoconsole=0"]).args(args);
    command.arg(format!("-datadir={}", datadir.display()));
    Process(command.stdout(Stdio::null()).stderr(log).spawn().unwrap())
}

fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A client of the node at `url`, once the node answers.
fn connect(url: &str, auth: &Auth) -> Client {
    wait_for("the node's RPC", || {
        let client = Client::new(url, auth.clone()).ok()?;
        client.get_block_count().is_ok().then_some(client)
    })
}

fn skip() -> bool {
    let skip = std::env::var_os("SKIP_DASHD_TESTS").is_some();
    if skip {
        eprintln!("Skipping dashd integration test (SKIP_DASHD_TESTS is set)");
    }
    skip
}

/// Runs the evo half on `node` as one of the masternodes of setup-dashd's network.
fn run_evo_half(node: &Path) {
    if skip() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut ctx = runtime.block_on(MasternodeTestContext::new_leaving_out(0)).unwrap();
    let index = ctx.left_out.unwrap();
    let home = tempfile::tempdir().unwrap();
    let (p2p_port, rpc_port) = (free_port(), free_port());
    let mut args = ctx.metadata.dashd_extra_args.clone();
    args.extend([
        format!("-masternodeblsprivkey={}", ctx.metadata.masternodes[index].bls_private_key),
        format!("-bind=127.0.0.1:{p2p_port}"),
        format!("-port={p2p_port}"),
        format!("-rpcport={rpc_port}"),
        format!("-connect=127.0.0.1:{}", ctx.controller.p2p_port()),
        format!("-mocktime={}", ctx.mocktime()),
        "-listen=1".into(),
        "-txindex=1".into(),
        "-whitelist=127.0.0.1".into(),
    ]);
    let _node = start(node, home.path(), &args);
    let url = format!("http://127.0.0.1:{rpc_port}");
    let auth = Auth::CookieFile(home.path().join("regtest/.cookie"));
    let client = connect(&url, &auth);
    let call = |method: &str, params: Value| -> Value {
        let reply = client.call(method, params.as_array().unwrap());
        reply.unwrap_or_else(|e| panic!("{method} {params}: {e}"))
    };

    // The controller, a v23.1, announces a spork to a v24 only when it is new.
    let controller = |method: &str, params: &[Value]| {
        ctx.controller.try_rpc_call(method, params).unwrap_or_else(|| panic!("{method}"))
    };
    let sporks = controller("spork", &["show".into()]);
    wait_for("the controller", || (call("getconnectioncount", json!([])) != 0).then_some(()));
    for (name, value) in sporks.as_object().unwrap() {
        controller("sporkupdate", &[name.as_str().into(), value.clone()]);
    }
    let dkg = "SPORK_17_QUORUM_DKG_ENABLED";
    wait_for("the sporks", || (call("spork", json!(["show"]))[dkg] == sporks[dkg]).then_some(()));
    while call("mnsync", json!(["status"]))["AssetName"] != "MASTERNODE_SYNC_FINISHED" {
        call("mnsync", json!(["next"]));
    }
    ctx.move_service(index, p2p_port);
    ctx.move_blocks(1);
    call("setmocktime", json!([ctx.mocktime()]));
    let tip = ctx.controller.get_best_block_hash();
    wait_for("the tip", || (client.get_best_block_hash().unwrap() == tip).then_some(()));
    wait_for("an active masternode", || {
        (call("masternode", json!(["status"]))["state"] == "READY").then_some(())
    });
    let pro_tx_hash = ctx.metadata.masternodes[index].pro_tx_hash.parse().unwrap();
    suite::run_evo_node(&url, auth, pro_tx_hash);
}

/// Starts `node` with a peer beside it, gives its wallet `main` a balance and runs the wallet half
/// on `testwallet`, a wallet with descriptors or a legacy one.
fn run_wallet_half(node: &Path, descriptors: bool) {
    if skip() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let (peer_port, rpc_port) = (free_port(), free_port());
    let peer_args = [format!("-port={peer_port}"), "-server=0".into(), "-disablewallet".into()];
    let _peer = start(&dashd(), &home.path().join("peer"), &peer_args);
    let datadir = home.path().join("node");
    let args = [
        format!("-rpcport={rpc_port}"),
        format!("-connect=127.0.0.1:{peer_port}"),
        "-txindex=1".into(),
        "-blockfilterindex=1".into(),
        "-fallbackfee=0.00001".into(),
    ];
    let _node = start(node, &datadir, &args);

    let url = format!("http://127.0.0.1:{rpc_port}");
    let auth = Auth::CookieFile(datadir.join("regtest/.cookie"));
    let client = connect(&url, &auth);
    for name in ["main", "testwallet"] {
        // With keys, not blank, no passphrase, no reuse of addresses, not loaded at the start.
        let params = json!([name, false, false, "", false, descriptors, false]);
        let _: Value = client.call("createwallet", params.as_array().unwrap()).unwrap();
    }
    let main = Client::new(&format!("{url}/wallet/main"), auth.clone()).unwrap();
    let address = main.get_new_address(None).unwrap().assume_checked();
    for _ in 0..11 {
        main.generate_to_address(10, &address).unwrap();
    }
    suite::run_wallet_node(&url, auth);
}

#[test]
fn the_wallet_half_passes_on_dashd() {
    run_wallet_half(&dashd(), true);
}

#[test]
fn the_wallet_half_passes_on_dashd_with_a_legacy_wallet() {
    run_wallet_half(&dashd(), false);
}

#[test]
fn the_wallet_half_passes_on_rdashd() {
    run_wallet_half(&rdashd(), true);
}

#[test]
fn the_evo_half_passes_on_dashd() {
    run_evo_half(&dashd());
}

#[test]
fn the_evo_half_passes_on_rdashd() {
    run_evo_half(&rdashd());
}
