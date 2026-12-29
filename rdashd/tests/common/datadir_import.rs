//! CH6a-4's sources and checks for `-importcoredatadir` (tests/datadir_import.rs and
//! tests/datadir_import_digest.rs): regtest sources the pinned dashd builds once per test process,
//! the checked-in fixture `data/ch6a4-mnehf`, a test-side source manifest (plan §2.4, M0), the
//! tip-state outputs, and readers for the import's report and journal.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bitcoin_hashes::sha256;
use serde_json::{Value, json};

use super::core_cache::copy_tree;
use super::net::NODE_ADDRESSES;
use super::*;

pub const REPORTED: &str = "Core datadir import: complete, report ";
const IMPORT_LINE: &str = "Core datadir import: ";

/// Every node of these tests runs offline.
pub const OFFLINE: [&str; 8] = [
    "-connect=0",
    "-dnsseed=0",
    "-fixedseeds=0",
    "-discover=0",
    "-listenonion=0",
    "-upnp=0",
    "-natpmp=0",
    "-disablewallet",
];

/// (i) and (iii) stay below DIP3 and V20, so they hold no evo state.
const NON_EVO: [&str; 3] =
    ["-dip3params=3000:3000", "-testactivationheight=v20@3000", "-testactivationheight=mn_rr@3000"];

pub const MAGIC: [u8; 4] = [0xfc, 0xc1, 0xb7, 0xdc];
const FICLONE: libc::c_ulong = 0x4004_9409;
const TREES: [&str; 5] = ["blocks", "chainstate", "evodb", "llmq", "indexes"];

/// Core's top-level files a dashd start rewrites, beside its debug.log.
// Core: init.cpp:373, :1706, :1963, :2245, :2253, :2262; addrdb.cpp:185, :200 at v24.0.3
pub const CORE_FLAT_FILES: [&str; 13] = [
    "debug.log",
    "dashd.pid",
    "peers.dat",
    "anchors.dat",
    "banlist.json",
    "fee_estimates.dat",
    "mempool.dat",
    "mncache.dat",
    "netfulfilled.dat",
    "governance.dat",
    "sporks.dat",
    "settings.json",
    ".cookie",
];

/// A stopped source: its base data directory, the arguments dashd and rdashd take, and what
/// dashd reported on it.
pub struct Fixture {
    pub base: PathBuf,
    /// The consensus arguments both binaries take.
    pub consensus: Vec<String>,
    /// What only dashd is given: `-fastprune` and `-tinyblk` only size its block files and their
    /// preallocation, `-persistmempool` is the capture's dashd-only setting, and none is a
    /// consensus argument.
    pub core_only: Vec<String>,
    /// What both take beyond the consensus arguments.
    pub both: Vec<String>,
    pub tip: String,
    /// The source's best block, chainstate `'B'`.
    pub best_block: String,
    pub state: Value,
    /// The source's `getchaintips`, or for (iii) that of its reindexed copy.
    pub tips: Value,
    /// Every block in the source's block files: hash and raw hex.
    pub blocks: Vec<(String, String)>,
    /// The raw hex of every block on either branch of a fork.
    pub forks: Vec<String>,
    /// The stopped source's manifest.
    pub m0: Manifest,
}

impl Fixture {
    fn new(base: &Path, consensus: Vec<String>, core_only: Vec<String>, both: Vec<String>) -> Self {
        Fixture {
            base: base.to_owned(),
            consensus,
            core_only,
            both,
            tip: String::new(),
            best_block: String::new(),
            state: Value::Null,
            tips: Value::Null,
            blocks: Vec::new(),
            forks: Vec::new(),
            m0: Manifest::new(),
        }
    }

    fn non_evo(base: &Path) -> Self {
        Fixture::new(
            base,
            NON_EVO.map(str::to_owned).to_vec(),
            vec!["-fastprune".to_owned()],
            Vec::new(),
        )
    }

    /// A source on regtest's own consensus arguments.
    pub fn plain(base: &Path) -> Self {
        Fixture::new(base, Vec::new(), Vec::new(), Vec::new())
    }

    pub fn core_args(&self) -> Vec<String> {
        [&OFFLINE.map(str::to_owned)[..], &self.consensus, &self.both, &self.core_only].concat()
    }

    pub fn our_args(&self) -> Vec<String> {
        [&OFFLINE.map(str::to_owned)[..], &self.consensus, &self.both].concat()
    }

    /// The active chain's hash at `height`.
    pub fn hash_at(&self, height: usize) -> &str {
        &self.blocks[height].0
    }
}

static SHARED: OnceLock<PathBuf> = OnceLock::new();

extern "C" fn remove_shared() {
    if let Some(dir) = SHARED.get() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// The process's source directory: in `DASHD_TEST_RETAIN_DIR`, kept, when that is set, else
/// under `TMPDIR`, removed as the process exits.
fn shared() -> &'static Path {
    SHARED.get_or_init(|| {
        let retain = std::env::var_os("DASHD_TEST_RETAIN_DIR").map(PathBuf::from);
        let parent = retain.clone().unwrap_or_else(std::env::temp_dir);
        private_dir(&parent);
        let dir =
            tempfile::Builder::new().prefix("ch6a4-sources-").tempdir_in(parent).unwrap().keep();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        if retain.is_none() {
            // SAFETY: registers a function that only removes the directory above.
            unsafe { libc::atexit(remove_shared) };
        }
        dir
    })
}

pub fn sha256_hex(path: &Path) -> String {
    hex(&sha256::Hash::hash(&std::fs::read(path).unwrap()).to_byte_array())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `binary` on regtest in `datadir` with `args` and `env`, started until init is done.
pub fn launch(
    binary: &Path,
    home: &Path,
    datadir: &Path,
    args: &[String],
    env: &[(&str, &str)],
) -> RpcNode {
    let (node, port) = start_on_free_port(datadir, free_port, |port| {
        let rpcport = format!("-rpcport={port}");
        let mut all = vec!["-printtoconsole=0", rpcport.as_str()];
        all.extend(args.iter().map(String::as_str));
        let mut cmd = regtest_on(binary, home, datadir, &all);
        cmd.envs(env.iter().copied());
        cmd
    });
    RpcNode {
        node,
        port,
        datadir: datadir.to_owned(),
    }
}

/// The pinned dashd every source and reference here runs: setup-dashd's cache, else a pinned
/// `DASHD_V24_PATH`. The cache comes first so that the O8 target's `DASHD_V24_PATH`, its oracle
/// build, is never run here.
pub fn pinned() -> PathBuf {
    static PINNED: OnceLock<PathBuf> = OnceLock::new();
    PINNED
        .get_or_init(|| {
            assert!(std::env::var_os("SKIP_DASHD_TESTS").is_none(), "unset SKIP_DASHD_TESTS");
            cached_dashd()
                .or_else(|| {
                    std::env::var_os("DASHD_V24_PATH").map(PathBuf::from).filter(|p| is_pinned(p))
                })
                .unwrap_or_else(|| {
                    panic!("dashd {CORE_VERSION} not found (contrib/setup-dashd.py)")
                })
        })
        .clone()
}

pub fn core(home: &Path, datadir: &Path, args: &[String]) -> RpcNode {
    launch(&pinned(), home, datadir, args, &[])
}

pub fn try_call(node: &RpcNode, method: &str, params: &str) -> Result<Value, Value> {
    let reply = node.call(method, params);
    let body: Value = serde_json::from_str(&reply.body)
        .unwrap_or_else(|e| panic!("{method}: {e}: {}", reply.body));
    if body["error"].is_null() {
        Ok(body["result"].clone())
    } else {
        Err(body["error"].clone())
    }
}

pub fn call(node: &RpcNode, method: &str, params: &str) -> Value {
    try_call(node, method, params).unwrap_or_else(|e| panic!("{method} {params}: {e}"))
}

/// `stop`, then a clean exit; either binary.
pub fn stop(node: RpcNode) {
    call(&node, "stop", "[]");
    let out = node.node.wait();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

pub fn best(node: &RpcNode) -> String {
    call(node, "getbestblockhash", "[]").as_str().unwrap().to_owned()
}

pub fn height(node: &RpcNode) -> u64 {
    call(node, "getblockcount", "[]").as_u64().unwrap()
}

pub fn generate(node: &RpcNode, n: u32, address: &str) -> Vec<String> {
    let hashes = call(node, "generatetoaddress", &format!("[{n},\"{address}\"]"));
    hashes.as_array().unwrap().iter().map(|h| h.as_str().unwrap().to_owned()).collect()
}

/// `submitblock`: accepted, as the tip or (`inconclusive`) on a branch with less work.
pub fn submit(node: &RpcNode, raw: &str) {
    let result = call(node, "submitblock", &format!("[\"{raw}\"]"));
    assert!(result.is_null() || result == "inconclusive", "submitblock: {result}");
}

pub fn raw_block(node: &RpcNode, hash: &str) -> String {
    call(node, "getblock", &format!("[\"{hash}\",0]")).as_str().unwrap().to_owned()
}

fn pick(v: &Value, keys: &[&str]) -> Value {
    Value::Object(keys.iter().map(|k| ((*k).to_owned(), v[*k].clone())).collect())
}

/// `protx list`'s entries without the `metaInfo` members named `*Elapsed`: they are `now - t`,
/// so two calls never agree (O8 §9.5, as `digest extract` drops them). The times they are taken
/// from stay.
fn without_elapsed(mut list: Value) -> Value {
    for entry in list.as_array_mut().into_iter().flatten() {
        if let Some(meta) = entry.get_mut("metaInfo").and_then(Value::as_object_mut) {
            meta.retain(|k, _| !k.ends_with("Elapsed"));
        }
    }
    list
}

/// The tip-state outputs (plan CH6a-4 step 2). `disk_size` is left out: it is the engine's own
/// estimate, not chain state.
pub fn tip_state(node: &RpcNode) -> Value {
    let outcome = |method: &str, params: &str| match try_call(node, method, params) {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    };
    let utxo = call(node, "gettxoutsetinfo", "[]");
    let muhash = call(node, "gettxoutsetinfo", "[\"muhash\"]");
    json!({
        "best": best(node),
        "count": height(node),
        "utxo": pick(&utxo, &["height", "bestblock", "txouts", "bogosize", "hash_serialized_2", "total_amount", "transactions"]),
        "muhash": pick(&muhash, &["height", "bestblock", "txouts", "bogosize", "muhash", "total_amount"]),
        "protx": without_elapsed(outcome("protx", "[\"list\",\"registered\",true]")),
        "quorums": outcome("quorum", "[\"list\"]"),
        "deployments": call(node, "getdeploymentinfo", "[]"),
    })
}

/// What signs a regtest spork: Core's functional tests' key for the default `-sporkaddr`.
pub const SPORK_KEY: &str = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";

/// Gives a source (run with [`SPORK_KEY`]) two bans, eight peers and two sporks: its
/// [`carried_state`].
pub fn add_carried_state(source: &RpcNode) -> Value {
    call(source, "setban", r#"["203.0.113.0/24","add",86400]"#);
    call(source, "setban", r#"["198.51.100.7","add",4102444800,true]"#);
    for i in 1..=8 {
        let added = call(source, "addpeeraddress", &format!(r#"["8.{i}.8.8",19899]"#));
        assert_eq!(added["success"], true, "{added}");
    }
    for spork in ["SPORK_2_INSTANTSEND_ENABLED", "SPORK_19_CHAINLOCKS_ENABLED"] {
        call(source, "sporkupdate", &format!("[\"{spork}\",0]"));
    }
    let state = carried_state(source);
    let len = |key: &str| state[key].as_array().unwrap().len();
    assert_eq!((len("bans"), len("peers")), (2, 8), "{state}");
    assert_eq!(state["sporks"]["SPORK_2_INSTANTSEND_ENABLED"], 0, "{state}");
    state
}

/// What an import carries besides the chain, as RPC shows it: the bans, the known addresses and
/// the sporks.
pub fn carried_state(node: &RpcNode) -> Value {
    let by_address = |method, params| {
        let mut rows = call(node, method, params).as_array().unwrap().clone();
        for row in &mut rows {
            // Counted from now.
            row.as_object_mut().unwrap().remove("time_remaining");
        }
        rows.sort_by_key(|r| r["address"].as_str().map(str::to_owned));
        rows
    };
    json!({
        "bans": by_address("listbanned", "[]"),
        "peers": by_address("getnodeaddresses", "[0]"),
        "sporks": call(node, "spork", "[\"show\"]"),
    })
}

/// The JSON paths at which `a` and `b` differ.
pub fn json_diff(a: &Value, b: &Value) -> Vec<String> {
    fn walk(path: String, a: &Value, b: &Value, out: &mut Vec<String>) {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    let (l, r) =
                        (x.get(k).unwrap_or(&Value::Null), y.get(k).unwrap_or(&Value::Null));
                    walk(format!("{path}.{k}"), l, r, out);
                }
            }
            (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
                for (i, (l, r)) in x.iter().zip(y).enumerate() {
                    walk(format!("{path}[{i}]"), l, r, out);
                }
            }
            _ if a != b => out.push(format!("{path}: {a} != {b}")),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(String::new(), a, b, &mut out);
    out
}

pub fn chain_tips(node: &RpcNode) -> Value {
    call(node, "getchaintips", "[]")
}

/// Exactly one `active` tip, and every other `valid-fork` below it.
pub fn assert_one_active(tips: &Value, what: &str) {
    let tips = tips.as_array().unwrap();
    let active: Vec<_> = tips.iter().filter(|t| t["status"] == "active").collect();
    assert_eq!(active.len(), 1, "{what}: source branch history {tips:?}");
    let top = active[0]["height"].as_u64().unwrap();
    for tip in tips.iter().filter(|t| t["status"] != "active") {
        assert_eq!(tip["status"], "valid-fork", "{what}: source branch history {tips:?}");
        assert!(tip["height"].as_u64().unwrap() < top, "{what}: source branch history {tips:?}");
    }
}

/// `tips` with each `valid-fork` as a reindex reports it, `valid-headers`.
pub fn as_reindexed(tips: &Value) -> Value {
    let mut tips = tips.clone();
    for tip in tips.as_array_mut().unwrap() {
        if tip["status"] == "valid-fork" {
            tip["status"] = json!("valid-headers");
        }
    }
    tips
}

fn log_binary(what: &str, args: &[String]) {
    let dashd = pinned();
    eprintln!("{what}: {} (sha256 {}) {}", dashd.display(), sha256_hex(&dashd), args.join(" "));
}

/// Every block of the active chain, hash and raw hex.
fn active_blocks(node: &RpcNode) -> Vec<(String, String)> {
    (0..=height(node))
        .map(|h| {
            let hash = call(node, "getblockhash", &format!("[{h}]")).as_str().unwrap().to_owned();
            let raw = raw_block(node, &hash);
            (hash, raw)
        })
        .collect()
}

/// (i): a non-evo chain of about 1100 blocks in `-fastprune` block files with two forks, each
/// made by a sibling dashd on a stopped copy whose longer branch the source takes by
/// `submitblock`.
pub fn stale_forks() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let root = shared().join("i");
        let base = fresh(&root);
        let mut fx = Fixture::non_evo(&base);
        let args = fx.core_args();
        log_binary("fixture (i)", &args);
        let mut source = core(&root, &base, &args);
        generate(&source, 100, NODE_ADDRESSES[0]);
        let mut stale = Vec::new();
        for (i, (lost, won)) in [(2, 3), (1, 2)].into_iter().enumerate() {
            if i == 1 {
                generate(&source, 200, NODE_ADDRESSES[0]);
            }
            stop(source);
            let sibling = root.join(format!("sibling{i}"));
            copy_tree(&base, &sibling);
            source = core(&root, &base, &args);
            let other = core(&root, &sibling, &args);
            for hash in generate(&source, lost, NODE_ADDRESSES[0]) {
                let raw = raw_block(&source, &hash);
                fx.forks.push(raw.clone());
                stale.push((hash, raw));
            }
            let branch = generate(&other, won, NODE_ADDRESSES[1]);
            for hash in &branch {
                let raw = raw_block(&other, hash);
                submit(&source, &raw);
                fx.forks.push(raw);
            }
            assert_eq!(&best(&source), branch.last().unwrap(), "fixture tip state");
            stop(other);
        }
        for _ in 0..8 {
            generate(&source, 100, NODE_ADDRESSES[0]);
        }
        fx.tips = chain_tips(&source);
        assert_one_active(&fx.tips, "fixture (i)");
        assert_eq!(fx.tips.as_array().unwrap().len(), 3, "fixture (i): source branch history");
        fx.tip = best(&source);
        fx.best_block = fx.tip.clone();
        fx.state = tip_state(&source);
        fx.blocks = active_blocks(&source);
        fx.blocks.extend(stale);
        stop(source);
        assert!(blk_files(&net(&base)).len() >= 3, "fixture (i): block files");
        fx.m0 = manifest(&net(&base));
        fx
    })
}

/// (iii): a `-fastprune` chain whose dashd is SIGKILLed after it leaves a block file it has not
/// recorded as its last ('l'), past the best block its chainstate last stored ('B'). The tip
/// state is that of dashd's `-reindex` of a copy: a `gettxoutsetinfo` before the kill would write
/// the chainstate (rpc/blockchain.cpp:1230 at v24.0.3) and so move 'B' and 'l'.
pub fn unclean_stop() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let root = shared().join("iii");
        let base = fresh(&root);
        let mut fx = Fixture::non_evo(&base);
        let mut args = fx.core_args();
        args.push("-debug=blockstorage".to_owned());
        log_binary("fixture (iii)", &args);
        let source = core(&root, &base, &args);
        for _ in 0..5 {
            generate(&source, 100, NODE_ADDRESSES[0]);
        }
        call(&source, "gettxoutsetinfo", "[]");
        fx.best_block = best(&source);
        let log = debug_log(&base);
        let mark = std::fs::metadata(&log).unwrap().len();
        let mut left = false;
        for _ in 0..2000 {
            generate(&source, 1, NODE_ADDRESSES[0]);
            if read_since(&log, Some(mark)).contains("Leaving block file") {
                left = true;
                break;
            }
        }
        assert!(left, "fixture (iii): a block file left");
        fx.tip = best(&source);
        let tips = chain_tips(&source);
        assert_one_active(&tips, "fixture (iii)");
        assert_eq!(tips.as_array().unwrap().len(), 1, "fixture (iii): source branch history");
        fx.blocks = active_blocks(&source);
        source.node.stop(libc::SIGKILL);
        fx.m0 = manifest(&net(&base));
        let copy = root.join("reindexed");
        copy_tree(&base, &copy);
        let mut reindex = fx.core_args();
        reindex.push("-reindex".to_owned());
        let core = core(&root, &copy, &reindex);
        wait_until("the reindexed copy reaches the source's tip", || best(&core) == fx.tip);
        fx.state = tip_state(&core);
        fx.tips = chain_tips(&core);
        stop(core);
        fx
    })
}

/// (ii), checked in: feature_mnehf.py's node0 at v24.0.3 (`data/ch6a4-mnehf/PROVENANCE.md`),
/// pinned by its SHA256SUMS.json. Its tip state is dashd's on a copy, restarted offline with
/// the fixture's consensus arguments.
pub fn mnehf() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/ch6a4-mnehf");
        let sums: BTreeMap<String, String> =
            serde_json::from_str(&read(&data.join("SHA256SUMS.json"))).unwrap();
        let relative = |root: &Path| -> BTreeMap<String, PathBuf> {
            let mut files = Vec::new();
            walk(root, &mut files);
            files
                .into_iter()
                .map(|p| (p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), p))
                .collect()
        };
        let mut found = relative(&data);
        found.remove("SHA256SUMS.json");
        for (name, sha) in &sums {
            let path =
                found.get(name).unwrap_or_else(|| panic!("fixture (ii) file missing: {name}"));
            assert_eq!(&sha256_hex(path), sha, "fixture (ii) sha256 of {name}");
        }
        let extra: Vec<&String> = found.keys().filter(|n| !sums.contains_key(*n)).collect();
        assert!(extra.is_empty(), "fixture (ii) files not in SHA256SUMS: {extra:?}");
        let tree = data.join("regtest");
        let meta: Value = serde_json::from_str(&read(&data.join("fixture.json"))).unwrap();
        let strings = |key: &str| -> Vec<String> {
            meta[key].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect()
        };
        let root = shared().join("ii");
        let base = fresh(&root);
        copy_tree(&tree, &net(&base));
        let copied: Vec<String> = relative(&base).into_keys().collect();
        let listed: Vec<&String> = sums.keys().filter(|n| n.starts_with("regtest/")).collect();
        assert_eq!(copied.iter().collect::<Vec<_>>(), listed, "fixture (ii) copied files");
        std::fs::write(net(&base).join(".lock"), b"").unwrap();
        let mut fx =
            Fixture::new(&base, strings("consensus"), strings("core_only"), strings("both"));
        fx.tip = meta["tip"].as_str().unwrap().to_owned();
        fx.best_block = fx.tip.clone();
        let copy = root.join("restarted");
        copy_tree(&base, &copy);
        let core = core(&root, &copy, &fx.core_args());
        assert_eq!(best(&core), fx.tip, "fixture (ii) tip");
        wait_until("the copy's indexes", || {
            call(&core, "getindexinfo", "[]")
                .as_object()
                .unwrap()
                .values()
                .all(|i| i["synced"] == json!(true))
        });
        fx.tips = chain_tips(&core);
        let tips = fx.tips.as_array().unwrap();
        assert!(
            tips.iter().all(|t| t["status"] == "active" || t["status"] == "valid-fork"),
            "fixture (ii): source branch history {tips:?}"
        );
        assert_one_active(&fx.tips, "fixture (ii)");
        fx.state = tip_state(&core);
        fx.blocks = active_blocks(&core);
        stop(core);
        fx.m0 = manifest(&net(&base));
        fx
    })
}

/// The checked-in `data/p6b2-rotation`: node0 of Core's `feature_llmq_rotation.py`, its DIP0024
/// rotation quorums mined, and the test's rejected block as a `valid-headers` branch. Checked as
/// [`mnehf`] is, except that the copy's chain tips must be the active tip and fixture.json's
/// `branches`, and that the checking dashd is the pinned `CORE_VERSION`, a different release from
/// the v24.0.2 that wrote the fixture.
pub fn rotation() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/p6b2-rotation");
        let sums: BTreeMap<String, String> =
            serde_json::from_str(&read(&data.join("SHA256SUMS.json"))).unwrap();
        let mut files = Vec::new();
        walk(&data, &mut files);
        let found: BTreeMap<String, PathBuf> = files
            .into_iter()
            .map(|p| (p.strip_prefix(&data).unwrap().to_string_lossy().into_owned(), p))
            .filter(|(name, _)| name != "SHA256SUMS.json")
            .collect();
        assert_eq!(
            found.keys().collect::<Vec<_>>(),
            sums.keys().collect::<Vec<_>>(),
            "rotation files"
        );
        for (name, sha) in &sums {
            assert_eq!(&sha256_hex(&found[name]), sha, "rotation sha256 of {name}");
        }
        let meta: Value = serde_json::from_str(&read(&data.join("fixture.json"))).unwrap();
        let strings = |key: &str| -> Vec<String> {
            meta[key].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect()
        };
        let root = shared().join("rotation");
        let base = fresh(&root);
        copy_tree(&data.join("regtest"), &net(&base));
        std::fs::write(net(&base).join(".lock"), b"").unwrap();
        let mut fx =
            Fixture::new(&base, strings("consensus"), strings("core_only"), strings("both"));
        fx.tip = meta["tip"].as_str().unwrap().to_owned();
        fx.best_block = fx.tip.clone();
        let copy = root.join("restarted");
        copy_tree(&base, &copy);
        let core = core(&root, &copy, &fx.core_args());
        assert_eq!(best(&core), fx.tip, "rotation tip");
        wait_until("the copy's indexes", || {
            call(&core, "getindexinfo", "[]")
                .as_object()
                .unwrap()
                .values()
                .all(|i| i["synced"] == json!(true))
        });
        fx.tips = chain_tips(&core);
        let mut branches: Vec<Value> = fx
            .tips
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["status"] != "active")
            .map(|t| json!({ "height": t["height"], "hash": t["hash"], "status": t["status"] }))
            .collect();
        branches.sort_by_key(|t| (t["height"].as_u64(), t["hash"].as_str().map(str::to_owned)));
        assert_eq!(Value::Array(branches), meta["branches"], "rotation branch history");
        fx.state = tip_state(&core);
        fx.blocks = active_blocks(&core);
        stop(core);
        fx.m0 = manifest(&net(&base));
        fx
    })
}

/// A source without blocks for the test to build a chain in.
pub fn empty(case: &str, consensus: Vec<String>) -> Fixture {
    Fixture::new(&fresh(&shared().join(case)), consensus, Vec::new(), Vec::new())
}

/// A copy of the regtest datadir `from`, which an older dashd wrote, opened and closed once with
/// the pinned one. Only its tip is recorded.
pub fn opened(case: &str, from: &Path, consensus: Vec<String>) -> Fixture {
    let mut fx = empty(case, consensus);
    let base = fx.base.clone();
    copy_tree(&net(from), &net(&base));
    // dashd cuts a long log at its start, and `core` reads only what follows the old length.
    std::fs::write(debug_log(&base), "").unwrap();
    let source = core(base.parent().unwrap(), &base, &fx.core_args());
    fx.tip = best(&source);
    fx.best_block = fx.tip.clone();
    stop(source);
    fx
}

/// `root` emptied, as a failed init leaves it, with an empty private `src`: the fixture's base.
fn fresh(root: &Path) -> PathBuf {
    if root.exists() {
        std::fs::remove_dir_all(root).unwrap();
    }
    let base = root.join("src");
    private_dir(&base);
    base
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// A copy of `fx`'s stopped source in `home`, its contents asserted equal to the fixture's: its
/// base data directory.
pub fn source_copy(fx: &Fixture, home: &Path) -> PathBuf {
    let base = home.join("src");
    copy_tree(&fx.base, &base);
    let contents = |m: &Manifest| -> Vec<(PathBuf, u64, Option<String>)> {
        m.iter().map(|(p, e)| (p.clone(), e.size, e.sha.clone())).collect()
    };
    assert_eq!(contents(&manifest(&net(&base))), contents(&fx.m0), "source copy manifest");
    base
}

/// rdashd with `-importcoredatadir=<base>`, `fx`'s arguments, `extra` and `env`, until it logs
/// the import's outcome: `complete`, at `fx`'s tip.
pub fn import(
    home: &Path,
    dest: &Path,
    base: &Path,
    fx: &Fixture,
    extra: &[&str],
    env: &[(&str, &str)],
) -> RpcNode {
    import_within(home, dest, base, fx, extra, env, PATIENCE)
}

/// [`import`], waiting up to `patience` for the outcome.
pub fn import_within(
    home: &Path,
    dest: &Path,
    base: &Path,
    fx: &Fixture,
    extra: &[&str],
    env: &[(&str, &str)],
    patience: std::time::Duration,
) -> RpcNode {
    let mut args = fx.our_args();
    args.push(format!("-importcoredatadir={}", base.display()));
    args.extend(extra.iter().map(|a| (*a).to_owned()));
    let node = launch(Path::new(RDASHD), home, dest, &args, env);
    let line = wait_line_within(dest, 0, patience);
    assert!(line.contains(REPORTED), "the import completes: {line}");
    assert_eq!(best(&node), fx.tip, "fixture tip state");
    node
}

/// The first import outcome line the debug log gained past `from` bytes.
pub fn wait_line(dest: &Path, from: usize) -> String {
    wait_line_within(dest, from, PATIENCE)
}

fn wait_line_within(dest: &Path, from: usize, patience: std::time::Duration) -> String {
    let log = debug_log(dest);
    let end = std::time::Instant::now() + patience;
    loop {
        let line = read(&log).get(from..).and_then(|new| {
            new.lines()
                .find(|l| l.contains(IMPORT_LINE) && l.contains(", report "))
                .map(str::to_owned)
        });
        if let Some(line) = line {
            return line;
        }
        assert!(std::time::Instant::now() < end, "timed out waiting for the import's outcome");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// A start without the flag that resumes the import: it reports `complete` at `fx`'s tip.
pub fn resumed(home: &Path, dest: &Path, fx: &Fixture) -> RpcNode {
    let from = std::fs::metadata(debug_log(dest)).map_or(0, |m| m.len() as usize);
    let node = launch(Path::new(RDASHD), home, dest, &fx.our_args(), &[]);
    let line = wait_line(dest, from);
    assert!(line.contains(REPORTED), "the resumed import completes: {line}");
    wait_until("the resumed node reaches the source's tip", || best(&node) == fx.tip);
    node
}

pub fn report(dest: &Path) -> Value {
    serde_json::from_str(&read(&net(dest).join("import-report.json"))).unwrap()
}

/// The import's `files[]`: block file number and placement method.
pub fn methods(report: &Value) -> BTreeMap<u32, String> {
    report["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                blk_number(f["file"].as_str().unwrap()).unwrap(),
                f["method"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// The last durable phase in the import's journal: `CH6AJ1`, then records of length, header crc
/// (of the length and the phase byte), payload with its phase byte first and payload crc. The
/// records end where one is short or fails either crc, as at a torn tail.
pub fn journal_phase(dest: &Path) -> Option<u8> {
    let raw = std::fs::read(net(dest).join("import-staging/JOURNAL")).unwrap();
    assert!(raw.starts_with(b"CH6AJ1"), "the import journal");
    let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let (mut at, mut last) = (6, None);
    while at + 12 <= raw.len() {
        let len = word(at) as usize;
        if len == 0 || at + 12 + len > raw.len() {
            break;
        }
        let head = [&raw[at..at + 4], &raw[at + 8..at + 9]].concat();
        let payload = &raw[at + 8..at + 8 + len];
        if word(at + 4) != masked_crc32c(&head) || word(at + 8 + len) != masked_crc32c(payload) {
            break;
        }
        last = Some(raw[at + 8]);
        at += 12 + len;
    }
    last
}

/// LevelDB's masked crc32c (Castagnoli), as the import's journal records carry it.
fn masked_crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}

pub const REINDEX_ARMED: u8 = 4;
pub const REPORTED_PHASE: u8 = 5;

/// FICLONE of `from` onto `to`: whether it worked.
pub fn ficlone(from: &File, to: &File) -> bool {
    // SAFETY: FICLONE between two open files.
    unsafe { libc::ioctl(to.as_raw_fd(), FICLONE as _, from.as_raw_fd()) == 0 }
}

/// Whether FICLONE works in `dir`.
pub fn reflinks(dir: &Path) -> bool {
    let (a, b) = (dir.join(".ficlone-a"), dir.join(".ficlone-b"));
    std::fs::write(&a, [7u8; 4096]).unwrap();
    let (src, dst) = (File::open(&a).unwrap(), File::create(&b).unwrap());
    let ok = ficlone(&src, &dst);
    drop((src, dst));
    std::fs::remove_file(&a).unwrap();
    std::fs::remove_file(&b).unwrap();
    ok
}

fn blk_number(name: &str) -> Option<u32> {
    name.strip_prefix("blk")?.strip_suffix(".dat")?.parse().ok()
}

/// The network directory's block files by number.
pub fn blk_files(net: &Path) -> BTreeMap<u32, PathBuf> {
    std::fs::read_dir(net.join("blocks"))
        .unwrap()
        .filter_map(|e| {
            let path = e.unwrap().path();
            Some((blk_number(path.file_name()?.to_str()?)?, path))
        })
        .collect()
}

/// The records of a block (`undo` false) or undo file: their byte ranges, from the magic to the
/// record's end (an undo record ends with its 32-byte checksum).
pub fn records(data: &[u8], undo: bool) -> Vec<std::ops::Range<usize>> {
    let (mut at, mut out) = (0, Vec::new());
    while at + 8 <= data.len() && data[at..at + 4] == MAGIC {
        let size = u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap()) as usize;
        let end = at
            + 8
            + size
            + if undo {
                32
            } else {
                0
            };
        if end > data.len() {
            break;
        }
        out.push(at..end);
        at = end;
    }
    out
}

/// The highest block file holding a block of a fork.
pub fn last_fork_file(fx: &Fixture, net: &Path) -> u32 {
    let forks: Vec<Vec<u8>> = fx.forks.iter().map(|h| parse_hex(h)).collect();
    let mut last = None;
    for (n, path) in blk_files(net) {
        let data = std::fs::read(path).unwrap();
        if records(&data, false)
            .iter()
            .any(|r| forks.iter().any(|f| data[r.start + 8..r.end] == f[..]))
        {
            last = Some(n);
        }
    }
    last.expect("a fork's block in the block files")
}

pub fn parse_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// One manifest entry (plan §2.4); `.lock` is never opened, so it has no hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub size: u64,
    pub mtime: (i64, i64),
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub sha: Option<String>,
}

pub type Manifest = BTreeMap<PathBuf, Entry>;

/// The source manifest of the network directory `net`: its trees `blocks/` (with `index/`),
/// `chainstate/`, `evodb/`, `llmq/` and `indexes/`, and every top-level regular file.
pub fn manifest(net: &Path) -> Manifest {
    let mut out = Manifest::new();
    for entry in std::fs::read_dir(net).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if meta.is_file() {
            out.insert(PathBuf::from(&name), entry_of(&path, name != ".lock"));
        } else if meta.is_dir() && TREES.contains(&name.as_str()) {
            let mut files = Vec::new();
            walk(&path, &mut files);
            for file in files {
                out.insert(file.strip_prefix(net).unwrap().to_owned(), entry_of(&file, true));
            }
        }
    }
    out
}

fn entry_of(path: &Path, hash: bool) -> Entry {
    let meta = std::fs::symlink_metadata(path).unwrap();
    Entry {
        size: meta.len(),
        mtime: (meta.mtime(), meta.mtime_nsec()),
        dev: meta.dev(),
        ino: meta.ino(),
        nlink: meta.nlink(),
        sha: hash.then(|| sha256_hex(path)),
    }
}

/// The destination block files' links to each inode.
fn links(dests: &[&Path]) -> BTreeMap<(u64, u64), u64> {
    let mut out = BTreeMap::new();
    for dest in dests {
        for path in blk_files(&net(dest)).into_values() {
            let meta = std::fs::symlink_metadata(path).unwrap();
            *out.entry((meta.dev(), meta.ino())).or_default() += 1;
        }
    }
    out
}

/// M0 still holds on the source network directory `src`, under the live rule: every entry is
/// equal but for `nlink`, which is M0's plus the destinations' block files on its inode.
pub fn assert_m0(src: &Path, m0: &Manifest, dests: &[&Path]) {
    let now = manifest(src);
    assert_eq!(now.keys().collect::<Vec<_>>(), m0.keys().collect::<Vec<_>>(), "source manifest");
    let live = links(dests);
    for (path, was) in m0 {
        let mut want = was.clone();
        want.nlink += live.get(&(was.dev, was.ino)).copied().unwrap_or(0);
        assert_eq!(now[path], want, "source manifest {}", path.display());
    }
}

/// Every source block file the import hardlinked has M0's (st_dev, st_ino) and sha256 still.
pub fn assert_linked_unchanged(src: &Path, m0: &Manifest, report: &Value) -> usize {
    let mut linked = 0;
    for (n, method) in methods(report) {
        if method != "hardlink" {
            continue;
        }
        let rel = PathBuf::from(format!("blocks/blk{n:05}.dat"));
        let was = &m0[&rel];
        let now = entry_of(&src.join(&rel), true);
        assert_eq!(
            (now.dev, now.ino, &now.sha),
            (was.dev, was.ino, &was.sha),
            "linked source file {n}"
        );
        linked += 1;
    }
    linked
}

/// The bytes of the source's block and undo files now.
pub fn block_bytes(src: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(src.join("blocks")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            out.insert(path.strip_prefix(src).unwrap().to_owned(), std::fs::read(&path).unwrap());
        }
    }
    out
}

/// What under the network directory `net` [`manifest`] leaves out: every directory outside its
/// trees (in `blocks/`, any but `index/`) with all it holds, a regular file there with its
/// sha256, and every symlink or other non-regular file.
pub fn outside_trees(net: &Path) -> BTreeMap<PathBuf, String> {
    let (mut out, mut dirs) = (BTreeMap::new(), vec![(PathBuf::new(), true)]);
    while let Some((dir, in_tree)) = dirs.pop() {
        for entry in std::fs::read_dir(net.join(&dir)).unwrap() {
            let entry = entry.unwrap();
            let (path, kind) = (dir.join(entry.file_name()), entry.file_type().unwrap());
            if kind.is_dir() {
                let tree = in_tree
                    && match path.strip_prefix("blocks") {
                        Ok(rest) => rest.as_os_str().is_empty() || rest.starts_with("index"),
                        Err(_) => TREES.iter().any(|t| path.starts_with(t)),
                    };
                if !tree {
                    out.insert(path.clone(), "directory".to_owned());
                }
                dirs.push((path, tree));
            } else if !kind.is_file() {
                let what = if kind.is_symlink() {
                    "symlink"
                } else {
                    "not a regular file"
                };
                out.insert(path, what.to_owned());
            } else if !in_tree {
                let sha = sha256_hex(&net.join(&path));
                out.insert(path, format!("file {sha}"));
            }
        }
    }
    out
}

/// After a dashd run on the source network directory `src`, its changes since M0 (`m0`, with the
/// block and undo bytes `before`) are confined to the tail of its block and undo files, its
/// databases and Core's own top-level files. A block or undo file may grow, or be cut back no
/// lower than the end of its last record at M0, and every record it held at M0 is byte-equal.
/// What lies outside the trees is as it was at M0 (`outside`), with nothing added.
// Core: node/blockstorage.cpp:700-702, :780-787, :795; flatfile.cpp:82-89 at v24.0.3
pub fn assert_confined(
    src: &Path,
    m0: &Manifest,
    before: &BTreeMap<PathBuf, Vec<u8>>,
    outside: &BTreeMap<PathBuf, String>,
) {
    assert_eq!(&outside_trees(src), outside, "source manifest: outside the trees");
    let now = manifest(src);
    let paths: std::collections::BTreeSet<&PathBuf> = m0.keys().chain(now.keys()).collect();
    for path in paths {
        let name = path.to_string_lossy();
        let file = path.file_name().unwrap().to_string_lossy();
        let top = path.components().count() == 1;
        let in_blocks = path.parent() == Some(Path::new("blocks"));
        if (top && CORE_FLAT_FILES.contains(&file.as_ref()))
            || (!top && !path.starts_with("blocks"))
            || path.starts_with("blocks/index")
        {
            continue;
        }
        let undo = file.starts_with("rev");
        if in_blocks && (file.starts_with("blk") || undo) {
            let Some(old) = before.get(path) else {
                assert!(!m0.contains_key(path), "source manifest {name}");
                continue;
            };
            let data = std::fs::read(src.join(path)).unwrap();
            let end = records(old, undo).last().map_or(0, |r| r.end);
            assert!(data.len() >= end, "source tail: {name} cut to {} below {end}", data.len());
            let changed: Vec<_> = records(old, undo)
                .into_iter()
                .filter(|r| data[r.clone()] != old[r.clone()])
                .collect();
            assert!(changed.is_empty(), "source record ranges: {name} {changed:?}");
            continue;
        }
        assert_eq!(now.get(path), m0.get(path), "source manifest {name}");
    }
}

const REPORT_SCRIPT: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../dash-coreimport/scripts/source-report.py");

/// How long the import of a chain may take.
pub const IMPORT_PATIENCE: std::time::Duration = std::time::Duration::from_secs(1_200);

/// The report the script collects from `source`, which it then stops, in `out`.
fn collect(source: RpcNode, out: &Path) -> Vec<u8> {
    let run = Command::new("python3")
        .args(["-I", REPORT_SCRIPT, "--stop", "--out"])
        .arg(out)
        .arg("--")
        .arg(pinned().with_file_name("dash-cli"))
        .arg("-regtest")
        .arg(format!("-datadir={}", source.datadir.display()))
        .arg(format!("-rpcport={}", source.port))
        .output()
        .unwrap();
    assert!(run.status.success(), "source-report.py: {}", stderr(&run));
    let stopped = source.node.wait();
    assert_eq!(stopped.status.code(), Some(0), "{}", stderr(&stopped));
    std::fs::read(out).unwrap()
}

/// CH6b's source: a stopped dashd and what it reported.
pub struct ReportedSource {
    pub home: RetainedHome,
    pub base: PathBuf,
    /// Its network directory.
    pub net: PathBuf,
    pub report: Vec<u8>,
    /// The report's file.
    pub file: PathBuf,
}

/// Opens and closes a copy of `fx`'s source with the pinned dashd.
pub fn reported_source(fx: &Fixture, case: &str) -> ReportedSource {
    let home = RetainedHome::new(&format!("ch6b-{case}-"));
    let base = home.path().join("src");
    copy_tree(&fx.base, &base);
    let source = core(home.path(), &base, &fx.core_args());
    assert_eq!(best(&source), fx.tip, "{case}: the source's tip");
    let file = home.path().join("source-report.json");
    ReportedSource {
        report: collect(source, &file),
        net: net(&base),
        home,
        base,
        file,
    }
}

impl ReportedSource {
    /// The options of a fast import with the report in `file`.
    pub fn options(file: &Path) -> [String; 2] {
        ["-importmode=fast".to_owned(), format!("-importsourcereport={}", file.display())]
    }

    /// An import into `dest` in the source's home, completed and stopped: its data directory.
    fn imported(&self, fx: &Fixture, dest: &str, options: &[String]) -> PathBuf {
        let dest = self.home.path().join(dest);
        private_dir(&dest);
        // Regtest walks the whole block index at each block by default: most of a long import's
        // time.
        let mut all = vec!["-checkblockindex=0"];
        all.extend(options.iter().map(String::as_str));
        let home = self.home.path();
        stop(import_within(home, &dest, &self.base, fx, &all, &[], IMPORT_PATIENCE));
        dest
    }

    /// The data directory of a safe import.
    pub fn safe(&self, fx: &Fixture) -> PathBuf {
        self.imported(fx, "safe", &[])
    }

    /// The data directory of a fast import.
    pub fn fast(&self, fx: &Fixture) -> PathBuf {
        let m0 = manifest(&self.net);
        let dest = self.imported(fx, "fast", &Self::options(&self.file));
        assert_m0(&self.net, &m0, &[]);
        let report = report(&dest);
        assert_eq!(report["import_mode"], "fast");
        let trusted: Vec<_> =
            report["trusted"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert!(!net(&dest).join("import-staging/core").exists());
        let log = read(&debug_log(&dest));
        assert!(log.contains("Core datadir import: transcoded the chainstate at block"), "{log}");
        assert!(log.contains("without checking the blocks again"), "{log}");
        assert!(!log.contains("Reindexing"), "{log}");
        assert!(log.contains(&format!("a reindex's checks: {}\n", trusted.join("; "))), "{log}");
        dest
    }
}
