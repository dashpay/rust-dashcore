"""dash-spv's cells: header sync (against dashd), filter sync, startup and the mobile library's size.

Until the Rust full node exists, `--impl rust` here runs dash-spv-bench (the
dash-spv SPV client) against the same localhost seed, so the one sync stage
both implement — downloading and validating the header chain — is compared
like for like. dash-spv's later stages (filter headers, filters, masternode
lists) are recorded as Rust-only information.

spv-filters-* and spv-startup-* run dash-spv-bench alone, on the mobile runtime with a watch-only wallet: a
whole filter sync from the same seeds, and a start without a network on the store such a sync left.
"""

import contextlib
import fcntl
import functools
import json
import os
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timezone

from .. import paths, results
from .. import proc as procmod
from ..impls import (
    CHAIN_LABEL,
    RPC_PASSWORD,
    RPC_USER,
    Node,
    NodeConfig,
    child_pid,
    clone_datadir,
    finish_tool,
    free_port,
    make_impl,
    sha256_file,
    spawn,
)
from ..proc import read_proc
from ..rpc import RpcError
from . import common, scenario

METRICS = {
    "header_sync_s": "Process spawn until the full header chain of the local seed is synced and validated "
                     "(dashd: getblockchaininfo.headers == seed height, polled every 0.1 s; dash-spv: spawn to "
                     "its first log line plus its BlockHeaderSyncComplete time). Empty storage, seed pinned to "
                     "the aux slice. Statistic: median over `reps`.",
    "headers_per_s": "seed height / header_sync_s (information).",
    "peak_rss_mib": "Information only: dashd is read when headers finish, dash-spv after its whole sync.",
    "spv_filter_headers_s / spv_filters_s / spv_total_s": "dash-spv only: later sync stages (information).",
}


def ensure_filter_index(ctx, chain):
    """Build the BIP157 filter index once (hours on mainnet) on a clone, then copy it into the master seed."""
    master = paths.writable(common.seed_datadir(chain), "seed (filter index)")
    marker = os.path.join(master, "bench-filterindex.done")
    with open(os.path.join(master, ".bench-filterindex.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.path.exists(marker):
            return
        ctx.log(f"building the block filter index for {master} (one-time)")
        work = os.path.join(ctx.run_dir, "filterindex-datadir")
        clone_datadir(master, work)
        cfg = NodeConfig(chain=chain, datadir=work, connect=["0"], txindex=True, blockfilterindex=True,
                         dbcache_mib=4096)
        dashd = make_impl("dashd", ctx.args)
        with Node(dashd, cfg, cpu_slice=ctx.aux_slice,
                  stdout_path=os.path.join(ctx.run_dir, "filterindex-stdout.log")) as node:
            node.wait_ready(3600)
            while not node.rpc.getindexinfo().get("basic block filter index", {}).get("synced"):
                time.sleep(30)
        rel = os.path.relpath(os.path.join(dashd.chain_dir(cfg), "indexes", "blockfilter"), work)
        shutil.copytree(os.path.join(work, rel), os.path.join(master, rel), dirs_exist_ok=True)
        paths.safe_rmtree(work, "filter index work datadir")
        open(marker, "w").close()


def dashd_header_sync(ctx, chain, seed_addr, target):
    cfg = NodeConfig(chain=chain, datadir=os.path.join(ctx.run_dir, "dashd-datadir"), connect=seed_addr.split(","),
                     txindex=False, dbcache_mib=ctx.args.dbcache)
    try:
        with Node(ctx.impl, cfg, cpu_slice=ctx.node_slice) as node:
            node.wait_ready()
            while node.rpc.getblockchaininfo()["headers"] < target:
                time.sleep(0.1)
            t = time.monotonic() - node.t_spawn
            rss = read_proc(node.pid)["hwm_mib"]
    finally:
        paths.safe_rmtree(cfg.datadir, "datadir")
    return {"header_sync_s": t, "peak_rss_mib": rss}


CLOCK_STEP_S = 0.05  # wall and monotonic time may differ by this much over a run


def clocks():
    return time.time(), time.monotonic()


def run_bench(ctx, binary, chain, out_dir, timeout, wrap=(), anon=None, **bench_env):
    """Runs dash-spv-bench once: (spawn time, exit code, its summary.txt as a dict). Its times from spawn are wall
    clock readings of two processes, so a run during which that clock was stepped is refused. RUST_LOG could drop
    the log line that `startup_offset` reads. `anon`, an AnonMemory, watches a run that `wrap` wraps."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("BENCH_") and k != "RUST_LOG"}
    env.update(BENCH_MODE=CHAIN_LABEL[chain], **bench_env)
    with open(os.path.join(ctx.run_dir, "spv-stdout.log"), "ab") as out:
        spawned = clocks()
        p, cg = spawn(list(wrap) + [binary], ctx.node_slice, env=env, stdout=out, stderr=subprocess.STDOUT,
                      stdin=subprocess.DEVNULL)
        try:
            with anon.watching(lambda: child_pid(p.pid)) if anon else contextlib.nullcontext():
                p.wait(timeout=timeout)
            wall, mono = (end - start for start, end in zip(spawned, clocks(), strict=True))
        finally:
            finish_tool(p, cg)
    if abs(wall - mono) > CLOCK_STEP_S:
        raise RuntimeError(f"the wall clock was stepped by {wall - mono:+.3f} s during the run: it cannot be timed")
    summary = {}
    with contextlib.suppress(FileNotFoundError), open(os.path.join(out_dir, "summary.txt")) as f:
        summary = parse_kv(f.read(), ":")
    return spawned[0], p.returncode, summary


def summary_secs(summary, key):
    return int(summary[key]) / 1000 if summary.get(key, "").isdigit() else None


def startup_offset(out_dir, spawn_wall):
    """The time from spawn to dash-spv-bench's first log line, where its own clock starts: before the wallets, the
    storage and the client."""
    first_log = first_log_time(os.path.join(out_dir, "run.log"))
    if first_log is None:
        raise RuntimeError("no timestamp in dash-spv's run.log: cannot time it from spawn")
    if first_log < spawn_wall:
        raise RuntimeError(f"dash-spv's first log line is {spawn_wall - first_log:.3f} s older than its spawn")
    return first_log - spawn_wall


def spv_header_sync(ctx, chain, seed_addr, binary):
    storage = os.path.join(ctx.run_dir, "spv-storage")
    try:
        spawn_wall, _, summary = run_bench(ctx, binary, chain, storage, 3600, BENCH_PEERS=seed_addr,
                                           BENCH_STORAGE_DIR=storage)
        secs = functools.partial(summary_secs, summary)
        if secs("block_headers_ms") is None:
            raise RuntimeError(f"dash-spv did not finish header sync: {summary}")
        offset = startup_offset(storage, spawn_wall)
    finally:
        paths.safe_rmtree(storage, "dash-spv storage")
    return {"header_sync_s": offset + secs("block_headers_ms"), "startup_offset_s": offset,
            "peak_rss_mib": float(summary.get("peak_rss_mib") or 0) or None,
            "spv_filter_headers_s": secs("filter_headers_ms"), "spv_filters_s": secs("filters_ms"),
            "spv_total_s": secs("total_ms")}


def first_log_time(path):
    """Timestamp of the first tracing line (RFC 3339, UTC) in dash-spv's run.log."""
    try:
        with open(path) as f:
            for line in f:
                tok = line.split(" ", 1)[0].rstrip("Z")
                try:
                    return datetime.fromisoformat(tok).replace(tzinfo=timezone.utc).timestamp()
                except ValueError:
                    continue
    except OSError:
        pass
    return None


def rust_bench(ctx):
    """The dash-spv-bench binary to run, recorded as the result's implementation."""
    binary = ctx.args.rust_bench_bin or os.path.join(paths.REPO_ROOT, "target", "release", "dash-spv-bench")
    if not os.path.exists(binary):
        raise SystemExit(f"{binary} missing: cargo build --release -p dash-spv-bench")
    rev = subprocess.run(["git", "-C", paths.REPO_ROOT, "rev-parse", "HEAD"], capture_output=True,
                         text=True).stdout.strip()
    version = f"{binary}, harness @ {rev}" if ctx.args.rust_bench_bin else f"dash-spv-bench @ {rev}"
    ctx.result.doc["impl"] = {"impl": ctx.args.impl, "daemon": binary, "sha256": sha256_file(binary),
                              "version": version}
    return binary


@contextlib.contextmanager
def filter_seeds(ctx, chain):
    """The local seeds with their filter index loaded: (their addresses, the seed height)."""
    meta = common.datadir_meta(common.seed_datadir(chain))
    ensure_filter_index(ctx, chain)
    with common.seeds(ctx, chain, ctx.args.seeds, blockfilterindex=True) as seeds:
        target = seeds[0].rpc.getblockcount()
        deadline = time.monotonic() + 600
        while not all(x.rpc.getindexinfo().get("basic block filter index", {}).get("synced") for x in seeds):
            if time.monotonic() > deadline:  # the index is already built; this only waits for it to load
                raise TimeoutError("seed's block filter index did not load")
            time.sleep(1)
        ctx.result.doc["params"]["seed"] = {"height": target, "tip": seeds[0].rpc.getbestblockhash(),
                                            "count": len(seeds), **meta}
        yield ",".join(f"127.0.0.1:{x.cfg.p2pport}" for x in seeds), target


def run_spv(ctx, chain):
    a, r = ctx.args, ctx.result
    binary = rust_bench(ctx) if a.impl == "rust" else None
    runs = []
    with filter_seeds(ctx, chain) as (seed_addr, target):
        common.barrier(ctx, "start")
        for i in range(a.reps):
            common.drop_caches(ctx)
            out = (spv_header_sync(ctx, chain, seed_addr, binary) if binary
                   else dashd_header_sync(ctx, chain, seed_addr, target))
            ctx.log(f"  rep {i}: {out}")
            runs.append(out)
    r.metric("header_sync_s", [x["header_sync_s"] for x in runs], "s", definition=METRICS["header_sync_s"])
    r.metric("headers_per_s", [target / x["header_sync_s"] for x in runs], "headers/s", better="higher",
             gate=False, definition=METRICS["headers_per_s"])
    r.metric("peak_rss_mib", [x["peak_rss_mib"] for x in runs], "MiB", gate=False,
             definition=METRICS["peak_rss_mib"])
    for k in ("spv_filter_headers_s", "spv_filters_s", "spv_total_s", "startup_offset_s"):
        if any(x.get(k) for x in runs):
            r.metric(k, [x.get(k) for x in runs], "s", gate=False,
                     definition=METRICS["spv_filter_headers_s / spv_filters_s / spv_total_s"])


for _chain in ("main", "test"):
    scenario(f"spv-headers-{CHAIN_LABEL[_chain]}", "sync",
             f"Header-chain sync from a local {CHAIN_LABEL[_chain]} seed: dashd vs dash-spv (--impl rust)",
             metrics=METRICS, defaults={"reps": 5, "dbcache": 1024, "seeds": 4}, required={"header_sync_s"},
             accepts=("rust_bench_bin", "drop_caches"),
             )(functools.partial(run_spv, chain=_chain))


FILTER_METRICS = {
    "filters_sync_s": "Process spawn until dash-spv's FiltersSyncComplete: headers, filter headers, every filter "
                      "from the wallet's start and the matched blocks. dash-spv-bench on the mobile runtime (2 "
                      "workers, 2 blocking threads), empty storage, watch-only BIP44 account-0 wallet, local seeds "
                      "pinned to the aux slice. Without a birth height, testnet starts at the newest qualifying "
                      "checkpoint rather than genesis. Statistic: median over `reps`.",
    "filter_headers_sync_s": "Process spawn until FilterHeadersSyncComplete (information).",
    "spv_total_s": "Process spawn until SyncComplete, masternode sync included (information).",
    "synced_rss_mib": "VmRSS 30 s after SyncComplete (information).",
    "peak_rss_mib": "VmHWM at the end of the run (information).",
    "fixture_bytes": "--keep-fixture: allocated bytes of the kept store.",
}
STARTUP_METRICS = {
    "startup_s": "Process spawn until the client's run() returned: store open, chain loaded, managers started. "
                 "dash-spv-bench on the mobile runtime over a copy of the store a spv-filters run kept, without a "
                 "network, a fresh watch-only wallet born at the store's tip. Warm by design: the copy is read "
                 "through before the spawn, outside the clock. An app's start also loads its address book and its "
                 "wallet's history, and what the started tasks do once run() returned is not in it. Statistic: "
                 "median over `reps`.",
    "idle_rss_mib": "VmRSS 30 s after ready (information).",
    "peak_rss_mib": "VmHWM at the end of the run (information).",
}
# m/44'/coin'/0' of BIP39's all-"abandon" test mnemonic, as key-wallet-manager's import test has them.
WALLET_XPUB = {
    "main": "xpub6CYEjsU6zPM3sADS2ubu2aZeGxCm3C5KabkCpo4rkNbXGAH9M7rRUJ4E5CKiyUddmRzrSCopPzisTBrXkfCD4o577XKM9mzyZtP1"
            "Xdbizyk",
    "test": "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaP"
            "CdXpoba",
}
WALLET_XPUB["regtest"] = WALLET_XPUB["test"]
SYNC_TIMEOUT_S = 2 * 3600
STARTUP_TIMEOUT_S = 600
IDLE_S = 30
STORE_FLOOR_GIB = 220  # a store copy leaves this much free (DEC-1713 condition d)


def store_fixture(chain):
    return paths.data_dir("workloads", f"spv-store-{chain}")


@contextlib.contextmanager
def fixture_lock(chain, how):
    """Held shared while the chain's fixture is copied, exclusive while it is replaced."""
    path = paths.writable(store_fixture(chain) + ".fixture-lock", "store fixture lock")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as lock:
        fcntl.flock(lock, how)
        yield


def copy_store(src, dst):
    """Copies a closed dash-spv store, reflinked where the filesystem can. Its lock file sits beside the directory,
    so it is never copied. Refuses anything but files and directories, and a copy that would pass the floor."""
    paths.not_protected(src, "store copy source")
    paths.writable(dst, "store copy")
    if os.path.lexists(dst):
        raise paths.UnsafePath(f"{dst} exists: refusing to copy the store into it")
    for root, dirs, files in os.walk(src):
        for p in (os.path.join(root, name) for name in dirs + files):
            if os.path.islink(p) or not (os.path.isfile(p) or os.path.isdir(p)):
                raise paths.UnsafePath(f"{p} is neither a file nor a directory: refusing to copy the store")
    paths.check_free(os.path.dirname(dst), STORE_FLOOR_GIB + procmod.dir_size_bytes(src) / 2**30, f"copying {src}")
    subprocess.run(["cp", "-a", "--reflink=auto", src, dst], check=True)


def read_through(directory):
    """Loads a directory's files into the page cache: a reflinked copy starts with none of its pages there."""
    for root, _, files in os.walk(directory):
        for name in files:
            with open(os.path.join(root, name), "rb", buffering=0) as f:
                while f.read(1 << 22):
                    pass


def wallet_file(ctx, chain):
    path = os.path.join(ctx.run_dir, "wallet.txt")
    with open(path, "w") as f:
        f.write(WALLET_XPUB[chain] + "\n")
    return path


def bench_failed(what, code, summary):
    return RuntimeError(f"dash-spv-bench {what} (exit code {code}, see spv-stdout.log): {summary}")


def _sync_bench(ctx, chain, seed_addr, target, binary, storage, out_dir, *, idle_secs, wrap=(), **extra_env):
    paths.safe_rmtree(storage, "dash-spv storage")
    spawn_wall, code, summary = run_bench(
        ctx, binary, chain, out_dir, SYNC_TIMEOUT_S + 600, wrap=wrap, BENCH_PEERS=seed_addr,
        BENCH_STORAGE_DIR=storage, BENCH_OUTPUT_DIR=out_dir, BENCH_MOBILE_RUNTIME="1",
        BENCH_WALLET_FILE=wallet_file(ctx, chain), BENCH_IDLE_SECS=str(idle_secs),
        BENCH_TIMEOUT_SECS=str(SYNC_TIMEOUT_S), **extra_env)
    if code or "error" in summary or summary.get("completed") != "true":
        raise bench_failed("did not finish its sync", code, summary)
    if "wallet_synced_height" not in summary:
        raise bench_failed("ran without the wallet", code, summary)
    if any(summary.get(k) != str(target) for k in ("filters_height", "wallet_synced_height")):
        raise bench_failed(f"did not sync to the seed's height {target}", code, summary)
    return startup_offset(out_dir, spawn_wall), summary


def spv_filter_sync(ctx, chain, seed_addr, target, binary, storage, out_dir):
    offset, summary = _sync_bench(ctx, chain, seed_addr, target, binary, storage, out_dir, idle_secs=IDLE_S)
    if "synced_rss_mib" not in summary:
        raise bench_failed("did not finish its sync", 0, summary)
    return {"filters_sync_s": offset + summary_secs(summary, "filters_ms"),
            "filter_headers_sync_s": offset + summary_secs(summary, "filter_headers_ms"),
            "spv_total_s": offset + summary_secs(summary, "total_ms"),
            "synced_rss_mib": float(summary["synced_rss_mib"]), "peak_rss_mib": float(summary["peak_rss_mib"])}


def record_runs(ctx, runs, metrics, gated):
    gated = {gated} if isinstance(gated, str) else set(gated)
    for name in runs[0]:
        unit = "MiB" if name.endswith("_mib") else "instructions" if name == "instructions_u" else "s"
        ctx.result.metric(name, [x[name] for x in runs], unit,
                          gate=name in gated, target_2x=False, definition=metrics[name])


def rust_only(ctx):
    if ctx.args.impl != "rust":
        raise SystemExit(f"{ctx.result.doc['scenario']} measures dash-spv: --impl rust")
    return rust_bench(ctx)


def run_filters(ctx, chain):
    binary = rust_only(ctx)
    storage = os.path.join(ctx.run_dir, "spv-storage")
    runs = []
    try:
        with filter_seeds(ctx, chain) as (seed_addr, target):
            common.barrier(ctx, "start")
            for i in range(ctx.args.reps):
                runs.append(spv_filter_sync(ctx, chain, seed_addr, target, binary, storage,
                                            os.path.join(ctx.run_dir, f"bench-out-rep{i}")))
                ctx.log(f"  rep {i}: {runs[-1]}")
        record_runs(ctx, runs, FILTER_METRICS, "filters_sync_s")
        if getattr(ctx.args, "keep_fixture", None):
            keep_fixture(ctx, chain, storage)
    finally:
        paths.safe_rmtree(storage, "dash-spv storage")


def keep_fixture(ctx, chain, storage):
    """Moves the last rep's store to where spv-startup-<chain> takes it from, replacing an older one, with a meta
    file that says what wrote it. An interrupt leaves a whole store under one of the three names, and no meta."""
    dst = paths.writable(store_fixture(chain), "--keep-fixture")
    impl, seed = ctx.result.doc["impl"], ctx.result.doc["params"]["seed"]
    with fixture_lock(chain, fcntl.LOCK_EX):
        paths.safe_rmtree(dst + ".new", "unfinished store fixture")
        shutil.move(storage, dst + ".new")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dst + ".json")
        if os.path.isdir(dst):
            paths.safe_rmtree(dst + ".old", "old store fixture")
            os.rename(dst, dst + ".old")
        os.rename(dst + ".new", dst)
        size = procmod.dir_size_bytes(dst)
        results.write_json(dst + ".json", {"bench_sha256": impl["sha256"], "bench_version": impl["version"],
                                           "seed_height": seed["height"], "seed_tip": seed["tip"], "bytes": size})
        paths.safe_rmtree(dst + ".old", "old store fixture")
    ctx.result.artifact("fixture", dst)
    ctx.result.info("fixture_bytes", size, "B", FILTER_METRICS["fixture_bytes"])


def spv_startup(ctx, chain, binary, fixture, rep):
    store = os.path.join(ctx.run_dir, f"spv-store-rep{rep}")
    out_dir = os.path.join(ctx.run_dir, f"bench-out-rep{rep}")
    try:
        with fixture_lock(chain, fcntl.LOCK_SH):
            with open(fixture + ".json") as f:
                meta = json.load(f)
            copy_store(fixture, store)
        read_through(store)
        spawn_wall, code, summary = run_bench(
            ctx, binary, chain, out_dir, STARTUP_TIMEOUT_S, BENCH_NO_NETWORK="1", BENCH_STORAGE_DIR=store,
            BENCH_STORAGE_KEEP="1", BENCH_OUTPUT_DIR=out_dir, BENCH_MOBILE_RUNTIME="1",
            BENCH_WALLET_FILE=wallet_file(ctx, chain), BENCH_IDLE_SECS=str(IDLE_S))
    finally:
        paths.safe_rmtree(store, "spv-startup store copy")
    if code or "error" in summary or "wallet_synced_height" not in summary:
        raise bench_failed("did not start idle on the store with the wallet", code, summary)
    source = {"height": int(summary["store_tip_height"]), "tip": summary["store_tip_hash"], "path": fixture, **meta}
    if (source["height"], source["tip"]) != (meta["seed_height"], meta["seed_tip"]):
        raise RuntimeError(f"the store does not end at the seed tip its meta file names: {source}")
    if ctx.result.doc["params"].setdefault("source", source) != source:
        raise RuntimeError("the store fixture changed between reps")
    startup = int(summary["ready_wall_ms"]) / 1000 - spawn_wall
    if startup <= 0:
        raise RuntimeError(f"dash-spv was ready {-startup:.3f} s before its spawn")
    return {"startup_s": startup,
            "idle_rss_mib": float(summary["idle_rss_mib"]), "peak_rss_mib": float(summary["peak_rss_mib"])}


def run_startup(ctx, chain):
    binary, fixture = rust_only(ctx), store_fixture(chain)
    if not (os.path.isdir(fixture) and os.path.isfile(fixture + ".json")):
        raise SystemExit(f"no synced store with its meta file at {fixture}: run spv-filters-{CHAIN_LABEL[chain]} "
                         "once with --keep-fixture")
    runs = []
    for i in range(ctx.args.reps):
        runs.append(spv_startup(ctx, chain, binary, fixture, i))
        ctx.log(f"  rep {i}: {runs[-1]}")
    record_runs(ctx, runs, STARTUP_METRICS, "startup_s")


SYNC_METRICS = {
    "spv_sync_s": "Process spawn until the watch-only wallet is synced at the seed's tip (rdashd -spv: "
                  "getspvinfo.wallet_synced_height == seed height polled at 10 Hz; dash-spv-bench: spawn to its "
                  "first log line plus wallet_synced_ms from WalletEvent::SyncHeightAdvanced). Empty storage, "
                  "starting at height 200000 on mainnet and genesis (0) on testnet (birth 1) and regtest; "
                  "2 workers / 2 blocking threads, filters and masternodes on, mempool off, no idle time, local "
                  "seeds on the aux slice. Statistic: median over `reps`.",
    "instructions_u": "Whole-process user-space instructions from spawn to clean exit (`perf stat -x, -e "
                      "instructions:u` around both sides; rdashd exits via the `stop` RPC). Statistic: median "
                      "over `reps`.",
    "peak_rss_mib": "VmHWM after sync and before stop (information). Both binaries use the system allocator "
                    "(glibc on Linux); rdashd caps it to four arenas via mallopt(M_ARENA_MAX, 4), whereas "
                    "dash-spv-bench uses the default arena count (or jemalloc only when built with heap-profile).",
    "peak_rss_anon_mib": "Highest resident memory without file pages (RssAnon + RssShmem) of the same process, read "
                         "at 10 Hz from spawn until its whole sync is done (getspvinfo.synced, total_ms), as "
                         "peak_rss_mib is (information). What that has beyond it is mostly pages of the binary, which "
                         "rdashd has more of. A shorter peak between two readings is missed.",
}
MAX_SPV_PEERS = 8  # rdashd/src/spv/config.rs MAX_PEERS
EXPECTED_START_HEIGHT = {"main": 200_000, "test": 0, "regtest": 0}
TESTNET_BIRTH = 1
# On mainnet dash-spv-bench's store starts at block 200000, and rdashd's at the last checkpoint before the wallet's
# keys: three hours after that block's time, as a birth time counts from two hours before it.
WALLET_BIRTH_TIME = {"main": 1420768974 + 3 * 3600, "test": 0, "regtest": 0}
WALLET_NAME = "bench"
# Outside regtest rdashd has wallets only when asked; key-wallet's gap limit, which dash-spv-bench's wallet has.
WALLET_ARGS = ("-disablewallet=0", "-keypool=30")
SPV_BENCH_LOG = "warn,dash_spv=info,dash_spv::network=warn,dash_spv::client::event_handler=warn,dash_spv_bench=info"


def store_anchor_height(storage, chain):
    """Anchor (start) height stored in `<storage>/spv/kv.sqlite`; raises unless it matches the chain's expected."""
    db = os.path.join(storage, "spv", "kv.sqlite")
    if not os.path.isfile(db):
        raise RuntimeError(f"cannot read store start height: {db} missing")
    con = sqlite3.connect(db)
    try:
        row = con.execute("SELECT v FROM cf_meta WHERE k = ?", (b"anchor",)).fetchone()
    finally:
        con.close()
    if not row or len(row[0]) < 36:
        raise RuntimeError(f"cannot read store start height: anchor row missing in {db}")
    got, want = int.from_bytes(row[0][32:36], "big"), EXPECTED_START_HEIGHT[chain]
    if got != want:
        raise RuntimeError(f"store start height is {got}, expected {want} for {CHAIN_LABEL[chain]}")
    return got


def tail_text(*log_paths, max_bytes=4096):
    parts = []
    for p in log_paths:
        try:
            with open(p, "rb") as f:
                f.seek(max(0, os.path.getsize(p) - max_bytes))
                text = f.read().decode("utf-8", errors="replace").strip()
            if text:
                parts.append(f"--- {os.path.basename(p)} ---\n{text}")
        except OSError:
            pass
    return "\n".join(parts)


def spv_sync_bench(ctx, chain, seed_addr, target, max_peers, binary, rep):
    storage = os.path.join(ctx.run_dir, "spv-storage")
    out_dir = os.path.join(ctx.run_dir, f"bench-out-rep{rep}")
    perf_out = os.path.join(ctx.run_dir, f"perf-rep{rep}.csv")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(perf_out)
    extra = {"RUST_LOG": SPV_BENCH_LOG}
    anon = procmod.AnonMemory()
    if chain == "test":
        extra["BENCH_START_HEIGHT"] = str(TESTNET_BIRTH)
    try:
        offset, summary = _sync_bench(
            ctx, chain, seed_addr, target, binary, storage, out_dir, idle_secs=0,
            wrap=procmod.perf_wrap(perf_out), anon=anon, BENCH_NO_MEMPOOL="1", BENCH_MAX_PEERS=str(max_peers), **extra)
        wallet_s = summary_secs(summary, "wallet_synced_ms")
        if wallet_s is None:
            raise bench_failed("recorded no wallet_synced_ms", 0, summary)
        if "synced_peak_rss_mib" not in summary:
            raise bench_failed("recorded no synced_peak_rss_mib", 0, summary)
        synced_at = first_log_time(os.path.join(out_dir, "run.log")) + summary_secs(summary, "total_ms")
        insn = procmod.read_perf_counter(perf_out)
        start_height = store_anchor_height(storage, chain)
    finally:
        paths.safe_rmtree(storage, "dash-spv storage")
    return {"spv_sync_s": offset + wallet_s, "instructions_u": insn,
            "peak_rss_mib": float(summary["synced_peak_rss_mib"]),
            "peak_rss_anon_mib": anon.peak(until=synced_at)}, start_height


def make_wallet(ctx, chain, datadir, to):
    """Puts rdashd's watch-only wallet of the key, as old as the store may start, in the directory `to`. A full node
    without peers makes it in `datadir`: a store that is there before the wallet would start at a later checkpoint."""
    paths.safe_rmtree(datadir, "rdashd wallet datadir")
    rpcport = free_port()
    cfg = NodeConfig(
        chain=chain, datadir=datadir, rpcport=rpcport, p2pport=0, bare=True,
        extra=["-connect=0", "-listen=0", "-server=1", "-daemon=0", "-printtoconsole=0", *WALLET_ARGS,
               f"-rpcuser={RPC_USER}", f"-rpcpassword={RPC_PASSWORD}", "-rpcbind=127.0.0.1",
               "-rpcallowip=127.0.0.1", f"-rpcport={rpcport}"],
    )
    # As Core, rdashd puts wallets beside the chain's files when that directory is there without a `wallets`; on
    # mainnet it is the datadir itself, which exists before the start.
    os.makedirs(os.path.join(ctx.impl.chain_dir(cfg), "wallets"))
    try:
        with Node(ctx.impl, cfg, cpu_slice=ctx.node_slice) as node:
            node.wait_ready(120)
            node.rpc.createwallet(WALLET_NAME, True, True, "", False, True, False)
            made = node.rpc.importdescriptors([
                {"desc": node.rpc.getdescriptorinfo(f"pkh({WALLET_XPUB[chain]}/{branch}/*)")["descriptor"],
                 "active": True, "internal": branch == 1, "timestamp": WALLET_BIRTH_TIME[chain]} for branch in (0, 1)])
            if not all(one["success"] for one in made):
                raise RuntimeError(f"importdescriptors failed: {made}")
            node.stop()
        shutil.copytree(os.path.join(ctx.impl.chain_dir(cfg), "wallets", WALLET_NAME), to)
    finally:
        paths.safe_rmtree(datadir, "rdashd wallet datadir")


def spv_sync_rdashd(ctx, chain, seed_addr, target, max_peers, rep):
    datadir = os.path.join(ctx.run_dir, f"spv-rep{rep}-datadir")
    perf_out = os.path.join(ctx.run_dir, f"perf-rep{rep}.csv")
    stdout_path = os.path.join(ctx.run_dir, f"rdashd-stdout-rep{rep}.log")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(perf_out)
    paths.safe_rmtree(datadir, "rdashd spv datadir")
    rpcport = free_port()
    peers = seed_addr.split(",")
    cfg = NodeConfig(
        chain=chain, datadir=datadir, rpcport=rpcport, p2pport=0, bare=True,
        extra=["-spv", "-server=1", "-daemon=0", "-printtoconsole=0", "-logtimemicros=1",
               f"-rpcuser={RPC_USER}", f"-rpcpassword={RPC_PASSWORD}", "-rpcbind=127.0.0.1",
               "-rpcallowip=127.0.0.1", f"-rpcport={rpcport}", "-rpcthreads=2", "-blocksonly=1",
               f"-maxconnections={max_peers}", "-dnsseed=0", "-fixedseeds=0",
               f"-wallet={WALLET_NAME}", *WALLET_ARGS, *(f"-connect={p}" for p in peers)],
    )
    log_path = ctx.impl.log_path(cfg)
    anon = procmod.AnonMemory()

    def fail(msg):
        tail = tail_text(stdout_path, log_path)
        return RuntimeError(f"rdashd -spv {msg}" + (f"\n{tail}" if tail else ""))

    make_wallet(ctx, chain, os.path.join(ctx.run_dir, f"wallet-rep{rep}-datadir"),
                os.path.join(ctx.impl.chain_dir(cfg), "wallets", WALLET_NAME))
    try:
        with Node(ctx.impl, cfg, cpu_slice=ctx.node_slice, stdout_path=stdout_path,
                  wrap=procmod.perf_wrap(perf_out)) as node:
            with anon.watching(node.measured_pid):
                deadline = node.t_spawn + SYNC_TIMEOUT_S
                try:
                    node.wait_ready(max(1.0, deadline - time.monotonic()))
                except (RuntimeError, TimeoutError) as e:
                    raise fail(f"failed before RPC ready: {e}") from None
                sync_s, last = None, None
                while True:
                    if node.proc.poll() is not None:
                        raise fail(f"exited with code {node.proc.returncode} before sync finished (last {last})")
                    try:
                        info = node.rpc.getspvinfo()
                    except RpcError:
                        if node.wait_exit(0.1):
                            raise fail(f"exited with code {node.proc.returncode} during sync (last {last})") from None
                        if time.monotonic() >= deadline:
                            raise fail(f"timed out after {SYNC_TIMEOUT_S} s waiting for height {target} "
                                       f"(last {last})") from None
                        time.sleep(0.1)
                        continue
                    except Exception as e:
                        if node.wait_exit(1.0):
                            raise fail(f"exited with code {node.proc.returncode} during sync (last {last})") from None
                        raise fail(f"getspvinfo failed: {e}") from None
                    last = info
                    if not info.get("running"):
                        raise fail(f"stopped running during sync: {info}")
                    if sync_s is None and info.get("wallet_synced_height") == target:
                        sync_s = time.monotonic() - node.t_spawn
                    if sync_s is not None and info.get("synced"):
                        break
                    if time.monotonic() >= deadline:
                        raise fail(f"timed out after {SYNC_TIMEOUT_S} s waiting for height {target} (last {info})")
                    time.sleep(0.1)
            rss_mib = read_proc(node.measured_pid())["hwm_mib"]
            code = node.stop()
        if code:
            raise fail(f"exited with code {code} on stop")
        insn = procmod.read_perf_counter(perf_out)
        start_height = store_anchor_height(os.path.join(ctx.impl.chain_dir(cfg), "spv"), chain)
    finally:
        paths.safe_rmtree(datadir, "rdashd spv datadir")
    return {"spv_sync_s": sync_s, "instructions_u": insn, "peak_rss_mib": rss_mib,
            "peak_rss_anon_mib": anon.peak()}, start_height


def run_spv_sync(ctx, chain):
    impl = ctx.args.impl
    if impl == "spvbin":
        binary = rust_bench(ctx)
    elif impl == "rust":
        if not ctx.impl.daemon:
            raise SystemExit("--impl rust needs a node binary (--rust-bin / NODE_BENCH_RUST_BIN)")
        binary = None
    else:
        raise SystemExit(f"{ctx.result.doc['scenario']} compares dash-spv-bench and rdashd -spv: --impl spvbin|rust")
    max_peers = min(ctx.args.seeds, MAX_SPV_PEERS)
    runs = []
    with filter_seeds(ctx, chain) as (seed_addr, target):
        common.barrier(ctx, "start")
        for i in range(ctx.args.reps):
            out, start_height = (
                spv_sync_bench(ctx, chain, seed_addr, target, max_peers, binary, i) if binary
                else spv_sync_rdashd(ctx, chain, seed_addr, target, max_peers, i)
            )
            ctx.result.doc["params"]["store_start_height"] = start_height
            ctx.log(f"  rep {i}: {out}")
            runs.append(out)
    record_runs(ctx, runs, SYNC_METRICS, ("spv_sync_s", "instructions_u"))


for _chain in ("main", "test", "regtest"):
    scenario(f"spv-filters-{CHAIN_LABEL[_chain]}", "mobile",
             f"dash-spv's whole filter sync from local {CHAIN_LABEL[_chain]} seeds, on the mobile runtime",
             metrics=FILTER_METRICS, defaults={"reps": 3, "seeds": 4}, required={"filters_sync_s"},
             accepts=("rust_bench_bin", "keep_fixture"), long=_chain == "main",
             )(functools.partial(run_filters, chain=_chain))
    scenario(f"spv-startup-{CHAIN_LABEL[_chain]}", "mobile",
             f"dash-spv opening a synced {CHAIN_LABEL[_chain]} store without a network, on the mobile runtime",
             metrics=STARTUP_METRICS, defaults={"reps": 5}, required={"startup_s"}, accepts=("rust_bench_bin",),
             )(functools.partial(run_startup, chain=_chain))
    scenario(f"spv-sync-{CHAIN_LABEL[_chain]}", "sync",
             f"Full SPV sync from local {CHAIN_LABEL[_chain]} seeds: dash-spv-bench (--impl spvbin) vs "
             "rdashd -spv (--impl rust)",
             metrics=SYNC_METRICS, defaults={"reps": 3, "seeds": 4}, required={"spv_sync_s", "instructions_u"},
             accepts=("rust_bench_bin",), long=_chain == "main",
             )(functools.partial(run_spv_sync, chain=_chain))


SIZE_METRICS = {
    "libdash_spv_ffi_bytes": "Stripped libdash_spv_ffi.so from contrib/node/check-mobile.sh's L7 build "
                             "(aarch64-linux-android, profile.mobile, android-env.sh's NDK and API): the file the "
                             "L7 gate measures. Deterministic: one build.",
    "sqlite_symbol_bytes": "Sum of the sizes of the defined sqlite3* symbols (`llvm-nm -S --defined-only`) in the "
                           "unstripped library: they are not dynamic exports, so the stripped file lists none.",
    "delta_vs_record": "libdash_spv_ffi_bytes minus the L7 record: contrib/node/mobile-size.txt as committed at "
                       "the merge base with node/integration, as L7 reads it; null when the build environment (profile, target, NDK, API) differs from the record's.",
    "size_bar_bytes": "The size bar (DEC-1702 (2)): the merge base's L7 record plus the DEC-170 allowance, "
                      "min(2 %, 256 KiB) of the record. Information; check-mobile.sh stays the gate.",
}
SIZE_BUILD = [os.path.join(paths.REPO_ROOT, "contrib", "node", "check-mobile.sh"), "--build-only"]
SIZE_REPO = paths.REPO_ROOT
SIZE_RECORD = "contrib/node/mobile-size.txt"
SIZE_BASE_REF = "refs/heads/node/integration"
SIZE_ENV_KEYS = ("target", "profile", "ndk", "api")


def parse_kv(text, sep="="):
    out = {}
    for line in text.splitlines():
        if line.strip() and not line.startswith("#") and sep in line:
            k, _, v = line.partition(sep)
            out[k.strip()] = v.strip()
    return out


def sqlite_symbol_bytes(nm_output):
    """Σ sizes of defined sqlite3* symbols in `llvm-nm -S --defined-only` output (address size type name)."""
    total = 0
    for line in nm_output.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[3].startswith("sqlite3"):
            total += int(parts[1], 16)
    return total


def reference_record():
    """mobile-size.txt as L7 reads it (check-layers.py's reference_size): committed at the merge base with
    node/integration, or at HEAD's first parent when HEAD is node/integration; never the working tree's."""
    def git(*args):
        return subprocess.run(["git", "-C", SIZE_REPO, *args], capture_output=True, text=True)

    base = git("merge-base", "HEAD", SIZE_BASE_REF)
    if base.returncode:
        raise RuntimeError(f"spv-size: no merge base with {SIZE_BASE_REF}; update the local branch")
    base = base.stdout.strip()
    if git("rev-parse", "HEAD").stdout.strip() == git("rev-parse", SIZE_BASE_REF).stdout.strip():
        base = git("rev-parse", "--verify", "-q", "HEAD^1").stdout.strip()
        if not base:
            raise RuntimeError(f"spv-size: HEAD is {SIZE_BASE_REF} and has no first parent")
    shown = git("show", f"{base}:{SIZE_RECORD}")
    if shown.returncode:
        raise RuntimeError(f"spv-size: {base[:10]} has no {SIZE_RECORD}")
    return base, parse_kv(shown.stdout)


def size_bar(record_bytes):
    return record_bytes + min(record_bytes * 2 // 100, 256 * 1024)


def spv_size(ctx):
    a, r = ctx.args, ctx.result
    if a.impl != "rust":
        raise SystemExit("spv-size measures the Rust SPV library: --impl rust")
    if getattr(a, "rust_bench_bin", None):
        raise SystemExit("spv-size does not use --rust-bench-bin: it measures this checkout's libdash_spv_ffi.so; "
                         "run it in a node-bench command of its own")
    rev = subprocess.run(["git", "-C", paths.REPO_ROOT, "rev-parse", "HEAD"], capture_output=True,
                         text=True).stdout.strip()
    r.doc["impl"] = {"impl": "rust", "version": f"libdash_spv_ffi.so @ {rev}"}
    with open(os.path.join(ctx.run_dir, "build.log"), "wb") as log:
        p = subprocess.run(SIZE_BUILD, cwd=paths.REPO_ROOT, stdout=subprocess.PIPE, stderr=log,
                           stdin=subprocess.DEVNULL, timeout=7200)
    if p.returncode:
        raise RuntimeError(f"check-mobile.sh --build-only exited with {p.returncode} (see build.log)")
    built = parse_kv(p.stdout.decode())
    lib, stripped = (os.path.join(paths.REPO_ROOT, built[k]) for k in ("lib", "stripped"))
    nm = subprocess.run([built["nm"], "-S", "--defined-only", lib], capture_output=True, text=True, check=True)
    base, record = reference_record()
    record_bytes = int(record["bytes"])
    size = os.path.getsize(stripped)
    moved = [f"{k} {record.get(k)} → {built.get(k)}" for k in SIZE_ENV_KEYS if record.get(k) != built.get(k)]
    if moved:
        r.note(f"built with {', '.join(moved)}: not comparable with the L7 record")
    r.doc["params"]["build"] = {k: built.get(k) for k in SIZE_ENV_KEYS}
    r.doc["params"]["record"] = {"path": SIZE_RECORD, "rev": base, "ruling": record.get("ruling")}
    r.info("libdash_spv_ffi_bytes", size, "B", SIZE_METRICS["libdash_spv_ffi_bytes"])
    r.info("sqlite_symbol_bytes", sqlite_symbol_bytes(nm.stdout), "B", SIZE_METRICS["sqlite_symbol_bytes"])
    r.info("delta_vs_record", None if moved else size - record_bytes, "B", SIZE_METRICS["delta_vs_record"])
    r.info("size_bar_bytes", size_bar(record_bytes), "B", SIZE_METRICS["size_bar_bytes"])
    ctx.log(f"  spv-size: {size} B stripped, {'not comparable' if moved else f'{size - record_bytes:+} B'} "
            f"vs the L7 record")


scenario("spv-size", "mobile", "Stripped size of the mobile SPV library over the L7 build, against the L7 record",
         metrics=SIZE_METRICS, defaults={})(spv_size)
