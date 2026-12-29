"""Memory and CPU per block at the tip, as a node, a masternode and a masternode with all indexes (PRD metrics 10
and 12).

One start per configuration, each on its own clone of a synced datadir at the frozen seed's tip. The blocks
that followed on the real network then arrive one at a time from a scripted peer (nodebench/tipfeed.py). README
"Masternode at the tip" has the method.
"""

import contextlib
import fcntl
import functools
import hashlib
import json
import os
import secrets
import statistics
import time

from .. import coinjoin, limits, logparse, mnnet, paths, stats, tipfeed
from .. import proc as procmod
from ..impls import CHAIN_LABEL, Node, NodeConfig, clone_datadir, config_problems, requested_indexes
from ..proc import read_memory
from ..results import write_json
from ..rpc import RpcError
from . import common, scenario

GAP_S = 0.5  # after each block, before the next
SETTLE_S = 60  # after the masternode sync, and after the last block
IDLE_S = 60
MEMORY_SAMPLES = 10  # one per second
# On a busy host the kernel swaps parts of an idle node out: its RSS shrinks, and its CPU time grows by the work of
# getting them back. systemd-run --scope execs the node, so the pid stays the one the harness started.
NO_SWAP = ("systemd-run", "--user", "--scope", "--quiet", "--collect", "--expand-environment=no", "-p",
           "MemorySwapMax=0")
CONNECT_TIMEOUT = 300
INDEX_TIMEOUT = 6 * 3600
# The order r of the BLS12-381 groups: an operator key is a number from 1 to r - 1.
BLS_ORDER = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
ALL_INDEXES = {"blockfilterindex": True, "addressindex": True}  # addressindex: with spentindex and timestampindex
# name -> (is a masternode, NodeConfig fields). A masternode refuses to start without the transaction index and the
# block filters (init.cpp:1394-1414); a plain node has the transaction index too (init.cpp:1439-1443).
CONFIGS = {"node": (False, {}), "mn": (True, {"blockfilterindex": True}), "mn_indexed": (True, ALL_INDEXES)}
LABEL = {"node": "a node with the transaction index", "mn": "a masternode with the indexes it must have (txindex, "
         "block filters)", "mn_indexed": "a masternode with txindex, block filters, addressindex, spentindex and "
                                         "timestampindex"}
CPU_DEFINITION = ("(user+sys CPU time of the node process from the first block's announcement to the end of the last "
                  "block's gap - the idle rate of the same process right before x that time) / the number of blocks. "
                  f"{{}}. `reps` blocks, one at a time, {GAP_S} s after each; one value.")
INSTRUCTIONS_DEFINITION = ("Instructions of the node process, user and kernel, counted and reduced by the idle rate as "
                           "the CPU time per block is. A busy host hardly changes them (information). Absent when perf "
                           "couldn't count.")
LATENCY = ("Percentile {q} over the blocks of the time from {start} to the `UpdateTip` line of the node's own log "
           "(information).")
LATENCY_FROM = {"announced": "the moment the peer sends the block's header", "sent": "the moment it sends the block"}
LATENCY_Q = (50, 95)
METRICS = {
    "mn_cpu_ms_per_block": CPU_DEFINITION.format("As a masternode") + " Gated.",
    "mn_cpu_{user,sys}_ms_per_block": "Its user and system parts (information).",
    "{node,mn_indexed}_cpu_ms_per_block": "The same for the other two configurations (information).",
    "<configuration>_instructions_per_block": INSTRUCTIONS_DEFINITION,
    "<configuration>_{user,sys}_instructions_per_block": "Its user and kernel parts (information).",
} | {
    f"{name}_steady_rss_anon_mib": f"Resident memory without file pages (RssAnon + RssShmem) of {LABEL[name]}, "
                                   f"{SETTLE_S} s after the last block, with swap off: median of {MEMORY_SAMPLES} "
                                   "samples, one per second. Gated, no 2x target." for name in CONFIGS
} | {
    "<configuration>_steady_rss_mib": "VmRSS of the same samples: with the file pages the node has mapped, which the "
                                      "kernel takes back when the host needs memory (information).",
    "<configuration>_idle_cpu_ms_per_s": f"CPU time per second over the {IDLE_S} s before the first block "
                                         "(information).",
    "<configuration>_feed_cpu_s / _feed_wall_s": "CPU and wall time of the blocks, nothing subtracted (information).",
} | {
    f"<configuration>_connect_{start}_ms_p{q}": LATENCY.format(q=q, start=text)
    for start, text in LATENCY_FROM.items() for q in LATENCY_Q
}


class NotAtTip(RuntimeError):
    """The node under test is not what the metrics are about: a synced node of that configuration at the tip."""


# ---- arithmetic


def cpu_ms_per_block(feed_cpu_s, feed_wall_s, idle_cpu_s, idle_wall_s, blocks):
    """CPU milliseconds per block, less the idle rate; raises when the blocks' work doesn't show above it."""
    if blocks < 1 or feed_wall_s <= 0 or idle_wall_s <= 0:
        raise ValueError(f"no CPU per block from {blocks} blocks in {feed_wall_s} s and {idle_wall_s} s idle")
    value = 1000 * (feed_cpu_s - idle_cpu_s / idle_wall_s * feed_wall_s) / blocks
    if value <= 0:
        raise ValueError(f"the node used {feed_cpu_s:.2f} s CPU in {feed_wall_s:.0f} s with {blocks} blocks, no more "
                         f"than when idle ({idle_cpu_s:.2f} s in {idle_wall_s:.0f} s)")
    return value


def above_idle(feed, idle, part, blocks):
    """`part` per block, less the idle rate."""
    return (feed[part] - idle[part] / idle["wall"] * feed["wall"]) / blocks


def tip_times(path, since, offset):
    """Block hash -> unix time of its `UpdateTip` line, up to where the log can be read: only the connect times need it,
    and by then the gated figures are measured."""
    tips = {}
    with contextlib.suppress(OSError, ValueError):
        for ts, _, x in logparse.iter_tips(path, "dashd", since, offset):
            tips[x] = ts
    return tips


def connect_ms(blocks, peer, tips):
    """Per block, the milliseconds from each of the peer's two times to the time in `tips` (by hash), or None."""
    return [{"announced": 1000 * (tips[b.hash] - peer.announced_at[i]), "sent": 1000 * (tips[b.hash] - peer.sent_at[i])}
            if b.hash in tips else None for i, b in enumerate(blocks)]


class Clock:
    """CPU and wall time of a process since the last `lap`."""

    def __init__(self, pid):
        self.pid = pid
        self.last = self._read()

    def _read(self):
        p = procmod.read_proc(self.pid)
        return p["cpu_user_s"], p["cpu_sys_s"], time.monotonic()

    def lap(self):
        """{'user', 'sys', 'cpu', 'wall'}: seconds since the previous lap."""
        before, self.last = self.last, self._read()
        user, system, wall = (b - a for a, b in zip(before, self.last, strict=True))
        return {"user": user, "sys": system, "cpu": user + system, "wall": wall}


def check_not_swapped(name, samples):
    worst = max(s["swap_mib"] for s in samples)
    if worst:
        raise RuntimeError(f"{name}: up to {worst:.0f} MiB of the node were in swap, so neither its memory nor its CPU "
                           "time is its own")


# ---- the source and the prepared datadir


def source_datadir(ctx, chain):
    """(path, bench-meta.json) of the synced datadir of the implementation under test."""
    src = ctx.args.source_datadir or (common.seed_datadir(chain) if ctx.impl.name == "dashd"
                                      else paths.data_dir(f"seed-{chain}-rdashd"))
    paths.not_protected(src, "--source-datadir")
    if not os.path.isdir(src):
        net = CHAIN_LABEL[chain]
        how = (f"run `run ibd-{net}-net --keep-datadir PATH`" if ctx.impl.name == "dashd" else
               f"run `run ibd-{net}-seed --impl rust --rust-bin BIN --keep-datadir PATH`")
        raise SystemExit(f"no synced {ctx.impl.name} {net} datadir at {src}: {how}, and name it with "
                         "--source-datadir")
    return src, common.datadir_meta(src)


def prepared_dir(ctx, chain, src, meta):
    where = hashlib.sha256(paths.canon(src).encode()).hexdigest()[:8]
    return paths.data_dir("mn-tip", f"{ctx.impl.name}-{chain}-{meta['height']}-{where}")


def prepare(ctx, chain, src, meta):
    """A clone of `src` on which this implementation built every index, made once and kept. All three configurations
    start from clones of it: both nodes build an index in the background and leave the directory of one that is off
    alone, so no configuration needs a reindex or a datadir of its own."""
    d = paths.writable(prepared_dir(ctx, chain, src, meta), "prepared datadir")
    os.makedirs(os.path.dirname(d), exist_ok=True)
    with open(d + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not os.path.exists(d):
            tmp = f"{d}.building-{os.getpid()}"
            try:
                build_indexes(ctx, chain, src, meta, tmp)
                os.rename(tmp, d)
            finally:
                paths.safe_rmtree(tmp, "prepared datadir")
    with open(os.path.join(d, "bench-meta.json")) as f:
        made = json.load(f)
    if (made["height"], made["tip"]) != (meta["height"], meta["tip"]):
        raise RuntimeError(f"{d} was made from another state of {src}: move it away")
    return d, made


def build_indexes(ctx, chain, src, meta, datadir):
    ctx.log(f"building every index on a clone of {src}")
    clone_datadir(src, datadir)
    cfg = NodeConfig(chain=chain, datadir=datadir, connect=["0"], txindex=True, dbcache_mib=ctx.args.dbcache,
                     par=ctx.args.par or 0, **ALL_INDEXES)
    with Node(ctx.impl, cfg, cpu_slice=ctx.node_slice) as node:
        node.wait_ready()
        start = time.monotonic()
        while not common.indexes_synced(node.rpc, requested_indexes(cfg)):
            if time.monotonic() > start + INDEX_TIMEOUT:
                raise TimeoutError(f"the indexes are not built after {INDEX_TIMEOUT} s: {node.rpc.getindexinfo()}")
            time.sleep(5)
        tip = node.rpc.getbestblockhash()
        if tip != meta["tip"]:
            raise RuntimeError(f"{src} is at {tip}, its bench-meta.json says {meta['tip']}")
        header = node.rpc.getblockheader(tip, False)
        ctx.log(f"  built in {time.monotonic() - start:.0f} s")
    write_json(os.path.join(datadir, "bench-meta.json"),
               {"chain": chain, "height": meta["height"], "tip": meta["tip"], "header": header, "source": src,
                "indexed_by": ctx.impl.describe()})


# ---- one configuration


def node_config(ctx, chain, name, datadir, peer_port, key):
    """The node of configuration `name`, whose only peer is the scripted one."""
    masternode, fields = CONFIGS[name]
    # The blocks are weeks old. Without -maxtipage both nodes would stay in initial block download.
    extra = ["-maxtipage=2000000000", "-v2transport=0", "-discover=0"]
    if masternode:
        # The address is looked up in no list, as the key is registered nowhere, but it has to be a routable one.
        extra += [f"-masternodeblsprivkey={key}", "-externalip=1.2.3.4"]
    return NodeConfig(chain=chain, datadir=datadir, listen=True, connect=[f"127.0.0.1:{peer_port}"], txindex=True,
                      dbcache_mib=ctx.args.dbcache, par=ctx.args.par or 0, extra=extra, **fields)


def masternode_state(rpc):
    """The state of the node's masternode, None when it runs none."""
    try:
        return rpc.masternode("status")["state"]
    except RpcError as e:
        if e.code == -32603:  # "This node does not run an active masternode."
            return None
        raise


def check_node(rpc, name, need, tip, sporks):
    """What the node says about itself must be a synced node of configuration `name` whose tip is `tip`, with the
    network's `sporks`."""
    want = "WAITING_FOR_PROTX" if CONFIGS[name][0] else None
    state = masternode_state(rpc)
    if state != want:
        raise NotAtTip(f"{name}: the masternode's state is {state}, not {want}")
    chain = rpc.getblockchaininfo()
    if chain["initialblockdownload"]:
        raise NotAtTip(f"{name}: the node is in initial block download")
    if chain["bestblockhash"] != tip:
        raise NotAtTip(f"{name}: the node's tip is {chain['blocks']} {chain['bestblockhash']}, not {tip}")
    if not rpc.mnsync("status")["IsSynced"]:
        raise NotAtTip(f"{name}: the masternode sync is not finished")
    if (have := rpc.spork("show")) != sporks:
        raise NotAtTip(f"{name}: the node's sporks are {have}, the network's {sporks}")
    if not common.indexes_synced(rpc, need):
        raise NotAtTip(f"{name}: an index is behind: {rpc.getindexinfo()}")


def verify_effective(ctx, name, node):
    """common.verify_effective for a scenario with several configurations."""
    eff = ctx.impl.effective_config(node)
    problems = config_problems(node.cfg, eff)
    if problems:
        raise RuntimeError(f"{name}: node did not apply the requested configuration: " + "; ".join(problems))
    ctx.result.doc.setdefault("effective_config", {})[name] = eff


def run_config(ctx, chain, name, prepared, parent, parent_header, fixture):
    """Start configuration `name`, feed it the blocks, and return the raw figures."""
    blocks = fixture.blocks
    datadir = os.path.join(ctx.run_dir, f"{name}-datadir")
    # A scope would take the node out of the cgroup of --limits, where mem= turns swap off.
    wrap = () if limits.SLICE_LIMITS.get(ctx.node_slice) else NO_SWAP
    clone_datadir(prepared, datadir)
    key = f"{secrets.randbelow(BLS_ORDER - 1) + 1:064x}"
    with tipfeed.TipPeer(chain, parent_header, parent["height"], blocks, fixture.sporks) as peer:
        cfg = node_config(ctx, chain, name, datadir, peer.port, key)
        need = requested_indexes(cfg)
        with Node(ctx.impl, cfg, cpu_slice=ctx.node_slice, wrap=wrap,
                  stdout_path=os.path.join(ctx.run_dir, f"{name}-stdout.log")) as node:
            node.wait_ready()
            verify_effective(ctx, name, node)
            peer.wait_connected(CONNECT_TIMEOUT)
            coinjoin.finish_mnsync(node.rpc, "the node under test")
            time.sleep(SETTLE_S)
            check_node(node.rpc, name, need, parent["tip"], fixture.spork_values)
            common.wait_barrier(ctx, f"feed-{name}", 4 * 3600)
            counts = {part: procmod.InstructionCount(node.pid, os.path.join(ctx.run_dir, f"{name}-perf-{part}.csv"))
                      for part in ("idle", "feed")}
            counts["idle"].start()
            clock = Clock(node.pid)
            time.sleep(IDLE_S)
            idle, polls, after = clock.lap(), 0, []
            counts["idle"].stop()
            counts["feed"].start()
            for i in range(len(blocks)):
                polls += peer.feed(i, node.rpc)
                time.sleep(GAP_S)
                p = procmod.read_proc(node.pid)
                after.append({"height": blocks[i].height, "cpu_user_s": p["cpu_user_s"], "cpu_sys_s": p["cpu_sys_s"]}
                             | read_memory(node.pid))
            feed = clock.lap()
            counts["feed"].stop()
            instructions = {part: count.result() for part, count in counts.items()}
            time.sleep(SETTLE_S)
            settle, steady = clock.lap(), []
            for _ in range(MEMORY_SAMPLES):
                steady.append(read_memory(node.pid))
                time.sleep(1)
            check_not_swapped(name, after + steady)
            check_node(node.rpc, name, need, blocks[-1].hash, fixture.spork_values)
            tips = tip_times(ctx.impl.log_path(cfg), node.spawn_wall, node.log_offset)
    for a, ms in zip(after, connect_ms(blocks, peer, tips), strict=True):
        a["connect_ms"] = ms
    return {"idle": idle, "feed": feed, "settle": settle, "steady": steady, "tip_polls": polls,
            "messages": dict(peer.received), "per_block": after, "instructions": instructions}


def record(r, name, raw, blocks):
    idle, feed = raw["idle"], raw["feed"]

    cpu = cpu_ms_per_block(feed["cpu"], feed["wall"], idle["cpu"], idle["wall"], blocks)
    what = LABEL[name][0].upper() + LABEL[name][1:]
    r.metric(f"{name}_cpu_ms_per_block", [cpu], "ms", definition=CPU_DEFINITION.format(what), gate=name == "mn",
             target_2x=name == "mn")
    if name == "mn":
        for part in ("user", "sys"):
            r.info(f"mn_cpu_{part}_ms_per_block", 1000 * above_idle(feed, idle, part, blocks), "ms",
                   f"The {part} part of mn_cpu_ms_per_block.")
    counted = raw["instructions"]
    if errors := [f"{part}: {c['error']}" for part, c in counted.items() if "error" in c]:
        r.note(f"{name}: no instructions, {'; '.join(errors)}")
    else:
        user, system = (above_idle(counted["feed"], counted["idle"], part, blocks) for part in ("user", "sys"))
        r.metric(f"{name}_instructions_per_block", [user + system], "instructions", definition=INSTRUCTIONS_DEFINITION,
                 gate=False, target_2x=False)
        for part, value in (("user", user), ("sys", system)):
            r.info(f"{name}_{part}_instructions_per_block", value, "instructions",
                   f"The {part} part of {name}_instructions_per_block.")
    r.metric(f"{name}_steady_rss_anon_mib", [s["rss_anon_mib"] for s in raw["steady"]], "MiB",
             definition=METRICS[f"{name}_steady_rss_anon_mib"], target_2x=False)
    r.info(f"{name}_steady_rss_mib", statistics.median(s["rss_mib"] for s in raw["steady"]), "MiB",
           METRICS["<configuration>_steady_rss_mib"])
    r.info(f"{name}_idle_cpu_ms_per_s", 1000 * idle["cpu"] / idle["wall"], "ms/s",
           METRICS["<configuration>_idle_cpu_ms_per_s"])
    logged = [b["connect_ms"] for b in raw["per_block"] if b["connect_ms"]]
    if len(logged) < blocks:
        r.note(f"{name}: the node's log has {len(logged)} of the {blocks} blocks, the connect times are theirs")
    for start, text in LATENCY_FROM.items():
        ms = sorted(b[start] for b in logged)
        for q in LATENCY_Q:
            r.info(f"{name}_connect_{start}_ms_p{q}", stats.percentile(ms, q), "ms", LATENCY.format(q=q, start=text))
    for part in ("cpu", "wall"):
        r.info(f"{name}_feed_{part}_s", feed[part], "s", METRICS["<configuration>_feed_cpu_s / _feed_wall_s"])
    return cpu


def mn_tip(ctx, chain, configs=tuple(CONFIGS)):
    r, count = ctx.result, ctx.args.reps
    if count < 1:
        raise SystemExit("a tip scenario needs at least one block (--reps)")
    lim = limits.SLICE_LIMITS.get(ctx.node_slice)
    if lim and "mem" not in lim:
        raise SystemExit("a tip scenario needs mem= in --limits: it turns swap off for the node")
    mnnet.check_impl(ctx.impl)
    src, meta = source_datadir(ctx, chain)
    r.doc["params"]["source"] = {"datadir": src, **meta}
    fixture = tipfeed.ensure(ctx, chain, meta, count)
    prepared, made = prepare(ctx, chain, src, meta)
    r.doc["params"] |= {"last_block": fixture.blocks[-1].hash, "sporks": fixture.spork_values, "gap_s": GAP_S,
                          "idle_s": IDLE_S, "settle_s": SETTLE_S}
    r.doc["prepared"] = {"datadir": prepared, "indexed_by": made["indexed_by"]}
    common.barrier(ctx, "start")
    raw_path = os.path.join(ctx.run_dir, "raw.json")
    r.artifact("raw", raw_path)
    raw = {}
    for name in configs:
        raw[name] = run_config(ctx, chain, name, prepared, meta, bytes.fromhex(made["header"]), fixture)
        write_json(raw_path, raw)
        cpu = record(r, name, raw[name], count)
        ctx.log(f"  {name}: {cpu:.1f} ms CPU per block over {count} blocks, "
                f"{statistics.median(s['rss_anon_mib'] for s in raw[name]['steady']):.0f} MiB without file pages")


OPTIONS = {"defaults": {"reps": tipfeed.BLOCKS, "dbcache": 300}, "accepts": ("par", "source_datadir")}
for _chain in ("main", "test"):
    scenario(f"mn-tip-{CHAIN_LABEL[_chain]}", "masternode",
             "CPU per block and steady RSS at the tip: node, masternode, masternode with all indexes", metrics=METRICS,
             required={"mn_cpu_ms_per_block"} | {f"{name}_steady_rss_anon_mib" for name in CONFIGS}, **OPTIONS,
             )(functools.partial(mn_tip, chain=_chain))
# rdashd takes no masternode key on mainnet yet, so its figures there are a plain node's.
scenario("tip-mainnet", "resources", "Steady RSS and CPU per block at the mainnet tip as a plain node",
         metrics={k: v for k, v in METRICS.items() if not k.startswith("mn_")}, required={"node_steady_rss_anon_mib"},
         **OPTIONS)(functools.partial(mn_tip, chain="main", configs=("node",)))
