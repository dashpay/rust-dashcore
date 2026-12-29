"""A local regtest network with quorums, whose first masternode is the node under test (mn-dkg, mn-recsig, mn-islock,
mn-chainlock).

Dash Core's functional framework registers the masternodes and runs the network; scripts/masternode-timings.py runs
inside it and takes the times. The framework tree and its per-node choice of the binary are func-compat's
(contrib/node/func-compat/func-compat.py). All nodes but the one under test are Dash Core v24.0.7, whichever side is
measured.
"""

import contextlib
import functools
import importlib.util
import json
import math
import os
import pathlib
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass

from . import coinjoin, limits, paths
from . import proc as procmod
from .impls import NodeConfig, free_port, reap_group, spawn
from .rpc import Rpc
from .scenarios import common

SCRIPT = os.path.join(paths.HARNESS_DIR, "scripts", "masternode-timings.py")
PIN = "v24.0"  # func-compat's
QUORUM_SIZE, QUORUM_THRESHOLD = 5, 3  # as in the script
PHASES = ("initialize", "contribute", "complain", "justify", "commit", "finalize")
SETUP_TIMEOUT = 1800
READY = "ready.json"  # names the RPC credentials: gone once it is read
SAMPLE_TIMEOUT = 300  # above the script's own limits for one sample
# The framework's node arguments are for its tests: all debug categories, two threads, a 1 MiB signature cache. These
# come later on the command line and put the defaults back; the regtest checks are as in the other scenarios.
FRAMEWORK_OVERRIDES = ["-debug=0", "-parbls=0", "-rpcthreads=16", "-maxsigcachesize=32"]


class RunFailed(RuntimeError):
    """The network did not come up, an event did not happen, or the node under test took no part in it."""


@functools.cache
def func_compat():
    path = os.path.join(paths.REPO_ROOT, "contrib", "node", "func-compat", "func-compat.py")
    spec = importlib.util.spec_from_file_location("func_compat", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def core_repo():
    return os.path.expanduser(os.environ.get("NODE_BENCH_CORE", "~/workspace/dash"))


def check_impl(impl):
    """Refuse a dashd whose `quorum dkgstatus` shows a phase before the node did its work for it (Core before v24:
    dkgsessionhandler.cpp WaitForNextPhase), and one the v24 framework isn't made for."""
    version = impl.version() or ""
    found = re.search(r"v(\d+)\.", version)
    if impl.name == "dashd" and (not found or int(found[1]) < 24):
        raise SystemExit(f"this scenario needs dashd v24 or later (--dashd-bin), not {version!r}")


def wrapper(path, daemon, cpu_slice, cgroup):
    """A script that becomes the node under test on its CPU slice, inside its cgroup when it has one."""
    argv = (cgroup.join_prefix() if cgroup else []) + procmod.pin_prefix(cpu_slice) + [os.path.realpath(daemon)]
    with open(path, "w") as f:
        f.write(f'#!/bin/sh\nexec {shlex.join(argv)} "$@"\n')
    os.chmod(path, 0o755)
    return path


def valid_quorums(result):
    """The quorums of a result; raises unless the node under test is a valid member of each."""
    node, quorums = result["node"], result["quorums"]
    if not quorums:
        raise RunFailed("the script named no quorum")
    for q in quorums:
        if len(q["members"]) != QUORUM_SIZE:
            raise RunFailed(f"quorum {q['hash']} has {len(q['members'])} members, not {QUORUM_SIZE}")
        if node not in q["members"]:
            raise RunFailed(f"the node under test is not a member of quorum {q['hash']}")
        if q["members"][node] is not True:
            raise RunFailed(f"the node under test is not a valid member in the final commitment of {q['hash']}")
    return quorums


def _duration(value, what):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise RunFailed(f"{what} is {value!r}, not a duration")
    return value


def parse_result(text, measure, reps):
    """The script's result.json, checked: the measurement asked for, `reps` samples, and the node's part in it."""
    try:
        result = json.loads(text)
        if result["measure"] != measure:
            raise RunFailed(f"the script measured {result['measure']}, not {measure}")
        samples, quorums = result["samples"], valid_quorums(result)
        if len(samples) != reps:
            raise RunFailed(f"{len(samples)} samples, not {reps}")
        if measure == "dkg":
            if len({q["hash"] for q in quorums}) != reps:
                raise RunFailed(f"{reps} DKG rounds did not give {reps} quorums")
            for s in samples:
                _duration(s["round_s"], "a DKG round")
                for phase in PHASES:
                    _duration(s["phases"][phase]["wall_ms"], f"the {phase} phase")
                    _duration(s["phases"][phase]["cpu_ms"], f"the CPU time of the {phase} phase")
            _duration(result["status_poll_cpu_ms"], "the CPU time of a status poll")
        else:
            for s in samples:
                _duration(s, "a sample")
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise RunFailed(f"malformed result of the script: {e!r}") from e
    return result


@dataclass
class RunningNode:
    """The node under test as common.verify_effective wants it."""

    cfg: NodeConfig
    rpc: Rpc
    log_offset: int = 0


class Script:
    """The running script. It says it is ready in a file and starts measuring on a line of its stdin."""

    def __init__(self, proc, directory, log):
        self.proc, self.directory, self.log = proc, directory, log

    def _wait(self, done, timeout, what):
        deadline = time.monotonic() + timeout
        while not done():
            if time.monotonic() > deadline:
                raise RunFailed(f"{what}: not within {timeout} s\n{self.tail()}")
            time.sleep(0.05)

    def tail(self, lines=25):
        with open(self.log, errors="replace") as f:
            return "".join(f.readlines()[-lines:])

    def ready(self):
        path = os.path.join(self.directory, READY)
        self._wait(lambda: os.path.exists(path) or self.proc.poll() is not None, SETUP_TIMEOUT, "network set-up")
        if not os.path.exists(path):
            raise RunFailed(f"the script failed in the set-up\n{self.tail()}")
        try:
            with open(path) as f:
                return json.load(f)
        finally:
            os.remove(path)

    def measure(self, reps):
        self.proc.stdin.write(b"go\n")
        self.proc.stdin.flush()
        self._wait(lambda: self.proc.poll() is not None, SETUP_TIMEOUT + reps * SAMPLE_TIMEOUT, "measurement")
        path = os.path.join(self.directory, "result.json")
        if self.proc.returncode or not os.path.exists(path):
            raise RunFailed(f"the script failed (exit {self.proc.returncode})\n{self.tail()}")
        with open(path) as f:
            return f.read()


def framework(fc, run_dir, controller):
    """Core's functional tests as of the tag, with func-compat's patch: it selects the binary of each node. The other
    nodes' programs are those beside `controller`."""
    fc.release_bin = lambda _release: pathlib.Path(controller).parent
    # Its name ends in "datadir": the run's clean-up removes it (cli.retain).
    tree = fc.build(core_repo(), os.path.join(run_dir, "framework-datadir"), PIN, True, branch=fc.PINS[PIN].tag)
    subprocess.run(["git", "apply", str(fc.HERE / "core-tests.patch")], check=True, cwd=tree / "src",
                   env=os.environ | {"GIT_CEILING_DIRECTORIES": str(tree)})  # as outside any repository
    return tree


@contextlib.contextmanager
def without_credentials(run_dir):
    """Whatever ends the run, no file that names the RPC credentials stays in `run_dir`."""
    try:
        yield
    finally:
        for name in (READY, READY + ".tmp"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(run_dir, name))


@contextlib.contextmanager
def script(ctx, measure, cfg):
    """scripts/masternode-timings.py on the aux slice, with the node under test on the node slice."""
    fc, controller = func_compat(), coinjoin.controller_impl()
    ctx.result.doc["params"] |= {"controller": controller.describe(), "quorum_size": QUORUM_SIZE,
                                 "quorum_threshold": QUORUM_THRESHOLD}
    run_dir = os.path.abspath(ctx.run_dir)  # the script runs in it
    daemon = os.path.realpath(controller.daemon)  # Core starts it in the network's directory
    tree = framework(fc, run_dir, daemon)
    lib = os.path.abspath(paths.data_dir("func-compat"))
    os.makedirs(lib, exist_ok=True)
    pylib = fc.pylib(lib)
    args = [f"-dbcache={cfg.dbcache_mib}", f"-par={cfg.par}", f"-txindex={int(cfg.txindex)}", "-blockfilterindex=1",
            "-peerblockfilters=1", *coinjoin.REGTEST_EXTRA, *FRAMEWORK_OVERRIDES]
    cmd = [sys.executable, "-u", SCRIPT, f"--measure={measure}", f"--reps={ctx.args.reps}",
           f"--exchange={run_dir}", f"--configfile={tree}/src/test/config.ini", "--nocleanup",
           f"--tmpdir={run_dir}/network-datadir", *(f"--node-arg={a}" for a in args)]
    if measure == "recsig":
        cmd.append(f"--zmq=tcp://127.0.0.1:{free_port()}")
    log = os.path.join(run_dir, "framework.log")
    cgroup = limits.create_for(ctx.node_slice)
    try:
        node = wrapper(os.path.join(run_dir, "node-under-test"), ctx.impl.daemon, ctx.node_slice, cgroup)
        env = os.environ | {"RDASHD": node, "RDASHD_NODES": "1", "DASHD": daemon,
                            "PYTHONPATH": os.pathsep.join([str(tree / "src/test/functional"), str(pylib),
                                                           paths.HARNESS_DIR])}
        with without_credentials(run_dir):
            with open(log, "wb") as out:
                proc, aux = spawn(cmd, ctx.aux_slice, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT,
                                  env=env, cwd=run_dir)
            try:
                yield Script(proc, run_dir, log)
            finally:
                proc.stdin.close()
                reap_group(proc)  # the nodes are in the script's process group
                if aux:
                    aux.remove()
    finally:
        if cgroup:
            cgroup.remove()


def check_node(ready, daemon):
    """Refuse a network whose node under test is not `daemon`."""
    running, wanted = os.path.realpath(f"/proc/{ready['pid']}/exe"), os.path.realpath(daemon)
    if running != wanted:
        raise RunFailed(f"the node under test runs {running}, not {wanted}")


def run(ctx, measure):
    """Set the network up, check the node's configuration, measure; returns the checked result."""
    if ctx.args.reps < 1:
        raise SystemExit("at least one repetition (--reps)")
    check_impl(ctx.impl)
    cfg = NodeConfig(chain="regtest", listen=True, txindex=True, blockfilterindex=True, dbcache_mib=ctx.args.dbcache,
                     par=ctx.args.par or 0)
    with script(ctx, measure, cfg) as s:
        ready = s.ready()
        if ready["mocktime"]:
            raise RunFailed("the network runs on a mocked clock")
        check_node(ready, ctx.impl.daemon)
        cfg.datadir, cfg.rpcport, cfg.p2pport = ready["datadir"], ready["rpcport"], ready["p2pport"]
        rpc = Rpc(cfg.rpcport, ready["rpcuser"], ready["rpcpassword"])
        try:
            common.verify_effective(ctx, RunningNode(cfg, rpc))
        finally:
            rpc.close()
        ctx.log(f"  network of {1 + QUORUM_SIZE} nodes is up; measuring")
        common.barrier(ctx, "start")
        text = s.measure(ctx.args.reps)
    return parse_result(text, measure, ctx.args.reps)
