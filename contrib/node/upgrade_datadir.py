#!/usr/bin/env python3
"""US-NODE-20 on a real testnet data directory: an older rdashd's directory opened by a newer one.

Works on copies of --datadir and never opens it. --newer is a build with the `test-hooks` feature,
run as a release whose databases are two format versions ahead (dashd-node/src/upgrade.rs).

1. The old build answers a list of queries; the new one opens the directory, connects no block and
   answers the same.
2. No format changed between them, so the old one opens it again and answers the same.
3. The release two versions ahead upgrades every database in place and answers the same.
4. The old and the new build refuse the upgraded directory, and no file changes.
5. The release two versions ahead opens it again and upgrades nothing.
6. With --online, the new build goes on from the old one's tip with the network's blocks.
"""

import argparse
import atexit
import base64
import filecmp
import http.client
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

OFFLINE = ["-connect=0", "-networkactive=0", "-listen=0", "-dnsseed=0"]
OPTIONS = ["-testnet", "-conf=/dev/null", "-disablewallet", "-server=1", "-dbcache=2000", "-par=8",
           "-printtoconsole=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1"]
# What any start may write: the log, the lock, the pid file and the settings.
WRITTEN = {"debug.log", ".lock", "dashd.pid", "settings.json", ".cookie"}
# What changes with the time of the call, or with the files a database happens to have.
MOVING = {"verificationprogress", "size_on_disk", "disk_size", "lastOutboundAttemptElapsed",
          "lastOutboundSuccessElapsed"}

# The databases with a format version that a node with -txindex has.
DATABASES = ["chainstate", "instantsend", "quorumdb", "recsigdb", "txindex"]


class Node:
    def __init__(self, binary, datadir, *options, ahead=0):
        self.net = datadir / "testnet3"
        self.log = self.net / "debug.log"
        self.log_start = self.log.stat().st_size if self.log.exists() else 0
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        env = dict(os.environ, RDASHD_TEST_SCHEMA_AHEAD=str(ahead))
        self.began = time.monotonic()
        self.process = subprocess.Popen(
            [binary, f"-datadir={datadir}", f"-rpcport={self.port}", *OPTIONS, *options],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        atexit.register(self.process.kill)

    def call(self, method, *params):
        cookie = (self.net / ".cookie").read_text()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1800)
        connection.request("POST", "/", json.dumps({"method": method, "params": params}), {
            "Authorization": "Basic " + base64.b64encode(cookie.encode()).decode()})
        reply = json.loads(connection.getresponse().read())
        if reply["error"]:
            raise RuntimeError(f"{method} {params}: {reply['error']}")
        return reply["result"]

    def ready(self):
        while True:
            if self.process.poll() is not None:
                raise RuntimeError(f"the node ended: {self.process.stderr.read()}")
            try:
                self.call("getblockcount")
                return time.monotonic() - self.began
            except (OSError, RuntimeError, ValueError):
                time.sleep(0.2)

    def stop(self):
        self.call("stop")
        assert self.process.wait(600) == 0, self.process.stderr.read()

    def lines(self, text):
        with self.log.open("rb") as log:
            log.seek(self.log_start)
            return [line for line in log.read().decode(errors="replace").splitlines() if text in line]


def still(result):
    if isinstance(result, dict):
        return {key: still(value) for key, value in result.items() if key not in MOVING}
    return [still(item) for item in result] if isinstance(result, list) else result


def answers(node):
    height = node.call("getblockcount")
    middle = node.call("getblockhash", height // 2)
    block = node.call("getblock", middle)
    tip = node.call("getbestblockhash")
    queries = [
        ("getblockchaininfo",), ("getchaintips",), ("getindexinfo",), ("gettxoutsetinfo", "muhash"),
        ("getblockstats", height),
        ("getblockheader", tip), ("getblock", tip, 2), ("getrawtransaction", block["tx"][0], 1),
        ("protx", "list", "registered", True), ("masternodelist", "json"), ("quorum", "list"),
        ("quorum", "listextended"), ("spork", "show"),
    ]
    found = {"height": height}
    for query in queries:
        result = node.call(*query)
        found[" ".join(map(str, query[:3]))] = still(result)
    return found


def same(before, after, who):
    different = [query for query in before if before[query] != after[query]]
    assert not different, f"{who} answers differently: {different}"


def copy(source, target):
    subprocess.run(["cp", "-a", "--reflink=auto", source, target], check=True)


def files(root):
    return {p.relative_to(root) for p in root.rglob("*") if p.is_file() and p.name not in WRITTEN}


def refused(binary, datadir, snapshot):
    process = Node(binary, datadir, *OFFLINE).process
    out, errors = process.communicate(timeout=600)
    assert process.returncode, "a refused start ended with exit status 0"
    first, *_ = errors.splitlines()
    assert first.startswith("Error: The database ") and "newer release" in errors, errors + out
    names = files(datadir)
    assert names == files(snapshot), "a refused start added or removed a file"
    changed = [n for n in names if not filecmp.cmp(datadir / n, snapshot / n, shallow=False)]
    assert not changed, f"a refused start changed {changed}"
    return f"{len(names)} files unchanged; {errors.strip()}"


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("old", "new", "newer"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--datadir", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True, help="a new directory for the copies")
    parser.add_argument("--online", action="store_true")
    args = parser.parse_args()
    source = args.datadir.resolve(strict=True)
    links = [str(p) for p in source.rglob("*") if p.is_symlink()]
    assert not links, f"a copy would lead back to the original through {links}"
    args.work.mkdir(mode=0o700)
    run, snapshot = args.work / "run", args.work / "snapshot"
    copy(source, run)

    def step(name, binary, *options, ahead=0):
        node = Node(binary, run, *options, ahead=ahead)
        seconds = node.ready()
        found = answers(node)
        node.stop()
        connected = len(node.lines("UpdateTip"))
        assert connected == 0, f"{name} connected {connected} blocks"
        print(f"{name}: ready after {seconds:.1f} s at height {found['height']}, no block connected",
              flush=True)
        return node, found

    _, before = step("old", args.old, *OFFLINE)
    print(f"  UTXO set: {before['gettxoutsetinfo muhash']['txouts']} coins; "
          f"{len(before['protx list registered'])} masternodes")
    _, after = step("new", args.new, *OFFLINE)
    same(before, after, "the new build")
    _, after = step("old again", args.old, *OFFLINE)
    same(before, after, "the old build after the new one")

    node, after = step("two versions ahead", args.newer, *OFFLINE, ahead=2)
    same(before, after, "the release two versions ahead")
    upgrades = node.lines(" database from format version 1 to 3 in ")
    print("\n".join("  " + line for line in upgrades))
    upgraded = sorted(line.split("Upgraded the ")[1].split()[0] for line in upgrades)
    assert upgraded == DATABASES, f"upgraded only {upgraded}"
    copy(run, snapshot)
    print("old refused:", refused(args.old, run, snapshot))
    print("new refused:", refused(args.new, run, snapshot), flush=True)
    node, after = step("two versions ahead again", args.newer, *OFFLINE, ahead=2)
    same(before, after, "the release two versions ahead, again")
    assert not node.lines("Upgrading the "), "upgraded twice"

    if args.online:
        shutil.rmtree(run)
        copy(source, run)
        node = Node(args.new, run)
        node.ready()
        until = time.monotonic() + 1800
        while True:
            info = node.call("getblockchaininfo")
            if info["blocks"] > before["height"] and not info["initialblockdownload"]:
                break
            assert time.monotonic() < until, f"no new block: {info}"
            time.sleep(5)
        print(f"online: height {before['height']} to {info['blocks']}, out of the initial download")
        node.stop()


main()
