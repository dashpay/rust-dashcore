#!/usr/bin/env python3
"""-parbls under load: rdashd and dashd connect the same testnet blocks with their quorum commitments again.

    bls_load.py --dashd .../dashd --rdashd .../rdashd --dashd-datadir COPY --rdashd-datadir COPY [--threads 1,4,16] [--blocks 576] [--rounds 3]

Each data directory is a copy at the same tip, which this writes to. For each -parbls the node starts offline with
-par=1, so every check thread is a BLS one; it disconnects the last --blocks blocks (`invalidateblock`) and connects them
again (`reconsiderblock`), --rounds times. Printed for the connecting half: how many BLS threads the node logged, instructions,
CPU seconds, those spent in the check threads, how many of these used more than 10 ms, and wall seconds (medians). The
instructions are a little low when `perf` attaches late, and 0 without it. Exit status 0: both nodes start at the same tip and
come back to it in each round, log the same number of threads, and every one of them works. It doesn't show that the threads
work at the same time; the wall seconds do. A round that fails connects the blocks again before the tool ends.
"""

import argparse
import atexit
import base64
import contextlib
import http.client
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import statistics
import subprocess
import time

PERF = shutil.which("perf") and not subprocess.run(["perf", "stat", "-e", "instructions:u", "true"], capture_output=True).returncode
OPTIONS = ["-testnet", "-conf=/dev/null", "-connect=0", "-listen=0", "-dnsseed=0", "-networkactive=0", "-disablewallet", "-server=1",
           "-printtoconsole=0", "-par=1", "-shrinkdebugfile=0"]
LIMIT = 3600  # seconds until a node answers


class Node:
    def __init__(self, binary, datadir, *options):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.net = datadir / "testnet3"
        log = self.net / "debug.log"
        old = log.stat().st_size if log.exists() else 0
        self.process = subprocess.Popen([binary, f"-datadir={datadir}", f"-rpcport={self.port}", *OPTIONS, *options])
        atexit.register(self.process.kill)
        end = time.monotonic() + LIMIT
        while True:
            try:
                self.call("getblockcount")
                break
            except (OSError, ValueError, RuntimeError, http.client.HTTPException):
                if self.process.poll() is not None or time.monotonic() > end:
                    raise SystemExit(f"{binary} ended before it answered, or never did") from None
                time.sleep(0.2)
        self.threads = int(re.findall(r"BLS verification uses (\d+) additional threads", log.read_bytes()[old:].decode(errors="replace"))[-1])

    def call(self, method, *params):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1800)
        connection.request("POST", "/", json.dumps({"method": method, "params": params}),
                           {"Authorization": "Basic " + base64.b64encode((self.net / ".cookie").read_bytes()).decode()})
        reply = json.loads(connection.getresponse().read())
        if reply["error"]:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def cpu(self):
        """CPU seconds by thread: {id: (name, seconds)}."""
        found = {}
        for task in pathlib.Path(f"/proc/{self.process.pid}/task").iterdir():
            with contextlib.suppress(OSError):  # a thread that has just ended
                found[task.name] = ((task / "comm").read_text().strip(), int((task / "schedstat").read_text().split()[0]) / 1e9)
        return found

    def stop(self):
        self.call("stop")
        if self.process.wait(600):
            raise SystemExit("a stop failed")


def measure(node, blocks):
    tip, height = node.call("getbestblockhash"), node.call("getblockcount")
    first = node.call("getblockhash", height - blocks + 1)
    perf = None
    try:
        node.call("invalidateblock", first)
        if node.call("getblockcount") != height - blocks:
            raise SystemExit("the blocks were not disconnected")
        before = node.cpu()
        if PERF:
            perf = subprocess.Popen(["perf", "stat", "-x,", "-e", "instructions:u", "-p", str(node.process.pid)], stderr=subprocess.PIPE, text=True)
            time.sleep(1)
    finally:
        began = time.monotonic()
        node.call("reconsiderblock", first)
        wall = time.monotonic() - began
    instructions = 0
    if perf:
        perf.send_signal(signal.SIGINT)
        instructions = float(perf.communicate()[1].split(",")[0]) / 1e9
    used = {key: (name, seconds - before.get(key, (name, 0))[1]) for key, (name, seconds) in node.cpu().items()}
    if node.call("getbestblockhash") != tip:
        raise SystemExit("the tip is another one")
    return wall, instructions, used, tip


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("dashd", "rdashd", "dashd-datadir", "rdashd-datadir"):
        parser.add_argument(f"--{name}", type=lambda path: pathlib.Path(path).resolve(), required=True)
    parser.add_argument("--threads", default="1,4,16")
    parser.add_argument("--blocks", type=int, default=576)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    tips, equal = set(), True
    for binary, datadir in ((args.dashd, args.dashd_datadir), (args.rdashd, args.rdashd_datadir)):
        node = Node(binary, datadir)
        tips.add(node.call("getbestblockhash"))
        node.stop()
    if len(tips) != 1:
        raise SystemExit("the two copies are not at the same tip")
    for threads in args.threads.split(","):
        counts = set()
        for name, binary, datadir in (("dashd", args.dashd, args.dashd_datadir), ("rdashd", args.rdashd, args.rdashd_datadir)):
            node = Node(binary, datadir, f"-parbls={threads}")
            try:
                rounds = [measure(node, args.blocks) for _ in range(args.rounds)]
            finally:
                node.stop()
            tips.add(rounds[0][3])
            wall, instructions = (statistics.median(r[i] for r in rounds) for i in (0, 1))
            total = statistics.median(sum(s for _, s in r[2].values()) for r in rounds)
            checks = [[s for n, s in r[2].values() if "scriptch" in n] for r in rounds]
            checking = statistics.median(map(sum, checks))
            working = min(sum(s > 0.01 for s in c) for c in checks)
            counts.add(node.threads)
            equal &= working == node.threads
            print(f"{name:7} -parbls={threads:<3} {node.threads:2} threads, {working:2} worked in each round, {instructions:7.1f} G instructions, {total:6.1f} s CPU, {checking:5.1f} s of it in them, "
                  f"{wall:6.1f} s, load {os.getloadavg()[0]:.0f}", flush=True)
        equal &= len(counts) == 1
    raise SystemExit(len(tips) != 1 or not equal)


if __name__ == "__main__":
    main()
