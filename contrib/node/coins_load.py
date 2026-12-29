#!/usr/bin/env python3
"""-dbcache under load: rdashd and dashd import the same coin-heavy devnet chain at several cache sizes.

    coins_load.py --dashd .../dashd --rdashd target/release/rdashd --work DIR [--sizes 4,100,450,2000] [--rounds 1] [--rest SECONDS]

Builds DIR/devnet-MAKE-SPEND.dat once, with dashd: --make blocks that each create 57,000 coins (19 transactions of 3,000 outputs),
then --spend blocks that each spend 41,800 of them in random order. All pay to P2SH of OP_TRUE, so no signature is
checked and the coins are the work. With the defaults 2.28 million coins are made and 1.05 million spent.

The chain is a devnet's, because rdashd has another storage profile on regtest: it doesn't compact by itself, and a full
write waits until the store is idle.

Then each node in turn, on a new data directory, imports that file (`-loadblock`) at each cache size, --rounds times. The
import is its second start: dashd checks its masternode diffs once per data directory, at the first start, and writes the
whole cache after that. Without --rest the node stops itself as soon as the import ends (`-stopafterblockimport`), which can
be in the middle of a write in the background. With --rest it goes on for that many seconds and then gets SIGTERM.

Printed for each run: instructions (0 without `perf`), CPU seconds, wall seconds, the peak of the whole resident memory
and of its heap part (RssAnon), how much it wrote to the disk, how many times the coins were written and how many each
time, the seconds of the shutdown, from its first log line to the end of the process and to its last log line, and below
that the pauses of 30 ms or more between two of its log lines. A third start then reports the height, the coin count and the
coins' muhash. Exit status 0: these three are the same in all runs, and the height is that of the whole chain. The rest is for the
reader.
"""

import argparse
import base64
import collections
import contextlib
import datetime
import hashlib
import http.client
import json
import os
import pathlib
import random
import re
import resource
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import tempfile
import time

TXS, OUTPUTS, INPUTS = 19, 3000, 2200
MATURE = 100  # blocks before a coinbase can be spent
REDEEM = b"\x51"
LIMIT = 3600  # seconds for one step of a node
PERF = shutil.which("perf") and not subprocess.run(["perf", "stat", "-e", "instructions:u", "true"], capture_output=True).returncode
SCRIPT = b"\xa9\x14" + hashlib.new("ripemd160", hashlib.sha256(REDEEM).digest()).digest() + b"\x87"
OFFLINE = ["-devnet=coins", "-highsubsidyblocks=100000", "-highsubsidyfactor=100", "-minimumdifficultyblocks=100000",
           "-listen=0", "-connect=0", "-dnsseed=0", "-disablewallet", "-printtoconsole=0"]


class Node:
    def __init__(self, binary, datadir, *options):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.cookie = datadir / "devnet-coins/.cookie"
        self.process = subprocess.Popen([binary, f"-datadir={datadir}", *OFFLINE, "-server=1", f"-rpcport={self.port}", *options])

    def __enter__(self):
        end = time.monotonic() + LIMIT
        while True:
            try:
                self.call("getblockcount")
                return self
            except (OSError, ValueError, RuntimeError, http.client.HTTPException):
                if self.process.poll() is not None or time.monotonic() > end:
                    self.process.kill()
                    raise SystemExit("the node ended before it answered, or never did") from None
                time.sleep(0.1)

    def __exit__(self, *_):
        try:
            if self.process.poll() is None:
                self.call("stop")
            if self.process.wait(LIMIT):
                raise SystemExit(f"a node ended with {self.process.returncode}")
        finally:
            self.process.kill()

    def call(self, method, *params):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=900)
        connection.request("POST", "/", json.dumps({"method": method, "params": params}),
                           {"Authorization": "Basic " + base64.b64encode(self.cookie.read_bytes()).decode()})
        reply = json.loads(connection.getresponse().read())
        if reply["error"]:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]


def count(n):
    return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)


def transaction(inputs, value, outputs):
    return (struct.pack("<i", 2) + count(len(inputs))
            + b"".join(txid + struct.pack("<I", index) + b"\x02\x01" + REDEEM + b"\xff" * 4 for txid, index in inputs)
            + count(outputs) + (struct.pack("<Q", value) + count(len(SCRIPT)) + SCRIPT) * outputs + bytes(4))


def first_block(node):
    """The devnet's own first block, which the node connects itself."""
    end = time.monotonic() + LIMIT
    while not node.call("getblockcount"):
        if time.monotonic() > end:
            raise SystemExit("the node does not connect the devnet's first block")
        time.sleep(0.1)


def first_batches(make):
    """How many times 50 blocks come first, for the coinbases that the --make blocks spend."""
    return (make * TXS + MATURE) // 50 + 1


def make_chain(dashd, chain_file, make, spend):
    datadir = pathlib.Path(tempfile.mkdtemp(dir=chain_file.parent, prefix="source-"))
    with Node(dashd, datadir, "-dbcache=2000") as node:
        address = node.call("decodescript", REDEEM.hex())["p2sh"]
        first_block(node)
        coinbases = collections.deque()
        for _ in range(first_batches(make)):
            for block in node.call("generatetoaddress", 50, address):
                tx = node.call("getblock", block, 2)["tx"][0]
                out = next(o for o in tx["vout"] if o["scriptPubKey"]["hex"] == SCRIPT.hex())
                coinbases.append((bytes.fromhex(tx["txid"])[::-1], out["n"], round(out["value"] * 10**8)))
        value = min(v for _, _, v in coinbases) // OUTPUTS
        coins = []
        for _ in range(make):
            txs = [transaction([coinbases.popleft()[:2]], value, OUTPUTS) for _ in range(TXS)]
            node.call("generateblock", address, [tx.hex() for tx in txs])
            for tx in txs:
                txid = hashlib.sha256(hashlib.sha256(tx).digest()).digest()
                coins += [(txid, index) for index in range(OUTPUTS)]
        random.Random(7).shuffle(coins)
        for _ in range(spend):
            txs = [transaction([coins.pop() for _ in range(INPUTS)], value, 1) for _ in range(TXS)]
            node.call("generateblock", address, [tx.hex() for tx in txs])
    partial = chain_file.with_suffix(".part")
    with partial.open("wb") as chain:
        for part in sorted((datadir / "devnet-coins/blocks").glob("blk*.dat")):
            chain.write(part.read_bytes())
    partial.rename(chain_file)
    shutil.rmtree(datadir)


def at(line):
    return datetime.datetime.fromisoformat(line.split(" ", 1)[0])


def seconds(first, last):
    return round((last - first).total_seconds(), 2)


def log_of(datadir):
    return datadir / "devnet-coins/debug.log"


def run(binary, chain_file, size, name, rest):
    datadir = pathlib.Path(tempfile.mkdtemp(dir=chain_file.parent, prefix=f"{name}-{size}-"))
    counters = datadir / "perf"
    prefix = ["perf", "stat", "-x,", "-e", "instructions:u", "-o", counters] if PERF else []
    with Node(binary, datadir) as node:
        first_block(node)
    log_of(datadir).unlink()
    began, cpu_before = time.monotonic(), resource.getrusage(resource.RUSAGE_CHILDREN)
    top = subprocess.Popen(
        [*prefix, binary, f"-datadir={datadir}", *OFFLINE, "-server=0",
         f"-loadblock={chain_file}", *([] if rest else ["-stopafterblockimport"]), "-par=4", f"-dbcache={size}", "-maxmempool=5",
         "-checkmempool=0", "-checkblockindex=0", "-debug=bench", "-logtimemicros=1"])
    peak, written = {"VmHWM": 0, "RssAnon": 0}, 0
    child, imported = None if PERF else top.pid, None
    try:
        while top.poll() is None:
            if time.monotonic() - began > LIMIT:
                raise SystemExit(f"{name} at -dbcache={size} did not end")
            try:
                child = child or int(pathlib.Path(f"/proc/{top.pid}/task/{top.pid}/children").read_text().split()[0])
                status = dict(re.findall(r"^(\w+):\s+(\d+) kB", pathlib.Path(f"/proc/{child}/status").read_text(), re.M))
                peak = {key: max(old, int(status.get(key, 0)) >> 10) for key, old in peak.items()}
                written = int(re.search(r"^write_bytes: (\d+)", pathlib.Path(f"/proc/{child}/io").read_text(), re.M)[1])
            except (OSError, IndexError, TypeError):  # it is about to start or has just ended
                pass
            if rest and child:
                if imported is None and log_of(datadir).exists() and "loadblk thread exit" in log_of(datadir).read_text(errors="replace"):
                    imported = time.monotonic()
                if imported and time.monotonic() - imported > rest:
                    os.kill(child, signal.SIGTERM)
                    rest = 0
            with contextlib.suppress(subprocess.TimeoutExpired):
                top.wait(0.05)
        gone = datetime.datetime.now(datetime.timezone.utc)
    finally:
        if top.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(child or top.pid, signal.SIGKILL)
            top.wait()
    wall = time.monotonic() - began
    if top.returncode:
        raise SystemExit(f"{name} at -dbcache={size} ended with {top.returncode}")
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = used.ru_utime + used.ru_stime - cpu_before.ru_utime - cpu_before.ru_stime
    instructions = float(re.search(r"^(\d+),", counters.read_text(), re.M)[1]) if PERF else 0
    log = log_of(datadir).read_text(errors="replace").splitlines()
    ends = [line for line in log if "Shutdown: " in line]
    took = seconds(at(ends[0]), gone)
    stop = log[log.index(ends[0]):log.index(ends[-1]) + 1]
    pauses = [(seconds(at(a), at(b)), b.split(" ", 1)[1][:90]) for a, b in zip(stop, stop[1:]) if b[:2] == a[:2] == "20"]
    writes = [int(m[1]) for line in log if (m := re.search(r"write coins cache to disk \((\d+) coins.*started", line)) and m[1] != "0"]
    with Node(binary, datadir) as node:
        info = node.call("gettxoutsetinfo", "muhash")
    print(f"{name:7} -dbcache={size:<5} {instructions / 1e9:6.1f} G instructions, {cpu:6.1f} s CPU, "
          f"{wall:6.1f} s, peak {peak['VmHWM']} MiB ({peak['RssAnon']} heap), {written >> 20} MiB to disk, {len(writes)} writes {writes[:4]}, "
          f"shutdown {took} s ({seconds(at(ends[0]), at(ends[-1]))} s in its log), load {os.getloadavg()[0]:.0f}", flush=True)
    print(*(f"    {pause:5.2f} s before {line}" for pause, line in pauses if pause >= 0.03), sep="\n", flush=True)
    shutil.rmtree(datadir)
    return took, (info["height"], info["txouts"], info["muhash"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("dashd", "rdashd", "work"):
        parser.add_argument(f"--{name}", type=lambda path: pathlib.Path(path).resolve(), required=True)
    parser.add_argument("--sizes", default="4,100,450,2000")
    parser.add_argument("--make", type=int, default=40)
    parser.add_argument("--spend", type=int, default=25)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--rest", type=float, default=0)
    args = parser.parse_args()
    chain_file = args.work / f"devnet-{args.make}-{args.spend}.dat"
    if not chain_file.exists():
        make_chain(args.dashd, chain_file, args.make, args.spend)
    ends = set()
    for size in map(int, args.sizes.split(",")):
        stops = {binary: [] for binary in (args.dashd, args.rdashd)}
        for _ in range(args.rounds):
            for binary in stops:
                took, end = run(binary, chain_file, size, binary.name, args.rest)
                stops[binary].append(took)
                ends.add(end)
        print(f"-dbcache={size}: median shutdown {', '.join(f'{b.name} {statistics.median(t)} s' for b, t in stops.items())}", flush=True)
    print("the same coins in every run:" if len(ends) == 1 else "DIFFERENT coins:", *(f"{h} {n} {m[:16]}" for h, n, m in ends))
    height = 1 + 50 * first_batches(args.make) + args.make + args.spend
    whole = all(h == height for h, _, _ in ends)
    if not whole:
        print(f"the chain has {height} blocks: not all were imported")
    raise SystemExit(len(ends) != 1 or not whole)


if __name__ == "__main__":
    main()
