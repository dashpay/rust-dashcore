"""Runs an ElectrumX on dashd and one on rdashd over the same regtest chain and compares every
answer they give; run.sh starts it. The chain is setup-dashd's masternode network: a wallet's
payments, provider transactions and quorum commitments. Four rounds: the chain as it is, a payment in
the mempool, the blocks that confirm it, and a reorganisation of two blocks."""

import asyncio
import base64
import hashlib
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import aiorpcx

BUDGET = 120
PASSWORD = "explorer"


def free_ports(count):
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


def wait_for(what, ready):
    deadline = time.monotonic() + BUDGET
    while not ready():
        if time.monotonic() > deadline:
            sys.exit(f"timed out: {what}")
        time.sleep(0.2)


class Node:
    """A node and the ElectrumX that indexes from it."""

    def __init__(self, name, binary, home, args):
        self.name, self.dir = name, home / name
        self.p2p, self.rpc, self.tcp = free_ports(3)
        self.dir.mkdir(exist_ok=True)
        self.processes = []
        # The chain is from 2014: without -maxtipage a node takes itself for one that still syncs.
        self.start([binary, "-regtest", "-server=1", "-txindex=1", f"-datadir={self.dir}",
                    f"-bind=127.0.0.1:{self.p2p}", f"-port={self.p2p}", f"-rpcport={self.rpc}",
                    f"-rpcuser={PASSWORD}", f"-rpcpassword={PASSWORD}", "-printtoconsole=0",
                    "-maxtipage=999999999", "-deprecatedrpc=service", "-fallbackfee=0.0001", *args])
        wait_for(f"{name}'s RPC", self.answers)

    def start(self, command, env=None):
        log = open(self.dir / f"{Path(command[0]).name}.out", "wb")
        self.processes.append(subprocess.Popen(command, env=env, stdout=log, stderr=log))

    def call(self, method, *params, wallet=""):
        body = json.dumps({"method": method, "params": params}).encode()
        login = base64.b64encode(f"{PASSWORD}:{PASSWORD}".encode()).decode()
        url = f"http://127.0.0.1:{self.rpc}/{wallet}"
        request = urllib.request.Request(url, body, {"Authorization": f"Basic {login}"})
        try:
            with urllib.request.urlopen(request, timeout=BUDGET) as reply:
                return json.load(reply)["result"]
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{self.name} {method}: {error.read().decode()}") from None

    def answers(self):
        try:
            return self.call("getblockcount") is not None
        except (OSError, RuntimeError):
            return False

    def index(self, server):
        (self.dir / "electrumx").mkdir()
        self.start([server], {
            "COIN": "Dash", "NET": "regtest", "DB_ENGINE": "leveldb",
            "DB_DIRECTORY": str(self.dir / "electrumx"),
            "DAEMON_URL": f"http://{PASSWORD}:{PASSWORD}@127.0.0.1:{self.rpc}/",
            "SERVICES": f"tcp://127.0.0.1:{self.tcp}", "PEER_DISCOVERY": "off", "PEER_ANNOUNCE": "",
            "COST_SOFT_LIMIT": "0", "COST_HARD_LIMIT": "0",
            "DAEMON_POLL_INTERVAL_BLOCKS": "500", "DAEMON_POLL_INTERVAL_MEMPOOL": "500",
        })

    def stop(self):
        for process in reversed(self.processes):
            process.terminate()
            try:
                process.wait(60)
            except subprocess.TimeoutExpired:
                process.kill()


def without_clock(value):
    """Leaves out `protx info`'s `last...Elapsed` fields, seconds since a time on the clock."""
    if isinstance(value, dict):
        return {k: without_clock(v) for k, v in value.items() if not k.endswith("Elapsed")}
    return value


async def answer(session, method, params):
    try:
        return without_clock(await session.send_request(method, params))
    except aiorpcx.RPCError as error:
        return f"error {error.code}: {error.message}"


async def settle(sessions, height, mempool):
    """Waits until both servers have the tip's height and `mempool`'s transactions of a script."""
    deadline = time.monotonic() + BUDGET
    while True:
        tips = [(await answer(s, "blockchain.headers.subscribe", []))["height"] for s in sessions]
        seen = [mempool is None
                or await answer(s, "blockchain.scripthash.get_mempool", [mempool]) != []
                for s in sessions]
        if tips == [height, height] and all(seen):
            return
        if time.monotonic() > deadline:
            sys.exit(f"timed out: height {height}, the servers are at {tips}, mempool {seen}")
        await asyncio.sleep(0.3)


def scripthash(script):
    return hashlib.sha256(bytes.fromhex(script)).digest()[::-1].hex()


async def compare(name, dashd, sessions, paid=None):
    """Asks both servers for everything about the chain of `dashd`. Only `masternode.list` is left
    out: this ElectrumX fails on it with either node (its session has no `mn_cache`)."""
    height = dashd.call("getblockcount")
    await settle(sessions, height, paid)
    blocks = [dashd.call("getblock", dashd.call("getblockhash", h), 2) for h in range(height + 1)]
    txs = [(b["height"], tx) for b in blocks[1:] for tx in b["tx"]]
    scripts = {o["scriptPubKey"]["hex"] for _, tx in txs for o in tx["vout"]}
    hashes = sorted(scripthash(s) for s in scripts) + ([paid] if paid else [])
    calls = [(f"blockchain.scripthash.{what}", [h]) for h in hashes
             for what in ("get_history", "get_balance", "listunspent", "get_mempool")]
    calls += [("blockchain.transaction.get", [tx["txid"], True]) for _, tx in txs]
    calls += [("blockchain.transaction.get_merkle", [tx["txid"], h]) for h, tx in txs[::40]]
    calls += [("protx.info", [tx["txid"]]) for _, tx in txs if tx["type"] == 1]
    calls += [("blockchain.block.headers", [0, height + 1]),
              ("protx.diff", [100, height]), ("blockchain.relayfee", []),
              ("blockchain.estimatefee", [2]), ("mempool.get_fee_histogram", [])]
    answers = [await asyncio.gather(*(answer(s, m, p) for m, p in calls)) for s in sessions]
    differ = [(c, a, b) for c, a, b in zip(calls, *answers) if a != b]
    for (method, params), theirs, ours in differ[:10]:
        if isinstance(theirs, dict) and isinstance(ours, dict):
            keys = [k for k in {**theirs, **ours} if theirs.get(k) != ours.get(k)]
            theirs, ours = ({k: a.get(k) for k in keys} for a in (theirs, ours))
        print(f"{method} {params}\n  dashd  {str(theirs)[:600]}\n  rdashd {str(ours)[:600]}")
    errors = sorted({m for (m, _), a in zip(calls, answers[0]) if str(a).startswith("error ")})
    if errors:
        sys.exit(f"{name}: errors from {errors}")
    history = sum(len(a) for (m, _), a in zip(calls, answers[0]) if m.endswith("get_history"))
    print(f"{name}: height {height}, {len(txs)} transactions, {len(calls)} calls, "
          f"{len(differ)} different; {history} history entries", flush=True)
    if history < sum(bool(tx["vout"]) for _, tx in txs):
        sys.exit("the histories hold fewer entries than the chain has transactions with outputs")
    return not differ


async def rounds(dashd, rdashd):
    async with (aiorpcx.connect_rs("127.0.0.1", dashd.tcp) as theirs,
                aiorpcx.connect_rs("127.0.0.1", rdashd.tcp) as ours):
        sessions = [theirs, ours]
        for session in sessions:
            session.sent_request_timeout = BUDGET
            await session.send_request("server.version", ["explorer", "1.4"])
        same = await compare("the chain", dashd, sessions)

        wallet = "wallet/" + dashd.call("listwallets")[0]
        address = dashd.call("getnewaddress", wallet=wallet)
        paid = scripthash(dashd.call("validateaddress", address)["scriptPubKey"])
        dashd.call("sendtoaddress", address, 1.5, wallet=wallet)
        same &= await compare("a payment in the mempool", dashd, sessions, paid)

        dashd.call("generatetoaddress", 3, address)
        same &= await compare("three more blocks", dashd, sessions)

        fork = dashd.call("getblockhash", dashd.call("getblockcount") - 1)
        dashd.call("invalidateblock", fork)
        dashd.call("generatetoaddress", 4, dashd.call("getnewaddress", wallet=wallet))
        wait_for("rdashd on the new branch",
                 lambda: rdashd.call("getbestblockhash") == dashd.call("getbestblockhash"))
        same &= await compare("a reorganisation of two blocks", dashd, sessions)
        return same


def main():
    rdashd_binary, dashd_binary, network, work = map(Path, sys.argv[1:])
    server = work / "venv/bin/electrumx_server"
    metadata = json.loads((network / "network.json").read_text())
    home = Path(tempfile.mkdtemp(prefix="run-", dir=work))
    nodes = []
    try:
        shutil.copytree(network / metadata["controller"]["datadir"], home / "dashd")
        extra = metadata["dashd_extra_args"]
        dashd = Node("dashd", dashd_binary, home,
                     [*extra, "-reindex", f"-wallet={metadata['controller']['wallet']}"])
        nodes.append(dashd)
        height = metadata["chain_height"]
        wait_for("dashd's chain", lambda: dashd.call("getblockcount") == height)
        rdashd = Node("rdashd", rdashd_binary, home,
                      [*extra, f"-connect=127.0.0.1:{dashd.p2p}"])
        nodes.append(rdashd)
        wait_for("rdashd's chain", lambda: rdashd.call("getblockcount") == height)
        for node in nodes:
            node.index(server)
            wait_for(f"{node.name}'s ElectrumX", lambda: listens(node.tcp))
        same = asyncio.run(rounds(dashd, rdashd))
    finally:
        for node in reversed(nodes):
            node.stop()
    print("the same answers" if same else "the answers differ", f"({home})")
    sys.exit(not same)


def listens(port):
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    except OSError:
        return False


main()
