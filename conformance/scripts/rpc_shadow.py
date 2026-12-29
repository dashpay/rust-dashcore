#!/usr/bin/env python3
"""Compares the RPC answers of a dashd and an rdashd while both run, and stops at the first difference.

    rpc_shadow.py --dashd PORT COOKIE --rdashd PORT COOKIE [options]      beside two nodes that run already
    rpc_shadow.py --start DASHD RDASHD DIR [options] [-- NODE-OPTION ...]  starts both itself, on regtest

It goes up the chain that both nodes have, asks both the same calls about each block, and then follows the chain. While both are
at the same tip it also compares what they say of the tip. See "Shadow" in conformance/README.md: which calls, what may differ,
and the exit status. All calls only read.
"""

import argparse
import base64
import collections
import concurrent.futures
import http.client
import json
import os
import random
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(1, str(Path(__file__).resolve().parents[2] / "contrib/node"))
from replies import Number, differences, plain, replies_to, strict

NAMES = ("dashd", "rdashd")
PUBLIC = ("main", "test")
WARMUP = -28
OUT_OF_RANGE = -8
# What a reply about a block says of the tip, of the blocks above, or of the locks that have arrived.
OF_TRANSACTIONS = {"confirmations", "nextblockhash", "chainlock", "instantlock", "spentTxId", "spentIndex", "spentHeight"}
TIP_FIELDS = {
    "getblockheader": {"confirmations", "nextblockhash", "chainlock"},
    "getblock": OF_TRANSACTIONS,
    "getspecialtxes": OF_TRANSACTIONS,
}
# What depends on a node's own past or clock: only its type is compared. A node drops an InstantSend lock at some time after the
# ChainLock, for example.
OWN_FIELDS = {
    "getblock": {"instantlock_internal"},
    "getspecialtxes": {"instantlock_internal"},
    "getblockchaininfo": {"size_on_disk", "verificationprogress", "initialblockdownload"},
}
# What a pre-release of dashd warns of as long as it has nothing else to say, and a release never does.
PRE_RELEASE = "This is a pre-release test build - use at your own risk - do not use for mining or merchant applications"
LATER = 1000  # how many calls wait for a shared tip, to have the fields above compared
TIP_CALLS = [
    ("getblockchaininfo", []),
    ("getchaintips", []),
    ("getdifficulty", []),
    ("getchaintxstats", []),
    ("getindexinfo", []),
    ("getgovernanceinfo", []),
    ("masternode", ["count"]),
    ("masternodelist", ["json"]),
]


class Different(Exception):
    """A difference that lasted: (height, block, call, field, the two values)."""


class Moved(Exception):
    """The chain changed under the calls."""


class Unusable(Exception):
    """The nodes can't be compared: a wrong option, or a node that is gone."""


class Stopped(Exception):
    pass


def block_calls(height, block, base, coins):
    """The calls about a block. `base` is the block compared before it, so that the lists' changes join up."""
    calls = [("getblockhash", [height]), ("getblockheader", [block]), ("getblockheader", [block, False])]
    calls += [("getblock", [block, 0]), ("getblock", [block, 3]), ("getblockstats", [block])]
    calls += [("getspecialtxes", [block, -1, 1000, 0, 2]), ("getdeploymentinfo", [block]), ("getblockfilter", [block])]
    calls += [("quorum", ["listextended", height])]
    if coins:
        calls += [("gettxoutsetinfo", ["muhash", block])]
    if height > 1:
        calls += [("getchaintxstats", [min(height - 1, 50), block])]
        calls += [("protx", [what, base, block]) for what in ("diff", "listdiff")]
    return calls


def label(call):
    """The call with "BLOCK" for a block's hash."""
    method, params = call
    return " ".join([method] + ["BLOCK" if re.fullmatch("[0-9a-f]{64}", str(p)) else json.dumps(p).strip('"') for p in params])


def without(value, tip, own):
    """`value` without the fields in `tip`, and with only the type of those in `own`."""
    if isinstance(value, dict):
        return {k: kind(v) if k in own else without(v, tip, own) for k, v in value.items() if k not in tip}
    if isinstance(value, list):
        return [without(v, tip, own) for v in value]
    return value


def kind(value):
    return f"({type(value).__name__})"


def as_release(reply):
    """dashd's getblockchaininfo reply, without the warning of a pre-release."""
    result = reply["result"]
    if isinstance(result, dict) and result.get("warnings") == PRE_RELEASE:
        return reply | {"result": result | {"warnings": ""}}
    return reply


def known_to_both(replies):
    """The getchaintips replies with the active tip and only the branches that both nodes know, in one order. How much of a
    side branch a node has fetched is its own matter; whether the branch is valid is not."""
    known = [{tip["hash"]: tip for tip in reply["result"]} for reply in replies]
    shared = known[0].keys() & known[1].keys()
    return [
        reply | {"result": [tips[h] | {"status": status(tips[h])} for h in sorted(tips) if h in shared or active(tips[h])]}
        for reply, tips in zip(replies, known)
    ]


def active(tip):
    return tip["status"] == "active"


def status(tip):
    return tip["status"] if tip["status"] in ("active", "invalid") else "a side branch"


def first_field(a, b, path=""):
    """(path, dashd's value, rdashd's value) of the first difference, or None."""
    if isinstance(a, dict) and isinstance(b, dict):
        for key in [*a, *(k for k in b if k not in a)]:
            # a key that is no name, such as an outpoint, is data
            inner = f"{path}.{key if re.fullmatch('[A-Za-z_][A-Za-z_0-9]{0,40}', key) else '*'}"
            if key not in a or key not in b:
                return inner, a.get(key, "(absent)"), b.get(key, "(absent)")
            if found := first_field(a[key], b[key], inner):
                return found
        return None if list(a) == list(b) else (path + " (the order of its fields)", list(a), list(b))
    if isinstance(a, list) and isinstance(b, list):
        for i, (x, y) in enumerate(zip(a, b)):
            if found := first_field(x, y, f"{path}[{i}]"):
                return found
        return None if len(a) == len(b) else (path + " (its length)", len(a), len(b))
    return None if repr(a) == repr(b) else (path, a, b)


def text(value):
    """`value` as JSON, with its numbers as the reply spelled them."""
    if isinstance(value, Number):
        return str(value)
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(k)}: {text(v)}" for k, v in value.items()) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(map(text, value)) + "]"
    return json.dumps(value)


class Node:
    def __init__(self, name, port, cookie, patience):
        self.name, self.port, self.cookie, self.patience = name, port, Path(cookie), patience
        self.timeout = max(patience, 60)  # for one reply
        self.local, self.process = threading.local(), None

    def raw(self, method, params):
        """The reply to a batch of one call. A node that is down or still loading gets `patience` to come back."""
        body, deadline = json.dumps([{"id": 0, "method": method, "params": params}]), None
        while True:
            try:
                return self.once(body)
            except TimeoutError:
                self.local.connection.close()
                self.local.connection = None
                raise Unusable(f"{self.name}: no answer to {method} in {self.timeout:g} s") from None
            except (OSError, http.client.HTTPException) as error:
                self.local.connection = None
                now = time.monotonic()
                deadline = deadline or now + self.patience
                if self.process and self.process.poll() is not None:
                    raise Unusable(f"{self.name} ended with {self.process.returncode}: see its debug.log") from None
                if now > deadline:
                    raise Unusable(f"{self.name} at port {self.port} doesn't answer: {error}") from None
            pause(0.5)

    def once(self, body):
        if getattr(self.local, "connection", None) is None:
            self.local.connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
            self.local.auth = "Basic " + base64.b64encode(self.cookie.read_bytes().strip()).decode()
        self.local.connection.request("POST", "/", body, {"Authorization": self.local.auth})
        reply = self.local.connection.getresponse()
        data = reply.read()
        if reply.status != 200:  # a cookie from before a restart, or a full work queue
            raise OSError(f"HTTP status {reply.status}")
        if b'"code":%d' % WARMUP in data[:200]:
            raise OSError("it is still loading")
        return data

    def result(self, method, *params):
        """(the result, the error's code). The error's text may quote the chain, so it goes no further."""
        reply = json.loads(self.raw(method, list(params)))[0]
        return reply["result"], reply["error"] and reply["error"].get("code")

    def __call__(self, method, *params):
        result, error = self.result(method, *params)
        if error:
            raise Unusable(f"{self.name}: {method} gave the error {error}")
        return result

    def hash_at(self, height):
        """The hash in this node's best chain, or None above its tip."""
        result, error = self.result("getblockhash", height)
        if error == OUT_OF_RANGE:
            return None
        if error or not isinstance(result, str):
            raise Unusable(f"{self.name}: getblockhash gave no hash at height {height}, error {error}")
        return result


def pause(seconds):
    if stopping.wait(seconds):
        raise Stopped


stopping, starting = threading.Event(), threading.Event()


class Shadow:
    def __init__(self, nodes, args):
        self.nodes, self.args = nodes, args
        self.pool = concurrent.futures.ThreadPoolExecutor(args.callers) if args.callers > 1 else None
        self.lock = threading.Lock()
        self.counts = collections.Counter()
        self.asked, self.ignored, self.errors, self.skipped = (collections.Counter() for _ in range(4))
        self.checked = collections.deque(maxlen=100_000)  # (height, hash), the newest last
        self.later = collections.OrderedDict()  # (height, block, a call's label): the call
        self.next, self.tip, self.uneven, self.said = args.first, None, None, time.monotonic()
        self.behind = self.refused = None  # since when a node stands still, and since when it refuses a block

    # What one call says

    def ask(self, call):
        """None if the nodes agree, or (whether only the tip's fields differ, the field, the two values)."""
        replies = [node.raw(*call) for node in self.nodes]
        parsed = [replies_to([call], reply) for reply in replies]
        name = f"{call[0]} {call[1][0]}" if call[0] in ("protx", "quorum") else call[0]
        self.count(self.counts, "calls")
        self.count(self.asked, name)
        if None in parsed:
            return False, "(no valid reply)", *(reply[:2000].decode(errors="replace") for reply in replies)
        if replies[0] == replies[1]:
            if parsed[0][0]["error"]:
                self.count(self.errors, name)
            return None
        try:
            different = differences([call], *replies, parsed)[0]
            forms = [plain(strict(reply))[0] for reply in replies]
        except AssertionError:
            return False, "(a field given twice)", *(reply[:2000].decode(errors="replace") for reply in replies)
        if not different:
            self.count(self.ignored, f"{call[0]}: a node's own values, or an order")
            return None
        tips = call[0] == "getchaintips" and all(form["error"] is None for form in forms)
        if tips:
            forms = known_to_both(forms)
        own, about_tip = OWN_FIELDS.get(call[0], set()), TIP_FIELDS.get(call[0], set())
        pre_release = call[0] == "getblockchaininfo" and as_release(forms[0]) != forms[0]
        if pre_release:
            forms[0] = as_release(forms[0])
            self.count(self.ignored, "getblockchaininfo: dashd's warning that it is a pre-release")
        everything = first_field(*forms)
        found = first_field(*(without(form, set(), own) for form in forms))
        if found is None and everything is None and not tips and not pre_release:
            return False, "(spacing or escapes)", *(reply[:2000].decode(errors="replace") for reply in replies)
        if found is None:
            if everything or tips:
                self.count(self.ignored, f"{call[0]}: {name_of(everything[0]) if everything else 'side branches'}")
            return None
        lasting = first_field(*(without(form, about_tip, own) for form in forms))
        path, *values = lasting or found
        return lasting is None, path.removeprefix(".result").lstrip(".") or "the result", *values

    def count(self, counter, name, n=1):
        with self.lock:
            counter[name] += n

    def bests(self):
        return [node("getbestblockhash") for node in self.nodes]

    def check(self, height, block, call, about_tip=False):
        """Asks until the nodes agree, for as long as `patience`. False if they weren't at one tip, on which the rest depends."""
        deadline = None
        while found := self.ask(call):
            if about_tip or found[0]:  # these count only if both nodes were at one tip all the while
                before = self.bests()
                found = self.ask(call)
                if found is None:
                    return True
                if before != [before[0]] * 2 or self.bests() != before:
                    return False
            if [node.hash_at(height) for node in self.nodes] != [block, block]:
                raise Moved
            deadline = self.wait(deadline, height, block, call, *found[1:])
        return True

    def wait(self, deadline, height, block, call, field, theirs, ours):
        now = time.monotonic()
        if deadline is None:
            deadline = now + self.args.patience
            say(f"height {height}: {label(call)}: {field} differs; asking again for up to {self.args.patience:g} s")
        elif now > deadline:
            raise Different(height, block, call, field, theirs, ours)
        pause(min(1, self.args.patience / 5))
        return deadline

    def check_all(self, height, block, calls, **how):
        """The calls that must wait for a shared tip."""
        if self.pool is None:
            return [call for call in calls if not self.check(height, block, call, **how)]
        asked = [self.pool.submit(self.check, height, block, call, **how) for call in calls]
        errors = [error for error in [done.exception() for done in asked] if error]
        for error in sorted(errors, key=lambda e: isinstance(e, Moved)):  # a difference goes before a move
            raise error
        return [call for call, done in zip(calls, asked) if not done.result()]

    # Along the chain

    def run(self):
        split = None  # (when it may be reported, the fork)
        while True:
            self.unwind()
            heights = [node("getblockcount") for node in self.nodes]
            last = self.args.last
            end = min(heights) if last is None else min(*heights, last)
            # With a step, or with the next block still to come, two chains may differ below it.
            height = self.next if self.next <= end else end
            hashes = [node.hash_at(height) for node in self.nodes]
            if None in hashes:
                pause(0.1)
                continue
            if hashes[0] != hashes[1]:
                fork = self.fork(height)
                if fork is not None:
                    deadline = split[0] if split and split[1] == fork else None
                    split = self.wait(deadline, *fork), fork
                continue
            split = None
            if self.next <= end:
                if self.block(self.next, hashes[0]):
                    self.next += self.args.step
                self.progress(heights)
            elif last is not None and self.next > last:
                deadline = time.monotonic() + self.args.patience
                while not self.at_tip() and time.monotonic() < deadline:
                    pause(self.args.poll)
                return
            else:
                self.at_tip()
                self.laggard(heights)
                pause(self.args.poll)

    def unwind(self):
        """Forgets the blocks that a reorg has taken from either node's chain; they are compared anew."""
        gone = 0
        while self.checked and any(node.hash_at(self.checked[-1][0]) != self.checked[-1][1] for node in self.nodes):
            self.next = self.checked.pop()[0]
            gone += 1
        if gone:
            self.counts["reorgs"] += 1
            self.counts["heights"] -= gone
            say(f"a reorg: going on from height {self.next}")

    def fork(self, height):
        """The first height at which the nodes' chains differ, as a difference; None if they no longer do."""
        low = self.checked[-1][0] if self.checked else -1
        while height - low > 1:
            middle = (low + height) // 2
            hashes = [node.hash_at(middle) for node in self.nodes]
            low, height = (middle, height) if hashes[0] == hashes[1] else (low, middle)
        hashes = [node.hash_at(height) for node in self.nodes]
        if None in hashes or hashes[0] == hashes[1]:
            return None
        return height, None, ("getblockhash", [height]), "the block's hash", *hashes

    def block(self, height, block):
        """Whether the block was still both nodes' block at this height after all the calls."""
        base = self.checked[-1][1] if self.checked else self.nodes[0].hash_at(min(1, height))
        try:
            waiting = self.check_all(height, block, block_calls(height, block, base, self.args.coins))
        except Moved:
            return False
        if [node.hash_at(height) for node in self.nodes] != [block, block]:
            return False
        for call in waiting:
            self.later[height, block, label(call)] = call
        while len(self.later) > LATER:
            self.count(self.skipped, self.later.popitem(last=False)[1][0])
        self.checked.append((height, block))
        self.counts["heights"] += 1
        return True

    def at_tip(self):
        """What the nodes say of a tip that both have, once for each tip, and what waited for one. Whether that is done."""
        bests = self.bests()
        if bests[0] != bests[1]:
            if bests != self.uneven:
                self.counts["uneven tips"] += 1
            self.uneven = bests
            return False
        try:
            if bests[0] != self.tip:
                height = self.nodes[0]("getblockheader", bests[0])["height"]
                if self.check_all(height, bests[0], TIP_CALLS, about_tip=True):
                    return False
                self.tip = bests[0]
                self.counts["tips"] += 1
                say(f"the same at the tip, height {height}")
        except Moved:
            return False
        for key, call in list(self.later.items()):
            try:
                if not self.check(*key[:2], call):
                    return False
            except Moved:  # `unwind` has it compared anew
                pass
            del self.later[key]
        return True

    def laggard(self, heights):
        """A node that stands still below the other's height because it calls the other's block invalid is no laggard."""
        now = time.monotonic()
        if heights[0] == heights[1]:
            self.behind = self.refused = None
            return
        if self.behind is None or self.behind[0] != min(heights):
            self.behind, self.refused = (min(heights), now), None
            return
        refused = self.refusal(heights)
        if refused is None or self.refused is None or self.refused[0] != refused:
            self.refused = refused and (refused, now)
        elif now - self.refused[1] > self.args.patience:
            raise Different(*refused)
        if now - self.behind[1] > self.args.patience:
            say(f"{NAMES[heights[0] > heights[1]]} has stayed at height {min(heights)}, the other is at {max(heights)}")
            self.behind = (min(heights), now)

    def refusal(self, heights):
        """The other node's block that the node behind calls invalid, as a difference."""
        behind, ahead = sorted((0, 1), key=lambda node: heights[node])
        for tip in self.nodes[behind]("getchaintips"):
            if tip["status"] == "invalid" and self.nodes[ahead].hash_at(tip["height"]) == tip["hash"]:
                values = ["active", "active"]
                values[behind] = "invalid"
                return tip["height"], tip["hash"], ("getchaintips", []), "status", *values
        return None

    def progress(self, heights):
        if time.monotonic() - self.said > 60:
            self.said = time.monotonic()
            say(f"compared up to height {self.next - self.args.step} of {min(heights)}")

    def without_answer(self):
        return sorted(name for name, errors in self.errors.items() if errors == self.asked[name])

    def summary(self):
        for call in self.later.values():
            self.skipped[call[0]] += 1
        return {
            "heights compared": self.counts["heights"],
            "last height": self.checked[-1][0] if self.checked else None,
            "tips compared": self.counts["tips"],
            "reorgs": self.counts["reorgs"],
            "calls": self.counts["calls"],
            "uneven tips": self.counts["uneven tips"],
            "tip's fields not compared": dict(sorted(self.skipped.items())),
            "ignored": dict(sorted(self.ignored.items())),
            "same error from both": dict(sorted(self.errors.items())),
        }


def name_of(path):
    return re.sub(r"\[\d+\]", "", path).removeprefix(".result").lstrip(".") or "the result"


def say(text):
    print(text, flush=True)


def report(difference, public, directory):
    """On mainnet and testnet the values go only into the directory that the user names."""
    height, block, call, field, *values = difference.args
    say(f"DIFFERENCE at height {height}: {label(call)}: {field}")
    if not public:
        for name, value in zip(NAMES, values):
            say(f"  {name}: {text(value)[:2000]}")
    elif directory is None:
        say("  the values aren't shown on this network; --values DIR keeps them in a directory")
    if directory is not None:
        record = {"height": height, "block": block, "method": call[0], "params": call[1], "field": field} | dict(
            zip(NAMES, values)
        )
        path = directory / "differences.jsonl"
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(text(record) + "\n")
        say(f"  the values are in {path}")


def own_directory(path):
    """`path`, which only this user can read."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_mode & 0o077:
        raise Unusable(f"{path} must have mode 0700")
    return path


def free_port():
    while True:
        port = random.randrange(20_000, 29_000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass


def start(args, nodes):
    """Adds dashd, and rdashd connected to it, each in its own directory under DIR, to `nodes`."""
    home, p2p = own_directory(Path(args.start[2]).absolute()), free_port()
    args.coins = True
    options = ["-server=1", "-printtoconsole=0", "-dnsseed=0", "-fixedseeds=0", "-listenonion=0"]
    options += ["-txindex=1", "-coinstatsindex=1", "-blockfilterindex=1", *(args.options or ["-regtest"])]
    options += ["-nodaemon", "-nodaemonwait"]  # a node that left this script would outlive it
    network = ([f"-port={p2p}", f"-bind=127.0.0.1:{p2p}"], ["-listen=0", f"-connect=127.0.0.1:{p2p}"])
    for name, binary, own in zip(NAMES, args.start, network):
        datadir, cookie, port = own_directory(home / name), home / f"{name}.cookie", free_port()
        node = Node(name, port, cookie, max(args.patience, 60))
        command = [binary, f"-datadir={datadir}", f"-rpccookiefile={cookie}", f"-rpcport={port}", *own, *options]
        cookie.unlink(missing_ok=True)
        # its own session: Ctrl-C is for this script, which then stops the nodes
        starting.set()  # a signal now waits until `end` knows the node
        try:
            node.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
            nodes.append(node)
        except OSError as error:
            raise Unusable(f"{binary}: {error.strerror}") from None
        finally:
            starting.clear()
        pause(0)
        node("getblockcount")
        say(f"{name}: RPC port {port}, cookie file {cookie}")


def end(nodes):
    """Stops the nodes that this script started, by force if one takes too long."""
    started = [node.process for node in nodes if node.process]
    for process in started:
        process.terminate()
    deadline = time.monotonic() + 120
    for process in started:
        try:
            process.wait(max(1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            say(f"killed {process.args[0]}, which didn't stop")
            process.kill()
            process.wait()


def ready(nodes):
    """The network, once both nodes have built the indexes that they have, which must be the same."""
    chains = [node("getblockchaininfo")["chain"] for node in nodes]
    genesis = [node.hash_at(0) for node in nodes]
    if chains[0] != chains[1] or genesis[0] != genesis[1]:
        raise Unusable(f"the nodes are on different networks: {chains}")
    while True:
        indexes = [node("getindexinfo") for node in nodes]
        if indexes[0].keys() != indexes[1].keys():
            raise Unusable(f"the nodes have different indexes: {[sorted(i) for i in indexes]}")
        if all(index["synced"] for known in indexes for index in known.values()):
            return chains[0]
        say("waiting for the nodes' indexes")
        pause(10)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in NAMES:
        parser.add_argument(f"--{name}", nargs=2, metavar=("PORT", "COOKIE"), help=f"{name}'s RPC port and its cookie file")
    parser.add_argument("--start", nargs=3, metavar=("DASHD", "RDASHD", "DIR"), help="start these two binaries, with data in DIR")
    parser.add_argument("--from", dest="first", type=int, default=0, metavar="HEIGHT", help="the first height (0)")
    parser.add_argument("--until", dest="last", type=int, metavar="HEIGHT", help="end after this height; else follow the chain")
    parser.add_argument("--step", type=int, default=1, help="compare every so many heights (1)")
    parser.add_argument("--patience", type=float, default=300, metavar="SECONDS", help="how long a difference must last (300)")
    parser.add_argument("--poll", type=float, default=5, metavar="SECONDS", help="how often to look for a new block (5)")
    parser.add_argument("--callers", type=int, default=1, help="how many calls to have under way at once (1)")
    parser.add_argument("--coins", action="store_true", help="also compare the hash of all coins; the nodes flush to disk for it")
    parser.add_argument("--values", type=Path, metavar="DIR", help="keep a difference's values in DIR, which must have mode 0700")
    parser.add_argument(
        "options", nargs="*", metavar="NODE-OPTION", help="with --start: options for both nodes instead of -regtest"
    )
    args = parser.parse_args()
    if bool(args.start) == bool(args.dashd or args.rdashd) or bool(args.dashd) != bool(args.rdashd):
        parser.error("give --dashd and --rdashd, or --start")
    if args.options and not args.start:
        parser.error("node options need --start")
    if args.first < 0 or args.step < 1 or args.callers < 1 or args.patience < 0 or args.poll <= 0:
        parser.error("a number is out of range")
    if args.last is not None and args.last < args.first:
        parser.error("--until is below --from")
    return args


def last_line(error):
    trace = error.__traceback__
    while trace.tb_next:
        trace = trace.tb_next
    return f"{trace.tb_lineno} of {Path(trace.tb_frame.f_code.co_filename).name}"


def stop(*_):
    stopping.set()
    if not starting.is_set():
        raise Stopped


def main():
    args, nodes, shadow, chain, code = arguments(), [], None, None, 2
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stop)
    try:
        directory = own_directory(args.values) if args.values else None
        if args.start:
            start(args, nodes)
        else:
            nodes = [Node(n, int(port), cookie, args.patience) for n, (port, cookie) in zip(NAMES, (args.dashd, args.rdashd))]
        chain = ready(nodes)
        say(f"comparing on {chain}: {' and '.join(node('getnetworkinfo')['subversion'] for node in nodes)}")
        shadow = Shadow(nodes, args)
        shadow.run()
    except Stopped:
        pass
    except Unusable as error:
        say(f"error: {error}")
        shadow = None
    except Different as difference:
        report(difference, chain in PUBLIC, directory)
        code = 1
    except Exception as error:  # its text and its traceback may quote a reply
        say(f"error: {type(error).__name__} in line {last_line(error)}")
        shadow = None
    finally:
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, signal.SIG_IGN)
        stopping.set()
        end(nodes)
        if shadow and shadow.pool:
            shadow.pool.shutdown(cancel_futures=True)
    if shadow:
        for name in shadow.without_answer():
            say(f"{name} gave the same error on both every time: is an option missing?")
        say(json.dumps(shadow.summary()))
        if code != 1 and shadow.counts["heights"]:
            code = 0
    sys.exit(code)


if __name__ == "__main__":
    main()
