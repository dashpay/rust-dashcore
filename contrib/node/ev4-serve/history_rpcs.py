#!/usr/bin/env python3
"""Asks two nodes on the same chain the same RPCs about its history and compares the raw replies.

Usage: history_rpcs.py --seed N --out DIR [--parts PART,...] [--blocks FIRST-LAST] [--pairs N]
           [--infos N] [--heights N] [--events N] [--minutes N]
           LEFT_NETDIR:RPCPORT RIGHT_NETDIR:RPCPORT

A NETDIR holds the node's `.cookie`. Both nodes run without peers and with the same tip. PARTS, in
this order, all but `find` and `bans` by default:
  walk         `protx listdiff` of every block since DIP3 and the one before; notes every ban and revival
  find         looks for the bans and revivals with the left node alone, 32 blocks at a time, and writes
               the events.json of the walk. It compares nothing, and it does not see a masternode that
               joined and left within the 32 blocks
  lists        `protx list registered true` where a masternode was banned or revived and at random
               heights, `protx info` of the masternodes concerned just before and there, and the
               `masternode` lists at the tip; needs an events.json, of the walk or of find
  pairs        `protx listdiff` and `protx diff` of random pairs, `protx info` at random blocks
  deployments  `getdeploymentinfo` around every period boundary and every change of state
  bans         `protx listdiff` of every block with a ban or a revival and the one before, `protx info` of
               the masternodes concerned at both, in random order; needs an events.json

Not compared: `metaInfo`, what this node saw of a masternode, and the order of `updatedMNs`, which
Core keeps in a hash table with a new salt per process.

`find` and `bans` are for a chain too long for the whole walk and all lists.
--events N makes the lists part take N random blocks with a ban or a revival instead of all.
--minutes N starts no more requests of the bans part after N minutes.
--blocks limits all parts but pairs and deployments, so that several pairs of nodes can share the chain.
DIR gets `<part>.json` with counts and, per difference, `diff-<part>-<n>.json` with both replies.
--plant PART changes one byte of the right node's first reply in that part: exit code 1.
Exit code: 0 all equal, 1 a difference, 2 the run could not be made.
"""

import argparse
import base64
import http.client
import json
import random
import re
import sys
import time
import traceback
from bisect import bisect_right
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import pairwise
from pathlib import Path

UPDATED = re.compile(rb'"updatedMNs":\[(.*?)\](?=\},"error":)', re.DOTALL)
ENTRY = re.compile(rb',(?=\{"[0-9a-f]{64}":\{)')
META = re.compile(rb',"metaInfo":\{[^{}]*\}')
WINDOW = {"main": 4032, "test": 100, "regtest": 250}
MODES = ["addr", "evo", "full", "info", "json", "lastpaidblock", "lastpaidtime", "owneraddress", "payee"]
MODES += ["pubkeyoperator", "recent", "status", "votingaddress", "nosuchmode"]
MAX_DIFFS = 20
# dashd keeps the list of every 32nd block in memory.
SPAN = 32
POSE = {"ban": "PoSeBanHeight", "revival": "PoSeRevivedHeight"}


def posed(state):
    """What a masternode's changed fields show: a ban, a revival, both or none."""
    return [k for k, f in POSE.items() if state.get(f, -1) > 0]


def comparable(raw):
    raw = UPDATED.sub(lambda m: b'"updatedMNs":[' + b",".join(sorted(ENTRY.split(m[1]))) + b"]", raw)
    return META.sub(b"", raw)


class Node:
    def __init__(self, spec):
        netdir, port = spec.rsplit(":", 1)
        auth = base64.b64encode((Path(netdir) / ".cookie").read_bytes().strip()).decode()
        self.headers, self.seconds = {"Authorization": f"Basic {auth}"}, 0.0
        self.conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=900)

    def raw(self, calls):
        begin = time.monotonic()
        body = [{"id": i, "method": m, "params": p} for i, (m, *p) in enumerate(calls)]
        self.conn.request("POST", "/", json.dumps(body), self.headers)
        reply = self.conn.getresponse().read()
        self.conn.close()  # a node ends a connection left idle while the other one still answers
        self.seconds += time.monotonic() - begin
        return reply

    def results(self, calls, size=1000):
        out = []
        for at in range(0, len(calls), size):
            for r in json.loads(self.raw(calls[at : at + size])):
                if r["error"]:
                    raise RuntimeError(f"{calls[at + r['id']]}: {r['error']}")
                out.append(r["result"])
        return out


class Run:
    """The two nodes and what the current part has compared."""

    def __init__(self, args):
        self.args, self.nodes = args, [Node(s) for s in args.nodes]
        self.pool = ThreadPoolExecutor(2)
        infos = [n.results([("getblockchaininfo",)])[0] for n in self.nodes]
        tips = [(i["chain"], i["blocks"], i["bestblockhash"]) for i in infos]
        if tips[0] != tips[1]:
            raise RuntimeError(f"different tips: {tips}")
        self.chain, self.tip, self.best = tips[0]
        self.versions = [n.results([("getnetworkinfo",)])[0]["subversion"] for n in self.nodes]
        found = self.nodes[0].results([("getdeploymentinfo",)])[0]["deployments"]
        self.forks = {k: d["height"] for k, d in found.items() if d["active"] and d.get("height", 0) > 0}
        self.dip3 = self.forks["dip0003"]
        first, last = args.blocks or (0, self.tip)
        self.first, self.last = max(2, self.dip3 - 1, first), min(self.tip, last)
        self.eras = sorted((h, k) for k, h in self.forks.items() if h >= self.dip3)
        self.differed = False

    def start(self, part):
        self.part, self.calls, self.bytes, self.outcomes = part, 0, 0, Counter()
        self.differ, self.plant = [], self.args.plant == part
        self.begin = self.said = time.monotonic()
        for n in self.nodes:
            n.seconds = 0.0
        return random.Random(f"{self.args.seed} {part}")

    def ask(self, calls, size=100, label=None):
        """The left node's replies to `calls`, each compared with the right node's."""
        out = []
        for at in range(0, len(calls), size):
            part = calls[at : at + size]
            left, right = self.pool.map(lambda n, p=part: n.raw(p), self.nodes)
            if self.plant:
                self.plant, right = False, right.replace(b":", b";", 1)
            replies = json.loads(left)
            if [r["id"] for r in replies] != list(range(len(part))):
                raise RuntimeError(f"incomplete batch for {part[0]}")
            if left != right and comparable(left) != comparable(right):
                self.differs(part, left, right)
            self.calls, self.bytes = self.calls + len(part), self.bytes + len(left)
            for call, r in zip(part, replies):
                name = label or " ".join(str(x) for x in call[: 1 + (call[0] in ("protx", "masternode"))])
                self.outcomes[f"{name} | {'error ' + str(r['error']['code']) if r['error'] else 'result'}"] += 1
            out += replies
        return out

    def differs(self, calls, left, right):
        found = False
        for call in calls if len(calls) > 1 else []:
            one = [n.raw([call]) for n in self.nodes]
            if comparable(one[0]) != comparable(one[1]):
                self.save(call, *one)
                found = True
        if not found:
            self.save(calls if len(calls) > 1 else calls[0], left, right)

    def save(self, call, left, right):
        self.differ.append(call if isinstance(call, tuple) else ["one of", call[0], "to", call[-1]])
        if len(self.differ) <= MAX_DIFFS:
            text = {"call": call, "left": left.decode(), "right": right.decode(errors="replace")}
            (self.args.out / f"diff-{self.part}-{len(self.differ)}.json").write_text(json.dumps(text))

    def progress(self, done, of):
        if time.monotonic() - self.said > 60:
            self.said = time.monotonic()
            print(f"{self.part}: {done} of {of}, {len(self.differ)} differ, {self.said - self.begin:.0f} s", flush=True)

    def finish(self, **more):
        summary = {
            "part": self.part, "seed": self.args.seed, "chain": self.chain, "tip": [self.tip, self.best],
            "versions": self.versions, "forks": self.forks, "calls": self.calls, "bytes": self.bytes,
            "differ": len(self.differ), "first_different": self.differ[:MAX_DIFFS],
            "outcomes": dict(sorted(self.outcomes.items())), **more,
            "seconds": round(time.monotonic() - self.begin), "seconds_by_node": [round(n.seconds) for n in self.nodes],
        }  # fmt: skip
        self.differed |= bool(self.differ)
        (self.args.out / f"{self.part}.json").write_text(json.dumps(summary, indent=1) + "\n")
        print(json.dumps({k: v for k, v in summary.items() if k != "forks"}), flush=True)

    def era(self, height):
        at = bisect_right(self.eras, (height, "~"))
        return self.eras[at - 1][1] if at else "before dip0003"

    def hashes(self, heights):
        heights = sorted(set(heights))
        got = self.ask([("getblockhash", h) for h in heights], 1000)
        return {h: r["result"] for h, r in zip(heights, got)}


def walk(run):
    run.start("walk")
    changes, events = {}, {}
    for at in range(run.first, run.last + 1, 200):
        heights = range(at, min(run.last + 1, at + 200))
        for h, reply in zip(heights, run.ask([("protx", "listdiff", h - 1, h) for h in heights], 200)):
            diff, seen = reply["result"], changes.setdefault(run.era(h), Counter())
            seen["blocks"] += 1
            seen["added"] += len(diff["addedMNs"])
            seen["removed"] += len(diff["removedMNs"])
            for entry in diff["updatedMNs"]:
                for mn, state in entry.items():
                    seen.update(state.keys())
                    kinds = posed(state)
                    seen.update(kinds)
                    if kinds:
                        events.setdefault(h, []).append([mn, *kinds])
        run.progress(heights[-1], run.last)
    (run.args.out / "events.json").write_text(json.dumps(events))
    run.finish(blocks=[run.first, run.last], event_blocks=len(events), changes=changes)


def find(run):
    run.start("find")
    events, kinds = {}, Counter()
    # A span is the blocks [low, high); its reply is the difference of the lists of low - 1 and high - 1.
    bounds = [run.first, *range((run.first - 1) // SPAN * SPAN + SPAN + 1, run.last + 1, SPAN), run.last + 1]
    for at in range(0, len(bounds) - 1, 200):
        spans = list(pairwise(bounds[at : at + 201]))
        last = spans[-1][1] - 1
        while spans:
            split = []
            run.calls += len(spans)
            replies = run.nodes[0].results([("protx", "listdiff", low - 1, high - 1) for low, high in spans], 200)
            for (low, high), diff in zip(spans, replies):
                found = [[mn, *posed(state)] for entry in diff["updatedMNs"] for mn, state in entry.items()]
                found = [f for f in found if len(f) > 1]
                if high - low == 1 and found:
                    events[low] = found
                    kinds.update(f"{run.era(low)} {kind}" for _, *of in found for kind in of)
                elif high - low > 1 and (found or diff["addedMNs"] or diff["removedMNs"]):
                    middle = (low + high) // 2
                    split += [(low, middle), (middle, high)]
            spans = split
        run.progress(last, run.last)
    (run.args.out / "events.json").write_text(json.dumps(dict(sorted(events.items()))))
    run.finish(blocks=[run.first, run.last], compared=0, event_blocks=len(events), kinds=kinds)


def noted(run):
    """The bans and revivals in the range of --blocks, by block."""
    events = {int(h): e for h, e in json.loads((run.args.out / "events.json").read_text()).items()}
    return {h: e for h, e in sorted(events.items()) if run.first <= h <= run.last}


def lists(run):
    rng = run.start("lists")
    events = noted(run)
    if run.args.events is not None and run.args.events < len(events):
        events = {h: events[h] for h in sorted(rng.sample(list(events), run.args.events))}
    around = {h + d for h in run.forks.values() for d in (-2, -1, 0, 1) if run.first <= h + d <= run.last}
    drawn = {rng.randint(run.first, run.last) for _ in range(run.args.heights)}
    hashes = run.hashes([x for h in events for x in (h - 1, h)])
    heights, most = sorted(set(events) | around | drawn), 0
    for n, h in enumerate(heights):
        calls = [("protx", "list", "registered", True, h)]
        if h in around | drawn:
            calls += [("protx", "list", kind, detailed, h) for kind in ("valid", "evo") for detailed in (True, False)]
        calls += [("protx", "info", mn, hashes[x]) for mn, *_ in events.get(h, []) for x in (h - 1, h)]
        most = max(most, len(run.ask(calls)[0]["result"]))
        run.progress(n + 1, len(heights))
    run.ask([("masternode", "count"), ("masternodelist",), ("protx", "list"), ("protx", "list", "nosuchtype")], 1)
    run.ask([("masternode", "list", mode) for mode in MODES], 1, "masternode list <mode>")
    run.finish(
        blocks=[run.first, run.last],
        event_blocks=len(events),
        fork_blocks=len(around),
        random_blocks=len(drawn),
        most_masternodes=most,
    )


def pairs(run):
    rng = run.start("pairs")
    around = [min(run.tip, h + d) for h in run.forks.values() if h >= run.dip3 for d in (-2, -1, 0, 1)]
    stale = [{t["hash"] for t in n.results([("getchaintips",)])[0] if t["status"] != "active"} for n in run.nodes]
    stale = sorted(stale[0] & stale[1])
    drawn, eras = [], Counter()
    for n in range(run.args.pairs):
        base, block = sorted(rng.randint(1, run.tip) for _ in range(2))
        case = rng.choice(["any", "any", "since dip3", "since dip3", "short", "fork", "backwards"])
        if case == "since dip3":
            base, block = sorted(rng.randint(run.dip3, run.tip) for _ in range(2))
        elif case == "short":
            block = rng.randint(run.dip3, run.tip)
            base = max(1, block - rng.randint(0, 576))
        elif case == "fork":
            block = around[n % len(around)]
            base = rng.choice([rng.randint(1, block), max(1, block - rng.randint(1, 30))])
        elif case == "backwards":
            base, block = block, base
        drawn.append((base, block, rng.randrange(3)))
        eras[f"{run.era(base)} to {run.era(block)}"] += 1
    hashes = run.hashes([h for base, block, _ in drawn for h in (base, block)])
    for n, (base, block, form) in enumerate(drawn):
        a, b = [(base, block), (hashes[base], hashes[block]), (str(base), hashes[block])][form]
        run.ask([("protx", "listdiff", a, b), ("protx", "diff", a, b), ("protx", "diff", a, b, True)])
        run.progress(n + 1, len(drawn))

    good, unknown = run.best, rng.randbytes(32).hex()
    bad = [0, -1, run.tip + 1, "abc", "", unknown, None, True, 1.5, *stale]
    refused = [("protx", c, *x) for c in ("listdiff", "diff") for v in bad for x in ((v, good), (good, v), (v, v))]
    refused += [("protx", c, *x) for c in ("listdiff", "diff", "info") for x in ((), (good,))]
    run.ask(refused, 1, "refusals and stale blocks")

    heights = [rng.randint(run.dip3, run.tip) for _ in range(run.args.infos)]
    hashes, infos = run.hashes(heights), []
    listed = [r["result"] for r in run.ask([("protx", "list", "registered", False, h) for h in heights])]
    ever = sorted({mn for at in listed for mn in at})
    for h, at in zip(heights, listed):
        infos += [("protx", "info", rng.choice(at), hashes[h])] if at else []
        infos += [("protx", "info", rng.choice(ever), hashes[h])] + [("protx", "info", rng.choice(ever))]
    infos += [("protx", "info", mn, x) for mn in rng.sample(ever, min(5, len(ever))) for x in (*stale, unknown, "abc")]
    run.ask([*infos, ("protx", "info", unknown), ("protx", "info", "abc")], 20)
    run.finish(pairs=eras, stale_blocks=len(stale), masternodes_asked_of=len(ever))


def deployments(run):
    run.start("deployments")
    window, asked, hashes = WINDOW[run.chain], {}, {}

    def ask(heights):
        heights = sorted({h for h in heights if 0 <= h <= run.tip} - set(asked))
        hashes.update(run.hashes(heights))
        for at in range(0, len(heights), 200):
            part = heights[at : at + 200]
            for h, reply in zip(part, run.ask([("getdeploymentinfo", hashes[h]) for h in part], 200)):
                state = {}
                for name, d in reply["result"]["deployments"].items():
                    b = d.get("bip9", {})
                    state[name] = [d["active"], b.get("status"), b.get("status_next"), b.get("ehf_height")]
                asked[h] = state
            run.progress(at + len(part), len(heights))

    ask([b + d for b in range(0, run.tip + window, window) for d in (-2, -1, 0, 1)])
    ask([h + d for h in run.forks.values() for d in range(-3, 4)] + [run.tip])
    changes = {}
    known = sorted(asked)
    for low, high in pairwise(known):
        while asked[low] != asked[high]:
            left, right = low, high
            while right - left > 1:
                middle = (left + right) // 2
                ask([middle])
                left, right = (left, middle) if asked[middle] != asked[low] else (middle, right)
            changes[right] = {k: [asked[left][k], v] for k, v in asked[right].items() if v != asked[left][k]}
            low = right
    span = min(window, 200)
    ask([h + d for h in changes for d in (*range(-span, span + 1), -window, window)])
    run.finish(window=window, blocks=len(asked), changes=changes)


def bans(run):
    rng, events = run.start("bans"), noted(run)
    todo, done, kinds = list(events), [], Counter()
    rng.shuffle(todo)
    for at in range(0, len(todo), 20):
        if run.args.minutes is not None and time.monotonic() - run.begin >= 60 * run.args.minutes:
            break
        part, calls = todo[at : at + 20], []
        hashes = run.hashes([x for h in part for x in (h - 1, h)])
        for h in part:
            calls += [("protx", "listdiff", h - 1, h)]
            calls += [("protx", "info", mn, hashes[x]) for mn, *_ in events[h] for x in (h - 1, h)]
            kinds.update(f"{run.era(h)} {kind}" for _, *found in events[h] for kind in found)
        run.ask(calls)
        done += part
        run.progress(len(done), len(todo))
    run.finish(
        blocks=[run.first, run.last], event_blocks=len(todo), compared=len(done), kinds=kinds, heights=sorted(done)
    )


PARTS = {"walk": walk, "find": find, "lists": lists, "pairs": pairs, "deployments": deployments, "bans": bans}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--seed", required=True)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--parts", default="walk,lists,pairs,deployments")
    p.add_argument("--blocks", type=lambda x: tuple(int(h) for h in x.split("-")))
    p.add_argument("--pairs", type=int, default=800)
    p.add_argument("--infos", type=int, default=1000)
    p.add_argument("--heights", type=int, default=200)
    p.add_argument("--events", type=int)
    p.add_argument("--minutes", type=float)
    p.add_argument("--plant", choices=[p for p in PARTS if p != "find"])
    p.add_argument("nodes", nargs=2)
    a = p.parse_args()
    parts = a.parts.split(",")
    if set(parts) - set(PARTS):
        p.error(f"unknown part in {a.parts}")
    a.out.mkdir(parents=True, exist_ok=True)
    run = Run(a)
    for name, part in PARTS.items():
        if name in parts:
            part(run)
    return 1 if run.differed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
