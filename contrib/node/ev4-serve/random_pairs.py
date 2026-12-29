#!/usr/bin/env python3
"""Asks two nodes on the same chain the same random `getmnlistd` and `getqrinfo` requests and
compares what a peer sees: the raw reply, silence, or a closed connection.

Usage: random_pairs.py --seed N --mnlistd N --qrinfo N --out DIR [--timeout N] \\
           LEFT_NETDIR:RPCPORT:P2PPORT RIGHT_NETDIR:RPCPORT:P2PPORT

A NETDIR holds the node's `.cookie`. Both nodes run without other peers and with the same tip. The
plan depends on the seed, the counts and the chain alone. Each request goes to both nodes on one
long-lived connection per protocol version, so refusals add up to the peer score that closes it,
at the same request on both. DIR gets `requests.jsonl` (one line per request), `summary.json` and,
for each difference, `diff-<n>.json` with both replies.

--timeout N waits N seconds for a reply instead of 60, for a loaded machine.
--plant N flips one byte of the right node's Nth reply, which must end in exit code 1.
Exit code: 0 all equal, 1 a difference, 2 the run could not be made.
"""

import argparse
import base64
import hashlib
import http.client
import itertools
import json
import os
import random
import sys
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from getmnlistd import Peer, compact

# One version of each serialization band (README step 3), 70235 and 70236 on the two sides of
# EFFICIENT_QRINFO_VERSION.
PROTOS = [70221, 70225, 70227, 70228, 70229, 70230, 70235, 70236, 70242]
MAGIC = {"main": "bf0c6bbd", "test": "cee2caff", "regtest": "fcc1b7dc"}
REPLY = {"getmnlistd": "mnlistdiff", "getqrinfo": "qrinfo"}
NULL = "00" * 32
CHUNK = 20
# Core closes a connection at a score of 100, and a refused request scores 1.
REFUSALS, REFUSAL_PROTO = 120, PROTOS[-1]


class Node:
    def __init__(self, spec, timeout):
        netdir, rpc, p2p = spec.rsplit(":", 2)
        self.auth = base64.b64encode((Path(netdir) / ".cookie").read_bytes().strip()).decode()
        self.rpc_port, self.addr = int(rpc), f"127.0.0.1:{p2p}"
        self.magic, self.peers, self.timeout = None, {}, timeout
        self.seconds, self.opened, self.took = defaultdict(float), Counter(), []

    def batch(self, method, params):
        out = []
        conn = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=300)
        for at in range(0, len(params), 1000):
            calls = [{"id": i, "method": method, "params": p} for i, p in enumerate(params[at : at + 1000])]
            conn.request("POST", "/", json.dumps(calls), {"Authorization": f"Basic {self.auth}"})
            replies = json.loads(conn.getresponse().read())
            for r in sorted(replies, key=lambda r: r["id"]):
                if r["error"]:
                    raise RuntimeError(f"{method}: {r['error']}")
                out.append(r["result"])
        return out

    def call(self, method, *params):
        return self.batch(method, [list(params)])[0]

    def ask(self, req):
        """`("reply", bytes)`, `("silence", None)` or `("closed", None)`."""
        proto = req["proto"]
        if proto not in self.peers:
            self.peers[proto] = Peer(self.addr, self.magic, proto, self.timeout)
            self.opened[proto] += 1
        peer, begin = self.peers[proto], time.monotonic()
        nonce, got = os.urandom(8), None
        try:
            peer.send(req["cmd"], bytes.fromhex(req["body"]))
            peer.send("ping", nonce)
            while True:
                cmd, payload = peer.recv()
                if cmd == REPLY[req["cmd"]]:
                    if got is not None:
                        raise RuntimeError(f"two replies to {req}")
                    got = payload
                elif cmd == "ping":
                    peer.send("pong", payload)
                elif cmd == "pong" and payload == nonce:
                    return ("silence", None) if got is None else ("reply", got)
        except (ConnectionError, RuntimeError) as e:
            if isinstance(e, RuntimeError) and str(e) != "connection closed":
                raise
            peer.sock.close()
            del self.peers[proto]
            return ("closed", got)
        finally:
            took = time.monotonic() - begin
            self.seconds[req["cmd"]] += took
            self.took.append(round(took, 3))


    def refusals(self, cmd, body):
        """How many of the same refused request one new connection takes until it is closed."""
        if REFUSAL_PROTO in self.peers:
            self.peers.pop(REFUSAL_PROTO).sock.close()
        for count in range(1, REFUSALS + 1):
            if self.ask({"cmd": cmd, "proto": REFUSAL_PROTO, "body": body})[0] == "closed":
                return count
        return None


def wire(hash_hex):
    return bytes.fromhex(hash_hex)[::-1]


# Cases of `Plan.mnlistd` and `Plan.qrinfo`, each with its share of the random requests.
MNLISTD = {
    "any pair": 45, "short span": 20, "at a fork": 14, "at the tip": 10, "null base": 2, "first base": 2,
    "base above block": 1, "unknown base": 1, "unknown block": 1, "stale block": 2, "short body": 1, "long body": 1,
}  # fmt: skip
QRINFO = {
    "any bases": 45, "recent bases": 24, "at a fork": 10, "at the tip": 10, "null base": 2, "before rotation": 2,
    "unknown base": 2, "unknown block": 2, "stale block": 2, "too many bases": 1, "short body": 2,
}  # fmt: skip
CASES = {"getmnlistd": MNLISTD, "getqrinfo": QRINFO}
LEAST = {cmd: len(cases) * len(PROTOS) for cmd, cases in CASES.items()}
MAX_QRINFO_BASES = 4096


class Plan:
    """The seeded requests, by height first: hashes are read once the heights are known. Each case
    is asked once at every protocol version, then cases and versions are random."""

    def __init__(self, seed, tip, forks, stale):
        self.rng, self.tip, self.stale = random.Random(seed), tip, stale
        self.dip3 = forks.get("dip0003", 1)
        self.dip24 = forks.get("dip0024", self.dip3)
        # A rule holds for the block at its activation height or, where Core asks for the next block,
        # the one before. Those and the last without it come first, then the blocks around them.
        near = [sorted({min(tip, max(0, h + d)) for h in forks.values() for d in ds}) for ds in ((-2, -1, 0), (-3, 1, 2))]
        for part in near:
            self.rng.shuffle(part)
        around = near[0] + near[1]
        self.around = itertools.cycle(around)
        self.rotated = itertools.cycle([x for x in around if x >= self.dip24] or [tip])

    def height(self, low=0):
        return self.rng.randint(max(0, min(low, self.tip)), self.tip)

    def mnlistd(self, case):
        r = self.rng
        base, block = sorted((self.height(), self.height()))
        if case == "short span":
            block = self.height(self.dip3)
            base = max(0, block - r.randint(1, 576))
        elif case == "at a fork":
            block = next(self.around)
            base = r.randint(0 if r.random() < 0.5 else max(0, block - 20), block)
        elif case == "at the tip":
            base, block = sorted((self.height(self.tip - 576), self.height(self.tip - 576)))
        elif case == "null base":
            base = NULL
        elif case == "first base":
            base = 0
        elif case == "base above block":
            base, block = max(block, 1), min(base, max(block, 1) - 1)
        elif case == "unknown base":
            base = r.randbytes(32).hex()
        elif case == "unknown block":
            block = r.randbytes(32).hex()
        elif case == "stale block":
            base, block = r.sample([base, r.choice(self.stale)], 2)
        return base, block

    def qrinfo(self, case):
        r = self.rng
        bases = [self.height(self.dip3) for _ in range(r.choice([0, 1, 1, 1, 2, 3, 4, 6]))]
        block = self.height(self.dip24)
        if case == "recent bases":
            bases = [max(0, block - r.randint(0, 1500)) for _ in range(r.randint(1, 4))]
        elif case == "at a fork":
            block = next(self.rotated)
        elif case == "at the tip":
            block = self.height(self.tip - 576)
        elif case == "null base":
            bases = [NULL, *bases]
        elif case == "before rotation":
            block = r.randint(0, max(0, self.dip24 - 1))
        elif case == "unknown base":
            bases = [*bases, r.randbytes(32).hex()]
        elif case == "unknown block":
            block = r.randbytes(32).hex()
        elif case == "stale block":
            stale = r.choice(self.stale)
            bases, block = r.choice([([*bases, stale], block), (bases, stale)])
        elif case == "too many bases":
            bases = [block] * (MAX_QRINFO_BASES + 1)
        return bases, block

    def requests(self, counts):
        r, wanted = self.rng, []
        for cmd, cases in CASES.items():
            cases = {c: n for c, n in cases.items() if c != "stale block" or self.stale}
            every = [(cmd, case, proto, i % 2 == j % 2) for i, case in enumerate(cases) for j, proto in enumerate(PROTOS)]
            more = r.choices(list(cases), cases.values(), k=counts[cmd] - len(every))
            wanted += every + [(cmd, case, r.choice(PROTOS), r.random() < 0.5) for case in more]
        r.shuffle(wanted)
        out = []
        for n, (cmd, case, proto, extra) in enumerate(wanted):
            base, block = self.mnlistd(case) if cmd == "getmnlistd" else self.qrinfo(case)
            out.append({"n": n, "cmd": cmd, "case": case, "proto": proto, "base": base, "block": block})
            if cmd == "getqrinfo":
                out[-1]["extra"] = extra
        return out


def body(req, hashes):
    def h(x):
        return wire(hashes[x] if isinstance(x, int) else x)

    if req["cmd"] == "getmnlistd":
        out = h(req["base"]) + h(req["block"])
    else:
        out = compact(len(req["base"])) + b"".join(map(h, req["base"])) + h(req["block"]) + bytes([req["extra"]])
    if req["case"] == "short body":
        out = out[:-1]
    elif req["case"] == "long body":
        out += b"\x00"
    return out.hex()


def heights(req):
    base = req["base"] if isinstance(req["base"], list) else [req["base"]]
    return [x for x in [*base, req["block"]] if isinstance(x, int)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", required=True)
    ap.add_argument("--mnlistd", type=int, required=True)
    ap.add_argument("--qrinfo", type=int, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--plant", type=int)
    ap.add_argument("nodes", nargs=2)
    a = ap.parse_args()
    counts = {"getmnlistd": a.mnlistd, "getqrinfo": a.qrinfo}
    if any(counts[cmd] < least for cmd, least in LEAST.items()):
        print(f"each case at each version needs at least {LEAST}", file=sys.stderr)
        return 2
    nodes = [Node(s, a.timeout) for s in a.nodes]
    infos = [n.call("getblockchaininfo") for n in nodes]
    if len({(i["chain"], i["blocks"], i["bestblockhash"]) for i in infos}) != 1:
        print("the nodes have different tips", file=sys.stderr)
        return 2
    tip = infos[0]["blocks"]
    deployments = nodes[0].call("getdeploymentinfo")["deployments"]
    forks = {k: f["height"] for k, f in deployments.items() if f["active"] and f.get("height", -1) > 0}
    stale = [{t["hash"] for t in n.call("getchaintips") if t["status"] != "active"} for n in nodes]
    stale = sorted(stale[0] & stale[1])
    for n in nodes:
        n.magic = bytes.fromhex(MAGIC[infos[0]["chain"]])

    plan = Plan(a.seed, tip, forks, stale).requests(counts)
    wanted = sorted({h for r in plan for h in heights(r)})
    hashes = [n.batch("getblockhash", [[h] for h in wanted]) for n in nodes]
    if hashes[0] != hashes[1]:
        print("the nodes have different chains", file=sys.stderr)
        return 2
    hashes = dict(zip(wanted, hashes[0]))
    for req in plan:
        req["body"] = body(req, hashes)

    a.out.mkdir(parents=True, exist_ok=True)
    seen, sizes, differ, replies, planted = defaultdict(Counter), Counter(), [], set(), 0
    answered, begin = defaultdict(set), time.monotonic()
    with ThreadPoolExecutor(2) as pool, open(a.out / "requests.jsonl", "w") as log:
        for at in range(0, len(plan), CHUNK):
            part = plan[at : at + CHUNK]
            left, right = pool.map(lambda n, p=part: [n.ask(r) for r in p], nodes)
            for req, l, r in zip(part, left, right):
                if req["n"] == a.plant and r[1]:
                    r, planted = (r[0], r[1][:-1] + bytes([r[1][-1] ^ 1])), 1
                payload = l[1] or b""
                replies.add(hashlib.sha256(payload).hexdigest())
                outcome = l[0] if l[0] == r[0] else f"{l[0]} left, {r[0]} right"
                seen[f"{req['cmd']} | {req['case']}"][outcome] += 1
                seen[f"{req['cmd']} | proto {req['proto']}"][outcome] += 1
                if l[1] and isinstance(req["block"], int):
                    answered[req["cmd"]].add(req["block"])
                sizes[req["cmd"]] += len(payload)
                line = {k: v for k, v in req.items() if k != "body"}
                if req["case"] == "too many bases":
                    line["base"] = [req["base"][0], len(req["base"])]
                line |= {"left": l[0], "right": r[0], "bytes": len(payload), "equal": l == r}
                line["seconds"] = [n.took[req["n"]] for n in nodes]
                line["sha256_16"] = hashlib.sha256(payload).hexdigest()[:16]
                log.write(json.dumps(line) + "\n")
                log.flush()
                if l != r:
                    differ.append(req["n"])
                    both = {s: {"saw": x[0], "payload": x[1] and x[1].hex()} for s, x in (("left", l), ("right", r))}
                    (a.out / f"diff-{req['n']}.json").write_text(json.dumps({"request": req, **both}))
            done = at + len(part)
            if done % 100 < CHUNK:
                print(f"{done} of {len(plan)}, {len(differ)} differ, {time.monotonic() - begin:.0f} s", flush=True)
        closed_after = {}
        for cmd in CASES:
            unknown = body({"cmd": cmd, "case": "", "base": [] if cmd == "getqrinfo" else NULL, "block": "11" * 32, "extra": 0}, {})
            closed_after[cmd] = list(pool.map(lambda n, c=cmd, b=unknown: n.refusals(c, b), nodes))
            if len(set(closed_after[cmd])) != 1:
                differ.append(f"{cmd}: refusals until closed")
    summary = {
        "seed": a.seed,
        "chain": infos[0]["chain"],
        "tip": [tip, infos[0]["bestblockhash"]],
        "versions": [n.call("getnetworkinfo")["subversion"] for n in nodes],
        "forks": forks,
        "activation_blocks_without_reply": {
            cmd: sorted({x for h in forks.values() for x in (h - 2, h - 1, h) if 0 <= x <= tip} - answered[cmd])
            for cmd in CASES
        },
        "stale_blocks_known_to_both": len(stale),
        "requests": len(plan),
        "distinct_replies": len(replies),
        "reply_bytes": sizes,
        "differ": differ,
        "no_reply_to": sorted(k for k, v in seen.items() if not v["reply"]),
        "refusals_until_closed": closed_after,
        "outcomes": {k: dict(v) for k, v in sorted(seen.items())},
        "connections": [dict(n.opened) for n in nodes],
        "seconds": round(time.monotonic() - begin),
        "seconds_by_node": [{k: round(v, 1) for k, v in n.seconds.items()} for n in nodes],
    }
    (a.out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary, indent=1))
    if a.plant is not None and not planted:
        print("--plant named a request without a reply", file=sys.stderr)
        return 2
    return 1 if differ else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
