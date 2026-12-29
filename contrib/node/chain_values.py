#!/usr/bin/env python3
"""Compares dashd's and rdashd's RPC replies over a chain that both have, byte for byte.

    P_DASHD="port cookie-file" P_RDASHD="port cookie-file" chain_values.py OUT [phase ...]

Start both nodes at the same tip, offline (-connect=0 -listen=0 -maxtipage=2000000000), with -txindex, -addressindex,
-spentindex, -timestampindex and -blockfilterindex, -rpcthreads=16 and -rpcworkqueue=512. The phases:

    blocks     every block with getblock 2, its header and its special transactions (the first 1,000); the first of each
               hundred also with getblockhash, getblock 0 and 1, the raw header, getblockstats and getchaintxstats
    prevouts   every block with getblock 3, and its special transactions (the first 1,000) through decoderawtransaction
    txs        100,000 random transactions: getrawtransaction 0 to 2, gettxchainlocks, getislocks (needs `blocks`' sample)
    addresses  the 200 busiest addresses of these transactions and 1,800 others (needs the same sample)
    filters    block filters of 50,000 blocks, or of FILTERS
    more       deployments at each window's edge, runs of headers, getchaintxstats, getrawtransactionmulti
    lists      masternode and quorum lists at random heights, evodb verify, getblockstats of 5,000 blocks, or of STATS, and
               calls about the tip
    mempool    both nodes take their newest blocks off, so that these blocks' transactions fill the mempool. It compares
               the calls about the mempool, and the balances of the addresses above at that lower height. Then the blocks
               come back. Start both nodes with the same -mocktime; otherwise the times of entry differ. (Needs the sample.)

Without a phase it runs all of them. On testnet `blocks` takes three hours. The nodes grow by several GB in `lists`: give them
less with LISTS, and start them again in between. WORKERS (14) callers ask at once; SEED chooses the samples; BLOCKS (only the
newest so many; all), TXS, ADDRESSES, FILTERS, STATS and TAKE (the blocks `mempool` takes off, 500) make a run smaller. SHARE=3/10
asks only the fourth of ten equal shares of the blocks, 100 at a time; the sample then comes from that share.

What may differ, because it is a node's own: the values in a masternode's metaInfo, the number of InstantSend locks in
getmempoolinfo, the disk_size that gettxoutsetinfo estimates, the size_on_disk of the block files, a side branch in getchaintips
that only one node knows, and the order of updatedMNs and of getrawmempool's transactions, which dashd takes from hash tables. The
summary counts and names under "ignored" what differed in one of these ways. In replies with metaInfo, updatedMNs or those
transactions, spacing and the way a string is escaped are not compared either.

OUT gets txids.json (the sample) and, for each phase, summary-PHASE.json and differences-PHASE.jsonl (the first 20 of each kind);
with SHARE the names end in, for example, blocks-3of10. Exit status 0: no other reply differs, every phase asked something, no call
gave an error, not even the same one on both, and `mempool` had transactions and brought its blocks back.
"""

import base64
import collections
import contextlib
import http.client
import json
import os
import random
import signal
import sys
import time
import traceback
from multiprocessing import active_children, get_context

sys.dont_write_bytecode = True
from replies import differences, named, replies_to

WORKERS, SEED, KEEP = int(os.environ.get("WORKERS", 14)), int(os.environ.get("SEED", 20261224)), 20
OUT = sys.argv[1]
NODES = [os.environ[n].split() for n in ("P_DASHD", "P_RDASHD")]
PHASES = ("blocks", "prevouts", "txs", "addresses", "filters", "more", "lists", "mempool")
WINDOWS = (100, 2016)  # testnet's windows and half of mainnet's
conns = {}


def post(node, calls):
    """The raw reply to a batch of (method, params)."""
    port, cookie = NODES[node]
    key = (os.getpid(), node)  # a worker must not use its parent's connection
    if key not in conns:
        auth = base64.b64encode(open(cookie, "rb").read()).decode()
        conns[key] = (http.client.HTTPConnection("127.0.0.1", int(port), timeout=900), {"Authorization": "Basic " + auth})
    conn, headers = conns[key]
    body = json.dumps([{"id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)])
    for attempt in (0, 1):
        try:
            conn.request("POST", "/", body, headers)
            reply = conn.getresponse()
            data = reply.read()
            if reply.status != 200:
                raise RuntimeError(f"node {node}: HTTP {reply.status}: {data[:200]}")
            return data
        except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError):
            conn.close()
            if attempt:
                raise


def ask(calls):
    """dashd's results; every one must be a success."""
    out = json.loads(post(0, calls))
    for call, reply in zip(calls, out, strict=True):
        assert reply["error"] is None, (call, reply["error"])
    return [r["result"] for r in out]


def one(node, method, *params):
    """The result that one node gives."""
    reply = json.loads(post(node, [(method, list(params))]))[0]
    if reply["error"]:
        raise RuntimeError(f"node {node}: {method}: {reply['error']}")
    return reply["result"]


def both(method, *params):
    """The one result that both nodes give."""
    results = [one(node, method, *params) for node in (0, 1)]
    if results[0] != results[1]:
        raise RuntimeError(f"{method}: {results}")
    return results[0]


def compare(calls):
    """(bytes, differing calls, {ignored difference: replies}, {method: (calls, errors that both gave)},
    {methods: (calls, seconds of each node)})"""
    times = [time.time()]
    theirs = post(0, calls)
    times.append(time.time())
    ours = post(1, calls)
    times.append(time.time())
    names = "+".join(sorted({named(call) for call in calls}))
    return *same(calls, theirs, ours), {names: (len(calls), times[1] - times[0], times[2] - times[1])}


def same(calls, theirs, ours):
    parsed = [replies_to(calls, theirs)]
    parsed.append(parsed[0] if theirs == ours else replies_to(calls, ours))
    different, ignored = differences(calls, theirs, ours, parsed)
    counts = {}
    for i, call in enumerate(calls):
        alike = None not in parsed and all(replies[i]["error"] is not None for replies in parsed)
        counts[named(call)] = tuple(x + y for x, y in zip(counts.get(named(call), (0, 0)), (1, alike)))
    return len(theirs), different, collections.Counter(ignored), counts


def total(results):
    size, different, ignored, counts, times = 0, [], collections.Counter(), {}, {}
    for length, diff, own, asked, spent in results:
        size += length
        different += diff
        ignored += own
        for sums, new in ((counts, asked), (times, spent)):
            for name, row in new.items():
                sums[name] = tuple(x + y for x, y in zip(sums.get(name, (0,) * len(row)), row))
    return size, different, ignored, counts, times


def chunks(items, size):
    return [items[i : i + size] for i in range(0, len(items), size)]


def kind(tx):
    """A special transaction's type and the version of its payload."""
    payload = next((v for v in tx.values() if isinstance(v, dict) and "version" in v), {})
    return f"{tx['type']}/{payload.get('version', '-')}"


def blocks_part(heights):
    """Every block's JSON with its transactions, its header, and all its special transactions; a sample of all txids."""
    rng = random.Random(SEED + heights[0])
    hashes = ask([("getblockhash", [h]) for h in heights])
    parts = chunks([("getblock", [h, 2]) for h in hashes], 25)
    parts += [[("getblockheader", [h]) for h in hashes], [("getspecialtxes", [h, -1, 1000, 0, 2]) for h in hashes]]
    calls = [("getblockheader", [hashes[0], False]), ("getblock", [hashes[0], 0]), ("getblock", [hashes[0], 1])]
    calls += [
        ("getblockstats", [heights[0]]),
        ("getblockhash", [heights[0]]),
        ("getchaintxstats", [50, hashes[0]] if heights[0] > 60 else []),
    ]
    done = total([compare(part) for part in parts + [[c] for c in calls]])
    blocks = ask([("getblock", [h, 1]) for h in hashes])
    txids = [t for b in blocks for t in b["tx"][1:]]
    if heights[0]:  # no node gives the genesis block's transaction
        txids.append(blocks[0]["tx"][0])
    types = collections.Counter()
    for block in ask([("getspecialtxes", [h, -1, 1000, 0, 2]) for h in hashes]):
        types.update(kind(tx) for tx in block)
    return done, len(txids), [(rng.random(), t) for t in txids], types


def prevouts_part(heights):
    hashes = ask([("getblockhash", [h]) for h in heights])
    types, raw = collections.Counter(), []
    for block in ask([("getspecialtxes", [h, -1, 1000, 0, 2]) for h in hashes]):
        for tx in block:
            types[kind(tx)] += 1
            raw.append(tx["hex"])
    parts = chunks([("getblock", [h, 3]) for h in hashes], 25) + chunks([("decoderawtransaction", [x]) for x in raw], 100)
    return total([compare(part) for part in parts]), types


def addresses_of(txids):
    found = collections.Counter()
    for tx in ask([("getrawtransaction", [t, True]) for t in txids]):
        found.update(o["scriptPubKey"]["address"] for o in tx["vout"] if "address" in o["scriptPubKey"])
    return found


class Run:
    def __init__(self, pool, out):
        self.pool, self.out = pool, out
        self.best, self.tip = both("getbestblockhash"), both("getblockcount")
        for node in (0, 1):
            off = [t["height"] for t in one(node, "getchaintips") if t["status"] == "invalid" and t["height"] > self.tip]
            assert not off, f"node {node} has blocks up to {max(off)} marked invalid; see reconsiderblock"
        self.nodes = [one(node, "getnetworkinfo")["subversion"] for node in (0, 1)]
        self.share, self.of = map(int, os.environ.get("SHARE", "0/1").split("/"))
        assert 0 <= self.share < self.of, "SHARE counts from 0"
        self.chosen, self.failed = None, False

    def run(self, phase):
        """One phase, with its own files and its own random numbers."""
        name = phase + (f"-{self.share}of{self.of}" if self.of > 1 and phase in ("blocks", "prevouts") else "")
        summary = f"{self.out}/summary-{name}.json"
        if os.path.exists(summary):
            os.remove(summary)
        self.rng = random.Random(f"{SEED} {phase}")
        self.summary, self.kinds, self.failures = {"nodes": self.nodes, "tip": self.tip}, collections.Counter(), []
        with open(f"{self.out}/differences-{name}.jsonl", "w") as self.record:
            getattr(self, phase)()
        self.summary |= {"kinds of difference": dict(self.kinds), "failures": self.failures}
        with open(summary, "w") as file:
            json.dump(self.summary, file, indent=1)
        print(json.dumps(self.summary, indent=1), flush=True)
        self.failed |= bool(self.kinds or self.failures)

    def note(self, phase, results, start):
        size, different, ignored, counts, times = total(results)
        for method, params, theirs, ours in different:
            self.kinds[method] += 1
            if self.kinds[method] <= KEEP:
                self.record.write(json.dumps({"method": method, "params": params, "dashd": theirs, "rdashd": ours}) + "\n")
        self.failures += [f"{method}: {e} of {n} calls gave the same error on both" for method, (n, e) in counts.items() if e]
        if not counts:
            self.failures.append("nothing was asked")
        self.summary[phase] = {
            "calls": sum(n for n, _ in counts.values()),
            "alike errors": {method: e for method, (_, e) in sorted(counts.items()) if e},
            "bytes": size,
            "differ": len(different),
            "ignored": dict(sorted(ignored.items())),
            "seconds": round(time.time() - start),
            "ms per call, dashd and rdashd": {k: [round(1000 * x / v[0], 2) for x in v[1:]] for k, v in sorted(times.items())},
        }

    def compare(self, phase, parts):
        start = time.time()
        self.note(phase, self.pool.imap_unordered(compare, parts), start)

    def heights(self, part, phase, take):
        """Runs `part` over all blocks, 100 at a time; `take` gets what it returns after the comparison."""
        limit = min(int(os.environ.get("BLOCKS", self.tip + 1)), self.tip + 1)
        parts = chunks(list(range(self.tip + 1 - limit, self.tip + 1)), 100)
        parts = parts[self.share :: self.of]
        start, results = time.time(), []
        for i, (done, *rest) in enumerate(self.pool.imap_unordered(part, parts)):
            results.append(done)
            take(*rest)
            if i % 500 == 0:
                print(f"{i} of {len(parts)} parts, {time.time() - start:.0f} s, differ {sum(len(r[1]) for r in results)}", flush=True)
        self.note(phase, results, start)

    def hashes(self, heights):
        return [h for part in self.pool.imap(ask, chunks([("getblockhash", [x]) for x in heights], 1000)) for h in part]

    def sample(self):
        return json.load(open(f"{self.out}/txids.json"))[: int(os.environ.get("TXS", 100_000))]

    def some_addresses(self):
        """The busiest 200 of the sample's addresses first."""
        if self.chosen is None:
            found = collections.Counter()
            for part in self.pool.imap_unordered(addresses_of, chunks(self.sample(), 100)):
                found += part
            busy = [a for a, _ in sorted(found.items(), key=lambda x: (-x[1], x[0]))[:200]]
            others = sorted(set(found) - set(busy))
            self.chosen = busy + random.Random(SEED).sample(others, min(int(os.environ.get("ADDRESSES", 1800)), len(others)))
            self.summary["busiest address"] = max(found.values())
        return self.chosen

    def blocks(self):
        sample, count, types = [], 0, collections.Counter()

        def take(n, txids, kinds):
            nonlocal sample, count
            count += n
            types.update(kinds)
            sample += txids
            if len(sample) > 150_000:
                sample = sorted(sample)[:100_000]

        self.heights(blocks_part, "blocks", take)
        self.summary["special transactions"] = dict(sorted(types.items()))
        self.summary["transactions sampled from"] = count
        json.dump([t for _, t in sorted(sample)[:100_000]], open(f"{self.out}/txids.json", "w"))

    def prevouts(self):
        types = collections.Counter()
        self.heights(prevouts_part, "prevouts", types.update)
        self.summary["special transactions decoded"] = dict(sorted(types.items()))

    def txs(self):
        txids = self.sample()
        parts = chunks([("getrawtransaction", [t, v]) for t in txids for v in (0, 1, 2)], 90)
        parts += [[(m, [part])] for part in chunks(txids, 100) for m in ("gettxchainlocks", "getislocks")]
        self.compare("txs", parts)

    def addresses(self):
        some, parts = self.some_addresses(), []
        for a in some:
            parts.append([(m, [{"addresses": [a]}]) for m in ("getaddressbalance", "getaddressutxos", "getaddressmempool")])
            for low, high in [(1, self.tip)] + [sorted(self.rng.sample(range(1, self.tip), 2)) for _ in range(3)]:
                parts.append([(m, [{"addresses": [a], "start": low, "end": high}]) for m in ("getaddresstxids", "getaddressdeltas")])
        parts += [[(m, [{"addresses": g}]) for m in ("getaddressbalance", "getaddressutxos")] for g in chunks(some[200:], 20)]
        self.compare("addresses", parts)

    def filters(self):
        heights = [self.tip] + self.rng.sample(range(self.tip), min(self.tip, int(os.environ.get("FILTERS", 50_000))))
        hashes = self.hashes(heights)
        calls = [("getblockfilter", [h]) for h in hashes] + [("getblockfilter", [h, "basic"]) for h in hashes[:10]]
        self.compare("filters", chunks(calls, 100))

    def more(self):
        some = lambda first, n: self.hashes(self.rng.sample(range(first, self.tip), n))
        edges = sorted({h for window in WINDOWS for x in range(window, self.tip, window) for h in (x - 1, x)})
        parts = chunks([("getdeploymentinfo", [h]) for h in self.hashes(edges)], 20)
        parts += [[("getblockheaders", [h, 1 + i % 2000, i % 2 == 0])] for i, h in enumerate(some(0, 2000))]
        parts += [[("getchaintxstats", [1 + i, h])] for i, h in enumerate(some(5000, 2000))]
        blocks = [b for part in self.pool.imap(ask, chunks([("getblock", [h, 1]) for h in some(0, 4000)], 40)) for b in part]
        for group in chunks(blocks, 8):
            parts.append([("getrawtransactionmulti", [{b["hash"]: b["tx"][:12] for b in group}, v]) for v in (0, 1)])
        parts += [[("getrawtransactionmulti", [{"0" * 64: part}, 1])] for part in chunks([b["tx"][-1] for b in blocks], 100)]
        self.compare("more", parts)

    def lists(self):
        tip, rng = self.tip, self.rng
        cycle = ask([("getgovernanceinfo", [])])[0]["superblockcycle"]
        pairs = [sorted(rng.sample(range(1000, tip), 2)) for _ in range(int(os.environ.get("LISTS", 300)))]
        calls = [("protx", args) for low, high in pairs for args in (["diff", low, high], ["listdiff", high - 500, high])]
        calls += [("protx", ["list", "registered", True, h]) for h, _ in pairs[: max(1, len(pairs) * 2 // 15)]]
        calls += [("quorum", ["listextended", h]) for h, _ in pairs[: max(1, len(pairs) // 3)]]
        calls += [("evodb", ["verify", h, h + 1000]) for h, _ in pairs[: max(1, len(pairs) // 60)]]
        calls += [("getblockstats", [h]) for h in rng.sample(range(tip), int(os.environ.get("STATS", 5000)))]
        calls += [
            (m, []) for m in ("getchaintips", "getdifficulty", "getchaintxstats", "getblockchaininfo", "getindexinfo", "getgovernanceinfo")
        ]
        calls += [("masternodelist", ["json"]), ("masternode", ["count"]), ("getsuperblockbudget", [tip // cycle * cycle])]
        end = both("getblockheader", both("getbestblockhash"))["time"]
        calls += [("gettxoutsetinfo", ["muhash"]), ("getblockhashes", [end, end - 10_000_000])]
        self.compare("lists", [[c] for c in calls])

    def mempool(self):
        lowest = self.tip - int(os.environ.get("TAKE", 500)) + 1
        # one invalidateblock puts back the transactions of the ten newest blocks only
        steps = [both("getblockhash", h) for h in [*range(self.tip - 9, lowest, -10), lowest]]
        some = self.some_addresses()
        try:
            for step in steps:
                both("invalidateblock", step)
            both("syncwithvalidationinterfacequeue")
            self.off(lowest)
            theirs, ours = (one(node, "getrawmempool") for node in (0, 1))
            txids, mine = sorted(set(theirs) | set(ours)), set()
            spent = []
            for tx in [tx for part in chunks(theirs, 100) for tx in ask([("getrawtransaction", [t, True]) for t in part])]:
                spent += [{"txid": i["txid"], "vout": i["vout"]} for i in tx["vin"] if "txid" in i]
                mine |= {o["scriptPubKey"]["address"] for o in tx["vout"] if "address" in o["scriptPubKey"]}
            self.summary["mempool taken"] = {
                "height": lowest - 1,
                "transactions": len(txids),
                "only in dashd's": len(set(theirs) - set(ours)),
                "only in rdashd's": len(set(ours) - set(theirs)),
            }
            if not txids:
                self.failures.append("the mempool is empty")
            parts = [
                [c] for c in (("getrawmempool", []), ("getrawmempool", [True]), ("getrawmempool", [False, True]), ("getmempoolinfo", []))
            ]
            parts += chunks([("getmempoolentry", [t]) for t in txids], 50)
            parts += chunks(
                [(f"getmempool{which}", [t, full]) for t in txids for which in ("ancestors", "descendants") for full in (False, True)], 50
            )
            parts += chunks([("getrawtransaction", [t, v]) for t in txids for v in (0, 1, 2)], 50)
            parts += [[("gettxspendingprevout", [group])] for group in chunks(spent, 50)]
            parts += chunks([("gettxout", [s["txid"], s["vout"], pooled]) for s in spent for pooled in (True, False)], 50)
            parts += [[(m, [group])] for group in chunks(txids, 100) for m in ("gettxchainlocks", "getislocks")]
            parts += [[("getaddressmempool", [{"addresses": group}])] for group in chunks(sorted(mine), 20)]
            both_calls = ("getaddressbalance", "getaddressutxos", "getaddressmempool")
            parts += [[(m, [{"addresses": [a]}]) for m in both_calls] for a in [*sorted(mine), *some]]
            self.compare("mempool", parts)
            self.off(lowest)
        finally:
            self.put_back(steps[-1])

    def off(self, lowest):
        """A node that knows a ChainLock above `lowest` brings the blocks back by itself."""
        height = both("getblockcount")
        assert height == lowest - 1, f"height {height} instead of {lowest - 1}"

    def put_back(self, block):
        handlers = {number: signal.signal(number, signal.SIG_IGN) for number in (signal.SIGTERM, signal.SIGINT)}
        for conn, _ in conns.values():  # after a signal a call may still run; it must end before the blocks come back
            with contextlib.suppress(http.client.HTTPException, OSError):
                conn.getresponse().read()
        conns.clear()  # the workers' calls only read, so they may go on
        for node in (0, 1):
            try:
                one(node, "reconsiderblock", block)
                best = one(node, "getbestblockhash")
                assert best == self.best, f"the tip is {best} instead of {self.best}"
            except Exception as error:
                self.failures.append(f"node {node}: blocks not put back: {error!r}")
                print(self.failures[-1], flush=True)
        for number, handler in handlers.items():
            signal.signal(number, handler)


def stop(*_):
    """The first signal ends the run; `mempool` puts its blocks back on the way out."""
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, signal.SIG_IGN)
    sys.exit("stopped")


def main():
    if not __debug__:
        sys.exit("run it without -O: the checks are asserts")
    phases = sys.argv[2:] or PHASES
    assert set(phases) <= set(PHASES), f"the phases are {PHASES}"
    os.makedirs(OUT, exist_ok=True)
    pool = get_context("fork").Pool(WORKERS)
    for number in (signal.SIGTERM, signal.SIGINT):  # after the fork, so only here
        signal.signal(number, stop)
    status = 1
    try:
        run = Run(pool, OUT)
        for phase in phases:
            run.run(phase)
        status = 1 if run.failed else 0
    except BaseException:
        traceback.print_exc()
    for worker in active_children():
        worker.kill()
    os._exit(status)  # without closing the pool: that waits for ever when a signal has ended workers too


if __name__ == "__main__":
    main()
