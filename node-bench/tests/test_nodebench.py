"""Unit tests for the parts of node-bench that need no node: parsing, stats, the gate.

    python3 -m unittest discover -s node-bench/tests
"""

import functools
import glob
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nodebench import compare, impls, logparse, noise, pair, paths, results, stats  # noqa: E402
from nodebench.rpc import RpcError  # noqa: E402

DEBUG_LOG_BENCH = """\
2026-10-08T03:00:00.000000Z init message: Done loading
2026-10-08T03:00:01.000000Z [bench]     - Sanity checks: 0.01ms [0.00s (0.01ms/blk)]
2026-10-08T03:00:01.000100Z [bench]       - Connect 3 transactions: 0.50ms (0.167ms/tx, 0.250ms/txin) [0.00s (0.50ms/blk)]
2026-10-08T03:00:01.000200Z [bench]     - Verify 2 txins: 0.40ms (0.200ms/txin) [0.00s (0.40ms/blk)]
2026-10-08T03:00:01.000300Z [bench]   - Connect total: 1.00ms [0.00s (1.00ms/blk)]
2026-10-08T03:00:01.000400Z UpdateTip: new best=00aa height=100 version=0x20000000 log2_work=10.0 tx=101 \
date='2026-01-01T00:00:00Z' progress=0.5 cache=0.1MiB(1txo) evodb_cache=0.0MiB
2026-10-08T03:00:01.000500Z [bench] - Connect block: 2.00ms [0.00s (2.00ms/blk)]
2026-10-08T03:00:02.000000Z [bench]     - Verify 4 txins: 0.80ms (0.200ms/txin) [0.00s (0.60ms/blk)]
2026-10-08T03:00:02.000100Z UpdateTip: new best=00bb height=101 version=0x20000000 log2_work=10.1 tx=105 \
date='2026-01-01T00:02:30Z' progress=0.5 cache=0.1MiB(1txo) evodb_cache=0.0MiB
2026-10-08T03:00:02.000200Z [bench] - Connect block: 4.00ms [0.00s (3.00ms/blk)]
2026-10-08T03:00:03.000000Z [bench] CreateNewBlock() packages: 1.50ms (10 packages, 0 updated descendants), \
validity: 0.50ms (total 2.00ms)
"""

DEBUG_LOG_PLAIN = """\
2026-10-08T03:00:01.000000Z UpdateTip: new best=00aa height=1 version=0x20000000 log2_work=1.0 tx=2 date='x' progress=0
2026-10-08T03:00:01.500000Z UpdateTip: new best=00bb height=2 version=0x20000000 log2_work=1.0 tx=3 date='x' progress=0
2026-10-08T03:00:02.500000Z UpdateTip: new best=00cc height=3 version=0x20000000 log2_work=1.0 tx=4 date='x' progress=0
"""


def write(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    f.write(text)
    f.close()
    return f.name


def doc(impl, metrics, params=None):
    env = {"hostname": "h", "cpu_model": "c", "cpu_slice": "numa:0", "slice_cpus": 16, "kernel": "k"}
    r = results.Result("s", {"impl": impl}, env, params or {"reps": 5})
    for name, (samples, better, gate) in metrics.items():
        r.metric(name, samples, "ms", better=better, gate=gate)
    r.doc["status"] = "ok"
    return r.doc


class LogParse(unittest.TestCase):
    def test_bench_blocks(self):
        blocks = list(logparse.iter_dashd_blocks(write(DEBUG_LOG_BENCH)))
        self.assertEqual([b["height"] for b in blocks], [100, 101])
        self.assertEqual([b["connect_ms"] for b in blocks], [2.0, 4.0])
        self.assertEqual([b["verify_txins"] for b in blocks], [2, 4])
        self.assertEqual(blocks[0]["txs"], 3)

    def test_plain_blocks_and_metrics(self):
        path = write(DEBUG_LOG_PLAIN)
        self.assertEqual([b["height"] for b in logparse.iter_dashd_blocks(path)], [1, 2, 3])
        r = results.Result("s", {"impl": "dashd"}, {}, {})
        logparse.record_block_metrics(r, path, "dashd")
        self.assertEqual(r.doc["metrics"]["block_count"]["value"], 3)
        self.assertAlmostEqual(r.doc["metrics"]["block_interval_ms_median"]["value"], 750.0)

    def test_script_verify_throughput(self):
        r = results.Result("s", {"impl": "dashd"}, {}, {})
        logparse.record_block_metrics(r, write(DEBUG_LOG_BENCH), "dashd")
        # 6 txins in 1.2 ms
        self.assertAlmostEqual(r.doc["metrics"]["script_verify_txin_per_s"]["value"], 5000.0)
        self.assertEqual(r.doc["metrics"]["block_connect_ms_median"]["value"], 3.0)
        self.assertAlmostEqual(r.doc["metrics"]["block_connect_ms_p95"]["value"], 3.9)

    def test_a_template_from_the_cache_is_refused(self):
        from nodebench.scenarios import common
        last = common.fresh_template({"longpollid": "tip5"})
        self.assertEqual(common.fresh_template({"longpollid": "tip6"}, last), "tip6")
        with self.assertRaisesRegex(RuntimeError, "cache"):
            common.fresh_template({"longpollid": "tip5"}, last)

    def test_mempool_admission(self):
        # dashd-mempool's `the_bench_line_is_what_node_bench_parses` pins the same text.
        line = ("2026-12-22T00:00:0%dZ [bench] Mempool admission: %d txs, 1 packages, 7 valid, 1 tested, 2 refused, "
                "stage A 0.50ms, queued 12.25ms, stage B 9.00ms, scripts 7.75ms (18 runs, 4 fanned)\n")
        self.assertIsNone(logparse.parse_mempool_admission(write(DEBUG_LOG_BENCH)))
        first, last = line % (1, 3), line % (2, 10)
        got = logparse.parse_mempool_admission(write(first + last))
        self.assertEqual(got, {"txs": 10, "refused": 2, "stage_a_ms": 0.5, "queued_ms": 12.25, "stage_b_ms": 9.0,
                               "scripts_ms": 7.75, "script_runs": 18, "fanned": 4})
        self.assertIsNone(logparse.parse_mempool_admission(write(first), len(first)))

    def test_create_new_block(self):
        cnb = logparse.parse_create_new_block(write(DEBUG_LOG_BENCH))
        self.assertEqual(cnb, [{"packages_ms": 1.5, "packages": 10, "validity_ms": 0.5, "total_ms": 2.0}])


# Startup lines as dashd 24.0.0-rc.3 wrote them (regtest, -txindex -addressindex -spentindex -timestampindex).
DEBUG_LOG_INIT = """\
2026-10-08T07:24:05Z Script verification uses 15 additional threads
2026-10-08T07:24:05Z Cache configuration:
2026-10-08T07:24:05Z * Using 2.0 MiB for block index database
2026-10-08T07:24:05Z * Using 37.2 MiB for transaction index database
2026-10-08T07:24:05Z Another thread's line
2026-10-08T07:24:05Z * Using 32.6 MiB for address index database
2026-10-08T07:24:05Z * Using 3.6 MiB for timestamp index database
2026-10-08T07:24:05Z * Using 28.1 MiB for spent index database
2026-10-08T07:24:05Z * Using 8.0 MiB for chain state database
2026-10-08T07:24:05Z * Using 188.5 MiB for in-memory UTXO set (plus up to 117.3 MiB of unused mempool space)
2026-10-08T07:24:05Z Validating signatures for all blocks.
"""


class TipTime(unittest.TestCase):
    def test_update_tip_is_utc(self):
        ts, h = logparse.update_tip(write(DEBUG_LOG_PLAIN), "dashd", 2)
        self.assertEqual(h, "00bb")
        self.assertAlmostEqual(ts, 1791428401.5)  # 2026-10-08T03:00:01.5Z
        self.assertIsNone(logparse.tip_time(write(DEBUG_LOG_PLAIN), "dashd", 99))

    def test_only_this_invocation_counts(self):
        path = write(DEBUG_LOG_PLAIN)
        # Spawned after these lines were written: a stale log cannot answer (it used to give a negative time).
        self.assertIsNone(logparse.update_tip(path, "dashd", 2, since=1791428402.6))
        self.assertEqual(logparse.update_tip(path, "dashd", 3, since=1791428402.0)[1], "00cc")
        offset = len(DEBUG_LOG_PLAIN.splitlines(True)[0]) + len(DEBUG_LOG_PLAIN.splitlines(True)[1])
        self.assertIsNone(logparse.update_tip(path, "dashd", 2, offset=offset))
        self.assertEqual(logparse.last_tip(path, "dashd")[1:], (3, "00cc"))

    def test_jsonl_window(self):
        import json

        path = write("\n".join(json.dumps({"height": h, "ts": 1000.0 + h, "hash": f"h{h}"}) for h in range(5)))
        self.assertIsNone(logparse.update_tip(path, "jsonl", 1, since=1003.5))
        self.assertEqual(logparse.update_tip(path, "jsonl", 4, since=1003.5), (1004.0, "h4"))


class EffectiveConfig(unittest.TestCase):
    def test_init_lines(self):
        eff = logparse.init_config(write(DEBUG_LOG_INIT))
        self.assertEqual(eff, {"dbcache_mib": 300, "script_threads": 16, "assumevalid": "0", "minimum_chain_work": None})
        offset = len(DEBUG_LOG_INIT)
        self.assertEqual(logparse.init_config(write(DEBUG_LOG_INIT), offset)["dbcache_mib"], None)

    def test_problems(self):
        cfg = impls.NodeConfig(chain="regtest", datadir="/x", txindex=True, dbcache_mib=300, par=16, assumevalid="0")
        good = {"dbcache_mib": 300, "script_threads": 16, "assumevalid": "0", "indexes": ["txindex"],
                "maxmempool_bytes": 300000000}
        self.assertEqual(impls.config_problems(cfg, good), [])
        self.assertTrue(impls.config_problems(cfg, {**good, "dbcache_mib": 100}))
        self.assertTrue(impls.config_problems(cfg, {**good, "script_threads": 4}))
        self.assertTrue(impls.config_problems(cfg, {**good, "assumevalid": "00ab"}))
        self.assertTrue(impls.config_problems(cfg, {**good, "indexes": []}))  # asked-for index not running
        self.assertTrue(impls.config_problems(cfg, {**good, "indexes": ["txindex", "addressindex"]}))  # extra work
        self.assertEqual(impls.config_problems(cfg, {**good, "indexes": ["govcollateralindex", "txindex"]}), [])
        self.assertTrue(impls.config_problems(cfg, {**good, "dbcache_mib": None}))  # unverifiable fails closed

    def test_chain_marks_are_checked(self):
        log = "Setting nMinimumChainWork=" + "03ed573a939487fc".zfill(64) + "\n"
        self.assertEqual(logparse.init_config(write(log))["minimum_chain_work"], "3ed573a939487fc")
        self.assertEqual(logparse.init_config(write("Setting nMinimumChainWork=" + "0" * 64))["minimum_chain_work"], "0")
        good = {"dbcache_mib": 4096, "script_threads": 16, "indexes": [], "minimum_chain_work": "3ed573a939487fc",
                "assumevalid": impls.CHAIN_MARKS["test"][1]}
        local = impls.NodeConfig(chain="test", datadir="/x", connect=["0"])
        self.assertEqual(impls.config_problems(local, good), [])
        for wrong in ({"assumevalid": "0"}, {"assumevalid": "00ab"}, {"assumevalid": None}, {"minimum_chain_work": None},
                      {"minimum_chain_work": "3ed5862a742cb37"}):
            self.assertEqual(len(impls.config_problems(local, {**good, **wrong})), 1, wrong)
        noav = impls.NodeConfig(chain="test", datadir="/x", connect=["0"], assumevalid="0")
        self.assertEqual(impls.config_problems(noav, {**good, "assumevalid": "0"}), [])
        self.assertEqual(len(impls.config_problems(noav, good)), 1)
        network = impls.NodeConfig(chain="test", datadir="/x")
        self.assertEqual(impls.config_problems(network, {**good, "minimum_chain_work": "1", "assumevalid": "ab"}), [])

    def test_index_sync(self):
        from nodebench.rpc import RpcError
        from nodebench.scenarios import common

        class R:
            def __init__(self, info):
                self.info = info

            def getindexinfo(self):
                if self.info is None:
                    raise RpcError("getindexinfo", {"code": -32601, "message": "Method not found"})
                return self.info

        self.assertTrue(common.indexes_synced(R({"txindex": {"synced": True}}), {"txindex"}))
        self.assertFalse(common.indexes_synced(R({"txindex": {"synced": False}}), {"txindex"}))
        self.assertFalse(common.indexes_synced(R({"txindex": {}}), {"txindex"}))  # no "synced": not synced
        for synced in (True, False):  # v24.1's own index
            info = {"txindex": {"synced": True}, "govcollateralindex": {"synced": synced}}
            self.assertEqual(common.indexes_synced(R(info), {"txindex"}), synced)
            self.assertEqual(common.indexes_synced(R({"govcollateralindex": {"synced": synced}}), set()), synced)
        self.assertTrue(common.indexes_synced(R({}), set()))
        self.assertTrue(common.indexes_synced(R(None), set()))
        with self.assertRaises(RuntimeError):
            common.indexes_synced(R({}), {"txindex"})  # the review's empty-index acceptance
        with self.assertRaises(RuntimeError):
            common.indexes_synced(R(None), {"txindex"})
        self.assertTrue(common.indexes_synced(R({"txindex": {"synced": True}}), {"txindex", "addressindex"}))

    def test_probe_address(self):
        self.assertTrue(impls.probe_address("main").startswith("X"))
        self.assertTrue(impls.probe_address("regtest").startswith("y"))


class CacheDrops(unittest.TestCase):
    def ctx(self, drop=True, pair=None):
        import types

        return types.SimpleNamespace(args=types.SimpleNamespace(drop_caches=drop, pair=pair),
                                     result=results.Result("s", {"impl": "dashd"}, {}, {}))

    def test_failed_drop_fails_closed(self):
        from unittest import mock

        from nodebench.scenarios import common

        ctx = self.ctx()
        with mock.patch.object(common, "_drop_page_cache", return_value=False):
            with self.assertRaises(RuntimeError):
                common.drop_caches(ctx)
        self.assertNotEqual(ctx.result.doc["params"].get("page_cache_dropped"), True)
        self.assertFalse(common.drop_caches(self.ctx(drop=False)))

    def test_concurrent_pair_drops_once_at_the_barrier(self):
        from unittest import mock

        from nodebench.scenarios import common

        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"NODE_BENCH_BARRIER": d,
                                                                              "NODE_BENCH_BARRIER_N": "2"}):
            open(os.path.join(d, "drop.B"), "w").close()  # the other side is already there
            ctx = self.ctx(pair="P:0:A")
            with mock.patch.object(common, "_drop_page_cache", return_value=True) as dropped:
                self.assertTrue(common.drop_caches(ctx))
                self.assertEqual(dropped.call_count, 1)
            self.assertTrue(os.path.exists(os.path.join(d, "DROP.ok")))
            with self.assertRaises(RuntimeError):  # a second drop would hit the other side mid-measurement
                common.drop_caches(ctx)
            self.assertFalse(common.per_start_cache_drop_possible(ctx))


class Layout(unittest.TestCase):
    def test_pair_slices(self):
        from unittest import mock

        patch = mock.patch.object(os, "cpu_count", return_value=32)  # not this host's: a CI runner has 4
        patch.start()
        self.addCleanup(patch.stop)
        pair.validate_layout(True, ("0-11@0", "12-15"), ("16-27@1", "28-31"))
        pair.validate_layout(False, ("0-11", "12-15"), ("0-11", "12-15"))
        for bad in ((True, ("0-11@0", "12-15"), ("12-27@1", "28-31")),   # aux A overlaps node B
                    (True, ("0-11@0", "12-15"), ("16-25@1", "28-31")),   # unequal node slices
                    (False, ("0-11", "12-15"), ("16-27", "28-31")),      # interleave must share slices
                    (False, ("0-11", "8-15"), ("0-11", "8-15")),         # node and aux overlap
                    (True, ("0-11@0", "12-15"), ("16-27@1", "28-999"))):  # CPUs that do not exist
            with self.assertRaises(SystemExit):
                pair.validate_layout(*bad)

    def test_irrelevant_options_refused(self):
        import argparse

        from nodebench import cli
        from nodebench.scenarios import load_all

        reg = load_all()
        ns = argparse.Namespace(**{k: None for k in cli.RUN_PARAMS})
        ns.dbcache = 100
        with self.assertRaises(SystemExit):
            cli.check_params(ns, reg["gbt-regtest"])  # fixture scenarios fix dbcache, except mempool-accept
        cli.check_params(ns, reg["reindex-testnet"])
        ns.dbcache, ns.addressindex = None, 1
        with self.assertRaises(SystemExit):
            cli.check_params(ns, reg["startup-regtest"])
        cli.check_params(ns, reg["startup-mainnet"])
        ns.addressindex = 0  # an explicit 0 is an option too
        with self.assertRaises(SystemExit):
            cli.check_params(ns, reg["rpc-regtest"])
        ns.addressindex, ns.seeds = None, 2
        with self.assertRaises(SystemExit):
            cli.check_params(ns, reg["ibd-testnet-net"])


    def test_mainnet_start_indexes(self):
        import argparse

        from nodebench.scenarios.startup import mainnet_config

        address = {"-addressindex=1", "-spentindex=1", "-timestampindex=1"}
        for txindex, addressindex, given in ((1, None, {"-txindex=1"}), (1, 1, {"-txindex=1"} | address),
                                             (0, None, {"-txindex=0", "-disablegovernance"})):
            a = argparse.Namespace(txindex=txindex, addressindex=addressindex, dbcache=4096)
            argv = set(impls.DashdImpl("dashd").argv(mainnet_config(a, "/x")))
            self.assertEqual({x for x in argv if "index" in x or "governance" in x}, given)

    def test_chain_marks_with_local_peers_only(self):
        def marks(**kw):
            argv = impls.DashdImpl("dashd").argv(impls.NodeConfig(datadir="/x", **kw))
            return [x.partition("=")[2] for x in argv if x.startswith(("-minimumchainwork=", "-assumevalid="))]

        for chain in ("main", "test"):
            work, valid = impls.CHAIN_MARKS[chain]
            self.assertEqual(marks(chain=chain, connect=["0"]), [work, valid])
            self.assertEqual(marks(chain=chain, connect=["0"], assumevalid="0"), [work, "0"])
            self.assertEqual(marks(chain=chain), [])
            self.assertEqual(marks(chain=chain, assumevalid="0"), ["0"])
        self.assertEqual(marks(chain="regtest", connect=["0"]), [])


class Noise(unittest.TestCase):
    def test_classify(self):
        base = {"n": 3, "foreign_frac_mean": 0.05, "psi_cpu_avg10_mean": 1.0, "slice_foreign_frac_mean": 0.05}
        self.assertEqual(noise.classify(base), "quiet")
        self.assertEqual(noise.classify({**base, "slice_foreign_frac_mean": 0.2}), "moderate")
        self.assertEqual(noise.classify({**base, "slice_foreign_frac_mean": 0.9}), "heavy")
        self.assertEqual(noise.classify({**base, "psi_cpu_avg10_mean": 20.0}), "moderate")
        self.assertEqual(noise.classify({"n": 0}), "unknown")

    @staticmethod
    def samples(n, host=0.0, sl=0.0, psi_io=0.0, t=0.0):
        return [{"t0": t + i, "t1": t + i + 1, "host": host, "slice": sl, "load1": 1.0, "psi_cpu": 0.0,
                 "psi_io": psi_io, "psi_mem": 0.0} for i in range(n)]

    def test_one_saturated_interval_is_not_quiet(self):
        # The review's case: 19 idle intervals + 1 with all 12 slice CPUs foreign-busy averaged to "quiet".
        s = noise.summarize(self.samples(19) + self.samples(1, host=12.0, sl=12.0), slice_ncpu=12)
        self.assertLess(s["slice_foreign_frac_mean"], 0.1)
        self.assertNotEqual(noise.classify(s), "quiet")

    def test_io_pressure_is_not_quiet(self):
        s = noise.summarize(self.samples(20, psi_io=40.0), slice_ncpu=12)
        self.assertEqual(noise.classify(s), "heavy")

    def test_own_pressure_does_not_disqualify_a_measurement(self):
        # PSI is host-wide: during the run it includes our own node and load generators.
        s = noise.summarize(self.samples(20, psi_io=40.0), slice_ncpu=12)
        self.assertEqual(noise.classify(s, use_psi=False), "quiet")

    def test_only_the_measured_window_counts(self):
        m = noise.LoadMonitor(None)
        m.t0 = 0.0
        busy_prep = self.samples(50, host=30.0)          # preparation: busy, but before the start mark
        quiet = self.samples(20, t=100.0)
        m.samples = busy_prep + quiet
        m.marks["start"] = 100.0
        s = m.stop()
        self.assertEqual(s["n"], 20)
        self.assertEqual(noise.classify(s), "quiet")
        m.samples, m.marks = quiet + self.samples(20, host=30.0, t=200.0), {"start": 100.0}
        self.assertEqual(noise.classify(m.stop()), "heavy")  # noise during the measurement is not averaged away


class Track(unittest.TestCase):
    """common.track against a fake node: the loop, the final sample and the CSV must not crash."""

    def test_track_finishes_and_samples(self):
        import subprocess
        import time
        import types

        from nodebench.scenarios import common

        heights = iter(range(0, 1000, 10))

        class FakeRpc:
            def getblockchaininfo(self):
                h = next(heights)
                return {"blocks": h, "headers": 100, "initialblockdownload": h < 100}

            def getblockcount(self):
                return 100

            def close(self):
                pass

        proc = subprocess.Popen(["sleep", "30"])
        try:
            node = types.SimpleNamespace(pid=proc.pid, proc=proc, t_spawn=time.monotonic(),
                                         new_rpc=lambda timeout=0: FakeRpc())
            with tempfile.TemporaryDirectory() as d:
                ctx = types.SimpleNamespace(args=types.SimpleNamespace(interval=0.05), run_dir=d,
                                            log=lambda m: None)
                done, samples, path = common.track(ctx, node, lambda row, rpc: row["blocks"] >= 50)
                self.assertGreater(done, 0)
                self.assertTrue(samples and "rss_mib" in samples[-1])
                with open(path) as f:
                    self.assertGreater(len(f.read().splitlines()), 1)
        finally:
            proc.kill()
            proc.wait()


class Stats(unittest.TestCase):
    def test_describe(self):
        d = stats.describe([1, 2, 3, 4, 100])
        self.assertEqual(d["median"], 3)
        self.assertEqual(d["n"], 5)

    def test_bootstrap_ci_brackets_ratio(self):
        lo, hi = stats.bootstrap_ratio_ci([10, 11, 9, 10, 10, 11], [5, 5.5, 4.5, 5, 5, 5.5])
        self.assertTrue(lo < 2.0 < hi or 1.8 < lo <= 2.0)


def runs(impl, values, better="lower", gate=True, target_2x=True, status="ok"):
    """One result doc per value (a metric 't' per run), as `run` would write them."""
    docs = []
    for i, v in enumerate(values):
        d = doc(impl, {}, {"reps": 5})
        d["run_id"] = f"2026{i:02d}-s-{impl}"
        d["metrics"]["t"] = {"value": v, "unit": "s", "statistic": "median", "better": better, "gate": gate,
                             "target_2x": target_2x, "stats": {"n": 1}, "samples": [v]}
        d["status"] = status
        docs.append(d)
    return docs


class Gate(unittest.TestCase):
    META = {"gate": True, "better": "lower", "target_2x": True}

    def v(self, a, b, required=5, **kw):
        return compare.gate_verdict(a, b, self.META, required, **kw)[3]

    def test_prd_rule(self):
        a = [100, 101, 99, 100, 102, 98]
        self.assertEqual(self.v(a, [x * 1.05 for x in a]), "FAIL")      # 5% slower, every run
        self.assertEqual(self.v(a, [x * 1.005 for x in a]), "PASS")     # significant but < 1% effect
        self.assertEqual(self.v(a, [x * 0.4 for x in a]), "2x")
        self.assertEqual(self.v(a, [130, 70, 120, 80, 110, 90]), "PASS")  # noisy: not shown slower

    def test_insufficient_runs(self):
        self.assertEqual(self.v([1, 1, 1], [2, 2, 2]), "INSUFFICIENT")
        # 3 vs 3 can never reach p < 0.05: a 2x-slower candidate must not PASS.
        self.assertEqual(self.v([1, 1, 1], [2, 2, 2], required=3), "INSUFFICIENT")
        self.assertEqual(self.v([1, 1, 1, 1], [2, 2, 2, 2], required=4), "FAIL")  # 4 vs 4: min p = 1/70

    def test_strict_non_inferiority(self):
        a = [100, 101, 99, 100, 102, 98]
        self.assertEqual(self.v(a, a, strict=True, ci=(0.9, 1.1)), "INCONCLUSIVE")
        self.assertEqual(self.v(a, a, strict=True, ci=(0.99, 1.01)), "PASS")

    def test_higher_is_better(self):
        meta = {"gate": True, "better": "higher", "target_2x": False}
        a = [1000, 1010, 990, 1000, 1005]
        self.assertEqual(compare.gate_verdict(a, [x * 0.9 for x in a], meta, 5)[3], "FAIL")
        self.assertEqual(compare.gate_verdict(a, [x * 3 for x in a], meta, 5)[3], "PASS")  # no 2x target

    def compare_dirs(self, base_docs, cand_docs):
        import json

        with tempfile.TemporaryDirectory() as d:
            for i, dd in enumerate(base_docs + cand_docs):
                with open(os.path.join(d, f"{i:03d}.json"), "w") as f:
                    json.dump(dd, f)
            return compare.compare(d, d)

    def test_compare_uses_run_level_values(self):
        rep = self.compare_dirs(runs("dashd", [10, 10.1, 9.9, 10, 10.2]), runs("rust", [12, 12.1, 11.9, 12, 12.2]))
        v = {r["metric"]: r for r in rep["rows"]}
        self.assertEqual(v["t"]["verdict"], "FAIL")
        self.assertEqual(v["t"]["n"], (5, 5))
        self.assertEqual(v["t"]["test"], "exact")
        self.assertEqual(rep["gate"], "FAIL")

    def test_compare_errored_candidate_blocks(self):
        rep = self.compare_dirs(runs("dashd", [1] * 5), runs("rust", [0.5], status="error"))
        self.assertEqual(rep["rows"][0]["verdict"], "ERROR")
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_compare_missing_metric(self):
        cand = runs("rust", [1] * 5)
        for d in cand:
            del d["metrics"]["t"]
        rep = self.compare_dirs(runs("dashd", [1] * 5), cand)
        self.assertEqual(rep["rows"][0]["verdict"], "MISSING")
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_compare_is_never_official(self):
        docs = runs("dashd", [10, 10.1, 9.9, 10, 10.2]) + runs("rust", [10, 10.1, 9.9, 10, 10.2])
        for d in docs:  # a scenario with a required inventory, fully observed
            d["scenario"] = "spv-headers-testnet"
            d["metrics"]["header_sync_s"] = d["metrics"].pop("t")
        rep = self.compare_dirs(docs[:5], docs[5:])
        self.assertEqual(rep["gate"], "PROVISIONAL")
        rep = self.compare_dirs(runs("dashd", [10] * 5), runs("rust", [10] * 5))
        self.assertEqual(rep["gate"], "INCOMPLETE")  # no inventory for this scenario: never a pass

    def test_compare_newest_failure_stays_visible(self):
        base = runs("dashd", [1] * 5)
        cand = runs("rust", [1] * 5) + runs("rust", [1], status="error")
        cand[-1]["run_id"], cand[-1]["started_at"] = "2099-s-rust", "2099-01-01T00:00:00Z"
        rep = self.compare_dirs(base, cand)
        self.assertEqual(rep["rows"][0]["verdict"], "ERROR")
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_invalid_and_zero_values(self):
        nan = float("nan")
        self.assertEqual(self.v([1.0] * 6, [nan] * 6), "ERROR")  # the review's NaN PASS
        self.assertEqual(self.v([1.0] * 6, [-1.0] * 6), "ERROR")
        self.assertEqual(self.v([0] * 6, [0] * 6), "PASS")  # zero is a value, not absence
        self.assertEqual(self.v([0] * 6, [1] * 6), "FAIL")
        self.assertEqual(self.v([1.0] * 6, []), "MISSING")

    def test_nan_is_not_written(self):
        r = results.Result("s", {"impl": "dashd"}, {}, {})
        with self.assertRaises(ValueError):
            r.metric("t", [1.0, float("nan")], "s")
        r.info("x", float("inf"))
        with tempfile.TemporaryDirectory() as d:
            path = r.finish(d)
            with open(path) as f:
                text = f.read()
        self.assertNotIn("NaN", text)
        self.assertNotIn("Infinity", text)

    def test_param_mismatch_warns(self):
        base = doc("dashd", {}, {"reps": 5})
        cand = doc("rust", {}, {"reps": 3})
        self.assertTrue(any("reps" in w for w in compare.comparable(base, cand)))


class Paired(unittest.TestCase):
    def test_ratio_ci(self):
        g, ci = pair.paired_ratio([0.80, 0.82, 0.79, 0.81, 0.80])
        self.assertAlmostEqual(g, 0.804, places=2)
        self.assertLess(ci[1], 1)
        self.assertIsNone(pair.paired_ratio([1.0, 1.1])[1])

    @staticmethod
    def rep(*rows, official=True):
        return {"rows": [dict(scenario="s", metric=m, verdict=v, speedup=1.0, ci=ci, p=0.5, n=6)
                         for m, v, ci in rows], "warnings": [], "official": official}

    def test_confirmation_clears_only_with_a_tight_ci(self):
        main = self.rep(("t", "FAIL", None), ("u", "FAIL", None), ("w", "FAIL", None))
        conf = self.rep(("t", "PASS", (0.995, 1.01)),   # rules out a >= 1% slowdown: cleared
                        ("u", "PASS", (0.95, 1.05)),    # merely not significant: stands
                        ("w", "FAIL", (0.9, 0.97)))
        pair.settle_confirmation(main, conf, "c")
        v = {r["metric"]: r["verdict"] for r in main["rows"]}
        self.assertEqual((v["t"], v["u"], v["w"]), ("CLEARED", "FAIL", "FAIL"))
        self.assertEqual(main["gate"], "FAIL")
        self.assertIn("u (confirmation)", v)

    def test_confirmation_keeps_new_fails(self):
        # The review's case: t=FAIL,u=PASS then t=PASS,u=FAIL used to end as PASS with both PASS.
        main = self.rep(("t", "FAIL", None), ("u", "PASS", (0.99, 1.01)))
        pair.settle_confirmation(main, self.rep(("t", "PASS", (0.995, 1.01)), ("u", "FAIL", (0.9, 0.97))), "c")
        v = {r["metric"]: r["verdict"] for r in main["rows"]}
        self.assertEqual(v["t"], "CLEARED")
        self.assertEqual(v["u (confirmation)"], "FAIL")
        self.assertEqual(main["gate"], "FAIL")

    def test_confirmation_error_keeps_fail(self):
        crashed = self.rep(("t", "FAIL", None))
        pair.settle_confirmation(crashed, self.rep(("(runs)", "ERROR", None), ("t", "PASS", (0.999, 1.0))), "c")
        self.assertEqual(crashed["rows"][0]["verdict"], "FAIL")  # confirmation errored: FAIL stands
        self.assertEqual(crashed["gate"], "FAIL")

    def test_confirmation_incomplete_blocks(self):
        main = self.rep(("t", "FAIL", None), ("u", "PASS", (0.99, 1.01)))
        pair.settle_confirmation(main, self.rep(("t", "PASS", (0.995, 1.01)), ("u", "MISSING", None)), "c")
        self.assertEqual(main["rows"][0]["verdict"], "FAIL")  # its scenario was not measured cleanly
        self.assertEqual(main["gate"], "FAIL")
        cleared = self.rep(("t", "FAIL", None))
        pair.settle_confirmation(cleared, self.rep(("t", "PASS", (0.995, 1.01)), official=False), "c")
        self.assertEqual(cleared["gate"], "PROVISIONAL")  # confirmation runs not official

    def test_recount_states(self):
        rep = pair.recount({"rows": [{"verdict": "PASS"}, {"verdict": "ERROR"}]})
        self.assertEqual(rep["gate"], "INCOMPLETE")
        self.assertEqual(rep["n_error"], 1)
        self.assertEqual(pair.recount({"rows": [{"verdict": "2x"}], "official": True})["gate"], "PASS")
        self.assertEqual(pair.recount({"rows": [{"verdict": "2x"}]})["gate"], "PROVISIONAL")
        self.assertEqual(pair.recount({"rows": [{"verdict": "MISSING"}, {"verdict": "PASS"}],
                                       "official": True})["gate"], "INCOMPLETE")
        self.assertEqual(pair.recount({"rows": [{"verdict": "MISSING"}, {"verdict": "FAIL"}]})["gate"], "FAIL")
        self.assertEqual(pair.recount({"rows": [], "official": True})["gate"], "INCOMPLETE")


def pair_docs(values_a, values_b, scenario="spv-headers-testnet", official=True, extra=None, params=None):
    """Result docs of one pair on disk layout: {metric: [per-round values]} per side (None = not recorded)."""
    docs = []
    for side, values in (("A", values_a), ("B", values_b)):
        rounds = max(len(v) for v in values.values())
        for r in range(rounds):
            d = doc("dashd" if side == "A" else "rust", {}, {"reps": 5, **(params or {})})
            d["scenario"] = scenario
            d["run_id"] = f"p-{scenario}-r{r}{side}"
            d["pair"] = {"id": "P", "round": str(r), "side": side}
            d["load"] = {"class": "quiet" if official else "heavy", "official": official}
            for name, vals in values.items():
                if vals[r] is not None:
                    d["metrics"][name] = {"value": vals[r], "unit": "s", "statistic": "median", "better": "lower",
                                          "gate": True, "target_2x": False, "stats": {"n": 1}, "samples": [vals[r]]}
            if extra:
                extra(d, side, r)
            docs.append(d)
    return docs


class PairGate(unittest.TestCase):
    """pair.analyze on synthetic result files: the review's fail-open reproductions."""

    def analyze(self, docs, rounds=6, scenario="spv-headers-testnet", **opts):
        import json

        with tempfile.TemporaryDirectory() as d:
            for x in docs:
                with open(os.path.join(d, x["run_id"] + ".json"), "w") as f:
                    json.dump(x, f)
            return pair.analyze(d, "P", opts, expect=([scenario], rounds))

    def test_complete_official_pass(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}))
        self.assertEqual(rep["gate"], "PASS", rep["rows"])

    def test_missing_on_candidate_blocks(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same, "other_s": same}, {"header_sync_s": same}))
        v = {r["metric"]: r["verdict"] for r in rep["rows"]}
        self.assertEqual(v["other_s"], "MISSING")
        self.assertEqual(rep["gate"], "INCOMPLETE")  # was PASS with n_missing=1

    def test_required_missing_on_both_sides_blocks(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"other_s": same}, {"other_s": same}))
        v = {r["metric"]: r["verdict"] for r in rep["rows"]}
        self.assertEqual(v["header_sync_s"], "MISSING")
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_missing_in_a_later_round_blocks(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same[:5] + [None]}))
        self.assertEqual(rep["rows"][0]["verdict"], "MISSING")
        self.assertIn("r5B", rep["rows"][0]["b"])

    def test_first_round_none_does_not_hide_a_metric(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same, "x": [None] + same[1:]},
                                     {"header_sync_s": same, "x": [None] + same[1:]}))
        self.assertEqual({r["metric"]: r["verdict"] for r in rep["rows"]}["x"], "MISSING")

    def test_provisional_runs_never_pass(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}, official=False))
        self.assertEqual(rep["gate"], "PROVISIONAL")
        self.assertTrue(rep["provisional_reasons"])

    def test_weakened_gate_options_are_provisional(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}), effect=0.05)
        self.assertEqual(rep["gate"], "PROVISIONAL")

    def test_nan_round_is_an_error(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same[:5] + [float("nan")]}))
        self.assertEqual(rep["rows"][0]["verdict"], "ERROR")

    def test_parameter_mismatch_between_sides(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]

        def differ(d, side, r):
            if side == "B":
                d["params"]["dbcache"] = 512

        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}, extra=differ))
        self.assertIn("(params)", [r["metric"] for r in rep["rows"] if r["verdict"] == "ERROR"])
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_required_metric_recorded_as_info(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]

        def demote(d, side, r):
            if side == "B":
                d["metrics"]["header_sync_s"]["gate"] = False

        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}, extra=demote))
        self.assertEqual(rep["rows"][0]["verdict"], "ERROR")
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_narrowed_run_cannot_pass(self):
        # The review's repro: a bench-log/bounded IBD gates nothing on time, B 50% slower, footprint rows pass.
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        slow = [x * 1.5 for x in same]

        def demote(d, side, r):
            d["metrics"]["ibd_time_s"]["gate"] = False
            d["params"]["bench_log"] = 1

        docs = pair_docs({"ibd_time_s": same, "peak_rss_mib": same, "disk_total_gib": same},
                         {"ibd_time_s": slow, "peak_rss_mib": same, "disk_total_gib": same},
                         scenario="ibd-testnet-seed", extra=demote)
        rep = self.analyze(docs, scenario="ibd-testnet-seed")
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_informational_scenario_never_passes(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"x": same}, {"x": same}, scenario="gbt-mainnet"), scenario="gbt-mainnet")
        self.assertIn("(inventory)", [r["metric"] for r in rep["rows"]])
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_timing_method_and_chain_must_match(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]

        def differ(d, side, r):
            d["metrics"]["ibd_time_s"] = dict(d["metrics"]["header_sync_s"],
                                              measured_by="block-log" if side == "A" else "poll")
            d["params"]["seed"] = {"height": 100 if r else 99, "tip": "aa"}

        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}, extra=differ))
        errors = {r["metric"] for r in rep["rows"] if r["verdict"] == "ERROR"}
        self.assertTrue({"(timing method)", "(seed chain)"} <= errors, errors)

    def test_no_expectation_is_an_error(self):
        import json

        same = [10, 10.1, 9.9, 10, 10.2, 10]
        with tempfile.TemporaryDirectory() as d:
            for x in pair_docs({"header_sync_s": same}, {"header_sync_s": same}):
                with open(os.path.join(d, x["run_id"] + ".json"), "w") as f:
                    json.dump(x, f)
            rep = pair.analyze(d, "P", {})
        self.assertIn("(expected runs)", [r["metric"] for r in rep["rows"]])
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_effective_config_mismatch(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]

        def eff(d, side, r):
            d["effective_config"] = {"dbcache_mib": 4096, "script_threads": 16 if side == "A" else 32}

        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}, extra=eff))
        self.assertIn("(effective config)", [r["metric"] for r in rep["rows"] if r["verdict"] == "ERROR"])
        self.assertEqual(rep["gate"], "INCOMPLETE")

    def test_cold_vs_warm(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]

        def cache(d, side, r):
            d["params"]["page_cache_dropped"] = side == "A"

        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}, extra=cache))
        self.assertIn("(page cache)", [r["metric"] for r in rep["rows"] if r["verdict"] == "ERROR"])

    def test_missing_round_is_an_error(self):
        same = [10, 10.1, 9.9, 10, 10.2, 10]
        rep = self.analyze(pair_docs({"header_sync_s": same}, {"header_sync_s": same}), rounds=8)
        self.assertEqual(rep["rows"][0]["metric"], "(runs)")
        self.assertEqual(rep["gate"], "INCOMPLETE")


class Inventory(unittest.TestCase):
    def test_declared_inventories(self):
        req = compare.required_metrics
        self.assertIn("rpc_quorum_info_ms", req("rpc-mainnet", {"clients": [16]}))
        self.assertNotIn("rpc_quorum_info_ms", req("rpc-regtest", {"clients": [16]}))
        self.assertIn("rpc_getpeerinfo_ms", req("rpc-mainnet", {"clients": [16]}))
        self.assertIn("rpc_getpeerinfo_ms", req("rpc-regtest", {"clients": [16]}))
        self.assertIn("rpc_gettxout_ops_c16", req("rpc-regtest", {"clients": [16]}))
        self.assertEqual(req("gbt-regtest", {"mempool_sizes": [0, 5]}),
                         {f"gbt_ms_mempool_{n}" for n in (0, 5, 1000, 5000, 20000)})
        self.assertEqual(req("ibd-mainnet-net", {}), set())
        self.assertEqual(req("ibd-testnet-seed", {"bench_log": 1}), req("ibd-testnet-seed", {}))  # canonical
        self.assertIn("disk_indexes_gib", req("ibd-testnet-seed", {"txindex": 0}))  # narrowing cannot drop it
        self.assertEqual(len(req("microbench", {"filter": "ECDSA.*"})), 38)  # a filter cannot narrow it
        self.assertIn("startup_cold_s", req("startup-mainnet", {"drop_caches": True}))
        # Narrowing parameters cannot shrink the canonical inventory.
        self.assertEqual(len(req("microbench", {"filter": "SipHash_32b"})), 38)
        self.assertIn("gbt_ms_mempool_20000", req("gbt-regtest", {"mempool_sizes": [0]}))
        self.assertIn("rpc_gettxout_ops_c64", req("rpc-regtest", {"clients": [16]}))
        self.assertIn("ibd_time_s", req("ibd-testnet-seed", {"bench_log": 1, "stop_height": 10}))
        self.assertIn("disk_txindex_gib", req("ibd-testnet-seed", {"txindex": 0}))
        self.assertNotIn("getaddressutxos_ms", req("ibd-testnet-seed", {}))
        self.assertNotIn("disk_addressindex_gib", req("ibd-testnet-seed", {}))
        self.assertLessEqual({"getaddressutxos_ms", "disk_addressindex_gib", "disk_spentindex_gib",
                              "disk_timestampindex_gib"}, req("ibd-testnet-seed", {"addressindex": 1}))

    def test_ibd_required_addressindex(self):
        from nodebench.scenarios import ibd

        seed, net = ibd.ibd_required("seed"), ibd.ibd_required("net")
        self.assertIn("getaddressutxos_ms", seed({"addressindex": 1}))
        self.assertNotIn("getaddressutxos_ms", seed({"addressindex": 0}))
        for ungated in ({"addressindex": 1, "bench_log": 1}, {"addressindex": 1, "stop_height": 10}):
            self.assertEqual(seed(ungated), set())
        self.assertEqual(net({"addressindex": 1}), set())


class IndexDisk(unittest.TestCase):
    """Per-index disk metrics: recorded per existing indexes/<index> dir, required per enabled index."""

    PER_INDEX = {"disk_txindex_gib", "disk_blockfilter_gib", "disk_coinstats_gib", "disk_addressindex_gib",
                 "disk_spentindex_gib", "disk_timestampindex_gib"}

    def record(self, present):
        import types

        from nodebench.scenarios import common

        with tempfile.TemporaryDirectory() as d:
            cfg = impls.NodeConfig(chain="test", datadir=d, rpcport=1, p2pport=1)
            chain = os.path.join(d, "testnet3")
            for sub in ["blocks", "chainstate"] + [os.path.join("indexes", x) for x in present]:
                os.makedirs(os.path.join(chain, sub))
                with open(os.path.join(chain, sub, "f"), "wb") as f:
                    f.write(b"x" * 8192)
            r = results.Result("s", {"impl": "dashd"}, {}, {})
            ctx = types.SimpleNamespace(impl=impls.DashdImpl("dashd"), result=r)
            sample = {"rss_mib": 1, "hwm_mib": 1, "cpu_total_ticks": 0, "cpu_idle_ticks": 0, "cpu_user_s": 1,
                      "cpu_sys_s": 1, "read_bytes": 0, "write_bytes": 0, "load1": 0}
            common.record_resources(ctx, cfg, [sample], 10, True)
            return r.doc["metrics"]

    def test_recorded_only_when_present(self):
        m = self.record(["txindex", "blockfilter/basic", "spentindex"])
        got = {k for k in m if k in self.PER_INDEX}
        self.assertEqual(got, {"disk_txindex_gib", "disk_blockfilter_gib", "disk_spentindex_gib"})
        for k in got:
            self.assertTrue(m[k]["gate"])
            self.assertFalse(m[k]["target_2x"])
        # The whole indexes/ dir is still one metric: the sum of its parts.
        parts = sum(m[k]["value"] for k in got)
        self.assertAlmostEqual(m["disk_indexes_gib"]["value"], parts)
        self.assertFalse(self.PER_INDEX & set(self.record([])))
        self.assertNotIn("disk_indexes_gib", self.record([]))

    def test_disk_parts_layout(self):
        cfg = impls.NodeConfig(chain="test", datadir="/d", rpcport=1, p2pport=1)
        parts = impls.DashdImpl("dashd").disk_parts(cfg)
        self.assertEqual(parts["indexes"].dirs, ("/d/testnet3/indexes",))
        self.assertEqual(parts["blockfilter"].dirs, ("/d/testnet3/indexes/blockfilter",))
        self.assertEqual(parts["timestampindex"].dirs, ("/d/testnet3/indexes/timestampindex",))

    def test_footprint_required(self):
        from nodebench.scenarios import common

        base = {"disk_blocks_gib", "disk_state_gib"}
        addr = {"disk_addressindex_gib", "disk_spentindex_gib", "disk_timestampindex_gib"}
        disk = lambda p: {m for m in common.footprint_required(p) if m.startswith("disk_")} - {"disk_total_gib"}  # noqa: E731
        self.assertEqual(disk({}), base)
        self.assertEqual(disk({"txindex": 1}), base | {"disk_indexes_gib", "disk_txindex_gib"})
        self.assertEqual(disk({"addressindex": 1}), base | {"disk_indexes_gib"} | addr)
        self.assertEqual(disk({"txindex": 1, "addressindex": 1}),
                         base | {"disk_indexes_gib", "disk_txindex_gib"} | addr)


class StateDisk(unittest.TestCase):
    """`blocks` and `state` compare what each layout holds: dashd splits the state over blocks/index, chainstate and
    evodb, rdashd keeps it in one chainstate store."""

    def record(self, impl, dirs):
        import types

        from nodebench.scenarios import common

        with tempfile.TemporaryDirectory() as d:
            cfg = impls.NodeConfig(chain="test", datadir=d, rpcport=1, p2pport=1)
            for sub, pages in dirs.items():
                os.makedirs(os.path.join(d, "testnet3", sub), exist_ok=True)
                with open(os.path.join(d, "testnet3", sub, "f"), "wb") as f:
                    f.write(b"x" * 4096 * pages)
            r = results.Result("s", {"impl": impl.name}, {}, {})
            sample = {"rss_mib": 1, "hwm_mib": 1, "cpu_total_ticks": 0, "cpu_idle_ticks": 0, "cpu_user_s": 1,
                      "cpu_sys_s": 1, "read_bytes": 0, "write_bytes": 0, "load1": 0}
            common.record_resources(types.SimpleNamespace(impl=impl, result=r), cfg, [sample], 10, True)
            return {k: (round(v["value"] * 2**30 / 4096), v["gate"]) for k, v in r.doc["metrics"].items()
                    if k.startswith("disk_") and k != "disk_total_gib"}

    def test_dashd_layout(self):
        m = self.record(impls.DashdImpl("dashd"),
                        {"blocks": 3, "blocks/index": 1, "chainstate": 2, "evodb": 5, "llmq": 7})
        self.assertEqual(m, {"disk_blocks_gib": (3, True), "disk_state_gib": (8, True), "disk_llmq_gib": (7, False),
                             "disk_block_index_gib": (1, False), "disk_chainstate_gib": (2, False),
                             "disk_evodb_gib": (5, False)})

    def test_absent_dirs_count_nothing(self):
        m = self.record(impls.DashdImpl("dashd"), {"blocks": 3, "chainstate": 2})
        self.assertEqual(m, {"disk_blocks_gib": (3, True), "disk_state_gib": (2, True),
                             "disk_chainstate_gib": (2, False)})

    def test_rust_layout(self):
        m = self.record(impls.RustImpl("rdashd"), {"blocks": 3, "chainstate": 8, "llmq": 7})
        self.assertEqual(m, {"disk_blocks_gib": (3, True), "disk_state_gib": (8, True), "disk_llmq_gib": (7, False)})


class MempoolDbcache(unittest.TestCase):
    """mempool-accept runs its node at --dbcache (default 1024), so an RSS comparison can fix both sides' cache."""

    def node_dbcache(self, argv):
        import types
        from unittest import mock

        from nodebench import cli, fixture
        from nodebench.scenarios import load_all, mempool

        args = cli.build_parser().parse_args(["run", "mempool-accept", "--impl", "dashd", *argv])
        sc = load_all()["mempool-accept"]
        cli.check_params(args, sc)
        for k, v in sc.defaults.items():
            if getattr(args, k, None) is None:
                setattr(args, k, v)
        seen = {}

        def isolated(ctx, datadir, **kw):
            seen.update(kw)
            raise StopIteration

        ctx = types.SimpleNamespace(args=args, result=results.Result("mempool-accept", {"impl": "dashd"}, {}, {}))
        with mock.patch.object(fixture, "sync_from_seed", return_value=("/d", {})), \
                mock.patch.object(fixture, "load_txs", return_value=[{"hex": "00"}] * 30000), \
                mock.patch.object(fixture, "isolated_node", isolated), self.assertRaises(StopIteration):
            mempool.mempool_accept(ctx)
        return seen["dbcache_mib"]

    def test_dbcache_reaches_the_node(self):
        self.assertEqual(self.node_dbcache([]), 1024)
        self.assertEqual(self.node_dbcache(["--dbcache", "100"]), 100)


class SideSources(unittest.TestCase):
    """`pair --a/b-source-datadir`: each side clones its own snapshot, and both snapshots are one chain state."""

    def args(self, **kw):
        import argparse

        return argparse.Namespace(**{"source_datadir": None, "a_source_datadir": None, "b_source_datadir": None,
                                     "a_bin": None, "b_bin": None, "out": "/o", "quiet_window": None, **kw})

    def snapshot(self, root, name, **meta):
        path = os.path.join(root, name)
        os.makedirs(path)
        with open(os.path.join(path, "bench-meta.json"), "w") as f:
            json.dump({"chain": "test", "height": 10, "tip": "aa", **meta}, f)
        return path

    def source_of(self, args, side):
        cmd = pair.side_cmd(args, "reindex-testnet", "dashd", "0", "1", f"p:0:{side}", False)
        return cmd[max(i for i, x in enumerate(cmd) if x == "--source-datadir") + 1]  # argparse: the last wins

    def test_each_side_gets_its_own_source(self):
        both = self.args(a_source_datadir="/sa", b_source_datadir="/sb")
        self.assertEqual((self.source_of(both, "A"), self.source_of(both, "B")), ("/sa", "/sb"))
        one = self.args(source_datadir="/s", a_source_datadir="/sa")
        self.assertEqual((self.source_of(one, "A"), self.source_of(one, "B")), ("/sa", "/s"))
        shared = pair.side_cmd(self.args(source_datadir="/s"), "reindex-testnet", "dashd", "0", "1", "p:0:B", False)
        self.assertEqual(shared.count("--source-datadir"), 1)

    def test_same_tip_passes(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = self.snapshot(d, "a", source_result="x"), self.snapshot(d, "b", addressindex=False)
            pair.check_side_sources(self.args(a_source_datadir=a, b_source_datadir=b), ["reindex-testnet"])
            pair.check_side_sources(self.args(source_datadir=a, b_source_datadir=b), ["reindex-testnet"])

    def test_refusals(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = self.snapshot(d, "a"), self.snapshot(d, "b", tip="bb")
            refuse = lambda args, sc=("reindex-testnet",): self.assertRaises(  # noqa: E731
                SystemExit, pair.check_side_sources, args, list(sc))
            refuse(self.args(a_source_datadir=a, b_source_datadir=b))
            refuse(self.args(a_source_datadir=a))
            refuse(self.args(a_source_datadir=a, b_source_datadir=a), ("reindex-testnet", "ibd-testnet-seed"))
            for absent in ({"chain": None}, {"tip": None}, {"tip": ""}):
                x, y = self.snapshot(d, f"x{len(os.listdir(d))}", **absent), self.snapshot(d, f"y{len(os.listdir(d))}",
                                                                                         **absent)
                refuse(self.args(a_source_datadir=x, b_source_datadir=y))
            os.makedirs(os.path.join(d, "bare"))
            refuse(self.args(a_source_datadir=a, b_source_datadir=os.path.join(d, "bare")))
            no_height = self.snapshot(d, "no-height")
            with open(os.path.join(no_height, "bench-meta.json"), "w") as f:
                json.dump({"chain": "test", "tip": "aa"}, f)
            refuse(self.args(a_source_datadir=a, b_source_datadir=no_height))

    def test_protected_source_is_not_read(self):
        from unittest import mock

        from nodebench.scenarios import common

        with tempfile.TemporaryDirectory() as d:
            a = self.snapshot(d, "a")
            with mock.patch.object(paths, "PROTECTED", (d,)), \
                    mock.patch.object(common, "datadir_meta", side_effect=AssertionError("read before the check")):
                with self.assertRaises(paths.UnsafePath):
                    pair.check_side_sources(self.args(a_source_datadir=a, b_source_datadir=a), ["reindex-testnet"])


FORKING = """
import subprocess, sys, time
child = subprocess.Popen(["sleep", "120"])
open(sys.argv[1], "w").write(str(child.pid))
time.sleep(120)
"""


class ProcessTree(unittest.TestCase):
    """A forking wrapper (perf/strace-like) must not leave its child behind on any stop path."""

    def alive(self, pid):
        try:
            with open(f"/proc/{pid}/stat") as f:
                return f.read().rsplit(")", 1)[1].split()[0] != "Z"
        except OSError:
            return False

    def child_pid(self, path):
        import time

        for _ in range(200):
            if os.path.exists(path) and os.path.getsize(path):
                with open(path) as f:
                    return int(f.read())
            time.sleep(0.05)
        self.fail("wrapper never started its child")

    def test_reap_group_kills_orphaned_child(self):
        import signal

        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "child")
            p, cg = impls.spawn([sys.executable, "-c", FORKING, pidfile], None)
            child = self.child_pid(pidfile)
            os.kill(p.pid, signal.SIGKILL)  # the wrapper dies, its child does not
            p.wait()
            self.assertTrue(self.alive(child))
            impls.reap_group(p, grace=0)
            self.assertFalse(self.alive(child))
            self.assertEqual(impls.group_members(p.pid), [])

    def test_node_kill_takes_the_whole_tree(self):
        class Forking(impls.Impl):
            name = "fake"

            def argv(self, cfg):
                return [sys.executable, "-c", FORKING, os.path.join(cfg.datadir, "child")]

        with tempfile.TemporaryDirectory() as d:
            node = impls.Node(Forking("python"), impls.NodeConfig(datadir=d))
            node.start()
            child = self.child_pid(os.path.join(d, "child"))
            node.kill()
            self.assertFalse(self.alive(child))
            self.assertNotIn(node.proc, impls.live_groups())

    def test_cgroup_join_prefix_runs_before_exec(self):
        from nodebench import limits

        prefix = limits.Cgroup("x", {}).join_prefix()
        self.assertEqual(prefix[:2], ["sh", "-c"])
        self.assertIn("cgroup.procs", prefix[2])
        self.assertTrue(prefix[2].endswith('exec "$@"'))


class PathBoundary(unittest.TestCase):
    """Writes stay under NODE_BENCH_ROOT and never reach a protected tree; tested on a temporary layout only."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("NODE_BENCH_TEST_TMP"))
        t = self.tmp.name
        self.root, self.chains = os.path.join(t, "bench"), os.path.join(t, "chains")
        for d in (self.root, self.chains, os.path.join(self.root, "results", "runs", "r1")):
            os.makedirs(d, exist_ok=True)
        self.saved = paths.ROOT, paths.PROTECTED
        paths.ROOT, paths.PROTECTED = self.root, (self.chains,)

    def tearDown(self):
        paths.ROOT, paths.PROTECTED = self.saved
        self.tmp.cleanup()

    def test_boundary(self):
        run = os.path.join(self.root, "results", "runs", "r1")
        self.assertEqual(paths.writable(run), os.path.realpath(run))
        with self.assertRaises(paths.UnsafePath):
            paths.writable(os.path.join(self.chains, "mainnet"))
        with self.assertRaises(paths.UnsafePath):
            paths.writable(os.path.join(self.tmp.name, "elsewhere"))
        link = os.path.join(run, "escape")
        os.symlink(self.chains, link)
        with self.assertRaises(paths.UnsafePath):  # resolved before the check
            paths.writable(os.path.join(link, "datadir"))
        paths.safe_rmtree(link)  # a link is unlinked, never followed
        self.assertTrue(os.path.isdir(self.chains))
        with self.assertRaises(paths.UnsafePath):
            paths.safe_rmtree(os.path.join(self.root, "results"))
        with self.assertRaises(paths.UnsafePath):
            paths.not_protected(os.path.join(self.chains, "x"))

    def test_root_overlapping_protected(self):
        paths.PROTECTED = (os.path.join(self.root, "inner"),)
        with self.assertRaises(paths.UnsafePath):
            paths.check_root()

    def test_clone_refuses_escaping_symlinks_and_empties_conf(self):
        src = os.path.join(self.root, "data", "seed-x")
        os.makedirs(os.path.join(src, "regtest", "blocks"))
        with open(os.path.join(src, "dash.conf"), "w") as f:
            f.write("datadir=/somewhere/else\n")
        for name in ("debug.log", "bench.jsonl"):
            with open(os.path.join(src, "regtest", name), "w") as f:
                f.write("old run\n")
        dst = os.path.join(self.root, "results", "runs", "r1", "datadir")
        impls.clone_datadir(src, dst)
        self.assertEqual(os.path.getsize(os.path.join(dst, "dash.conf")), 0)
        self.assertFalse(os.path.exists(os.path.join(dst, "regtest", "bench.jsonl")))
        self.assertFalse(os.path.exists(os.path.join(dst, "regtest", "debug.log")))
        os.symlink(self.chains, os.path.join(src, "regtest", "chainstate"))
        with self.assertRaises(paths.UnsafePath):
            impls.clone_datadir(src, dst)
        self.assertFalse(os.path.exists(dst))
        with self.assertRaises(paths.UnsafePath):
            impls.clone_datadir(self.chains, dst)


class Retention(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("NODE_BENCH_TEST_TMP"))
        self.saved = paths.ROOT
        paths.ROOT = self.tmp.name
        self.run_dir = os.path.join(self.tmp.name, "results", "runs", "r1")
        for d in ("datadir/regtest", "seed0-datadir/regtest"):
            os.makedirs(os.path.join(self.run_dir, d))
            with open(os.path.join(self.run_dir, d, "debug.log"), "w") as f:
                f.write("x" * 100)

    def tearDown(self):
        paths.ROOT = self.saved
        self.tmp.cleanup()

    def ctx(self, **kw):
        import types

        args = types.SimpleNamespace(**{"keep_failed": False, "keep_datadir": False, **kw})
        return types.SimpleNamespace(args=args, run_dir=self.run_dir,
                                     result=results.Result("s", {"impl": "dashd"}, {}, {}))

    def test_success_removes_datadirs_keeps_logs(self):
        from nodebench import cli

        cli.retain(self.ctx(), "ok")
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "datadir")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "seed0-datadir")))
        self.assertEqual(len(os.listdir(os.path.join(self.run_dir, "logs"))), 2)

    def test_failure_retention(self):
        from nodebench import cli

        cli.retain(self.ctx(keep_failed=True), "error")
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "datadir")))
        cli.retain(self.ctx(), "error")  # default: a failed run's datadirs go too
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "datadir")))

    def test_kept_datadir_survives(self):
        from nodebench import cli

        ctx = self.ctx(keep_datadir=True)
        ctx.result.artifact("datadir", os.path.join(self.run_dir, "datadir"))
        cli.retain(ctx, "ok")
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "datadir")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "seed0-datadir")))


class Workloads(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("NODE_BENCH_TEST_TMP"))
        self.saved = paths.ROOT
        paths.ROOT = self.tmp.name

    def tearDown(self):
        paths.ROOT = self.saved
        self.tmp.cleanup()

    def run_workload(self, fn):
        import argparse
        import contextlib
        import io
        from unittest import mock

        from nodebench import workloads

        args = argparse.Namespace(list=False, name="fake", impl="dashd", dashd_bin="/bin/true", rust_bin=None,
                                  rust_cli=None, wrap="perf stat --", json=os.path.join(self.tmp.name, "m.json"),
                                  keep=False, node_slice=None, aux_slice=None, out=os.path.join(self.tmp.name, "r"),
                                  call="x", ctl_fifo=None, **{k: None for k in workloads.DEFAULTS},
                                  seeds=None, dbcache=None)
        with mock.patch.dict(workloads.WORKLOADS, {"fake": (fn, "")}), contextlib.redirect_stdout(io.StringIO()):
            rc = workloads.cmd_workload(args)
        with open(args.json) as f:
            import json

            return rc, json.load(f)

    def test_failed_wrapper_is_not_success(self):
        def wrapper_died(ctx, a):  # what regtest_run/stop_at raise on a nonzero wrapper exit (perf: 129)
            ctx.manifest["exit_code"] = 129
            raise RuntimeError("the wrapper/node exited with 129 (counters may be missing or partial)")

        rc, manifest = self.run_workload(wrapper_died)
        self.assertEqual(rc, 1)  # was CLI exit 0, status ok
        self.assertEqual(manifest["status"], "error")
        self.assertEqual(manifest["exit_code"], 129)

    def test_markers_drive_the_control_fifo(self):
        import threading

        from nodebench import workloads

        d = self.tmp.name
        ctl, ack = os.path.join(d, "ctl"), os.path.join(d, "ack")
        os.mkfifo(ctl)
        os.mkfifo(ack)
        got = []

        def perf():  # stands in for perf stat --control fifo:ctl,ack
            fd = os.open(ctl, os.O_RDWR)
            with open(ack, "wb", buffering=0) as a:
                with os.fdopen(fd, "rb", buffering=0) as c:
                    for _ in range(2):
                        got.append(c.readline().strip())
                        a.write(b"ack\n")

        t = threading.Thread(target=perf)
        t.start()
        m = workloads.Markers(d, f"{ctl},{ack}")
        with m.work():
            pass
        m.close()
        t.join(10)
        self.assertEqual(got, [b"enable", b"disable"])
        self.assertEqual([e["event"] for e in m.events], ["begin", "end"])

    def test_disable_after_the_wrapper_exited(self):
        import threading

        from nodebench import workloads

        ctl = os.path.join(self.tmp.name, "ctl")
        os.mkfifo(ctl)

        def short_lived_perf():  # reads the enable, then exits like perf at the end of a whole-lifetime run
            with open(ctl, "rb", buffering=0) as c:
                c.readline()

        t = threading.Thread(target=short_lived_perf)
        t.start()
        m = workloads.Markers(self.tmp.name, ctl)
        m.mark("begin")
        t.join(10)
        m.mark("end")  # used to raise BrokenPipeError and hide the workload's real outcome
        m.close()


class MannWhitney(unittest.TestCase):
    def test_exact_values(self):
        self.assertAlmostEqual(stats.mann_whitney_greater([2, 3, 4, 5, 6], [1, 1.5, 1.7, 1.8, 1.9]), 1 / 252)
        self.assertAlmostEqual(stats.mann_whitney_greater([4, 5, 6], [1, 2, 3]), 1 / 20)
        self.assertEqual(stats.mann_whitney_greater([1, 1], [1, 1]), 1.0)

    def test_normal_approximation_agrees(self):
        import random

        r = random.Random(3)
        x = [r.gauss(10.6, 1) for _ in range(12)]
        y = [r.gauss(10, 1) for _ in range(12)]
        exact = stats.mann_whitney_greater(x, y, exact_limit=10**7)
        approx = stats.mann_whitney_greater(x, y, exact_limit=0)
        self.assertAlmostEqual(exact, approx, delta=0.01)


FAKE_BUILD = """#!/bin/sh
d="$(dirname "$0")"
head -c 1000 /dev/zero > "$d/lib.so"
head -c 600 /dev/zero > "$d/lib.so.stripped"
printf 'lib=%s\\nstripped=%s\\nnm=%s\\nprofile=mobile\\ntarget=aarch64-linux-android\\nndk=%s\\napi=24\\n' \\
    "$d/lib.so" "$d/lib.so.stripped" "$d/nm" "${FAKE_NDK:-29}"
"""
FAKE_NM = """#!/bin/sh
printf '0000000000001000 0000000000000010 T sqlite3_open\\n0000000000002000 0000000000000020 t sqlite3VdbeExec\\n'
printf '0000000000003000 0000000000000400 T dash_spv_ffi_version\\n'
"""
FAKE_RECORD = """# a comment with bytes = 1
library = libdash_spv_ffi.so
target = aarch64-linux-android
profile = mobile
ndk = 29
api = 24
bytes = 500
ruling = DEC-1
"""


class SpvSize(unittest.TestCase):
    def setUp(self):
        from nodebench.scenarios import load_all, spv

        self.reg, self.spv = load_all(), spv
        self.dir = tempfile.mkdtemp()
        for name, text in (("build", FAKE_BUILD), ("nm", FAKE_NM)):
            path = os.path.join(self.dir, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        self.repo = os.path.join(self.dir, "repo")
        self.git("init", "-q", "-b", "node/integration", self.repo, cwd=self.dir)
        self.commit_record(FAKE_RECORD)
        self.git("checkout", "-q", "-b", "topic")
        self.git("commit", "-q", "--allow-empty", "-m", "topic")
        self.saved = spv.SIZE_BUILD, spv.SIZE_REPO
        spv.SIZE_BUILD, spv.SIZE_REPO = [os.path.join(self.dir, "build")], self.repo

    def git(self, *args, cwd=None):
        import subprocess

        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
                   GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        subprocess.run(["git", *args], cwd=cwd or self.repo, env=env, check=True, capture_output=True)

    def write_record(self, text):
        path = os.path.join(self.repo, self.spv.SIZE_RECORD)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def commit_record(self, text):
        self.write_record(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "record")

    def tearDown(self):
        import shutil

        self.spv.SIZE_BUILD, self.spv.SIZE_REPO = self.saved
        os.environ.pop("FAKE_NDK", None)
        shutil.rmtree(self.dir)

    def run_cell(self, impl="rust", rust_bench_bin=None):
        import argparse

        class Ctx:
            pass

        ctx = Ctx()
        ctx.args = argparse.Namespace(impl=impl, rust_bench_bin=rust_bench_bin)
        ctx.result = results.Result("spv-size", {"impl": impl}, {}, {})
        ctx.run_dir = self.dir
        ctx.log = lambda msg: None
        self.reg["spv-size"].run(ctx)
        return ctx.result.doc

    def test_sqlite_symbol_bytes_counts_defined_sqlite3_only(self):
        out = "0 0000000000000010 T sqlite3_open\n0 0000000000000020 t sqlite3VdbeExec\n0 0000000000000400 T x\n"
        self.assertEqual(self.spv.sqlite_symbol_bytes(out), 0x30)
        self.assertEqual(self.spv.sqlite_symbol_bytes("U sqlite3_open\n"), 0)

    def test_size_bar_is_record_plus_dec170_allowance(self):
        self.assertEqual(self.spv.size_bar(1000), 1020)
        self.assertEqual(self.spv.size_bar(100 * 1024 * 1024), 100 * 1024 * 1024 + 256 * 1024)

    def test_cell_records_stripped_size_and_delta(self):
        m = self.run_cell()["metrics"]
        self.assertEqual(m["libdash_spv_ffi_bytes"]["value"], 600)
        self.assertEqual(m["sqlite_symbol_bytes"]["value"], 0x30)
        self.assertEqual(m["delta_vs_record"]["value"], 100)
        self.assertEqual(m["size_bar_bytes"]["value"], 510)
        self.assertFalse(any(x["gate"] for x in m.values()))

    def test_cell_other_environment_has_no_delta(self):
        os.environ["FAKE_NDK"] = "30"
        doc = self.run_cell()
        self.assertIsNone(doc["metrics"]["delta_vs_record"]["value"])
        self.assertTrue(any("ndk 29 → 30" in n for n in doc["notes"]))

    def test_cell_reads_the_merge_base_record_not_the_working_tree(self):
        self.commit_record(FAKE_RECORD.replace("bytes = 500", "bytes = 590"))
        self.write_record(FAKE_RECORD.replace("bytes = 500", "bytes = 595"))
        doc = self.run_cell()
        self.assertEqual(doc["metrics"]["delta_vs_record"]["value"], 100)
        self.assertEqual(doc["metrics"]["size_bar_bytes"]["value"], 510)
        self.assertEqual(doc["params"]["record"]["path"], "contrib/node/mobile-size.txt")

    def test_cell_on_node_integration_reads_the_first_parent(self):
        self.git("checkout", "-q", "node/integration")
        self.commit_record(FAKE_RECORD.replace("bytes = 500", "bytes = 590"))
        self.assertEqual(self.run_cell()["metrics"]["delta_vs_record"]["value"], 100)

    def test_cell_is_rust_only(self):
        with self.assertRaises(SystemExit):
            self.run_cell(impl="dashd")

    def test_cell_refuses_bench_bin(self):
        with self.assertRaises(SystemExit) as cm:
            self.run_cell(rust_bench_bin="/x")
        self.assertIn("--rust-bench-bin", str(cm.exception))

    def test_cell_refuses_unused_params(self):
        import argparse

        from nodebench import cli

        ns = argparse.Namespace(**{k: None for k in cli.RUN_PARAMS})
        cli.check_params(ns, self.reg["spv-size"])
        for k, v in (("rust_bench_bin", "/x"), ("reps", 3)):
            bad = argparse.Namespace(**{**vars(ns), k: v})
            with self.assertRaises(SystemExit) as cm:
                cli.check_params(bad, self.reg["spv-size"])
            self.assertIn("--" + k.replace("_", "-"), str(cm.exception))



FAKE_SPV_BENCH = """#!{python}
import datetime, json, os, sys, time
env = {{k: v for k, v in os.environ.items() if k.startswith("BENCH_")}}
store = env["BENCH_STORAGE_DIR"]
out = env.get("BENCH_OUTPUT_DIR", store)
os.makedirs(out)
with open(os.path.join({calls!r}, str(time.time_ns())), "w") as f:
    json.dump({{**env, "RUST_LOG": os.environ.get("RUST_LOG"), "files": sorted(os.listdir(store)) if os.path.isdir(store) else None,
               "wallet": open(env["BENCH_WALLET_FILE"]).read() if "BENCH_WALLET_FILE" in env else None}}, f)
time.sleep(float(os.environ.get("FAKE_SLEEP", 0)))
with open(os.path.join(out, "run.log"), "w") as f:
    now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=float(os.environ.get("FAKE_LOG", 0)))
    f.write(now.strftime("%Y-%m-%dT%H:%M:%S.%fZ") + " INFO start\\n")
if "BENCH_NO_NETWORK" in env:
    lines = {{"ready_wall_ms": time.time_ns() // 10**6, "idle_rss_mib": 20, "store_tip_height": 7,
             "store_tip_hash": "aa"}}
else:
    os.makedirs(store, exist_ok=True)
    open(os.path.join(store, "spv.db"), "w").write("new")
    lines = {{"completed": "true", "total_ms": 4000, "block_headers_ms": 500, "filter_headers_ms": 1000,
             "filters_ms": 3000, "wallet_synced_ms": 2500, "filters_height": 7, "synced_rss_mib": 30,
             "synced_peak_rss_mib": 38.5}}
    anchor = os.environ.get("FAKE_ANCHOR")
    if anchor and anchor != "none":
        import sqlite3
        dbdir = os.path.join(store, "spv")
        os.makedirs(dbdir, exist_ok=True)
        con = sqlite3.connect(os.path.join(dbdir, "kv.sqlite"))
        con.execute("CREATE TABLE cf_meta (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID")
        con.execute("INSERT INTO cf_meta VALUES (?, ?)",
                    (b"anchor", bytes(32) + int(anchor).to_bytes(4, "big")))
        con.commit()
        con.close()
lines.update(peak_rss_mib=40, wallet_synced_height=7)
lines.update(json.loads(os.environ.get("FAKE_LINES", "{{}}")))
with open(os.path.join(out, "summary.txt"), "w") as f:
    f.writelines(f"{{k}}: {{v}}\\n" for k, v in lines.items() if k != os.environ.get("FAKE_DROP"))
sys.exit(int(os.environ.get("FAKE_EXIT", 0)))
"""

FAKE_PERF = """#!{python}
import os, subprocess, sys
argv = sys.argv[1:]
sep = argv.index("--")
out_path = argv[argv.index("-o") + 1]
rc = subprocess.run(argv[sep + 1:]).returncode
mode = os.environ.get("FAKE_PERF_MODE", "ok")
if mode == "ok":
    val = os.environ.get("FAKE_PERF_VAL", "123456789")
    open(out_path, "w").write(f"# perf fake\\n\\n{{val}},,instructions:u,1000,100.00,,\\n")
elif mode == "unsupported":
    open(out_path, "w").write("<not supported>,,instructions:u,0,100.00,,\\n")
elif mode == "zero":
    open(out_path, "w").write("0,,instructions:u,1000,100.00,,\\n")
elif mode == "multiplexed":
    open(out_path, "w").write("936230530,,instructions:u,262419154,60.00,,\\n")
elif mode == "empty":
    open(out_path, "w").write("# no counters\\n")
sys.exit(rc)
"""

FAKE_RDASHD = """#!{python}
import http.server, json, os, sqlite3, sys, threading, time
argv = sys.argv[1:]
opts = {{}}
for a in argv:
    if "=" in a:
        k, v = a.split("=", 1)
        opts.setdefault(k, []).append(v)
datadir = opts["-datadir"][0]
port = int(opts["-rpcport"][0])
is_spv = "-spv" in argv
chain_sub = "regtest" if "-regtest" in argv else "testnet3" if "-testnet" in argv else ""
if chain_sub != "regtest" and opts.get("-disablewallet") != ["0"]:
    sys.exit("wallets are off outside regtest")
net_dir = os.path.join(datadir, chain_sub) if chain_sub else datadir
wallets = os.path.join(net_dir, "wallets")
if os.path.isdir(net_dir) and not os.path.isdir(wallets):  # as Core: beside the chain's files
    wallets = net_dir
os.makedirs(wallets, exist_ok=True)
wallet = lambda name: os.path.join(wallets, name, "wallet.dat")
if is_spv:
    with open(os.path.join({calls!r}, f"rdashd-{{time.time_ns()}}"), "w") as f:
        json.dump({{"argv": argv, "pid": os.getpid(), "ppid": os.getppid(),
                   "wallet": json.load(open(wallet(opts["-wallet"][0])))}}, f)
mode = os.environ.get("FAKE_RDASHD_MODE", "ok") if is_spv else "ok"
open(os.path.join(net_dir, "debug.log"), "w").write(f"fake rdashd mode={{mode}}\\n")
sys.stderr.write(f"fake-rdashd-stderr mode={{mode}}\\n")
sys.stderr.flush()
if mode == "exit-early":
    sys.exit(2)
anchor = os.environ.get("FAKE_ANCHOR", "0")
if is_spv and not chain_sub and any(
        k["timestamp"] <= 1420768974 + 7200 for k in json.load(open(wallet(opts["-wallet"][0])))):
    anchor = "0"  # keys that may be older than block 200000
if is_spv and anchor and anchor != "none":
    dbdir = os.path.join(net_dir, "spv", "spv")
    os.makedirs(dbdir, exist_ok=True)
    con = sqlite3.connect(os.path.join(dbdir, "kv.sqlite"))
    con.execute("CREATE TABLE cf_meta (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID")
    con.execute("INSERT INTO cf_meta VALUES (?, ?)",
                (b"anchor", bytes(32) + int(anchor).to_bytes(4, "big")))
    con.commit()
    con.close()
state = {{"polls": 0, "stopped": False, "synced_at": None}}
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        m, err = req["method"], None
        if m == "getblockcount":
            res = 0
        elif m == "getspvinfo":
            state["polls"] += 1
            if mode == "exit-mid" and state["polls"] >= 2:
                os._exit(3)
            if mode == "rpc-retry" and state["polls"] == 1:
                res, err = None, {{"code": -1, "message": "SPV client not responding"}}
            elif mode == "not-running":
                res = {{"wallet_synced_height": 3, "synced": False, "running": False}}
            elif mode == "short":
                res = {{"wallet_synced_height": 6, "synced": False, "running": True}}
            elif state["polls"] == 1:
                res = {{"wallet_synced_height": 3, "synced": False, "running": True}}
            elif state["synced_at"] is None:
                state["synced_at"] = time.monotonic() + float(os.environ.get("FAKE_RDASHD_SYNCED_DELAY", 0))
                res = {{"wallet_synced_height": 7, "synced": False, "running": True}}
            else:
                ready = time.monotonic() >= state["synced_at"]
                res = {{"wallet_synced_height": 7, "synced": ready, "running": True}}
        elif m == "createwallet" and req["params"][5:] and req["params"][6:] in ([], [None]):
            res, err = None, {{"code": -8, "message": "createwallet needs load_on_startup beside descriptors"}}
        elif m == "createwallet":
            state["wallet"] = wallet(req["params"][0])
            os.makedirs(os.path.dirname(state["wallet"]))
            res = {{"name": req["params"][0]}}
        elif m == "getdescriptorinfo":
            res = {{"descriptor": req["params"][0] + "#sum"}}
        elif m == "importdescriptors":
            with open(state["wallet"], "w") as f:
                json.dump(req["params"][0], f)
            res = [{{"success": True}} for _ in req["params"][0]]
        elif m == "stop":
            state["stopped"] = True
            res = "rdashd stopping"
        else:
            res = None
        body = json.dumps({{"result": res, "error": err, "id": req["id"]}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        if m == "stop":
            threading.Thread(target=srv.shutdown, daemon=True).start()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
srv.serve_forever()
sys.exit(int(os.environ.get("FAKE_RDASHD_STOP_EXIT", 0)) if is_spv else 0)
"""


class SpvCells(unittest.TestCase):
    """spv-filters and spv-startup over a stub dash-spv-bench that records what it was given."""

    def setUp(self):
        import sys
        from unittest import mock

        from nodebench.scenarios import load_all, spv

        self.reg, self.spv = load_all(), spv
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)
        self.run_dir = os.path.join(self.root, "results", "runs", "r")
        self.calls_dir = os.path.join(self.root, "calls")
        self.bench = os.path.join(self.root, "bench")
        self.fake_perf = os.path.join(self.root, "perf")
        self.fake_rdashd = os.path.join(self.root, "rdashd")
        for d in (self.run_dir, self.calls_dir):
            os.makedirs(d)
        for path, body in ((self.bench, FAKE_SPV_BENCH), (self.fake_perf, FAKE_PERF),
                           (self.fake_rdashd, FAKE_RDASHD)):
            with open(path, "w") as f:
                f.write(body.format(python=sys.executable, calls=self.calls_dir))
            os.chmod(path, 0o755)
        for patch in (mock.patch.object(paths, "ROOT", self.root), mock.patch.object(spv, "STORE_FLOOR_GIB", 0)):
            patch.start()
            self.addCleanup(patch.stop)

    META = {"bench_sha256": "old", "bench_version": "dash-spv-bench @ old", "seed_height": 7, "seed_tip": "aa",
            "bytes": 6}

    def make_fixture(self):
        fixture = self.spv.store_fixture("regtest")
        os.makedirs(os.path.join(fixture, "headers"))
        for name in ("spv.db", os.path.join("headers", "0.seg")):
            with open(os.path.join(fixture, name), "w") as f:
                f.write("row")
        open(fixture + ".lock", "w").close()
        with open(fixture + ".json", "w") as f:
            json.dump(self.META, f)
        return fixture

    def ctx(self, name, **args):
        import argparse
        import types

        args = {"impl": "rust", "rust_bench_bin": self.bench, "reps": 2, "seeds": 1, "keep_fixture": False, **args}
        impl = impls.RustImpl(self.fake_rdashd) if args["impl"] == "rust" else impls.SpvBinImpl(None)
        return types.SimpleNamespace(args=argparse.Namespace(**args), impl=impl, run_dir=self.run_dir,
                                     node_slice=None, log=lambda msg: None, mark=lambda name: None,
                                     result=results.Result(name, {"impl": args["impl"]}, {}, {}))

    def run_cell(self, name, **args):
        ctx = self.ctx(name, **args)
        self.reg[name].run(ctx)
        return ctx.result.doc

    def run_filters(self, name="spv-filters-regtest", **args):
        import contextlib
        from unittest import mock

        def seeds(ctx, chain):
            ctx.result.doc["params"]["seed"] = {"height": 7, "tip": "aa"}
            return contextlib.nullcontext(("127.0.0.1:1", 7))

        with mock.patch.object(self.spv, "filter_seeds", seeds):
            return self.run_cell(name, **args)

    def assert_fails(self, message, run, exception=RuntimeError, **env):
        """`run` fails with `message` when the stub gets `env`, and leaves no store."""
        from unittest import mock

        with mock.patch.dict(os.environ, env), self.assertRaisesRegex(exception, message):
            run(reps=1)
        self.assertEqual(self.stores(), [])
        for d in glob.glob(os.path.join(self.run_dir, "bench-out-rep*")):
            os.rename(d, os.path.join(self.root, f"used-{time.time_ns()}"))

    def run_startup(self, **args):
        return self.run_cell("spv-startup-regtest", **args)

    def calls(self):
        out = []
        for name in sorted(os.listdir(self.calls_dir)):
            with open(os.path.join(self.calls_dir, name)) as f:
                out.append(json.load(f))
        return out

    def stores(self):
        return [n for n in os.listdir(self.run_dir) if n.startswith("spv-sto")]

    def test_copy_store_takes_the_store_files_only(self):
        fixture, dst = self.make_fixture(), os.path.join(self.run_dir, "copy")
        self.spv.copy_store(fixture, dst)
        self.assertEqual(sorted(os.listdir(dst)), ["headers", "spv.db"])
        self.assertEqual(os.listdir(os.path.join(dst, "headers")), ["0.seg"])
        self.assertFalse(os.path.exists(dst + ".lock"))
        os.symlink("/etc", os.path.join(fixture, "link"))
        with self.assertRaisesRegex(paths.UnsafePath, "neither"):
            self.spv.copy_store(fixture, os.path.join(self.run_dir, "copy2"))
        with self.assertRaisesRegex(paths.UnsafePath, "exists"):
            self.spv.copy_store(fixture, dst)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "copy2")))

    def test_spv_startup_refuses_below_floor(self):
        self.make_fixture()
        self.spv.STORE_FLOOR_GIB = paths.free_gib(self.root) + 10
        with self.assertRaisesRegex(RuntimeError, "GiB free"):
            self.run_cell("spv-startup-regtest")
        self.assertEqual((self.calls(), self.stores()), ([], []))

    def test_spv_startup_opens_a_copy_and_deletes_it(self):
        from unittest import mock

        fixture = self.make_fixture()
        with mock.patch.dict(os.environ, {"BENCH_PEERS": "127.0.0.1:1", "RUST_LOG": "warn"}):
            doc = self.run_cell("spv-startup-regtest")
        self.assertEqual(len(doc["metrics"]["startup_s"]["samples"]), 2)
        self.assertEqual(doc["params"]["source"], {"height": 7, "tip": "aa", "path": fixture, **self.META})
        self.assertEqual({k for k, m in doc["metrics"].items() if m["gate"]}, self.reg[doc["scenario"]].required)
        for call in self.calls():
            self.assertEqual(call["files"], ["headers", "spv.db"])
            self.assertEqual(os.path.dirname(call["BENCH_STORAGE_DIR"]), self.run_dir)
            self.assertEqual([call[f"BENCH_{k}"] for k in ("MODE", "NO_NETWORK", "STORAGE_KEEP", "MOBILE_RUNTIME")],
                             ["regtest", "1", "1", "1"])
            self.assertNotIn("BENCH_PEERS", call)
            self.assertIsNone(call["RUST_LOG"])
            self.assertEqual(call["wallet"].strip(), self.spv.WALLET_XPUB["regtest"])
        self.assertEqual(self.stores(), [])
        self.assertEqual(sorted(os.listdir(fixture)), ["headers", "spv.db"])

    def test_spv_startup_fails_with_the_bench_and_deletes_its_copy(self):
        import subprocess
        from unittest import mock

        self.make_fixture()
        for env in ({"FAKE_EXIT": "1"}, {"FAKE_DROP": "wallet_synced_height"}, {"FAKE_LINES": '{"error": "lost"}'}):
            self.assert_fails("did not start idle", self.run_startup, **env)
        self.assert_fails("before its spawn", self.run_startup, FAKE_LINES='{"ready_wall_ms": 1000}')
        for lines in ('{"store_tip_hash": "bb"}', '{"store_tip_height": 6}'):
            self.assert_fails("does not end at the seed tip", self.run_startup, FAKE_LINES=lines)
        with mock.patch.object(self.spv, "STARTUP_TIMEOUT_S", 0.5):
            self.assert_fails("timed out", self.run_startup, subprocess.TimeoutExpired, FAKE_SLEEP="60")

    def test_spv_startup_refuses_a_fixture_replaced_between_reps(self):
        from unittest import mock

        fixture = self.make_fixture()
        read_through = self.spv.read_through

        def replace(store):
            read_through(store)
            with open(fixture + ".json", "w") as f:
                json.dump({**self.META, "bench_sha256": "new"}, f)

        with mock.patch.object(self.spv, "read_through", replace), self.assertRaisesRegex(RuntimeError, "between reps"):
            self.run_startup()
        self.assertEqual(self.stores(), [])

    def test_a_stepped_wall_clock_refuses_the_run(self):
        import itertools
        from unittest import mock

        self.make_fixture()
        for step in (0.2, -0.2):
            readings = itertools.chain([(time.time(), 100.0)], [(time.time() + 1 + step, 101.0)])
            with mock.patch.object(self.spv, "clocks", lambda: next(readings)):  # noqa: B023
                self.assert_fails("wall clock was stepped", self.run_startup)

    def test_startup_clock_starts_after_copy(self):
        from unittest import mock

        self.make_fixture()
        read_through, run_bench = self.spv.read_through, self.spv.run_bench
        prepared, spawned = [], []

        def last_step(store):
            read_through(store)
            prepared.append(time.time())

        def spy(*args, **env):
            spawned.append(run_bench(*args, **env))
            return spawned[-1]

        with mock.patch.multiple(self.spv, read_through=last_step, run_bench=spy):
            doc = self.run_cell("spv-startup-regtest", reps=1)
        spawn_wall, _, summary = spawned[0]
        self.assertGreaterEqual(spawn_wall, prepared[0])
        self.assertEqual(doc["metrics"]["startup_s"]["value"], int(summary["ready_wall_ms"]) / 1000 - spawn_wall)

    def test_spv_startup_needs_a_fixture(self):
        with self.assertRaisesRegex(SystemExit, "--keep-fixture"):
            self.run_cell("spv-startup-regtest")
        os.unlink(self.make_fixture() + ".json")
        with self.assertRaisesRegex(SystemExit, "meta file"):
            self.run_cell("spv-startup-regtest")

    def test_spv_filters_times_from_spawn_and_keeps_the_last_store(self):
        from unittest import mock

        fixture = self.make_fixture()
        with mock.patch.object(self.spv, "startup_offset", lambda out_dir, spawn_wall: 10):
            doc = self.run_filters(keep_fixture=True)
        m = doc["metrics"]
        self.assertEqual([m[k]["value"] for k in ("filter_headers_sync_s", "filters_sync_s", "spv_total_s")],
                         [11, 13, 14])
        self.assertEqual({k for k, x in m.items() if x["gate"]}, {"filters_sync_s"})
        self.assertEqual(os.listdir(fixture), ["spv.db"])
        self.assertEqual(doc["artifacts"]["fixture"], fixture)
        self.assertGreater(m["fixture_bytes"]["value"], 0)
        self.assertEqual([c["files"] for c in self.calls()], [None, None], "a rep started on an old store")
        self.assertEqual({c["BENCH_PEERS"] for c in self.calls()}, {"127.0.0.1:1"})
        self.assertEqual(self.stores(), [])
        with open(fixture + ".json") as f:
            meta = json.load(f)
        self.assertEqual(meta, {"bench_sha256": doc["impl"]["sha256"], "bench_version": doc["impl"]["version"],
                                "seed_height": 7, "seed_tip": "aa", "bytes": m["fixture_bytes"]["value"]})
        self.assertEqual(sorted(os.listdir(os.path.dirname(fixture))),
                         [os.path.basename(fixture) + end for end in ("", ".fixture-lock", ".json", ".lock")])

    def test_an_interrupted_fixture_swap_keeps_a_whole_store(self):
        from unittest import mock

        fixture = self.make_fixture()
        rename = os.rename

        def interrupted(src, dst):
            if dst == fixture:
                raise KeyboardInterrupt
            rename(src, dst)

        with mock.patch.object(os, "rename", interrupted), self.assertRaises(KeyboardInterrupt):
            self.run_filters(reps=1, keep_fixture=True)
        self.assertEqual(sorted(os.listdir(fixture + ".old")), ["headers", "spv.db"])
        self.assertEqual(os.listdir(fixture + ".new"), ["spv.db"])
        self.assertFalse(os.path.exists(fixture + ".json"), "a meta file without its store")
        with self.assertRaises(SystemExit):
            self.run_startup()
        os.rename(os.path.join(self.run_dir, "bench-out-rep0"), os.path.join(self.root, "used"))
        self.run_filters(reps=1, keep_fixture=True)
        self.assertEqual(os.listdir(fixture), ["spv.db"])
        self.assertFalse(glob.glob(fixture + ".old") + glob.glob(fixture + ".new"))

    def test_a_copy_and_a_swap_exclude_each_other(self):
        import fcntl

        self.make_fixture()
        for held, wanted, free in ((fcntl.LOCK_EX, fcntl.LOCK_SH, False), (fcntl.LOCK_SH, fcntl.LOCK_EX, False),
                                   (fcntl.LOCK_SH, fcntl.LOCK_SH, True)):
            with self.spv.fixture_lock("regtest", held):
                try:
                    with self.spv.fixture_lock("regtest", wanted | fcntl.LOCK_NB):
                        got = True
                except BlockingIOError:
                    got = False
            self.assertEqual(got, free)

    def test_the_copy_and_the_swap_take_the_lock(self):
        import contextlib
        import fcntl
        from unittest import mock

        fixture = self.make_fixture()
        held, seen = [], []

        @contextlib.contextmanager
        def lock(chain, how):
            held.append(how)
            yield
            held.pop()

        def spy(module, name):
            real = getattr(module, name)

            def call(*args, **kwargs):
                if any(str(getattr(a, "name", a)).startswith(fixture) for a in args):
                    seen.append((name, list(held)))
                return real(*args, **kwargs)
            return mock.patch.object(module, name, call)

        with mock.patch.object(self.spv, "fixture_lock", lock), spy(json, "load"), spy(self.spv, "copy_store"), \
                spy(self.spv.shutil, "move"), spy(self.spv.results, "write_json"):
            self.run_startup(reps=1)
            os.rename(os.path.join(self.run_dir, "bench-out-rep0"), os.path.join(self.root, "used"))
            self.run_filters(reps=1, keep_fixture=True)
        self.assertEqual(seen, [("load", [fcntl.LOCK_SH]), ("copy_store", [fcntl.LOCK_SH]),
                                ("move", [fcntl.LOCK_EX]), ("write_json", [fcntl.LOCK_EX])])

    def test_spv_filters_fails_with_the_bench_or_short_of_the_seed(self):
        for env in ({"FAKE_EXIT": "1"}, {"FAKE_DROP": "synced_rss_mib"}, {"FAKE_LINES": '{"error": "fail-stop: x"}'}):
            self.assert_fails("did not finish its sync", self.run_filters, **env)
        self.assert_fails("without the wallet", self.run_filters, FAKE_DROP="wallet_synced_height")
        for env in ({"FAKE_DROP": "filters_height"}, {"FAKE_LINES": '{"filters_height": 6}'},
                    {"FAKE_LINES": '{"wallet_synced_height": 6}'}):
            self.assert_fails("did not sync to the seed's height 7", self.run_filters, **env)
        self.assert_fails("older than its spawn", self.run_filters, FAKE_LOG="-60")

    def test_spv_headers_times_from_spawn(self):
        from unittest import mock

        with mock.patch.object(self.spv, "startup_offset", lambda out_dir, spawn_wall: 10):
            m = self.run_filters("spv-headers-testnet", drop_caches=False)["metrics"]
        self.assertEqual({k: m[k]["value"] for k in m}, {
            "header_sync_s": 10.5, "headers_per_s": 7 / 10.5, "peak_rss_mib": 40, "spv_filter_headers_s": 1,
            "spv_filters_s": 3, "spv_total_s": 4, "startup_offset_s": 10})
        self.assertEqual({(c["BENCH_MODE"], c["BENCH_PEERS"]) for c in self.calls()}, {("testnet", "127.0.0.1:1")})
        run = functools.partial(self.run_filters, "spv-headers-testnet", drop_caches=False)
        self.assert_fails("did not finish header sync", run, FAKE_DROP="block_headers_ms")

    def test_compare_names_a_store_of_another_bench(self):
        def doc(sha):
            return {"env": {}, "params": {"source": {"height": 7, "tip": "aa", "bench_sha256": sha}}}

        self.assertEqual(compare.comparable(doc("x"), doc("x")), [])
        self.assertRegex(compare.comparable(doc("x"), doc("y"))[0], "other benches wrote the stores")

    def test_pair_gives_each_side_its_bench(self):
        from nodebench import cli

        def args(*argv):
            return cli.build_parser().parse_args(["pair", *argv])

        benches = ("--a-rust-bench-bin", "/a", "--b-rust-bench-bin", "/b")
        a = args("spv-startup-regtest", "--a", "rust", "--rust-bench-bin", "/both", *benches)
        pair.check_side_bins(a, a.scenarios)
        for side, want in (("A", "/a"), ("B", "/b")):
            cmd = pair.side_cmd(a, "spv-startup-regtest", "rust", "0", "1", f"p:0:{side}", False)
            self.assertEqual(cli.build_parser().parse_args(cmd[cmd.index("run"):]).rust_bench_bin, want)
        for argv, message in ((("spv-startup-regtest", *benches), "need --a rust"),
                              (("spv-headers-testnet", "--a", "rust", *benches), "not spv-headers-testnet"),
                              (("spv-filters-regtest", "--a", "rust", "--keep-fixture"), "keeps no store"),
                              (("spv-size", "--a", "rust", "--a-bin", "/a"), "pair spv-size separately")):
            a = args(*argv)
            with self.assertRaisesRegex(SystemExit, message):
                pair.check_side_bins(a, a.scenarios)

    def test_spv_filters_leaves_the_fixture_alone_unless_asked(self):
        from unittest import mock

        fixture = self.make_fixture()
        self.run_filters(reps=1)
        self.assertEqual(sorted(os.listdir(fixture)), ["headers", "spv.db"])
        os.rename(os.path.join(self.run_dir, "bench-out-rep0"), os.path.join(self.root, "used"))
        with mock.patch.dict(os.environ, {"FAKE_DROP": "completed"}), self.assertRaises(RuntimeError):
            self.run_filters(reps=1, keep_fixture=True)
        self.assertEqual(sorted(os.listdir(fixture)), ["headers", "spv.db"])
        self.assertEqual(self.stores(), [])

    def test_only_spv_filters_takes_keep_fixture(self):
        import argparse

        from nodebench import cli

        args = cli.build_parser().parse_args(["run", "spv-filters-testnet", "--keep-fixture"])
        cli.check_params(args, self.reg["spv-filters-testnet"])
        cli.check_params(argparse.Namespace(**{**vars(args), "keep_fixture": False}), self.reg["spv-startup-testnet"])
        for name in ("spv-startup-testnet", "spv-headers-testnet"):
            with self.assertRaisesRegex(SystemExit, "--keep-fixture"):
                cli.check_params(args, self.reg[name])

    def test_cells_are_rust_only(self):
        for name in ("spv-filters-regtest", "spv-startup-regtest"):
            with self.assertRaisesRegex(SystemExit, "--impl rust"):
                self.run_cell(name, impl="dashd")

    def run_spv_sync(self, impl="spvbin", name="spv-sync-regtest", **args):
        import contextlib
        from unittest import mock

        from nodebench import proc as procmod

        def seeds(ctx, chain):
            ctx.result.doc["params"]["seed"] = {"height": 7, "tip": "aa"}
            return contextlib.nullcontext(("127.0.0.1:1", 7))

        def fake_wrap(out_path, event="instructions:u"):
            return [self.fake_perf, "stat", "-x,", "-e", event, "-o", out_path, "--"]

        env = {"FAKE_ANCHOR": os.environ.get("FAKE_ANCHOR", "0"),
               "FAKE_SLEEP": "0.3"}  # so that its memory can be read
        with mock.patch.dict(os.environ, env), mock.patch.object(self.spv, "filter_seeds", seeds), \
                mock.patch.object(procmod, "perf_wrap", fake_wrap):
            return self.run_cell(name, impl=impl, **args)

    def test_perf_wrap_prefix_and_real_child_pid(self):
        import shutil
        import subprocess

        from nodebench import proc as procmod

        want = ["perf", "stat", "-x,", "-e", "instructions:u", "-o", "f", "--"]
        if shutil.which("setpriv"):
            want += ["setpriv", "--pdeathsig", "TERM", "--"]
        self.assertEqual(procmod.perf_wrap("f"), want)
        if not shutil.which("perf"):
            self.skipTest("no perf on PATH")
        perf_out = os.path.join(self.run_dir, "real-perf.csv")
        probe = subprocess.run(["perf", "stat", "-x,", "-e", "instructions:u", "-o", perf_out, "--", "true"],
                               capture_output=True, text=True, timeout=30)
        try:
            procmod.read_perf_counter(perf_out)
        except RuntimeError as e:
            self.skipTest(f"perf does not count here: exit {probe.returncode}, {probe.stderr.strip()[:200]}; {e}")
        cmd = procmod.perf_wrap(perf_out) + [
            sys.executable, "-c", "import os, time; print(os.getpid(), flush=True); time.sleep(0.3)"]
        p, cg = impls.spawn(cmd, None, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            reported = int(p.stdout.readline().strip())
            self.assertEqual(impls.child_pid(p.pid), reported)
            self.assertNotEqual(p.pid, reported)
            self.assertEqual(p.wait(timeout=15), 0)
        finally:
            p.stdout.close()
            p.stderr.close()
            impls.finish_tool(p, cg)
        self.assertGreater(procmod.read_perf_counter(perf_out), 0)

    def test_spv_sync_spvbin_times_counts_and_config(self):
        from unittest import mock

        with mock.patch.dict(os.environ, {"FAKE_ANCHOR": "200000", "FAKE_PERF_VAL": "987654321"}), \
                mock.patch.object(self.spv, "startup_offset", lambda out_dir, spawn_wall: 10):
            doc = self.run_spv_sync(impl="spvbin", name="spv-sync-mainnet", reps=2)
        m = doc["metrics"]
        self.assertEqual(m["spv_sync_s"]["value"], 12.5)
        self.assertEqual(m["instructions_u"]["value"], 987654321)
        self.assertEqual(m["peak_rss_mib"]["value"], 38.5)
        self.assertGreater(m["peak_rss_anon_mib"]["value"], 1)
        self.assertEqual({k for k, x in m.items() if x["gate"]}, {"spv_sync_s", "instructions_u"})
        self.assertEqual(doc["impl"]["impl"], "spvbin")
        self.assertEqual(doc["params"]["store_start_height"], 200000)
        for call in self.calls():
            self.assertEqual([call[f"BENCH_{k}"] for k in ("IDLE_SECS", "NO_MEMPOOL", "MAX_PEERS", "MOBILE_RUNTIME")],
                             ["0", "1", "1", "1"])
            self.assertEqual(call["RUST_LOG"], self.spv.SPV_BENCH_LOG)
            self.assertNotIn("BENCH_START_HEIGHT", call)
            self.assertEqual(call["wallet"].strip(), self.spv.WALLET_XPUB["main"])
        self.assertEqual(self.stores(), [])

    def assert_wallet(self, call, chain):
        """rdashd had both chains of the key's addresses, as old as its store may start."""
        key, born = self.spv.WALLET_XPUB[chain], {"main": 1420779774}.get(chain, 0)
        self.assertEqual(call["wallet"], [
            {"desc": f"pkh({key}/{branch}/*)#sum", "active": True, "internal": branch == 1, "timestamp": born}
            for branch in (0, 1)])

    def test_spv_sync_testnet_starts_at_genesis_and_checks_anchor(self):
        from unittest import mock

        with mock.patch.dict(os.environ, {"FAKE_ANCHOR": "0"}):
            doc_b = self.run_spv_sync(impl="spvbin", name="spv-sync-testnet", reps=1)
            doc_r = self.run_spv_sync(impl="rust", name="spv-sync-testnet", reps=1)
        self.assertEqual(doc_b["params"]["store_start_height"], 0)
        self.assertEqual(doc_r["params"]["store_start_height"], 0)
        bench_call, rdashd_call = self.calls()[0], self.calls()[1]
        self.assertEqual(bench_call["BENCH_START_HEIGHT"], "1")
        self.assert_wallet(rdashd_call, "test")
        os.rename(os.path.join(self.run_dir, "bench-out-rep0"), os.path.join(self.root, f"used-{time.time_ns()}"))
        for bad_anchor, msg in (("none", "cannot read store start height"), ("1550000", "expected 0 for testnet")):
            self.assert_fails(msg, functools.partial(self.run_spv_sync, impl="spvbin", name="spv-sync-testnet"),
                              FAKE_ANCHOR=bad_anchor)
            with mock.patch.dict(os.environ, {"FAKE_ANCHOR": bad_anchor}):
                with self.assertRaisesRegex(RuntimeError, msg):
                    self.run_spv_sync(impl="rust", name="spv-sync-testnet", reps=1)

    def test_spv_sync_mainnet_makes_a_wallet_as_old_as_the_store(self):
        from unittest import mock

        with mock.patch.dict(os.environ, {"FAKE_ANCHOR": "200000"}):
            doc = self.run_spv_sync(impl="rust", name="spv-sync-mainnet", reps=1)
        self.assertEqual(doc["params"]["store_start_height"], 200000)
        self.assert_wallet(self.calls()[0], "main")

    def test_spv_sync_rust_times_counts_rss_and_flags(self):
        from unittest import mock

        from nodebench import proc as procmod

        rss_pids, anon_pids, times = [], set(), {}
        real_read = procmod.read_proc
        real_memory = procmod.read_memory
        real_start = self.spv.Node.start

        def spy_start(node):
            out = real_start(node)
            times["spawn"] = node.t_spawn
            return out

        def spy_read(pid):
            times["synced"] = time.monotonic()
            rss_pids.append(pid)
            return real_read(pid)

        def spy_memory(pid):
            anon_pids.add(pid)
            return real_memory(pid)

        with mock.patch.dict(os.environ, {"FAKE_ANCHOR": "0", "FAKE_PERF_VAL": "555555555",
                                          "FAKE_RDASHD_SYNCED_DELAY": "0.5", "FAKE_RDASHD_MODE": "rpc-retry"}), \
                mock.patch.object(self.spv.Node, "start", spy_start), \
                mock.patch.object(self.spv, "read_proc", spy_read), \
                mock.patch.object(procmod, "read_memory", spy_memory):
            doc = self.run_spv_sync(impl="rust", reps=1)
        m = doc["metrics"]
        self.assertGreater(m["spv_sync_s"]["value"], 0)
        self.assertGreaterEqual((times["synced"] - times["spawn"]) - m["spv_sync_s"]["value"], 0.35,
                                "spv_sync_s must be taken at wallet_synced_height, not when synced turns true")
        self.assertEqual(m["instructions_u"]["value"], 555555555)
        self.assertGreater(m["peak_rss_mib"]["value"], 0)
        self.assertEqual({k for k, x in m.items() if x["gate"]}, {"spv_sync_s", "instructions_u"})
        self.assertEqual(doc["params"]["store_start_height"], 0)
        call = self.calls()[0]
        self.assertEqual(rss_pids, [call["pid"]], "peak RSS must read rdashd, not perf")
        self.assertEqual(anon_pids, {call["pid"]})
        self.assertGreater(m["peak_rss_anon_mib"]["value"], 1)
        self.assertNotEqual(call["pid"], call["ppid"])
        for flag in ("-spv", "-regtest", "-blocksonly=1", "-maxconnections=1", "-connect=127.0.0.1:1"):
            self.assertIn(flag, call["argv"])
        self.assertIn("-disablewallet=0", call["argv"])
        for bad in ("-dbcache=", "-txindex="):
            self.assertFalse(any(a.startswith(bad) for a in call["argv"]), f"unexpected {bad} in {call['argv']}")
        self.assert_wallet(call, "regtest")
        self.assertFalse(glob.glob(os.path.join(self.run_dir, "*-datadir")))

    def test_spv_sync_fails_short_of_the_seed(self):
        from unittest import mock

        for env in ({"FAKE_LINES": '{"wallet_synced_height": 6}'}, {"FAKE_LINES": '{"filters_height": 6}'}):
            self.assert_fails("did not sync to the seed's height 7",
                              functools.partial(self.run_spv_sync, impl="spvbin"), **env)
        self.assert_fails("recorded no wallet_synced_ms",
                          functools.partial(self.run_spv_sync, impl="spvbin"), FAKE_DROP="wallet_synced_ms")
        self.assert_fails("recorded no synced_peak_rss_mib",
                          functools.partial(self.run_spv_sync, impl="spvbin"), FAKE_DROP="synced_peak_rss_mib")
        with mock.patch.object(self.spv, "SYNC_TIMEOUT_S", 5), \
                mock.patch.dict(os.environ, {"FAKE_RDASHD_MODE": "short"}):
            with self.assertRaisesRegex(RuntimeError, "(?s)timed out.*fake-rdashd-stderr"):
                self.run_spv_sync(impl="rust", reps=1)
        self.assertFalse(glob.glob(os.path.join(self.run_dir, "*-datadir")))

    def test_spv_sync_fails_on_early_exit_or_not_running(self):
        from unittest import mock

        self.assert_fails("did not finish its sync", functools.partial(self.run_spv_sync, impl="spvbin"), FAKE_EXIT="1")
        for env, msg in (({"FAKE_RDASHD_MODE": "exit-early"}, "(?s)before RPC ready.*fake-rdashd-stderr"),
                         ({"FAKE_RDASHD_MODE": "exit-mid"}, "(?s)exited with code.*fake-rdashd-stderr"),
                         ({"FAKE_RDASHD_MODE": "not-running"}, "(?s)stopped running.*fake-rdashd-stderr"),
                         ({"FAKE_RDASHD_STOP_EXIT": "1"}, "(?s)exited with code 1 on stop.*fake-rdashd-stderr")):
            with mock.patch.object(self.spv, "SYNC_TIMEOUT_S", 60), mock.patch.dict(os.environ, env):
                with self.assertRaisesRegex(RuntimeError, msg):
                    self.run_spv_sync(impl="rust", reps=1)
            self.assertFalse(glob.glob(os.path.join(self.run_dir, "*-datadir")))

    def test_spv_sync_fails_on_missing_counter(self):
        from unittest import mock

        for mode in ("unsupported", "zero", "multiplexed", "empty", "absent"):
            self.assert_fails("perf counter", functools.partial(self.run_spv_sync, impl="spvbin"),
                              FAKE_PERF_MODE=mode)
            with mock.patch.dict(os.environ, {"FAKE_PERF_MODE": mode}):
                with self.assertRaisesRegex(RuntimeError, "perf counter"):
                    self.run_spv_sync(impl="rust", reps=1)

    def test_spvbin_refused_outside_spv_sync(self):
        from nodebench import cli

        for argv in (["run", "startup-regtest", "--impl", "spvbin"],
                     ["run", "spv-filters-regtest", "--impl", "spvbin"],
                     ["run", "spv-headers-testnet", "--impl", "spvbin"],
                     ["run", "spv-startup-regtest", "--impl", "spvbin"],
                     ["run", "spv-size", "--impl", "spvbin"],
                     ["pair", "spv-filters-regtest", "--a", "spvbin", "--b", "rust"],
                     ["pair", "startup-regtest", "--a", "rust", "--b", "spvbin"]):
            args = cli.build_parser().parse_args(argv)
            with self.assertRaisesRegex(SystemExit, "spv-sync-"):
                cli.selected_scenarios(args)
        with self.assertRaisesRegex(SystemExit, "--impl spvbin\\|rust"):
            self.run_spv_sync(impl="dashd", reps=1)

    def test_pair_spvbin_and_rust(self):
        from nodebench import cli

        def parse(*argv):
            return cli.build_parser().parse_args(["pair", *argv])

        a = parse("spv-sync-regtest", "--a", "spvbin", "--b", "rust", "--rust-bin", "/r", "--rust-bench-bin", "/b")
        cli.selected_scenarios(a)
        pair.check_side_bins(a, a.scenarios)
        for side, want_impl in (("A", "spvbin"), ("B", "rust")):
            cmd = pair.side_cmd(a, "spv-sync-regtest", want_impl, "0", "1", f"p:0:{side}", False)
            sub = cli.build_parser().parse_args(cmd[cmd.index("run"):])
            self.assertEqual((sub.impl, sub.rust_bin, sub.rust_bench_bin), (want_impl, "/r", "/b"))

        rr = parse("spv-sync-regtest", "--a", "rust", "--b", "rust", "--a-bin", "/old", "--b-bin", "/new")
        pair.check_side_bins(rr, rr.scenarios)
        for side, want_bin in (("A", "/old"), ("B", "/new")):
            cmd = pair.side_cmd(rr, "spv-sync-regtest", "rust", "0", "1", f"p:0:{side}", False)
            self.assertEqual(cli.build_parser().parse_args(cmd[cmd.index("run"):]).rust_bin, want_bin)
        with self.assertRaisesRegex(SystemExit, "pair spv-sync-regtest separately"):
            pair.check_side_bins(parse("spv-sync-regtest", "--a", "spvbin", "--b", "rust", "--a-bin", "/a"),
                                 ["spv-sync-regtest"])

        # End-to-end pair analysis over spvbin (A) vs rust (B) result documents.
        out_dir = os.path.join(self.root, "pair-out")
        os.makedirs(os.path.join(out_dir, "pairs", "p1"))
        pair.save_expect(out_dir, "p1", ["spv-sync-regtest"], 6, {})
        for r in range(6):
            for side, impl_name, sync_s, insn, rss in (("A", "spvbin", 10.0, 1000, 40),
                                                       ("B", "rust", 10.0, 1000, 42)):
                doc = results.Result("spv-sync-regtest", {"impl": impl_name}, {},
                                     {"reps": 1, "seeds": 1, "seed": {"height": 7, "tip": "aa"},
                                      "store_start_height": 0}, f"-r{r}{side}")
                doc.doc["pair"] = {"id": "p1", "round": r, "side": side}
                doc.doc["load"] = {"class": "quiet", "official": True}
                doc.metric("spv_sync_s", [sync_s], "s", target_2x=False)
                doc.metric("instructions_u", [insn], "instructions", target_2x=False)
                doc.metric("peak_rss_mib", [rss], "MiB", gate=False, target_2x=False)
                doc.finish(out_dir, "ok")
        rep = pair.analyze(out_dir, "p1")
        self.assertEqual(rep["gate"], "PASS", rep["rows"])
        by_metric = {row["metric"]: row["verdict"] for row in rep["rows"]}
        self.assertEqual(by_metric, {"spv_sync_s": "PASS", "instructions_u": "PASS", "peak_rss_mib": "info"})


class AddressUtxoCalls(unittest.TestCase):
    """The IBD scenario's getaddressutxos call set: fixed by the chain, not by output order inside blocks."""

    class FakeChain:
        """Blocks 1..300: a coinbase and two transactions, each paying a deterministic address."""

        def __init__(self, shuffle_seed=None):
            import random

            self.blocks = {}
            for h in range(1, 301):
                outs = [{"n": i, "scriptPubKey": {"address": f"y{(h * 7 + i * 13) % 500:04d}"}} for i in range(3)]
                txs = [{"txid": f"t{h}", "vout": outs[1:2]}, {"txid": f"u{h}", "vout": outs[2:]}]
                if shuffle_seed is not None:
                    random.Random(shuffle_seed + h).shuffle(txs)
                self.blocks[f"h{h}"] = {"tx": [{"txid": f"cb{h}", "vout": outs[:1]}, *txs]}

        def quorum(self, *_):
            raise RpcError("quorum", {"code": -32601, "message": "Method not found"})

        def batch(self, calls):
            return [f"h{p[0]}" if m == "getblockhash" else self.blocks[p[0]] for m, p in calls]

    def test_deterministic_and_order_independent(self):
        from nodebench.scenarios import ibd

        a, sha_a = ibd.address_utxo_calls(self.FakeChain(), 300)
        b, sha_b = ibd.address_utxo_calls(self.FakeChain(), 300)
        c, sha_c = ibd.address_utxo_calls(self.FakeChain(shuffle_seed=5), 300)
        self.assertEqual((a, sha_a), (b, sha_b))
        self.assertEqual((a, sha_a), (c, sha_c))
        self.assertEqual(len(a), ibd.UTXO_SAMPLE_ADDRESSES)
        self.assertEqual(len({x[1][0]["addresses"][0] for x in a}), len(a))
        self.assertTrue(all(m == "getaddressutxos" for m, _ in a))
        self.assertNotEqual(ibd.address_utxo_calls(self.FakeChain(), 299)[1], sha_a)
        few, _ = ibd.address_utxo_calls(self.FakeChain(), 5)  # short chain: every block, every address
        self.assertEqual(len(few), 10)

    def test_rpc_workload_unchanged(self):
        import random

        from nodebench.scenarios import rpc

        w = rpc.build_workload(self.FakeChain(), list(range(1, 51)), random.Random(42), addressindex=True)
        # The sha256 build_workload gave at ccc4799aa8, before sample_blocks moved out: the rpc inputs don't move.
        sha = hashlib.sha256(json.dumps(w, sort_keys=True).encode()).hexdigest()
        self.assertEqual(sha[:16], "21f495888b2bfddb")
        self.assertEqual(len(w["getblock_v2"]), 50)
        self.assertEqual(len(w["getaddressutxos"]), len({f"y{(h * 7 + 13 * i) % 500:04d}" for h in range(1, 51)
                                                         for i in (1, 2)}))

if __name__ == "__main__":
    unittest.main()
