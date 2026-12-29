#!/usr/bin/env python3
"""Unit tests for pure helpers in contrib/node/p4b-cpu/run.py."""

import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "p4b_cpu_run", pathlib.Path(__file__).resolve().parent / "run.py")
run = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(run)


class HelpersTest(unittest.TestCase):
    def test_parse_perf_csv(self):
        csv = "12345678,,instructions:u,1000,100.00,,\n42.50,msec,task-clock,1000,100.00,1.0,CPUs utilized\n"
        self.assertEqual(run.parse_perf_csv(csv), {"instructions:u": 12345678.0, "task-clock": 42.5})
        with self.assertRaises(RuntimeError):
            run.parse_perf_csv("123,,instructions:u,1000,100.00,,\n")

    def test_summarize_latencies(self):
        samples = [float(i) for i in range(1, 201)]
        self.assertEqual(run.summarize_latencies(samples), {"median_ms": 100.5, "p99_ms": 199.0})
        self.assertEqual(run.summarize_latencies([1.2346]), {"median_ms": 1.235, "p99_ms": 1.235})
        with self.assertRaises(ValueError):
            run.summarize_latencies([])

    def test_select_dashd_pin(self):
        path, sha = run.select_dashd_pin("24.0.0-rc.3")
        self.assertTrue(path.endswith("dashcore-24.0.0-rc.3/bin/dashd"))
        self.assertEqual(sha, run.p3.DASHD_SHA256)
        path, sha = run.select_dashd_pin("24.0.3")
        self.assertTrue(path.endswith("dashcore-24.0.3/bin/dashd"))
        self.assertEqual(sha, run.DASHD_V24_0_3_SHA256)
        path, sha = run.select_dashd_pin("24.0.3", "/custom/dashd")
        self.assertEqual(path, "/custom/dashd")
        self.assertEqual(sha, run.DASHD_V24_0_3_SHA256)
        with self.assertRaises(ValueError):
            run.select_dashd_pin("99.0.0")

    def test_compare_prints_getpeerinfo_without_failing(self):
        base = {k: "same" for k in run.EQUAL_WORK}
        gpi_a = {"calls": 200, "peers": 125, "instructions_u": 1_000_000.0, "median_ms": 2.0, "p99_ms": 4.0}
        gpi_b = {"calls": 200, "peers": 125, "instructions_u": 500_000.0, "median_ms": 1.0, "p99_ms": 2.5}
        self.assertEqual(run.format_getpeerinfo_comparison("a", base, "b", base), [])
        with tempfile.TemporaryDirectory() as d:
            pa = pathlib.Path(d) / "a.json"
            pb = pathlib.Path(d) / "b.json"
            pa.write_text(json.dumps({"runs": [{**base, "getpeerinfo": gpi_a}]}))
            pb.write_text(json.dumps({"runs": [{**base, "getpeerinfo": gpi_b}]}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = run.compare(str(pa), str(pb))
            self.assertTrue(ok)
            out = buf.getvalue()
            self.assertIn("same work", out)
            self.assertIn("instructions:u=1000000", out)
            self.assertIn("instructions:u=500000", out)
            self.assertIn("instructions:u=0.500x", out)

            pb.write_text(json.dumps({"runs": [{**base, "tip": "other", "getpeerinfo": gpi_b}]}))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(run.compare(str(pa), str(pb)))


if __name__ == "__main__":
    unittest.main()
