"""Unit tests for mn-tip-mainnet and mn-tip-testnet: the arithmetic, the prepared blocks, the peer's answers and the refusals.

    python3 -m unittest discover -s node-bench/tests
"""

import argparse
import contextlib
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nodebench import cli, compare, limits, paths, proc, results, tipfeed  # noqa: E402
from nodebench.rpc import RpcError  # noqa: E402
from nodebench.scenarios import load_all, mn_tip  # noqa: E402

PARENT_HEADER = struct.pack("<i", 1) + b"\x0f" * 32 + bytes(44)
PARENT = {"height": 100, "tip": "aa" * 32}


def chain(count, parent=PARENT):
    """Blocks that build on `parent`. Their hashes are made up: nothing here can compute X11."""
    out, tip = [], parent["tip"]
    for i in range(1, count + 1):
        raw = struct.pack("<i", 1) + bytes.fromhex(tip)[::-1] + bytes(44) + bytes([i]) * (10 + i)
        tip = hashlib.sha256(raw).hexdigest()
        out.append(tipfeed.TipBlock(parent["height"] + i, tip, raw))
    return out


SPORKS, VALUES = [b"\x01" * 90, b"\x02" * 90], {"SPORK_17_QUORUM_DKG_ENABLED": 0}


def tip(blocks):
    return tipfeed.Tip(blocks, SPORKS, VALUES)


class InstructionCount(unittest.TestCase):
    BUSY = ("import threading\n"
            "def work():\n"
            "    for _ in range(300): sum(range(10000))\n"
            "print(flush=True); input()\n"
            "t = threading.Thread(target=work); t.start(); t.join()\n"
            "print(flush=True); input()\n")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "perf.csv")

    def test_counts_the_threads_born_between_start_and_stop(self):
        probe = subprocess.run(["sh", "-c", "perf stat -e instructions:u,instructions:k true"], capture_output=True)
        if probe.returncode or b"<not" in probe.stderr:
            self.skipTest("perf can't count here")
        with subprocess.Popen([sys.executable, "-c", self.BUSY], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            p.stdout.readline()
            idle, busy = (proc.InstructionCount(p.pid, f"{self.path}.{x}") for x in ("idle", "busy"))
            idle.start()
            time.sleep(0.2)
            idle.stop()
            busy.start()
            p.stdin.write(b"\n")
            p.stdin.flush()
            p.stdout.readline()
            busy.stop()
            got = busy.result()
            self.assertGreater(got["user"], 10_000_000)
            self.assertGreater(got["sys"], 0)
            self.assertGreater(got["wall"], 0)
            self.assertEqual(os.listdir(os.path.dirname(self.path)).count("perf.csv.busy.ctl"), 0)
            self.assertRegex(idle.result()["error"], "has no value")
            p.communicate(b"\n")

    def test_a_failure_is_told_and_ends_nothing(self):
        # The last one answers both commands that come through the FIFOs of `--control`, its eighth argument.
        answers = ("fifos=${8#fifo:}\nfor _ in 1 2; do\n"
                   "read -r _ < \"${fifos%,*}\"; echo ack > \"${fifos#*,}\"\ndone\nexit 1")
        for body, error in ((None, "perf didn't start"), ("exit 7", r"didn't enable .*exit code 7"),
                            (answers, "didn't end by our signal .*exit code 1")):
            with self.subTest(body), tempfile.TemporaryDirectory() as d:
                if body:
                    fake = os.path.join(d, "perf")
                    with open(fake, "w") as f:
                        f.write(f"#!/bin/sh\n{body}\n")
                    os.chmod(fake, 0o755)
                with mock.patch.dict(os.environ, {"PATH": d + (":/bin:/usr/bin" if body else "")}):
                    count = proc.InstructionCount(os.getpid(), os.path.join(d, "out"))
                count.start()
                count.stop()
                if count.perf:
                    count.perf.wait(60)
                self.assertRegex(count.result()["error"], error)

    def test_an_exception_is_told_and_perf_still_ends(self):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "perf")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\nexec sleep 60\n")
            os.chmod(fake, 0o755)
            with mock.patch.dict(os.environ, {"PATH": d + ":/bin:/usr/bin"}):
                count = proc.InstructionCount(os.getpid(), os.path.join(d, "out"))
            with mock.patch.object(proc.select, "select", side_effect=ValueError("out of range")):
                count.start()
            count.stop()
            self.assertEqual(count.result()["error"], "perf didn't enable its counters: out of range")
            self.assertIsNotNone(count.perf.returncode)


class Arithmetic(unittest.TestCase):
    def test_idle_rate_is_subtracted(self):
        # 20 s CPU in 200 s, of which 1 s per 100 s is idle work: 18 s for 100 blocks.
        self.assertAlmostEqual(mn_tip.cpu_ms_per_block(20, 200, 0.5, 50, 100), 180)
        self.assertAlmostEqual(mn_tip.cpu_ms_per_block(20, 200, 0, 50, 100), 200)

    def test_nothing_above_idle(self):
        with self.assertRaisesRegex(ValueError, "no more than when idle"):
            mn_tip.cpu_ms_per_block(2, 200, 0.5, 50, 100)

    def test_no_data(self):
        for args in ((1, 10, 0, 10, 0), (1, 0, 0, 10, 5), (1, 10, 0, 0, 5)):
            with self.subTest(args), self.assertRaisesRegex(ValueError, "no CPU per block"):
                mn_tip.cpu_ms_per_block(*args)

    def test_record(self):
        r = results.Result("mn-tip-testnet", {"impl": "dashd"}, {}, {})
        raw = {"idle": {"user": 0.4, "sys": 0.1, "cpu": 0.5, "wall": 50},
               "feed": {"user": 15, "sys": 5, "cpu": 20, "wall": 200},
               "steady": [{"rss_mib": 500.0 + x, "rss_anon_mib": 400.0 + x, "swap_mib": 0.0} for x in (0, 10, 5)],
               "per_block": [{"connect_ms": {"announced": 2.0 * x, "sent": 1.0 * x}} for x in range(101)]
               + [{"connect_ms": None}],
               "instructions": {"idle": {"user": 2000, "sys": 1000, "wall": 100},
                                "feed": {"user": 106_000, "sys": 53_000, "wall": 200}}}
        for name in mn_tip.CONFIGS:
            mn_tip.record(r, name, raw, 102)
        m = r.doc["metrics"]
        self.assertAlmostEqual(m["mn_cpu_ms_per_block"]["value"], 18000 / 102)
        self.assertAlmostEqual(m["mn_cpu_user_ms_per_block"]["value"] + m["mn_cpu_sys_ms_per_block"]["value"],
                               18000 / 102)
        self.assertEqual([m[f"node_connect_{start}_ms_p{q}"]["value"] for start in ("announced", "sent")
                          for q in (50, 95)], [100, 190, 50, 95])
        self.assertEqual(r.doc["notes"], [f"{name}: the node's log has 101 of the 102 blocks, the connect times are "
                                          "theirs" for name in mn_tip.CONFIGS])
        self.assertEqual(m["node_steady_rss_mib"]["value"], 505)
        self.assertEqual(m["node_steady_rss_anon_mib"]["value"], 405)
        self.assertEqual([m[f"mn_{part}instructions_per_block"]["value"] for part in ("", "user_", "sys_")],
                         [1500, 1000, 500])
        self.assertEqual(m["mn_instructions_per_block"]["better"], "lower")
        gated = {k for k, v in m.items() if v["gate"]}
        sc = load_all()["mn-tip-testnet"]
        self.assertEqual(gated, set(sc.required))
        self.assertEqual({k for k, v in m.items() if v["target_2x"]}, {"mn_cpu_ms_per_block"})
        self.assertEqual(compare.required_metrics("mn-tip-testnet", {"reps": 50}), gated)

        raw["instructions"]["feed"] = {"error": "perf died"}
        r = results.Result("mn-tip-testnet", {"impl": "dashd"}, {}, {})
        mn_tip.record(r, "mn", raw, 102)
        self.assertIn("mn: no instructions, feed: perf died", r.doc["notes"])
        self.assertEqual([k for k in r.doc["metrics"] if "instructions" in k], [])
        self.assertIn("mn_cpu_ms_per_block", r.doc["metrics"])

    def test_tip_times(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "debug.log")
            self.assertEqual(mn_tip.tip_times(path, 0, 0), {})
            with open(path, "w") as f:
                f.write("1970-01-01T00:00:10.500000Z UpdateTip: new best=ab height=7 version=0x1 log2_work=1.0 tx=9 d\n")
            self.assertEqual(mn_tip.tip_times(path, 0, 0), {"ab": 10.5})
            with open(path, "a") as f:
                f.write("1970-13-01T00:00:10.500000Z UpdateTip: new best=cd height=8 version=0x1 log2_work=1.0 tx=9 d\n")
            self.assertEqual(mn_tip.tip_times(path, 0, 0), {"ab": 10.5})

    def test_connect_ms(self):
        blocks = chain(2)
        peer = types.SimpleNamespace(announced_at={0: 10.0, 1: 20.0}, sent_at={0: 10.25, 1: 20.25})
        self.assertEqual(mn_tip.connect_ms(blocks, peer, {blocks[0].hash: 10.5}),
                         [{"announced": 500.0, "sent": 250.0}, None])


class Memory(unittest.TestCase):
    def test_read(self):
        m = mn_tip.read_memory(os.getpid())
        self.assertGreater(m["rss_mib"], m["rss_anon_mib"])
        self.assertGreater(m["rss_anon_mib"], 1)

    def test_peak_anon_keeps_what_was_freed(self):
        import subprocess
        import sys

        from nodebench import proc

        body = ("import sys, time; held = b'x' * (80 << 20); time.sleep(1); del held; print('freed', flush=True); "
                "sys.stdin.read()")
        anon = proc.AnonMemory()
        with subprocess.Popen([sys.executable, "-c", body], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            with anon.watching(lambda: p.pid):
                self.assertEqual(p.stdout.readline(), b"freed\n")
            now = proc.read_memory(p.pid)["rss_anon_mib"]
            p.stdin.close()
        self.assertLess(now, 80)
        self.assertGreater(anon.peak(), 80)

    def test_peak_anon_counts_up_to_a_time(self):
        from nodebench import proc

        anon = proc.AnonMemory()
        anon.samples = [(1.0, 5.0), (2.0, 9.0), (3.0, 20.0)]
        self.assertEqual([anon.peak(), anon.peak(until=2.0), anon.peak(until=2.9)], [20.0, 9.0, 9.0])
        with self.assertRaisesRegex(RuntimeError, "not sampled once"):
            anon.peak(until=0.5)

    def test_peak_anon_reports_a_failed_sampler(self):
        from unittest import mock

        from nodebench import proc

        def none():
            raise RuntimeError("no child")

        anon = proc.AnonMemory()
        with anon.watching(none):
            pass
        with self.assertRaisesRegex(RuntimeError, "not sampled once"):
            anon.peak()
        with mock.patch.object(proc, "read_memory", side_effect=PermissionError("status")), \
                anon.watching(os.getpid):
            end = time.monotonic() + 30
            while not anon.error and time.monotonic() < end:
                time.sleep(0.01)
        with self.assertRaisesRegex(RuntimeError, "could not sample"):
            anon.peak()

    def test_swapped_node_is_refused(self):
        mn_tip.check_not_swapped("mn", [{"swap_mib": 0.0}] * 2)
        with self.assertRaisesRegex(RuntimeError, "mn: up to 12 MiB of the node were in swap"):
            mn_tip.check_not_swapped("mn", [{"swap_mib": 0.0}, {"swap_mib": 12.4}])


class Fixture(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name

    def refused(self, message, count=5, parent=PARENT, name="test"):
        with self.assertRaisesRegex(tipfeed.BadFixture, message):
            tipfeed.load(self.d, name, parent, count)

    def test_round_trip(self):
        blocks = chain(5)
        tipfeed.save(self.d, "test", PARENT, tip(blocks))
        self.assertEqual(tipfeed.load(self.d, "test", PARENT, 5), tip(blocks))
        self.assertEqual(tipfeed.load(self.d, "test", PARENT, 3), tip(blocks[:3]))

    def test_sporks(self):
        for name, sporks in (("test", SPORKS), ("main", SPORKS), ("main", [])):
            tipfeed.check_sporks(name, sporks)
        with self.assertRaisesRegex(RuntimeError, "no sporks from the testnet"):
            tipfeed.check_sporks("test", [])
        none = tipfeed.Tip(chain(5), [], VALUES)
        tipfeed.save(self.d, "main", PARENT, none)
        self.assertEqual(tipfeed.load(self.d, "main", PARENT, 5), none)

    def test_short(self):
        tipfeed.save(self.d, "test", PARENT, tip(chain(4)))
        self.refused("holds 4 blocks, not 5")

    def test_out_of_order(self):
        a, b, c, d, e = chain(5)
        tipfeed.save(self.d, "test", PARENT, tip([a, c, b, d, e]))
        self.refused("block 103 comes after block 101")
        # With the heights in order, the headers still tell.
        tipfeed.save(self.d, "test", PARENT, tip([a, tipfeed.TipBlock(102, c.hash, c.raw), b, d, e]))
        self.refused("block 102 does not build on")

    def test_gap(self):
        blocks = chain(6)
        tipfeed.save(self.d, "test", PARENT, tip(blocks[1:]))
        self.refused("block 102 comes after block 100")

    def test_another_parent(self):
        tipfeed.save(self.d, "test", PARENT, tip(chain(5)))
        self.refused("follows block", parent=PARENT | {"height": 99})
        self.refused("follows block", parent=PARENT | {"tip": "bb" * 32})
        self.refused("follows block", name="main")

    def test_damaged(self):
        self.refused("cannot read")
        tipfeed.save(self.d, "test", PARENT, tip(chain(5)))
        path = os.path.join(self.d, "blocks.bin")
        with open(path, "rb") as f:
            data = f.read()
        with open(path, "wb") as f:
            f.write(data[:-1])
        self.refused("not the file meta.json describes")
        with open(os.path.join(self.d, "meta.json"), "w") as f:
            f.write("{}")
        self.refused("cannot read")
        for at, bad, message in ((2, "no hash", "cannot read"), (-1, "no hash", "cannot read"),
                                 (-1, None, "cannot read"), (-1, "ab", "has the hash ab")):
            with self.subTest(at=at, bad=bad):
                blocks = chain(5)
                blocks[at].hash = bad
                tipfeed.save(self.d, "test", PARENT, tip(blocks))
                self.refused(message)


class FakeNode:
    """The node's end of the connection, driven by the test."""

    def __init__(self, peer):
        self.peer, self.buf = peer, b""
        self.sock = socket.create_connection(("127.0.0.1", peer.port), timeout=10)

    def send(self, cmd, payload=b""):
        self.sock.sendall(self.peer.p2a.frame(cmd, payload, self.peer.magic))

    def expect(self, cmd):
        while True:
            messages, self.buf = self.peer.p2a.take_frames(self.buf, self.peer.magic)
            if messages:
                (got, payload), rest = messages[0], messages[1:]
                self.buf = b"".join(self.peer.p2a.frame(c, p, self.peer.magic) for c, p in rest) + self.buf
                if got != cmd:
                    raise AssertionError(f"got {got}, not {cmd}")
                return payload
            chunk = self.sock.recv(1 << 16)
            if not chunk:
                raise AssertionError(f"closed before {cmd}")
            self.buf += chunk

    def close(self):
        self.sock.close()


def wire(hash_hex):
    return bytes.fromhex(hash_hex)[::-1]


class Peer(unittest.TestCase):
    def setUp(self):
        self.blocks = chain(3)
        self.peer = tipfeed.TipPeer("test", PARENT_HEADER, PARENT["height"], self.blocks, SPORKS)
        self.peer.__enter__()
        self.addCleanup(self.peer.__exit__)
        self.node = FakeNode(self.peer)
        self.addCleanup(self.node.close)

    def locator(self, *hashes):
        return self.peer.p2b.locator_payload(hashes)

    def connect(self):
        self.node.send("verack")
        self.assertEqual([self.node.expect("spork") for _ in SPORKS], SPORKS)
        self.peer.wait_connected(10)

    def test_handshake(self):
        self.assertFalse(self.peer.ready)
        self.assertEqual(self.peer.magic, bytes.fromhex("cee2caff"))
        self.node.send("version", b"")
        version = self.node.expect("version")
        self.assertEqual(struct.unpack("<i", version[-38:-34])[0], PARENT["height"])
        self.node.expect("verack")
        self.connect()

    def test_only_announced_headers(self):
        first = self.locator(PARENT_HEADER[4:36])
        self.assertEqual(self.peer.headers_after(first), [PARENT_HEADER])
        self.assertEqual(self.peer.headers_after(self.locator(wire(PARENT["tip"]))), [])
        self.peer.announced = 2
        self.assertEqual(self.peer.headers_after(first), [PARENT_HEADER] + [b.header for b in self.blocks[:2]])
        self.assertEqual(self.peer.headers_after(self.locator(bytes(32), wire(self.blocks[0].hash))),
                         [self.blocks[1].header])
        self.assertEqual(self.peer.headers_after(self.locator(b"\x01" * 32)), [])

    def test_feed(self):
        answers = iter([PARENT["tip"], self.blocks[0].hash])
        rpc = types.SimpleNamespace(getbestblockhash=lambda: next(answers))
        fed, clock, frame = [], [0], self.peer.p2a.frame

        def slow_frame(cmd, payload, magic):
            clock[0] += {"headers": 1, "block": 10}.get(cmd, 0)
            return frame(cmd, payload, magic)

        self.connect()

        def node():
            headers = self.node.expect("headers")
            self.assertEqual(headers, b"\x01" + self.blocks[0].header + b"\x00")
            self.node.send("getdata", b"\x02" + 2 * (struct.pack("<I", 2) + wire(self.blocks[0].hash)))
            fed.extend(self.node.expect("block") for _ in range(2))
            self.node.send("pong", self.node.expect("ping"))

        with (contextlib.closing(self.node), mock.patch.object(self.peer.p2a, "frame", slow_frame),
              mock.patch.object(tipfeed.time, "time", lambda: clock[0])):
            t = threading.Thread(target=node)
            t.start()
            self.assertEqual(self.peer.feed(0, rpc, timeout=10), 2)
            t.join(10)
        self.assertEqual(fed, [self.blocks[0].raw] * 2)
        self.assertEqual((self.peer.announced_at, self.peer.sent_at), ({0: 1}, {0: 11}))
        self.assertEqual(self.peer.received["getdata 2"], 2)

    def test_ask_sporks(self):
        self.connect()

        def node():
            self.node.expect("getsporks")
            for s in SPORKS:
                self.node.send("spork", s)
            self.node.send("pong", self.node.expect("ping"))

        t = threading.Thread(target=node)
        t.start()
        self.assertEqual(self.peer.ask_sporks(), SPORKS)
        t.join(10)

    def test_unannounced_block_is_not_served(self):
        self.node.send("getdata", b"\x01" + struct.pack("<I", 2) + wire(self.blocks[1].hash))
        self.node.send("ping", b"12345678")
        self.assertEqual(self.node.expect("pong"), b"12345678")
        self.assertEqual(self.peer.served, set())

    def test_node_that_does_not_ask(self):
        self.connect()
        with self.assertRaisesRegex(tipfeed.FeedFailed, "the request for block 101: not within"):
            self.peer.feed(0, None, timeout=0.2)

    def test_node_that_leaves(self):
        self.node.close()
        with self.assertRaisesRegex(tipfeed.FeedFailed, "closed the connection"):
            self.peer.wait(lambda: False, "anything", timeout=10)


class Checks(unittest.TestCase):
    TIP = "cc" * 32

    def rpc(self, state="WAITING_FOR_PROTX", ibd=False, tip=TIP, synced=True, index=True, sporks=VALUES):
        def masternode(_):
            if state is None:
                raise RpcError("masternode", {"code": -32603, "message": "This node does not run an active masternode."})
            return {"state": state}

        return types.SimpleNamespace(
            masternode=masternode, mnsync=lambda _: {"IsSynced": synced}, spork=lambda _: sporks,
            getblockchaininfo=lambda: {"initialblockdownload": ibd, "bestblockhash": tip, "blocks": 7},
            getindexinfo=lambda: {"txindex": {"synced": index}})

    def check(self, name="mn", **kw):
        mn_tip.check_node(self.rpc(**kw), name, {"txindex"}, self.TIP, VALUES)

    def test_good(self):
        self.check()
        self.check("mn_indexed")
        self.check("node", state=None)

    def test_refused(self):
        for message, kw in (("state is None", {"state": None}), ("state is ERROR", {"state": "ERROR"}),
                            ("initial block download", {"ibd": True}), ("the node's tip is 7", {"tip": "dd" * 32}),
                            ("masternode sync", {"synced": False}),
                            ("sporks are", {"sporks": {"SPORK_17_QUORUM_DKG_ENABLED": 4070908800}}), ("index is behind", {"index": False}),
                            ("state is WAITING_FOR_PROTX, not None", {"name": "node"})):
            with self.subTest(message), self.assertRaisesRegex(mn_tip.NotAtTip, message):
                self.check(**kw)

    def test_another_rpc_error_is_not_a_state(self):
        def masternode(_):
            raise RpcError("masternode", {"code": -32601, "message": "Method not found"})

        with self.assertRaises(RpcError):
            mn_tip.masternode_state(types.SimpleNamespace(masternode=masternode))


class Configuration(unittest.TestCase):
    def config(self, name):
        ctx = types.SimpleNamespace(args=argparse.Namespace(dbcache=300, par=4))
        return mn_tip.node_config(ctx, "test", name, "/d", 1234, "11" * 32)

    def test_masternode_mode_and_indexes(self):
        for name, indexes in (("node", {"txindex"}), ("mn", {"txindex", "blockfilterindex"}),
                              ("mn_indexed", {"txindex", "blockfilterindex", "addressindex", "spentindex",
                                              "timestampindex"})):
            with self.subTest(name):
                cfg = self.config(name)
                self.assertEqual(mn_tip.requested_indexes(cfg), indexes)
                self.assertEqual(any(x.startswith("-masternodeblsprivkey=") for x in cfg.extra), name != "node")
                self.assertEqual((cfg.connect, cfg.listen), (["127.0.0.1:1234"], True))

    def test_chain(self):
        ctx = types.SimpleNamespace(args=argparse.Namespace(dbcache=300, par=4))
        for name in ("main", "test"):
            with self.subTest(name):
                self.assertEqual(mn_tip.node_config(ctx, name, "mn", "/d", 1234, "11" * 32).chain, name)
        with tipfeed.TipPeer("main", PARENT_HEADER, PARENT["height"], chain(1)) as peer:
            self.assertEqual(peer.magic, bytes.fromhex("bf0c6bbd"))
            peer.listener.shutdown(socket.SHUT_RDWR)

    def test_missing_source(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(paths, "ROOT", root):
            for chain, net, impl, what in (("test", "testnet", "rust", "ibd-testnet-seed --impl rust"),
                                           ("test", "testnet", "dashd", "ibd-testnet-net"),
                                           ("main", "mainnet", "rust", "ibd-mainnet-seed --impl rust"),
                                           ("main", "mainnet", "dashd", "ibd-mainnet-net")):
                ctx = types.SimpleNamespace(args=argparse.Namespace(source_datadir=None),
                                            impl=types.SimpleNamespace(name=impl))
                with self.subTest(f"{net} {impl}"), \
                        self.assertRaisesRegex(SystemExit, f"no synced {impl} {net}.*/seed-{chain}.*{what}"):
                    mn_tip.source_datadir(ctx, chain)

    def test_old_dashd_and_no_blocks(self):
        for version, reps, message in (("v23.1.8", 5, "v24 or later"), ("v24.0.7", 0, "at least one block")):
            impl = types.SimpleNamespace(name="dashd", version=lambda v=version: f"Dash Core version {v}")
            ctx = types.SimpleNamespace(args=argparse.Namespace(reps=reps), impl=impl, result=None, node_slice=None)
            with self.subTest(version), self.assertRaisesRegex(SystemExit, message):
                mn_tip.mn_tip(ctx, "test")

    def test_limits_that_leave_swap_on(self):
        ctx = types.SimpleNamespace(args=argparse.Namespace(reps=5), result=None, node_slice="0-3")
        with mock.patch.dict(limits.SLICE_LIMITS, {"0-3": {"cpu": "12"}}), \
                self.assertRaisesRegex(SystemExit, "needs mem="):
            mn_tip.mn_tip(ctx, "main")

    def test_options(self):
        for name, chain in (("mn-tip-testnet", "test"), ("mn-tip-mainnet", "main")):
            sc, parser = load_all()[name], cli.build_parser()
            with self.subTest(name):
                self.assertEqual(sc.run.keywords, {"chain": chain})
                cli.check_params(parser.parse_args(["run", name, "--reps", "5", "--source-datadir", "/x", "--par", "2"]),
                                 sc)
                with self.assertRaisesRegex(SystemExit, "does not use --txindex"):
                    cli.check_params(parser.parse_args(["run", name, "--txindex", "0"]), sc)

    def test_plain_mainnet_node(self):
        sc = load_all()["tip-mainnet"]
        self.assertEqual(sc.run.keywords, {"chain": "main", "configs": ("node",)})
        self.assertEqual(compare.required_metrics(sc.name, dict(sc.defaults)), {"node_steady_rss_anon_mib"})
        self.assertFalse([k for k in sc.metrics if k.startswith("mn_")])


class PreparedDatadir(unittest.TestCase):
    def test_source_that_changed_is_refused(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(paths, "ROOT", root):
            ctx = types.SimpleNamespace(impl=types.SimpleNamespace(name="dashd"))
            d = mn_tip.prepared_dir(ctx, "test", "/src", PARENT)
            os.makedirs(d)
            with open(os.path.join(d, "bench-meta.json"), "w") as f:
                json.dump(PARENT | {"header": "00"}, f)
            self.assertEqual(mn_tip.prepare(ctx, "test", "/src", PARENT)[0], d)
            with self.assertRaisesRegex(RuntimeError, "another state"):
                mn_tip.prepare(ctx, "test", "/src", PARENT | {"tip": "bb" * 32})


if __name__ == "__main__":
    unittest.main()
