"""Unit tests for the CoinJoin masternode scenario: the final transaction, the session rules and the metrics.

    python3 -m unittest discover -s node-bench/tests
"""

import argparse
import os
import struct
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nodebench import cli, coinjoin, compare, pair, results  # noqa: E402
from nodebench.scenarios import load_all, masternode  # noqa: E402

PROTX = "ab" * 31 + "01"
QUEUED = 1  # pool state
ERR_SESSION, MSG_NOERR, MSG_ENTRIES_ADDED = 16, 19, 21
RUN_SESSION = coinjoin.run_session  # the scenario tests patch the module's


def client(n):
    """What capture.fund returns for one participant, with made-up coins."""
    collateral = (struct.pack("<i", 2) + b"\x01" + bytes([n]) * 32 + struct.pack("<I", n) + b"\x01\x51" + b"\xff" * 4
                  + b"\x01" + struct.pack("<q", 990000) + b"\x01\x6a" + bytes(4))
    return {"txid": f"{(n * 97) % 251:02x}" + "00" * 30 + f"{n:02x}", "vout": n % 3, "collateral": collateral,
            "dest": bytes([0x76, 0xa9, 0x14]) + bytes([255 - n]) * 20 + b"\x88\xac"}


def sign(unsigned, scripts=None):
    """`unsigned` with a script in every input, as the controller's wallet returns it."""
    inputs, tail = coinjoin.transaction_inputs(unsigned)
    signed = [i[:36] + b"\x03" + (scripts[n] if scripts else bytes([n]) * 3) + i[-4:] for n, i in enumerate(inputs)]
    return unsigned[:4] + bytes([len(inputs)]) + b"".join(signed) + tail


def mix(count=3, first=1):
    clients = [client(n) for n in range(first, first + count)]
    return coinjoin.make_mix(clients, sign(coinjoin.transcripts().mixed_tx(clients)))


class FakeMasternode:
    """A masternode's side of one session as a Link. `faults` changes its answers or a participant's behaviour."""

    def __init__(self, mix, **faults):
        self.now, self.out, self.session = 100.0, [], 4241
        self.next_session(mix, **faults)

    def next_session(self, mix, **faults):
        self.mix, self.faults, self.session = mix, faults, self.session + 1
        self.joined, self.entries, self.signatures, self.ready = [], {}, {}, False

    def clock(self):
        return self.now

    def push(self, i, cmd, payload):
        self.out.append((i, cmd, payload))

    def status(self, i, message, status=1, state=QUEUED):
        self.push(i, "dssu", struct.pack("<iiii", self.session, state, status, message))

    def queue(self, i, ready):
        self.push(i, "dsq", struct.pack("<i", coinjoin.DENOM) + bytes.fromhex(self.faults.get("protx", PROTX))[::-1]
                  + struct.pack("<q?", 1, ready) + b"\x60" + bytes(96))

    def send(self, i, cmd, payload):
        n = len(self.mix.clients)
        if cmd == "dsa":
            if self.faults.get("refuse") == i:
                return self.status(i, 15, status=0)
            self.joined.append(i)
            self.status(i, MSG_NOERR)
            if len(self.joined) == 1:
                for j in range(n):
                    self.queue(j, self.faults.get("early_queue", False))
            if len(self.joined) == n and not self.faults.get("early_queue"):
                self.now += 30
                self.ready = True
                for j in range(n):
                    self.queue(j, True)
        elif cmd == "dsi":
            if not self.ready:
                return self.status(i, ERR_SESSION, status=0)
            self.entries[i] = payload
            for j in self.entries:
                self.status(j, MSG_ENTRIES_ADDED)
            if len(self.entries) == n:
                for j in range(n):
                    self.push(j, "dsf", struct.pack("<i", self.session) + self.faults.get("final", self.mix.unsigned))
        elif cmd == "dss":
            if self.faults.get("never_signs") == i:
                return None
            self.signatures[i] = payload
            if len(self.signatures) == n:
                self.now += 0.5
                for j in range(n):
                    if self.faults.get("no_completion") != j:
                        self.push(j, "dsc", struct.pack("<ii", self.session, self.faults.get("message", 20)))
        return None

    def receive(self, timeout):
        if self.faults.get("closes") is not None and self.entries:
            return [(self.faults["closes"], "closed", None)]
        if not self.out:
            self.now += timeout
        out, self.out = self.out, []
        return out


def run(mix_, **faults):
    server = FakeMasternode(mix_, **faults)
    return server, RUN_SESSION(server, mix_, PROTX, clock=server.clock)


class FinalTransaction(unittest.TestCase):
    def test_bip69_order(self):
        m = mix(5)
        inputs, tail = coinjoin.transaction_inputs(m.unsigned)
        coins = [(i[:32][::-1].hex(), struct.unpack("<I", i[32:36])[0]) for i in inputs]
        self.assertEqual(coins, sorted((c["txid"], c["vout"]) for c in m.clients))
        self.assertNotEqual(coins, [(c["txid"], c["vout"]) for c in m.clients])
        self.assertEqual({i[36:] for i in inputs}, {b"\x00" + b"\xff" * 4})
        outputs = [tail[1 + 34 * n:1 + 34 * (n + 1)] for n in range(5)]
        self.assertEqual(tail[0], 5)
        self.assertEqual(outputs, sorted(struct.pack("<q", 100001) + b"\x19" + c["dest"] for c in m.clients))
        self.assertEqual(tail[1 + 34 * 5:], bytes(4))

    def test_each_participant_gets_its_own_signed_input(self):
        m = mix(4)
        for c, i in zip(m.clients, m.signed_inputs, strict=True):
            self.assertEqual(i[:32][::-1].hex(), c["txid"])
            self.assertEqual(i[36], 3)
        signed = sign(m.unsigned)
        self.assertEqual(m.txid, coinjoin.transcripts().sha256d(signed)[::-1].hex())

    def test_a_changed_or_unsigned_transaction_is_refused(self):
        clients = [client(n) for n in (1, 2, 3)]
        unsigned = coinjoin.transcripts().mixed_tx(clients)
        with self.assertRaisesRegex(ValueError, "unsigned input"):
            coinjoin.make_mix(clients, unsigned)
        with self.assertRaisesRegex(ValueError, "changed"):
            coinjoin.make_mix(clients, sign(coinjoin.transcripts().mixed_tx(clients[:2])))
        with self.assertRaisesRegex(ValueError, "changed"):
            coinjoin.make_mix(clients, sign(unsigned)[:-4] + b"\x01\x00\x00\x00")


class SessionRules(unittest.TestCase):
    def test_success(self):
        m = mix()
        server, s = run(m)
        self.assertTrue(s.done)
        self.assertEqual(server.joined, [0, 1, 2])
        self.assertEqual([server.signatures[i] for i in range(3)], [b"\x01" + i for i in m.signed_inputs])
        self.assertEqual(server.entries[1], coinjoin.transcripts().entry(m.clients[1]))
        self.assertAlmostEqual(s.seconds("joining", "done"), 30.5)
        self.assertAlmostEqual(s.seconds("entered", "done"), 0.5)

    def test_sessions_follow_each_other_on_one_link(self):
        server, s = run(mix())
        self.assertEqual(s.session_id, 4242)
        for k, count in enumerate((3, 2), 1):
            m = mix(count, first=10 * k)
            server.next_session(m)
            s = RUN_SESSION(server, m, PROTX, clock=server.clock)
            self.assertEqual((s.done, s.session_id), (True, 4242 + k))
            self.assertEqual([server.signatures[i] for i in range(count)], [b"\x01" + i for i in m.signed_inputs])
            self.assertEqual(server.out, [])

    def test_a_late_status_of_the_previous_session_fails_the_run(self):
        m = mix(first=10)
        server, _ = run(mix())
        server.status(0, MSG_ENTRIES_ADDED)
        server.next_session(m)
        with self.assertRaisesRegex(coinjoin.SessionFailed, "of session 4243, not 4242"):
            RUN_SESSION(server, m, PROTX, clock=server.clock)

    def test_a_ready_queue_before_the_session_is_ready_fails_the_run(self):
        m = mix(first=10)
        server, _ = run(mix())
        server.next_session(m, early_queue=True)
        with self.assertRaisesRegex(coinjoin.SessionFailed, "refused while entered: ERR_SESSION"):
            RUN_SESSION(server, m, PROTX, clock=server.clock)

    def test_a_participant_that_never_signs_fails_the_session(self):
        with self.assertRaisesRegex(coinjoin.SessionFailed, "no completion after 120 s"):
            run(mix(), never_signs=1)

    def test_every_participant_needs_its_success(self):
        with self.assertRaisesRegex(coinjoin.SessionFailed, "participants are done, done, signed"):
            run(mix(), no_completion=2)

    def test_failures(self):
        for faults, why in (({"refuse": 0}, "participant 0 was refused while joining: ERR_RECENT"),
                            ({"refuse": 2}, "participant 2 was refused while joining: ERR_RECENT"),
                            ({"message": 8}, "ended with ERR_INVALID_TX"),
                            ({"final": mix(2).unsigned}, "not the expected one"),
                            ({"protx": "cd" * 32}, "another masternode"),
                            ({"closes": 1}, "closed participant 1's connection")):
            with self.subTest(why), self.assertRaisesRegex(coinjoin.SessionFailed, why):
                run(mix(), **faults)

    def test_malformed_and_foreign_messages(self):
        def session():
            s = coinjoin.Session(mix(), PROTX)
            s.start(0)
            return s

        with self.assertRaisesRegex(coinjoin.SessionFailed, "malformed dssu"):
            session().on_message(0, "dssu", b"\x01", 0)
        with self.assertRaisesRegex(coinjoin.SessionFailed, "status while idle"):
            session().on_message(1, "dssu", struct.pack("<iiii", 7, 1, 1, MSG_NOERR), 0)
        with self.assertRaisesRegex(coinjoin.SessionFailed, "of session 0"):
            session().on_message(0, "dssu", struct.pack("<iiii", 0, 1, 1, MSG_NOERR), 0)
        s = session()
        s.on_message(0, "dssu", struct.pack("<iiii", 7, 1, 1, MSG_NOERR), 0)
        with self.assertRaisesRegex(coinjoin.SessionFailed, "session 8, not 7"):
            s.on_message(1, "dssu", struct.pack("<iiii", 8, 1, 1, MSG_NOERR), 0)
        with self.assertRaisesRegex(coinjoin.SessionFailed, "a success while queued"):
            s.on_message(0, "dsc", struct.pack("<ii", 7, coinjoin.MSG_SUCCESS), 0)
        self.assertEqual(session().on_message(0, "sendheaders", b"", 0), [])


class Scenario(unittest.TestCase):
    def run_scenario(self, pool=None, counted=None, broken=None):
        """The scenario on a fake network: every session is served by FakeMasternode on its own clock."""
        served = []

        def prepare(_net, sizes):
            served.extend(mix(n, 1 + sum(sizes[:k])) for k, n in enumerate(sizes))
            return served

        class Link:
            def __init__(self, _port, count):
                self.count = count

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

        def session(link, m, _protx):
            self.assertEqual(link.count, len(m.clients))
            if broken and m is served[broken]:
                raise coinjoin.SessionFailed("refused")
            return run(m)[1]

        node = types.SimpleNamespace(pid=1, cfg=types.SimpleNamespace(p2pport=1), rpc=types.SimpleNamespace(
            getrawmempool=lambda: pool if pool is not None else [m.txid for m in served] + [
                coinjoin.collateral_txid(served[k].clients[i]) for k, i in ((0, 0), (3, 0), (3, 1))]))
        net = types.SimpleNamespace(node=node, masternode={"pro_tx_hash": PROTX})
        network = mock.MagicMock()
        network.return_value.__enter__.return_value = net
        network.return_value.__exit__.return_value = False
        res = results.Result("mn-coinjoin-regtest", {"impl": "dashd"}, {}, {})
        ctx = types.SimpleNamespace(args=argparse.Namespace(reps=2, sessions=4, dbcache=300, par=None, pair=None),
                                    result=res, log=lambda _m: None, mark=lambda _n: None, run_dir="/run-dir")
        self.count = mock.MagicMock()
        self.count.return_value.result.return_value = counted or {"user": 3000, "sys": 1000, "wall": 8.0}
        cpu = iter([{"cpu_user_s": 1.0, "cpu_sys_s": 0.5}, {"cpu_user_s": 1.1, "cpu_sys_s": 0.8}])
        clock = iter([10.0, 18.0])
        with mock.patch.multiple(coinjoin, network=network, prepare_mixes=prepare, leave_dkg=lambda _n: None,
                                 Link=Link, run_session=session), \
                mock.patch.object(masternode.procmod, "read_proc", lambda _pid: next(cpu)), \
                mock.patch.object(masternode.procmod, "InstructionCount", self.count), \
                mock.patch.object(masternode, "time", types.SimpleNamespace(monotonic=lambda: next(clock))):
            masternode.mn_coinjoin(ctx)
        self.notes = res.doc["notes"]
        return res.doc["metrics"]

    def test_metric_math(self):
        m = self.run_scenario()
        self.assertAlmostEqual(m["coinjoin_round_s"]["value"], 30.5)
        self.assertEqual(m["coinjoin_round_s"]["stats"]["n"], 2)
        self.assertAlmostEqual(m["coinjoin_serve_ms"]["value"], 500)
        self.assertAlmostEqual(m["coinjoin_sessions_per_hour"]["value"], 1800)  # 4 sessions in 8 s
        self.assertEqual(m["coinjoin_sessions_per_hour"]["better"], "higher")
        self.assertAlmostEqual(m["coinjoin_cpu_ms_per_session"]["value"], 100)  # 0.4 s for 4 sessions
        self.assertEqual([m[f"coinjoin_{part}instructions_per_session"]["value"] for part in ("", "user_", "sys_")],
                         [1000, 750, 250])
        self.count.assert_called_once_with(1, "/run-dir/perf-sessions.csv")
        self.assertEqual(m["coinjoin_collaterals_charged"]["value"], 3)
        self.assertEqual(m["coinjoin_sessions_charged"]["value"], 2)
        self.assertFalse(any(x["target_2x"] for x in m.values()))
        self.assertEqual({k for k, x in m.items() if x["gate"]}, compare.required_metrics("mn-coinjoin-regtest", {}))

    def test_a_missing_mixing_transaction_fails_the_run(self):
        with self.assertRaisesRegex(coinjoin.SessionFailed, "1 of 1 mixing transactions are not in"):
            self.run_scenario(pool=[])

    def test_a_run_without_a_count_has_a_note_and_everything_else(self):
        m = self.run_scenario(counted={"error": "perf didn't start"})
        self.assertFalse([k for k in m if "instructions" in k])
        self.assertAlmostEqual(m["coinjoin_cpu_ms_per_session"]["value"], 100)
        self.assertEqual(self.notes, ["no instructions: perf didn't start"])

    def test_a_failed_session_stays_the_error_and_ends_the_count(self):
        with self.assertRaisesRegex(coinjoin.SessionFailed, "refused"):
            self.run_scenario(counted={"error": "perf didn't disable"}, broken=3)
        self.assertEqual([c[0] for c in self.count.return_value.method_calls], ["start", "stop", "result"])

    def test_registration(self):
        registry = load_all()
        self.assertIsNone(registry["mn-coinjoin-regtest"].pending)
        args = cli.build_parser().parse_args(["pair", "mn-coinjoin-regtest", "--reps", "2", "--sessions", "5"])
        self.assertEqual(cli.selected_scenarios(args), ["mn-coinjoin-regtest"])
        self.assertIn("--sessions 5", " ".join(pair.forward_args(args, False)))
        with self.assertRaisesRegex(SystemExit, "startup-regtest does not use --sessions"):
            cli.check_params(args, registry["startup-regtest"])


if __name__ == "__main__":
    unittest.main()
