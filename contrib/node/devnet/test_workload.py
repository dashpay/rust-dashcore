from decimal import Decimal
import io
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workload as w


class WorkloadTests(unittest.TestCase):
    def test_cadence_guard(self):
        for hours, blocks in [(24, 576), (2, 48)]:
            self.assertEqual(w.planned_blocks(hours, 2640, 4096), blocks)
            self.assertEqual(w.planned_blocks(hours, 4096 - w.MARGIN - blocks, 4096), blocks)
            with self.assertRaisesRegex(ValueError, "minimum-difficulty-blocks 4097"):
                w.planned_blocks(hours, 4097 - w.MARGIN - blocks, 4096)
        self.assertEqual(w.planned_blocks(2, 4164, 4236), 48)
        with self.assertRaisesRegex(ValueError, "minimum-difficulty"):
            w.planned_blocks(2, 4164, 4096)
        self.assertEqual(w.planned_blocks(24, 4164, 4764), 576)
        with self.assertRaisesRegex(ValueError, "--minimum-difficulty-blocks 4764"):
            w.planned_blocks(24, 4164, 4763)
        for bad in (0, -2, float("nan"), float("inf"), 0.01):
            with self.assertRaises(ValueError):
                w.planned_blocks(bad, 2000, 4096)

    def test_approach_target(self):
        self.assertEqual(w.approach_target(), 4164)
        self.assertEqual(w.approach_target(lead=48), 4152)
        for lead in (0, 24, -1):
            with self.assertRaisesRegex(ValueError, "approach lead"):
                w.approach_target(24, lead)

    def test_approach_plan(self):
        self.assertEqual(w.approach_plan(2640, 4164), {"cycle": 4128, "round": 4152})
        self.assertEqual(w.approach_plan(2640, 4163), {"cycle": 4128, "round": 4152})
        self.assertEqual(w.approach_plan(2640, 4161), {"cycle": 4128, "round": None})
        self.assertEqual(w.approach_plan(2640, 4152), {"cycle": 4128, "round": None})
        self.assertEqual(w.approach_plan(2640, 4188), {"cycle": 4176, "round": None})
        with self.assertRaisesRegex(ValueError, "signing window"):
            w.approach_plan(2640, 4187)
        with self.assertRaisesRegex(ValueError, "4152 round's first commitment block unpaced"):
            w.approach_plan(2640, 4162)
        with self.assertRaisesRegex(ValueError, "past the approach DKG cycle"):
            w.approach_plan(4128, 4164)

    @staticmethod
    def quorum(kind, height, index=0, valid=None):
        size = w.bootstrap.SIZES[kind]
        flags = [True] * size if valid is None else valid
        return {"quorumHash": f"{kind:02x}{height:062x}", "height": height, "quorumIndex": index,
                "members": [{"valid": v} for v in flags]}

    def fresh(self):
        q = self.quorum
        return {101: [q(101, 4152), q(101, 4128), q(101, 384)], 105: [q(105, 4128), q(105, 4129, 1), q(105, 433, 1)],
                107: [q(107, 4128), q(107, 4152)]}

    def test_check_quorums_fresh(self):
        checked = w.check_quorums(4164, self.fresh())
        self.assertEqual({k: [(r["height"], r["age"], r["window"]) for r in v] for k, v in checked.items()}, {
            "llmq_devnet": [(4152, 12, 96)], "llmq_devnet_platform": [(4152, 12, 96)],
            "llmq_devnet_dip0024": [(4128, 36, 48), (4129, 35, 48)]})
        self.assertEqual((w.signing_window(101), w.signing_window(105), w.signing_window(107)), (96, 48, 96))

    def test_check_quorums_rejects_stale(self):
        q = self.quorum
        stale = {101: [q(101, 384)], 105: [q(105, 432), q(105, 433, 1)], 107: [q(107, 384)]}
        with self.assertRaisesRegex(ValueError, "stale llmq_devnet quorum at 384: tip 4152 .* 96-block"):
            w.check_quorums(4152, stale)
        quorums = self.fresh()
        with self.assertRaisesRegex(ValueError, "stale llmq_devnet_dip0024 quorum at 4128: tip 4176"):
            w.check_quorums(4176, quorums)
        with self.assertRaisesRegex(ValueError, "stale llmq_devnet quorum at 4152: tip 4248"):
            w.check_quorums(4248, quorums)

    def test_check_quorums_rejects_invalid_or_partial(self):
        quorums = self.fresh()
        quorums[107][1] = self.quorum(107, 4152, valid=[True] * 11 + [False])
        with self.assertRaisesRegex(ValueError, "invalid llmq_devnet_platform quorum at 4152"):
            w.check_quorums(4164, quorums)
        quorums = self.fresh()
        quorums[105] = [self.quorum(105, 4128)]
        with self.assertRaisesRegex(ValueError, "incomplete newest llmq_devnet_dip0024 cycle"):
            w.check_quorums(4164, quorums)
        quorums = self.fresh()
        del quorums[101]
        with self.assertRaisesRegex(ValueError, "no active llmq_devnet quorum"):
            w.check_quorums(4164, quorums)

    def test_first_superblock(self):
        self.assertEqual(w.first_superblock(4164, 48), 4200)
        self.assertEqual(w.first_superblock(4152, 48), 4200)
        self.assertIsNone(w.first_superblock(4152, 47))
        self.assertIsNone(w.first_superblock(2640, 576))
        self.assertEqual(w.first_superblock(4200, 24), 4224)

    def test_complete_commitments(self):
        qcs = [{"llmqType": 1, "quorumHash": "q", "validMembersCount": 0},
               {"llmqType": 101, "quorumHash": "q", "validMembersCount": 12},
               {"llmqType": 107, "quorumHash": "q", "validMembersCount": 11}]
        self.assertFalse(w.complete_commitments(qcs, {(101, "q"), (107, "q")}))
        qcs[2]["validMembersCount"] = 12
        self.assertTrue(w.complete_commitments(qcs, {(101, "q"), (107, "q")}))

    def test_failure_hides_command_arguments(self):
        exc = subprocess.CalledProcessError(1, ["dash-cli", "protx", "revoke", "secret-key"], stderr="bad\n")
        self.assertEqual(w.failure(exc), "bad")
        self.assertNotIn("secret", w.failure(subprocess.CalledProcessError(1, ["secret"])))
        self.assertEqual(w.failure(subprocess.TimeoutExpired(["secret"], 3)), "RPC timeout")
        cmd = [Path("/run/build/dashd/dash-cli"), "-datadir=/run/nodes/reg7", "-conf=/run/nodes/reg7/dash.conf",
               "-rpcconnect=11.253.247.17", "-rpcport=19798", "-rpcwallet=seed", "signrawtransactionwithkey", "secret"]
        reason = w.failure(subprocess.TimeoutExpired(cmd, 60))
        self.assertEqual(reason, "RPC timeout: reg7 signrawtransactionwithkey after 60s")
        self.assertNotIn("secret", reason)

    def test_round_is_saved_as_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = object.__new__(w.Workload)
            driver.directory, driver.results = Path(tmp), {"tip": 9}
            driver.block, driver.reg, driver.reg_stage, driver.script = 24, "reg4", 3, b"\x51"
            driver.pending = [("aa", ("protx_revoke",), "reg4")]
            driver.payee = ("yX", w.Decimal("1"))
            driver.awaiting_locks = {"bb": {"reg4", "evo1"}}
            driver.save_round()
            saved = json.loads((Path(tmp) / "workload.json").read_text())
        self.assertEqual(saved, {"tip": 9, "round": {
            "block": 24, "reg": "reg4", "reg_stage": 3, "script": "51", "pending": [["aa", ["protx_revoke"], "reg4"]],
            "awaiting_locks": {"bb": ["evo1", "reg4"]}, "payee": ["yX", "1"]}})

    def test_a_failed_block_leaves_what_it_sent(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = object.__new__(w.Workload)
            driver.directory, driver.results, driver.events, driver.block = Path(tmp), {}, None, 7
            driver.pending, driver.arp_record = [], lambda: None
            def drive(hours, lead):
                driver.pending.append(("aa", ("payments",), None))
                raise ValueError("lost")
            driver.drive = drive
            with self.assertRaises(ValueError):
                driver.run_workload(1)
            saved = json.loads((Path(tmp) / "workload.json").read_text())
        self.assertEqual((saved["error"], saved["round"]["block"], saved["round"]["pending"]), ("lost", 7, [["aa", ["payments"], None]]))

    def test_a_lost_answer_is_asked_for_again_where_that_is_safe(self):
        def error(text):
            return subprocess.CalledProcessError(1, ["dash-cli"], stderr=text)
        refused = error("error: timeout on transient error: Could not connect to the server 11.1.2.3:19798\n\nMake sure")
        broken = error('error: timeout on transient error: Could not connect to the server 11.1.2.3:19798 (error code 1 - "EOF reached")')
        late, no = subprocess.TimeoutExpired(["dash-cli"], 300), error("error code: -5\nerror message:\nNo such mempool transaction")
        driver = object.__new__(w.Workload)
        for args, first, again in ((("getblock", "aa"), "", True), (("getblock", "aa"), late, True), (("getblock", "aa"), broken, True),
                                   (("quorum", "list"), "", True), (("getrawtransaction", "aa"), no, False),
                                   (("-rpcwallet=seed", "sendtoaddress", "yX"), refused, True), (("sendtoaddress", "yX"), late, False),
                                   (("sendtoaddress", "yX"), broken, False), (("getnewaddress",), late, False),
                                   (("quorum", "platformsign"), "", False), (("disconnectnode", ""), "", False)):
            with self.subTest(args=args, first=first), patch.object(w.time, "sleep"), \
                    patch.object(w.bootstrap.Bootstrap, "rpc", side_effect=[first, "ok"]) as rpc:
                driver.results = {}
                if again:
                    self.assertEqual(driver.rpc(*args), "ok")
                    self.assertEqual(len(driver.results["lost_answers"]), 1)
                elif first:
                    with self.assertRaises(type(first)):
                        driver.rpc(*args)
                else:
                    self.assertEqual(driver.rpc(*args), "")
                self.assertEqual(rpc.call_count, 1 + again)
        with patch.object(w.gen, "RETRY_FOR", -1), patch.object(w.bootstrap.Bootstrap, "rpc", return_value=""), \
                self.assertRaisesRegex(ValueError, "no answer: node0 getblockcount"):
            driver.rpc("getblockcount")

    def test_rpc_default_timeout_tolerates_loaded_host(self):
        seen = {}

        def run(cmd, **kwargs):
            seen.update(kwargs)
            return subprocess.CompletedProcess(cmd, 0, stdout="7\n")

        state = {"runs": {"node0": "core"}, "run_dir": "/run", "slots": {"node0": "11.253.247.10"}}
        with patch.object(w.life.subprocess, "run", run):
            self.assertEqual(w.life.rpc(state, "node0", "getblockcount"), "7")
        self.assertGreaterEqual(seen["timeout"], 60)
        self.assertEqual(w.failure(KeyError(1)), "KeyError: 1")
        self.assertEqual(w.failure(ValueError("plain")), "plain")

    def test_report_written_on_every_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = w.Workload.__new__(w.Workload)
            driver.directory = Path(directory)
            driver.results = {"approach": {"end_height": 4164}}
            (Path(directory) / "neighbours.jsonl").write_text(json.dumps(
                {"t": 1, "reason": "up", "containers": 34, "entries": 1122, "table_fulls": 100}) + "\n")
            events = driver.events = unittest.mock.Mock()
            def drive(hours, lead):
                driver.events = events
                raise ValueError("boom after approach")
            stats = {"scope": "host-wide, every namespace", "table_fulls": 130, "table_entries": 1200, "gc_thresh3": 1024}
            with patch.object(driver, "drive", side_effect=drive), patch.object(w.life, "arp_stats", return_value=stats):
                with self.assertRaisesRegex(ValueError, "boom"):
                    driver.run_workload(2)
            events.close.assert_called_once()
            report = json.loads((Path(directory) / "workload.json").read_text())
            self.assertEqual(report, {"approach": {"end_height": 4164}, "error": "boom after approach",
                                      "arp_table_fulls": {"scope": "host-wide, every namespace",
                                                          "installs": [{"reason": "up", "containers": 34, "entries": 1122,
                                                                        "table_fulls": 100}],
                                                          "end": 130, "table_entries_end": 1200, "gc_thresh3": 1024,
                                                          "up": 100, "delta_since_up": 30}})
            with patch.object(driver, "drive", side_effect=subprocess.CalledProcessError(1, ["k"], stderr="rpc")):
                with self.assertRaises(subprocess.CalledProcessError):
                    driver.run_workload(2)
            self.assertEqual(json.loads((Path(directory) / "workload.json").read_text())["error"], "rpc")

    def test_sigterm_reaches_the_report(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = w.Workload.__new__(w.Workload)
            driver.directory = Path(directory)
            driver.results = {"approach": {"end_height": 4164}}
            previous = w.signal.signal(w.signal.SIGTERM, w.terminate)
            try:
                with patch.object(driver, "drive", side_effect=lambda *a: os.kill(os.getpid(), w.signal.SIGTERM)):
                    with self.assertRaises(w.Terminated):
                        driver.run_workload(2)
            finally:
                w.signal.signal(w.signal.SIGTERM, previous)
            report = json.loads((Path(directory) / "workload.json").read_text())
            self.assertEqual(report["error"], f"terminated by signal {int(w.signal.SIGTERM)}")

    def test_drive_order(self):
        driver = w.Workload.__new__(w.Workload)
        driver.results = {}
        driver.not_run = {}
        driver.limit = 4236
        driver.seed = 4
        driver.obs = Path("/nonexistent/obs.jsonl")
        order = []
        heights = iter([2640, 4164])
        driver.height = lambda: next(heights)
        driver.rpc = lambda *a, **k: "gobject prepare getcoinjoininfo"
        driver.data = lambda *a, **k: {"softforks": {}} if a[0] == "getblockchaininfo" else {}
        driver.wallet = lambda *a, **k: json.dumps({"enabled": True})
        for name in ("approach", "setup", "settle_locks", "tick"):
            setattr(driver, name, lambda *a, name=name: order.append((name, a)))
        driver.pending = []
        driver.voted = []
        with patch.object(w, "Events"):
            with self.assertRaisesRegex(ValueError, "superblock 4200 did not pay a voted proposal"):
                driver.drive(2, w.APPROACH_LEAD)
        self.assertEqual(order[0], ("approach", ({"cycle": 4128, "round": 4152}, 4164)))
        self.assertEqual([o[0] for o in order[1:3]], ["setup", "settle_locks"])
        self.assertEqual([o[1][0] for o in order[3:]], list(range(1, 49)))
        self.assertEqual((driver.results["initial_height"], driver.results["planned_end_height"]), (4164, 4212))

    def test_sync_records_a_relay_stall_without_repair(self):
        driver = w.Workload.__new__(w.Workload)
        driver.state = {"slots": {"node0": "11.1.2.10", "reg0": "11.1.2.11", "reg7": "11.1.2.18"}}
        driver.results = {}
        driver.watch = None
        driver.churned = None
        calls = []
        def rpc(*args, slot="node0", timeout=12, once=False):
            calls.append((slot, args[0]))
            return {"getblockcount": "4171", "getpeerinfo": json.dumps([{"id": 0, "addr": "11.1.2.10:19799"}]),
                    "getbestblockhash": "old" if slot == "reg7" else "new"}[args[0]]
        driver.each = lambda slots, fn: {s: fn(s) for s in slots}
        with patch.object(driver, "rpc", side_effect=rpc), patch.object(driver, "report"), \
                patch.object(w.time, "sleep"):
            with self.assertRaisesRegex(ValueError, r"timeout waiting for common tip new at 4171: behind \{'reg7': 4171\}"):
                driver.sync("new", timeout=0)
        self.assertNotIn("addnode", {name for _, name in calls})
        stall, = driver.results["relay_stalls"]
        self.assertEqual(stall["tip"], "new")
        self.assertEqual(set(stall["slots"]), {"reg7"})
        self.assertEqual(stall["slots"]["reg7"]["peers"][0]["addr"], "11.1.2.10:19799")
        self.assertNotIn("recovered", stall)
        polls = iter([({"reg7": "old"}, {"node0": 1, "reg0": 1}), ({}, {"node0": 2, "reg0": 2, "reg7": 2})])
        def lagging(tip):
            behind, driver.polled = next(polls)
            return behind
        with patch.object(driver, "lagging", side_effect=lagging), patch.object(w.time, "sleep"):
            self.assertIsNone(driver.sync("new")["seconds"])
        self.assertEqual(len(driver.results["relay_stalls"]), 1)
        driver.churned = "reg7"
        driver.state = {"slots": {"node0": "a", "reg0": "b", "reg3": "c", "reg7": "d"}}
        t = w.time.monotonic()
        polls = iter([({"reg7": "old", "reg3": "old"}, {"node0": t + 0.5, "reg0": t + 1.0}),
                      ({"reg3": "old"}, {"node0": t + 3, "reg0": t + 3, "reg7": t + 4.25}),
                      ({}, {"node0": t + 6, "reg0": t + 6, "reg3": t + 7.0, "reg7": t + 6})])
        with patch.object(driver, "lagging", side_effect=lagging), patch.object(w.time, "sleep"):
            self.assertEqual(driver.sync("new", mined=t), {"seconds": 4.2, "others_median": 7.0, "others_max": 7.0})

    def test_sync_names_a_slot_whose_rpc_fails(self):
        driver = w.Workload.__new__(w.Workload)
        driver.state = {"slots": {"node0": "11.1.2.10", "reg7": "11.1.2.18"}}
        driver.results = {}
        driver.watch = None
        driver.churned = None
        def rpc(*args, slot="node0", timeout=12, once=False):
            if slot == "reg7":
                raise subprocess.CalledProcessError(28, ["dash-cli"], stderr="error code: -28 Loading block index")
            return {"getblockcount": "4190", "getbestblockhash": "new"}[args[0]]
        driver.each = lambda slots, fn: {s: fn(s) for s in slots}
        with patch.object(driver, "rpc", side_effect=rpc), patch.object(driver, "report"), \
                patch.object(driver, "data", side_effect=subprocess.CalledProcessError(1, ["dash-cli"], stderr="down")), \
                patch.object(w.time, "sleep"):
            with self.assertRaisesRegex(ValueError, r"at 4190: behind \{'reg7': None\}"):
                driver.sync("new", timeout=0)
        stall, = driver.results["relay_stalls"]
        self.assertEqual(stall["slots"]["reg7"], {"height": None, "best": "error code: -28 Loading block index",
                                                  "lag": None, "peers": "down"})

    def mixer(self, polls):
        driver = w.Workload.__new__(w.Workload)
        driver.not_run, driver.results, driver.sessions = {}, {}, {}
        driver.rust_ids = {}
        driver.tally = {"coinjoin": 0}
        driver.mixers = ["mix0", "mix1"]
        records = []
        driver.events = type("E", (), {"write": lambda self, kind, **k: records.append((kind, k))})()
        rows = iter(polls)
        current = {}
        def wallet(*args, name):
            if name == "mix0":
                current.update(next(rows))
            return json.dumps({"running": True, "queue_size": current.get("queue", 1), "sessions": [
                {"protxhash": pro, "denomination": 1.00001, "state": state} for pro, state in current.get(name, [])]})
        driver.wallet, driver.mixes = wallet, set()
        driver.data = lambda *args, slot="node0": []
        return driver, records

    def test_one_coinjoin_record_per_session(self):
        a, b = "a" * 64, "b" * 64
        driver, records = self.mixer([
            {"mix0": [(a, "QUEUE")], "mix1": [(b, "QUEUE")]},
            {"mix0": [(a, "QUEUE")], "mix1": [(b, "ACCEPTING_ENTRIES")]},
            {"mix0": [(a, "ERROR")], "mix1": [(b, "SIGNING")]},
            {"mix0": [(a, "ERROR")], "mix1": []},
            {"mix0": [(a, "QUEUE")], "mix1": []},
            {"mix0": [], "mix1": []}])
        for _ in range(6):
            driver.mixing()
        self.assertEqual([(k, r["wallet"], r["coordinator_pro_tx"], r["outcome"]) for k, r in records],
                         [("CjSession", "mix1", b, "SIGNING"), ("CjSession", "mix0", a, "ERROR"),
                          ("CjSession", "mix0", a, "QUEUE")])
        self.assertEqual(driver.tally["coinjoin"], 3)
        self.assertEqual(driver.results["coinjoin_sessions"], {
            "final_state": {"SIGNING": 1, "ERROR": 1, "QUEUE": 1},
            "paths": {"QUEUE>ACCEPTING_ENTRIES>SIGNING": 1, "QUEUE>ERROR": 1, "QUEUE": 1}})
        self.assertEqual(driver.sessions, {})

    def test_session_survives_an_earlier_session_going_idle(self):
        a, b = "a" * 64, "b" * 64
        driver, records = self.mixer([
            {"mix0": [(a, "QUEUE"), (b, "QUEUE")]},
            {"mix0": [(a, "ERROR"), (b, "QUEUE")]},
            {"mix0": [(b, "QUEUE")]},
            {"mix0": [(b, "ACCEPTING_ENTRIES")]},
            {"mix0": []}])
        for _ in range(5):
            driver.mixing()
        self.assertEqual([(r["coordinator_pro_tx"], r["outcome"]) for _, r in records], [(a, "ERROR"), (b, "ACCEPTING_ENTRIES")])
        self.assertEqual(driver.results["coinjoin_sessions"]["paths"], {"QUEUE>ERROR": 1, "QUEUE>ACCEPTING_ENTRIES": 1})

    def test_two_sessions_with_one_coordinator_stay_apart(self):
        a = "a" * 64
        driver, records = self.mixer([{"mix0": [(a, "QUEUE"), (a, "QUEUE")]}, {"mix0": [(a, "QUEUE")]}, {"mix0": []}])
        for _ in range(3):
            driver.mixing()
        self.assertEqual([r["outcome"] for _, r in records], ["QUEUE", "QUEUE"])

    def test_coinjoin_needs_a_coordinator_queue(self):
        a = "a" * 64
        driver, records = self.mixer([{"mix0": [(a, "QUEUE")], "queue": 0}, {"queue": 3}, {"queue": 0, "mix0": []}])
        for _ in range(3):
            driver.mixing()
        self.assertEqual(driver.results["coinjoin_queues"], {"max_queue_size": 3, "polls": 3, "polls_with_queues": 1})
        driver.results.update(planned_blocks=48, records={"Chaos": 0, "CjSession": 1}, chaos=[])
        with patch.object(w.chaos, "ACTIONS", ("rolling",)):
            driver.verdict()
            driver.results["coinjoin_queues"] = {"max_queue_size": 0, "polls": 3, "polls_with_queues": 0}
            with self.assertRaisesRegex(ValueError, "no CoinJoin queue from a coordinator"):
                driver.verdict()

    def test_completed_mix_evidence(self):
        a = "a" * 64
        for outputs, coinjoin, completed in (([], "0.00", False), ([{"txid": "t" * 64, "vout": 1, "coinjoin_rounds": 1,
                                                                    "confirmations": 2}], "0.00", True),
                                             ([], "0.40", True)):
            driver, records = self.mixer([{"mix0": [(a, "QUEUE")], "mix1": []}, {"mix0": [(a, "QUEUE")]}])
            driver.not_run = {"cj_mix": w.CJ_MIX}
            driver.mixing()
            driver.results["coinjoin_mixes"] = {"balance_start": {"mix0": "0.0", "mix1": "0.0"}}
            unspent = [*outputs, {"txid": "u" * 64, "vout": 0, "coinjoin_rounds": 0, "confirmations": 9}]
            def data(*args, slot="node0", timeout=12):
                if args[0] in ("getpeerinfo", "protx"):
                    return []
                if args[1] == "getbalances":
                    return {"mine": {"coinjoin": float(coinjoin) if args[0].endswith("mix1") else 0.0}}
                return unspent if args[0].endswith("mix0") else []
            driver.data = data
            driver.finish_mixing()
            mixes = driver.results["coinjoin_mixes"]
            self.assertEqual(mixes["completed"], completed)
            self.assertEqual("cj_mix" in driver.not_run, not completed)
            self.assertEqual([o["txid"] for o in mixes["mixed_outputs"]], [o["txid"] for o in outputs])
            self.assertEqual(driver.results["coinjoin_sessions"]["open_at_end"], 1)
            self.assertEqual([r["outcome"] for _, r in records], ["QUEUE"])
            driver.results.update(planned_blocks=48, records={"Chaos": 0, "CjSession": 1}, chaos=[])
            with patch.object(w.chaos, "ACTIONS", ("rolling",)):
                driver.verdict()
                driver.results["records"]["CjSession"] = 0
                with self.assertRaisesRegex(ValueError, "session records and final-state tallies differ"):
                    driver.verdict()

    def test_cj_mix_not_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bootstrap.json").write_text(json.dumps({"run_id": "r", "steps": {
                "evo_shares": {}, "keys": {}, "registrations": {}}}))
            (root / "plan.json").write_text(json.dumps({"slots": []}))
            (root / "nodes.json").write_text(json.dumps({"coinbase": ["addr"]}))
            def base(self, directory):
                self.state = {"workload": True, "run_id": "r", "project": "p", "consensus": {"minimumdifficultyblocks": 4236}}
            with patch.object(w.bootstrap.Bootstrap, "__init__", base):
                driver = w.Workload(root, 4)
        self.assertEqual(driver.results["NotRun"]["cj_mix"], w.CJ_MIX)
        self.assertEqual(set(w.MIXERS.values()), {"node0", w.gen.MIXER})
        calls = []
        driver.rpc = lambda *a, slot="node0": calls.append((a, slot)) or "ok"
        for name in ("seed", "mix0", "mix1"):
            driver.wallet("getnewaddress", name=name)
        self.assertEqual([slot for _, slot in calls], ["node0", "node0", w.gen.MIXER])

    def lag_driver(self, slots):
        driver = w.Workload.__new__(w.Workload)
        driver.state = {"slots": {s: s for s in slots}}
        driver.results = {}
        driver.watch = None
        driver.churned = None
        return driver

    def test_sync_fails_a_slot_over_the_lag_limit(self):
        driver = self.lag_driver(["node0", "reg0", "reg3"])
        t = w.time.monotonic()
        rounds = [[({}, {"node0": t + 0.2, "reg0": t + 12.0, "reg3": t + 3.0}, {})],
                  [({"reg3": "old"}, {"node0": t + 0.1, "reg0": t + 1.0}, {"reg3": t + 30.5}),
                   ({}, {"node0": t + 33, "reg0": t + 33, "reg3": t + 33.4}, {"reg3": t + 33.0})]]
        def lagging(tip):
            behind, driver.polled, driver.started = next(polls)
            return behind
        heights = {"node0": 4181, "reg0": 4181, "reg3": 4181}
        with patch.object(driver, "report"), patch.object(driver, "height_at", side_effect=heights.get), \
                patch.object(driver, "peers", return_value=[]), patch.object(w.time, "sleep"):
            polls = iter(rounds[0])
            with patch.object(driver, "lagging", side_effect=lagging):
                driver.sync("tip0", mined=t, height=4180)
            self.assertNotIn("relay_stalls", driver.results)
            polls = iter(rounds[1])
            with patch.object(driver, "lagging", side_effect=lagging), \
                    self.assertRaisesRegex(ValueError, r"relay lag over 30s at height 4181: \{'reg3': 33.4\}"):
                driver.sync("tip1", mined=t, height=4181)
        stall, = driver.results["relay_stalls"]
        self.assertEqual((stall["block"], set(stall["slots"])), (4181, {"reg3"}))
        self.assertEqual(stall["slots"]["reg3"], {"height": 4181, "best": "tip1", "lag": 33.4, "peers": []})
        self.assertEqual(driver.results["max_lag"], {"node0": {"seconds": 0.2, "height": 4180},
                                                     "reg0": {"seconds": 12.0, "height": 4180},
                                                     "reg3": {"seconds": 33.4, "height": 4181}})

    def test_soak_records_a_late_slot_and_waits_longer(self):
        driver = self.lag_driver(["node0", "reg0", "reg3"])
        driver.state["soak"] = True
        t = w.time.monotonic()
        polls = iter([({"reg3": "old"}, {"node0": t + 0.1, "reg0": t + 1.0}, {"reg3": t + 30.5}),
                      ({}, {"node0": t + 300, "reg0": t + 300, "reg3": t + 300.4}, {"reg3": t + 300})])
        def lagging(tip):
            behind, driver.polled, driver.started = next(polls)
            return behind
        saved = []
        with patch.object(driver, "lagging", side_effect=lagging), patch.object(w.time, "sleep"), \
                patch.object(driver, "report", side_effect=lambda: saved.append(dict(driver.results))), \
                patch.object(w.time, "monotonic", side_effect=[t + 200, t + 300]):
            driver.sync("tip", mined=t, height=4181)
        self.assertEqual([r["relay_wait"] for r in saved], [{"height": 4181, "tip": "tip", "slots": ["reg3"]}])
        self.assertNotIn("relay_wait", driver.results)
        self.assertEqual(driver.results["relay_lags"], [{"height": 4181, "slots": {"reg3": 300.4}}])
        self.assertNotIn("relay_stalls", driver.results)

    def test_lag_fails_only_on_a_late_poll_and_never_on_node0(self):
        driver = self.lag_driver(["node0", "reg0", "reg3"])
        t = w.time.monotonic()
        polls = iter([({"reg3": "old"}, {"node0": t + 31.0, "reg0": t + 34.0}, {"reg3": t + 29.0}),
                      ({}, {"node0": t + 35.0, "reg0": t + 35.0, "reg3": t + 36.5}, {"reg3": t + 35.5})])
        def lagging(tip):
            behind, driver.polled, driver.started = next(polls)
            return behind
        with patch.object(driver, "report"), patch.object(driver, "lagging", side_effect=lagging), \
                patch.object(driver, "height_at", return_value=4190), patch.object(driver, "peers", return_value=[]), \
                patch.object(w.time, "sleep"):
            driver.sync("tip", mined=t, height=4190)
        self.assertNotIn("relay_stalls", driver.results)
        self.assertEqual(driver.results["max_lag"], {"node0": {"seconds": 31.0, "height": 4190},
                                                     "reg0": {"seconds": 34.0, "height": 4190},
                                                     "reg3": {"seconds": 36.5, "height": 4190}})

    def test_diagnose_watch_skips_lag_limit_and_snapshots_before_mined(self):
        driver = self.lag_driver(["node0", "reg0", "reg3"])
        driver.watch = "reg3"
        t = w.time.monotonic()
        polls = iter([({"reg3": "old"}, {"node0": t + 0.1, "reg0": t + 1.0}, {"reg3": t + 35.0}),
                      ({}, {"node0": t + 36.0, "reg0": t + 36.0, "reg3": t + 36.4}, {"reg3": t + 36.0})])
        def lagging(tip):
            behind, driver.polled, driver.started = next(polls)
            return behind
        snaps = []
        with patch.object(driver, "report"), patch.object(driver, "lagging", side_effect=lagging), \
                patch.object(driver, "snapshot", side_effect=lambda tip, phase: snaps.append(phase)), \
                patch.object(w.time, "sleep"):
            driver.sync("tip", mined=t, height=4195)
        self.assertEqual(snaps, ["lagging"])
        self.assertNotIn("relay_stalls", driver.results)
        self.assertEqual(driver.results["max_lag"]["reg3"], {"seconds": 36.4, "height": 4195})

        order = []
        clock = [500.0]
        def mono():
            return clock[0]
        def snap(tip, phase):
            order.append((phase, clock[0]))
            if phase == "mined":
                clock[0] += 5.0
        def sync(tip, mined=None, height=None):
            order.append(("sync", mined))
            return {}
        d2 = w.Workload.__new__(w.Workload)
        d2.initial = 4164
        d2.limit = 4236
        d2.address = "addr"
        d2.keys = {"reg0": {}, "evo0": {}}
        d2.rng = w.random.Random(1)
        d2.not_run = {"asset_lock": "x", "asset_unlock": "x", "proposals": "x", "v24": "x", "evo_shares": "x"}
        d2.pending = []
        d2.lock_ready = False
        d2.proposal_voted = True
        d2.reg_stage = 4
        d2.evo_stage = 6
        d2.reg = "reg0"
        d2.evo = "evo0"
        d2.watch = "reg0"
        d2.churned = None
        d2.last_mine = 0.0
        d2.results = {"planned_blocks": 48}
        d2.height = lambda: 4166
        d2.data = lambda *a, **k: ({"softforks": {}} if a[0] == "getblockchaininfo"
                                   else (["h1"] if a[0] == "generatetoaddress" else {"height": 4167, "tx": []}))
        d2.poll_locks = d2.mixing = d2.confirmed = d2.superblock = d2.report = lambda *a, **k: None
        d2.snapshot = snap
        d2.sync = sync
        rounds = []
        d2.report = lambda: rounds.append((d2.results["round"]["block"], d2.results.get("tip")))
        with patch.object(w.time, "monotonic", side_effect=mono), patch.object(w.time, "sleep"):
            d2.tick(3, 0.0, {})
            self.assertEqual(order[:2], [("mined", 500.0), ("sync", 505.0)])
            self.assertEqual(rounds, [(3, None), (3, 4167)])
            d2.act, d2.last_mine = lambda *a: self.fail("block 3's transactions were sent already"), 0.0
            d2.tick(3, 0.0, {})

    def test_churn_snapshot_keeps_only_the_node0_link(self):
        driver = w.Workload.__new__(w.Workload)
        driver.state = {"slots": {"node0": "11.1.2.10", "reg7": "11.1.2.18"}}
        driver.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, driver.directory)
        driver.watch = "reg7"
        peers = {"node0": [{"id": 4, "addr": "11.1.2.18:40100", "bytessent_per_msg": {"cmpctblock": 900}, "extra": 1},
                           {"id": 5, "addr": "11.1.2.19:40100"}],
                 "reg7": [{"id": 0, "addr": "11.1.2.10:19799", "bip152_hb_from": True}, {"id": 9, "addr": "11.1.2.30:19799"}]}
        def data(*args, slot="node0", timeout=12):
            if args[0] == "getpeerinfo":
                return peers[slot]
            if args[0] == "logging":
                return {"net": True, "netconn": True, "mempool": False}
            return {"proTxHash": "p", "state": "REMOVED", "status": "Masternode removed from list", "service": "x"}
        with patch.object(driver, "data", side_effect=data), patch.object(driver, "height_at", return_value=4180):
            driver.snapshot("tip", "mined")
        row, = [json.loads(line) for line in (driver.directory / "churn.jsonl").read_text().splitlines()]
        self.assertEqual([p["id"] for p in row["node0_link"]], [4])
        self.assertEqual(row["node0_link"][0]["bytessent_per_msg"], {"cmpctblock": 900})
        self.assertNotIn("extra", row["node0_link"][0])
        self.assertEqual([(p["id"], p["bip152_hb_from"]) for p in row["slot_link"]], [(0, True)])
        self.assertEqual(row["status"], {"proTxHash": "p", "state": "REMOVED", "status": "Masternode removed from list"})
        self.assertEqual(row["logging"], {"node0": ["net", "netconn"], "reg7": ["net", "netconn"]})
        def down(*args, slot="node0", timeout=12):
            if slot == "reg7":
                raise subprocess.CalledProcessError(1, ["dash-cli"], stderr="error: couldn't connect to server")
            return data(*args, slot=slot)
        with patch.object(driver, "data", side_effect=down), patch.object(driver, "height_at", return_value=None):
            driver.snapshot("tip", "lagging")
        row = json.loads((driver.directory / "churn.jsonl").read_text().splitlines()[-1])
        self.assertEqual((row["slot_link"], row["status"]), ("error: couldn't connect to server",) * 2)
        self.assertEqual([p["id"] for p in row["node0_link"]], [4])

    def test_superblock_checks_voted_proposal_payee(self):
        driver = w.Workload.__new__(w.Workload)
        driver.voted = [("yPayee", Decimal(1))]
        driver.vote_heights = [4100]
        driver.results = {}
        driver.tally = {"superblocks": 0}
        driver.rust_ids = {}
        driver.events = unittest.mock.Mock()
        data = {"DataString": json.dumps({"event_block_height": 4200, "payment_addresses": "yPayee",
                                          "payment_amounts": "1.00000000"}), "SigningMasternode": "c-0", "AbsoluteYesCount": 9}
        replies = {"gobject": {"t" * 64: data},
                   "getrawtransaction": {"vout": [{"scriptPubKey": {"address": "yPayee"}, "value": 1.0}]},
                   "protx": [{"collateralHash": "c", "collateralIndex": 0, "proTxHash": "p" * 64}]}
        with patch.object(driver, "data", side_effect=lambda *a: replies[a[0]]):
            driver.superblock({"height": 4199, "tx": ["cb"]})
            self.assertEqual(driver.tally["superblocks"], 0)
            driver.superblock({"height": 4200, "tx": ["cb"]})
        record, = driver.results["superblocks"]
        self.assertTrue(record["paid"])
        self.assertEqual(record["proposal_payees"], [{"address": "yPayee", "amount": "1", "in_trigger": True, "paid": True}])
        driver.events.write.assert_called_once_with("Superblock", height=4200, trigger_hash="t" * 64,
                                                    creator_pro_tx="p" * 64, paid=True)

    def test_rust_evidence_needs_a_paid_trigger_or_a_session_from_rdashd(self):
        rust, core = "a" * 64, "b" * 64
        cases = ((rust, 1.0, [], True), (rust, 0.5, [], False), (core, 1.0, [], False),
                 (rust, 1.0, [8], True), (rust, 1.0, [9], False), (rust, 1.0, [10], False))
        for creator, amount, rivals, seen in cases:
            driver = w.Workload.__new__(w.Workload)
            driver.voted, driver.vote_heights, driver.results = [("yPayee", Decimal(1))], [4100], {}
            driver.tally, driver.events = {"superblocks": 0}, unittest.mock.Mock()
            driver.rust_ids, driver.not_run = {rust: "reg3"}, {"rust_triggers": "unseen"}
            def trigger(owner, votes):
                return {"SigningMasternode": owner, "AbsoluteYesCount": votes, "DataString": json.dumps({
                    "event_block_height": 4200, "payment_addresses": "yPayee", "payment_amounts": "1.00000000"})}
            replies = {"gobject": {"t" * 64: trigger("c-0", 9),
                                   **{f"{n:064}": trigger("d-0", votes) for n, votes in enumerate(rivals)}},
                       "getrawtransaction": {"vout": [{"scriptPubKey": {"address": "yPayee"}, "value": amount}]},
                       "protx": [{"collateralHash": "c", "collateralIndex": 0, "proTxHash": creator},
                                 {"collateralHash": "d", "collateralIndex": 0, "proTxHash": core}]}
            with self.subTest(creator=creator[0], amount=amount, rivals=rivals), \
                    patch.object(driver, "data", side_effect=lambda *a: replies[a[0]]):
                driver.superblock({"height": 4200, "tx": ["cb"]})
                self.assertEqual(driver.results.get("rust_triggers"), [
                    {"slot": "reg3", "pro_tx": rust, "height": 4200, "trigger_hash": "t" * 64}] if seen else None)
                self.assertEqual("rust_triggers" in driver.not_run, not seen)
        driver, _ = self.mixer([{"mix0": [(rust, "QUEUE")], "mix1": [(core, "QUEUE")]}] + [{}] * 3)
        driver.rust_ids, driver.not_run = {rust: "reg3"}, {"rust_coordinators": "unseen"}
        meta = iter([(0, 5), (1, 5), (1, 5), (1, 9)])
        def data(*args, slot="node0"):
            if args[0] == "getpeerinfo":
                return []
            count, queue = next(meta)
            return [{"proTxHash": p, "metaInfo": {"mixingTxCount": n, "lastDSQ": queue}} for p, n in ((rust, count), (core, 1))]
        driver.data = data
        driver.mixing()
        self.assertEqual(driver.not_run, {"rust_coordinators": "unseen"})
        for _ in range(3):
            driver.mixing()
        self.assertEqual(driver.results["rust_coordinators"], [{"slot": "reg3", "pro_tx": rust, "queue": q} for q in (5, 9)])
        self.assertEqual(driver.not_run, {})

    def test_mixer_frees_only_its_idle_masternode_connections(self):
        busy, idle = "a" * 64, "b" * 64
        driver, _ = self.mixer([{"mix0": [(idle, "QUEUE")], "mix1": [(busy, "QUEUE")]}])
        old, new = w.time.time() - 100, w.time.time()
        rows = [(1, busy, True, False, old), (2, idle, True, False, old), (3, idle, True, False, new),
                (4, idle, True, True, old), (5, None, False, False, old), (6, None, True, False, old),
                (7, None, True, False, old - 100)]
        driver.data = lambda *args, slot="node0": [] if slot == "node0" else [
            {"id": n, "verified_proregtx_hash": pro, "masternode": mn, "inbound": inbound, "conntime": at}
            for n, pro, mn, inbound, at in rows]
        closed = []
        def rpc(*args, slot, once=False):
            closed.append((slot, args))
            raise subprocess.CalledProcessError(1, "gone")
        driver.rpc = rpc
        driver.mixing()
        self.assertEqual(closed, [(w.gen.MIXER, ("disconnectnode", "", n)) for n in "27"])

    def test_quorum_guard(self):
        ids = {s: s for s in [*(f"evo{i}" for i in range(9)), "reg0"]}
        w.quorum_guard(set(ids), ids, "reg0")
        with self.assertRaisesRegex(ValueError, "llmq_devnet_platform"):
            w.quorum_guard(set(ids), ids, "evo0")
        with self.assertRaisesRegex(ValueError, "llmq_devnet$"):
            w.quorum_guard(set(list(ids)[:7]), ids, "evo0")
        with self.assertRaisesRegex(ValueError, "below its quorum minimum"):
            committee = {"reg0", *(f"evo{i}" for i in range(6))}
            w.quorum_guard(set(ids), ids, "reg0", [("llmq_devnet", committee)])
        with self.assertRaisesRegex(ValueError, "not a valid member"):
            w.quorum_guard(set(), ids, "evo0")

    def test_gates(self):
        for name in ("v24", "evo_shares"):
            self.assertEqual(w.deployment_gate({}, name), name + " not active")
            self.assertEqual(w.deployment_gate({name: {"active": False}}, name), name + " not active")
            self.assertIsNone(w.deployment_gate({name: {"active": True}}, name))
        self.assertEqual(set(w.RUST_GATES.values()), {"gov: no rdashd", "cj: no rdashd"})

    def test_capability_gates(self):
        sporks = {"SPORK_2_INSTANTSEND_ENABLED": True}
        qs = {"llmq_devnet_dip0024": ["q"], "llmq_devnet_platform": ["p"]}
        active = {n: {"active": True} for n in ("v20", "withdrawals")}
        self.assertEqual(w.capability_gates(active, qs, sporks, True, True), {})
        self.assertEqual(w.capability_gates({}, {}, {}, False, False), {
            "instantlocks": "InstantSend spork 2 inactive", "coinjoin": "Core wallet CoinJoin disabled",
            "proposals": "Core governance unavailable", "votes": "Core governance unavailable",
            "asset_lock": "v20 not active", "asset_unlock": "v20 not active"})
        gated = w.capability_gates(active, {}, sporks, True, True)
        self.assertEqual(gated, {"instantlocks": "no active dip0024 quorum",
                                 "asset_unlock": "no active platform quorum"})
        self.assertEqual(w.capability_gates({"v20": active["v20"]}, qs, sporks, True, True),
                         {"asset_unlock": "withdrawals not active"})

    def test_chaos_action_skipped_when_the_host_stays_loaded(self):
        class Loaded:
            def __init__(self, state, fault):
                pass

            def prepare(self):
                raise w.chaos.NoHeadroom("timeout waiting for headroom")

            def execute(self):
                raise AssertionError("executed without headroom")

        class Stream:
            def __init__(self):
                self.kinds = []

            def mark(self, label):
                self.kinds.append("Mark")
                return 1

            def write(self, kind, **fields):
                self.kinds.append(kind)

        driver = w.Workload.__new__(w.Workload)
        driver.state, driver.not_run, driver.rows = {}, {}, ["reg0"]
        driver.results = {"chaos": []}
        driver.events = Stream()
        with patch.object(w.chaos, "Executor", Loaded):
            driver.fault(w.chaos.Fault(7, "kill", "reg3", "reg4", 60))
        self.assertEqual(driver.results["chaos"], [])
        self.assertEqual(driver.results["chaos_skipped"],
                         [{"id": "kill-7", "action": "kill", "slot": "reg3", "reason": "timeout waiting for headroom"}])
        self.assertEqual(driver.events.kinds, [])

    def test_events(self):
        records = {"IsReq": {"txid": "a"*64}, "IsSeen": {"node": "reg0", "txid": "a"*64},
                   "CjSession": {"wallet": "mix0", "coordinator_pro_tx": "a"*64, "outcome": "QUEUE"},
                   "Chaos": {"id": "test", "action": "kill", "targets": ["reg0"], "start_seq": 7, "end_seq": 9},
                   "Superblock": {"height": 4200, "trigger_hash": "a"*64, "creator_pro_tx": "b"*64, "paid": True}}
        stream = w.Events.__new__(w.Events)
        reader, stream.fd = os.pipe()
        stream.pipe_buf = os.fpathconf(reader, "PC_PIPE_BUF")
        stream.source = io.BytesIO(b'{"kind":"Mark","label":"foo","seq":42}\n')
        with os.fdopen(reader, "rb") as received:
            self.assertEqual(stream.mark("foo"), 42)
            for kind, data in records.items():
                stream.write(kind, **data)
            stream.close()
            self.assertEqual(json.loads(received.readline()), {"kind": "Mark", "label": "foo"})
            self.assertEqual([json.loads(line) for line in received], [{"kind": k, **v} for k,v in records.items()])

    def test_deferred_confirmation_updates_binding_only_at_inclusion(self):
        driver = w.Workload.__new__(w.Workload)
        driver.registrations = {"reg0": "old"}
        driver.bindings = {"reg0": {"pro_tx": "old", "from_seq": 5}}
        driver.rows, driver.rust_ids = {"reg0": {"runs": "rust"}}, {"old": "reg0"}
        driver.pending = [("replacement", ("protx_register",), "reg0")]
        driver.awaiting_locks = {}
        driver.results = {"transactions": []}
        driver.tally = {"protx_register": 0}
        with patch.object(driver, "binding") as binding:
            driver.confirmed({"tx": ["cb"], "height": 2641})
            binding.assert_not_called()
            self.assertEqual(driver.registrations["reg0"], "old")
            driver.confirmed({"tx": ["cb", "replacement"], "height": 2645})
            binding.assert_called_once_with("reg0", 2645)
            self.assertEqual(driver.registrations["reg0"], "replacement")
            self.assertEqual(driver.results["re_registrations"][0] | {"new_from_seq": None}, {
                "slot": "reg0", "old_pro_tx": "old", "old_from_seq": 5, "new_pro_tx": "replacement",
                "height": 2645, "new_from_seq": None})
            self.assertEqual(driver.tally["protx_register"], 1)
            self.assertEqual(driver.rust_ids, {"old": "reg0", "replacement": "reg0"})
            self.assertFalse(driver.pending)

    def test_binding_uses_acknowledged_seq_and_plan(self):
        driver = w.Workload.__new__(w.Workload)
        driver.registrations = {"reg0": "a"*64}
        driver.rows = {"reg0": {"label": "rust", "runs": "dashd"}}
        driver.exe_hash = {"dashd": "b"*64, "rust": None}
        driver.bindings = {}
        with patch.object(driver, "events", create=True) as events:
            events.mark.return_value = 42
            driver.binding("reg0", 13)
            events.write.assert_called_once_with("Binding", slot="reg0", pro_tx="a"*64, label="rust",
                                                 runs="dashd", exe_sha256="b"*64, from_height=13, from_seq=42)
        self.assertEqual(driver.bindings["reg0"], {"pro_tx": "a"*64, "from_height": 13, "from_seq": 42})

    def test_rust_binding_names_rdashd(self):
        driver = w.Workload.__new__(w.Workload)
        driver.registrations = {"reg0": "a"*64, "reg10": "e"*64}
        driver.rows = {"reg0": {"label": "rust", "runs": "rust"}, "reg10": {"label": "dashd", "runs": "dashd"}}
        driver.exe_hash = {"dashd": "b"*64, "rust": "d"*64}
        driver.bindings = {}
        with patch.object(driver, "events", create=True) as events:
            events.mark.return_value = 7
            driver.binding("reg0", 400)
            driver.binding("reg10", 400)
        rows = [c.kwargs for c in events.write.call_args_list]
        self.assertEqual([(r["slot"], r["runs"], r["exe_sha256"]) for r in rows],
                         [("reg0", "rust", "d"*64), ("reg10", "dashd", "b"*64)])

    def test_setup_reads_both_executables(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = w.Workload.__new__(w.Workload)
            driver.directory = Path(tmp)
            for rdashd, expected in (({"sha256": "d"*64, "version": "v"}, "d"*64), (None, None)):
                (driver.directory / "nodes.json").write_text(json.dumps(
                    {"run": {"binaries": {"dashd": {"sha256": "b"*64}, "rdashd": rdashd}}}))
                driver.registrations, driver.mixers, driver.not_run = {}, [], {"coinjoin": "off"}
                driver.diagnose_coinjoin = False
                driver.wallet = lambda *a, name="seed": "true"
                driver.setup()
                self.assertEqual(driver.exe_hash, {"dashd": "b"*64, "rust": expected})

    def test_setup_replays_the_bootstrap_events_before_its_own_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = w.Workload.__new__(w.Workload)
            driver.directory = Path(tmp)
            (driver.directory / "nodes.json").write_text(json.dumps(
                {"run": {"binaries": {"dashd": {"sha256": "b"*64}, "rdashd": None}}}))
            driver.registrations, driver.mixers, driver.not_run = {"reg0": "a"*64}, [], {"coinjoin": "off"}
            driver.diagnose_coinjoin = False
            driver.wallet = lambda *a, name="seed": "true"
            driver.initial = 2700
            driver.deferred_events = [["binding", "reg0", 177], ["pacing", 384, [101, 105, 107]],
                                      ["pacing_stop", 444, [101, 105, 107]]]
            order = []
            driver.binding = lambda slot, height: order.append(("binding", slot, height))
            driver.pacing = lambda height, types: order.append(("pacing", height, types))
            driver.pacing_stop = lambda height, types: order.append(("pacing_stop", height, types))
            driver.setup()
        self.assertEqual(order, [("binding", "reg0", 177), ("pacing", 384, [101, 105, 107]),
                                 ("pacing_stop", 444, [101, 105, 107]), ("binding", "reg0", 2700)])

    def test_rust_gates_follow_rdashd_and_caps(self):
        core = {"caps": ["mn", "qdata"], "slots": [{"runs": "dashd"}]}
        rust = {"caps": ["mn", "qdata", "dkg"], "slots": [{"runs": "dashd"}, {"runs": "rust"}]}
        self.assertEqual(w.rust_gates(core), w.RUST_GATES)
        self.assertEqual(w.rust_gates(rust), {"rust_triggers": "gov: cap off", "rust_coordinators": "cj: cap off"})
        self.assertEqual(w.rust_gates({**rust, "caps": ["mn", "dkg", "gov", "cj"]}),
                         {"rust_triggers": "gov: no superblock paid from an rdashd trigger",
                          "rust_coordinators": "cj: no CoinJoin mix by an rdashd coordinator"})

    def test_rolling_fault_marks_its_reason(self):
        for runs, reason in (("dashd", w.chaos.ROLLING), ("rust", w.chaos.ROLLING_SWAP)):
            driver = w.Workload.__new__(w.Workload)
            driver.state = {"runs": {"node0": "dashd", "reg0": runs}}
            driver.not_run, driver.results = {}, {"chaos": []}
            with patch.object(driver, "events", create=True) as events, \
                    patch.object(w.chaos, "Executor", side_effect=AssertionError("rolling ran an executor")):
                driver.fault(w.chaos.Fault(1, "rolling", "reg0", "reg1", 60))
            self.assertEqual(driver.not_run["rolling"], reason)
            events.mark.assert_called_once_with(reason)
            self.assertEqual(driver.results["chaos"], [])

    def test_soak_exemptions_are_not_called_vacuous(self):
        driver = w.Workload.__new__(w.Workload)
        driver.results = {"chaos": [], "judge": {"run_kind": "soak"}}
        driver.record_exemptions({"gate": "rehearsal", "criteria": [{"criterion": "C1", "exemptions": []}]})
        self.assertNotIn("exemptions_note", driver.results)

    def test_asset_payloads(self):
        coin = {"txid": "12"*32, "vout": 1, "amount": 3}
        script = bytes.fromhex("76a914" + "11"*20 + "88ac")
        lock = w.asset_lock(coin, script, 10**8)
        self.assertEqual(lock[:5].hex(), "0300080001")
        self.assertTrue(lock.endswith(w.field(b"\x01\x01" + w.txout(10**8, script))))
        unlock = w.asset_unlock(19, 2648, "ab"*32, script, b"\xcd"*96)
        self.assertEqual(unlock[:6].hex(), "030009000001")
        self.assertTrue(unlock.endswith(b"\xab"*32 + b"\xcd"*96))

    def test_fault_checks_seq_order_and_partition_targets(self):
        class StubExec:
            def __init__(self, state, fault):
                pass
            def prepare(self):
                return {"slot": "reg1", "addnode": "reg2", "ip": "11.1.2.12", "mode": "onetry"}
            def execute(self):
                return {"ok": True}

        written = []
        seqs = iter([10, 11, 15, 20, 21, 21])
        events = type("E", (), {
            "mark": lambda self, label: next(seqs),
            "write": lambda self, kind, **fields: written.append((kind, fields)),
        })()
        driver = w.Workload.__new__(w.Workload)
        driver.state, driver.not_run = {}, {}
        driver.rows = {s: {"label": "dashd"} for s in ("node0", "reg1", "reg2", "reg3")}
        driver.results = {"chaos": []}
        driver.events = events
        part = w.chaos.Fault(9, "partition", "reg1", "reg2", 60)
        with patch.object(w.chaos, "Executor", StubExec):
            driver.fault(part)
            self.assertEqual(written[-1][0], "Chaos")
            self.assertEqual(written[-1][1]["targets"], ["reg1", "reg2"])
            with self.assertRaisesRegex(ValueError, "start_seq"):
                driver.fault(part)
        self.assertEqual(len(written), 1)

    def test_fault_marks_setup_before_start_seq(self):
        class StubExec:
            def __init__(self, state, fault):
                pass
            def prepare(self):
                return {"slot": "reg1", "addnode": "reg2", "ip": "11.1.2.12", "mode": "onetry"}
            def execute(self):
                return {"ok": True}

        labels = []
        def mark(_, label):
            labels.append(label)
            return len(labels)
        events = type("E", (), {"mark": mark, "write": lambda self, kind, **fields: None})()
        driver = w.Workload.__new__(w.Workload)
        driver.state, driver.not_run = {}, {}
        driver.rows = {s: {"label": "dashd"} for s in ("node0", "reg1", "reg2")}
        driver.results = {"chaos": []}
        driver.events = events
        with patch.object(w.chaos, "Executor", StubExec):
            driver.fault(w.chaos.Fault(9, "partition", "reg1", "reg2", 60))
        self.assertEqual([l.split("/", 1)[1].split(" ", 1)[0] for l in labels], ["setup", "start", "end"])
        result = driver.results["chaos"][-1]
        self.assertLess(result["setup"]["seq"], result["start_seq"])

    def test_exemptions_matching_and_rehearsal_vacuous_note(self):
        driver = w.Workload.__new__(w.Workload)
        driver.results = {"chaos": [{"id": "kill-1"}, {"id": "kill-145"}]}
        report = {
            "gate": "rehearsal",
            "criteria": [
                {"criterion": "C1", "exemptions": ["reg0: chaos kill-145", "reg1: chaos kill-1"]},
                {"criterion": "C2", "exemptions": []},
            ],
        }
        driver.record_exemptions(report)
        self.assertEqual(driver.results["chaos"][0]["exemptions"], ["reg1: chaos kill-1"])
        self.assertEqual(driver.results["chaos"][1]["exemptions"], ["reg0: chaos kill-145"])
        self.assertIn("rehearsal", driver.results.get("exemptions_note", ""))
        self.assertIn("vacuous", driver.results.get("exemptions_note", ""))

    def test_superblock_records_empty_heights_and_requires_all_eligible_paid(self):
        driver = w.Workload.__new__(w.Workload)
        driver.voted = [("yPayee", Decimal(1))]
        driver.vote_heights = [4100]
        driver.results = {}
        driver.tally = {"superblocks": 0}
        driver.rust_ids = {}
        driver.events = unittest.mock.Mock()
        triggers = {
            4200: {"t" * 64: {"DataString": json.dumps({"event_block_height": 4200,
                              "payment_addresses": "yPayee", "payment_amounts": "1.00000000"}),
                              "SigningMasternode": "c-0", "AbsoluteYesCount": 9}},
            4224: {},
        }
        current = [4200]
        def data(*args):
            if args[0] == "gobject":
                return triggers[current[0]]
            if args[0] == "getrawtransaction":
                return {"vout": [{"scriptPubKey": {"address": "yPayee"}, "value": 1.0}]}
            return [{"collateralHash": "c", "collateralIndex": 0, "proTxHash": "p" * 64}]
        with patch.object(driver, "data", side_effect=data):
            driver.superblock({"height": 4200, "tx": ["cb"]})
            current[0] = 4224
            driver.superblock({"height": 4224, "tx": ["cb"]})
        self.assertEqual(driver.results["superblock_heights"], [
            {"height": 4200, "triggers": 1, "paid": True, "voted_proposals": 1, "matured_votes": 1},
            {"height": 4224, "triggers": 0, "paid": False, "voted_proposals": 1, "matured_votes": 1},
        ])
        with self.assertRaisesRegex(ValueError, "unpaid superblock heights"):
            driver.check_superblocks(4200)
        self.assertEqual(driver.results["unpaid_superblock_heights"], {"count": 1, "heights": [4224]})

    def test_superblock_vote_inside_maturity_window_is_not_eligible(self):
        driver = w.Workload.__new__(w.Workload)
        driver.voted = [("yPayee", Decimal(1))]
        driver.vote_heights = [4200 - w.SUPERBLOCK_MATURITY + 3]
        driver.results = {}
        driver.tally = {"superblocks": 0}
        driver.rust_ids = {}
        driver.events = unittest.mock.Mock()
        triggers = {
            4200: {},
            4224: {"t" * 64: {"DataString": json.dumps({"event_block_height": 4224,
                              "payment_addresses": "yPayee", "payment_amounts": "1.00000000"}),
                              "SigningMasternode": "c-0", "AbsoluteYesCount": 9}},
            4248: {"u" * 64: {"DataString": json.dumps({"event_block_height": 4248,
                              "payment_addresses": "yPayee", "payment_amounts": "1.00000000"}),
                              "SigningMasternode": "c-0", "AbsoluteYesCount": 9}},
        }
        current = [4200]
        def data(*args):
            if args[0] == "gobject":
                return triggers[current[0]]
            if args[0] == "getrawtransaction":
                return {"vout": [{"scriptPubKey": {"address": "yPayee"}, "value": 1.0}]}
            return [{"collateralHash": "c", "collateralIndex": 0, "proTxHash": "p" * 64}]
        with patch.object(driver, "data", side_effect=data):
            for h in (4200, 4224, 4248):
                current[0] = h
                driver.superblock({"height": h, "tx": ["cb"]})
        self.assertEqual([r["matured_votes"] for r in driver.results["superblock_heights"]], [0, 1, 1])
        driver.check_superblocks(4200)
        self.assertNotIn("unpaid_superblock_heights", driver.results)

    def test_poll_locks_uses_instantlock_internal(self):
        driver = w.Workload.__new__(w.Workload)
        driver.awaiting_locks = {"tx1": {"reg0", "reg1"}}
        driver.tally = {"instantlocks": 0}
        driver.events = unittest.mock.Mock()
        driver.each = lambda slots, fn: {s: fn(s) for s in slots}
        replies = {
            "reg0": {"instantlock": True, "instantlock_internal": False},
            "reg1": {"instantlock": True, "instantlock_internal": True},
        }
        driver.data = lambda *a, slot="node0": replies[slot]
        driver.poll_locks()
        self.assertEqual(driver.tally["instantlocks"], 1)
        self.assertEqual(driver.awaiting_locks, {"tx1": {"reg0"}})
        driver.events.write.assert_called_once_with("IsSeen", node="reg1", txid="tx1")

    def test_signing_derived_from_gen_quorums(self):
        expected = {q[0]: (q[5], q[9], q[8]) for q in w.gen.QUORUMS if q[0] in w.bootstrap.SIZES}
        self.assertEqual(w.SIGNING, expected)

    def test_verdict_records_skipped_under_48_blocks(self):
        driver = w.Workload.__new__(w.Workload)
        driver.results = {"planned_blocks": 12}
        driver.verdict()
        self.assertEqual(driver.results["verdict"], "skipped (<48 blocks)")

    def test_emission_paths_match_contract_rs(self):
        contract = (Path(__file__).resolve().parents[3] / "dash-testkit/src/mixnet/contract.rs").read_text()
        fields_of = {}
        for name in ("IsReq", "IsSeen", "CjSession", "Superblock", "Chaos", "Binding", "Mark"):
            m = re.search(rf"pub struct {name}\s*\{{(.*?)\}}", contract, re.S)
            self.assertIsNotNone(m, name)
            fields_of[name] = set(re.findall(r"pub (\w+):", m.group(1)))

        emitted = []
        seqs = iter(range(1, 50))
        events = type("E", (), {
            "mark": lambda self, label: (emitted.append(("Mark", {"label": label})) or next(seqs)),
            "write": lambda self, kind, **fields: emitted.append((kind, fields)),
        })()
        driver = w.Workload.__new__(w.Workload)
        driver.rust_ids = {}
        driver.events = events
        driver.state = {}
        driver.not_run = {}
        driver.rows = {"reg0": {"label": "dashd", "runs": "dashd"}, "reg1": {"label": "dashd", "runs": "dashd"}}
        driver.registrations = {"reg0": "a" * 64}
        driver.exe_hash = {"dashd": "b" * 64, "rust": None}
        driver.bindings = {}
        driver.pending = []
        driver.awaiting_locks = {}
        driver.sessions = {}
        driver.mixers = ["mix0"]
        driver.voted = [("yPayee", Decimal(1))]
        driver.vote_heights = [4100]
        driver.tally = dict.fromkeys(w.KINDS, 0)
        driver.results = {"chaos": []}
        driver.each = lambda slots, fn: {s: fn(s) for s in slots}
        driver.wallet = lambda *a, name="seed": (
            "c" * 64 if a[0] == "sendtoaddress"
            else json.dumps({"running": True, "queue_size": 1, "sessions": []})
        )
        driver.binding("reg0", 10)
        driver.paid("yDest", 1)
        driver.data = lambda *a, slot="node0": {"instantlock_internal": True}
        driver.poll_locks()
        driver.sessions[("mix0", "d" * 64, "1.0", 0)] = ["QUEUE"]
        driver.data = lambda *a, slot="node0": []
        driver.mixing()
        sb_data = {"DataString": json.dumps({"event_block_height": 4200, "payment_addresses": "yPayee",
                                             "payment_amounts": "1.00000000"}), "SigningMasternode": "c-0", "AbsoluteYesCount": 9}
        sb_replies = {"gobject": {"e" * 64: sb_data},
                      "getrawtransaction": {"vout": [{"scriptPubKey": {"address": "yPayee"}, "value": 1.0}]},
                      "protx": [{"collateralHash": "c", "collateralIndex": 0, "proTxHash": "f" * 64}]}
        driver.data = lambda *a, slot="node0": sb_replies[a[0]]
        driver.superblock({"height": 4200, "tx": ["cb"]})
        class StubExec:
            def __init__(self, state, fault): pass
            def prepare(self): return None
            def execute(self): return {}
        with patch.object(w.chaos, "Executor", StubExec):
            driver.fault(w.chaos.Fault(1, "kill", "reg0", "reg1", 60))
        seen_kinds = {k for k, _ in emitted}
        self.assertEqual(seen_kinds, set(fields_of))
        for kind, payload in emitted:
            self.assertEqual(set(payload), fields_of[kind], kind)


if __name__ == "__main__":
    unittest.main()
