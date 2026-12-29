"""Run with python3 -I -B contrib/node/devnet/test_bootstrap.py."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap as b
import gen
import lifecycle


class BootstrapTests(unittest.TestCase):
    def test_derivation_and_retry(self):
        seed = bytes(range(32))
        material = seed + b"reg0"
        first = hashlib.sha256(material).hexdigest()
        second = hashlib.sha256(material + bytes.fromhex("00000001")).hexdigest()
        accept = Mock(side_effect=[None, "public"])
        self.assertEqual(b.operator(seed, "reg0", accept), (second, "public", 1))
        self.assertEqual([c.args[0] for c in accept.call_args_list], [first, second])
        self.assertEqual(b.operator(seed, "reg0", lambda _: "pub"), (first, "pub", 0))
        self.assertNotEqual(b.operator(seed, "reg1", lambda _: "pub")[0], first)

    def test_harness_glibc(self):
        with patch.object(gen, "output", return_value="GLIBC_2.9 GLIBC_2.39"):
            gen.check_harness_glibc(Path("watch"))
        with patch.object(gen, "output", return_value="GLIBC_2.39 GLIBC_2.40"):
            with self.assertRaisesRegex(ValueError, "requires glibc 2.40"):
                gen.check_harness_glibc(Path("watch"))

    def test_harness_starts_between_connectivity_and_mining(self):
        slots = {"node0": "11.1.2.10", "reg0": "11.1.2.11"}
        calls = []

        def rpc(state, slot, method, *args):
            calls.append((slot, method))
            if method == "getpeerinfo":
                peer = slots["reg0" if slot == "node0" else "node0"]
                return json.dumps([{"addr": peer + ":19799", "version": 1}])
            if method == "getnetworkinfo":
                return json.dumps({"localaddresses": [{"address": slots[slot], "port": gen.P2P}]})
            return {"getblockcount": "1", "-named": "{}", "getnewaddress": "miner",
                    "generatetoaddress": '["b2","b3","b4"]', "getbestblockhash": "b4",
                    "getblockchaininfo": '{"chain":"devnet-test"}'}[method]

        with tempfile.TemporaryDirectory() as tmp, patch.object(lifecycle, "rpc", rpc), \
                patch.object(lifecycle, "start_harness", side_effect=lambda *_: calls.append(("harness", "start"))), \
                patch.object(lifecycle, "install_neighbours", side_effect=lambda _, why: calls.append(("neighbours", why))):
            lifecycle.check_peering({"run_dir": tmp, "slots": slots, "harness": True})
            peers = json.loads((Path(tmp) / "peering.json").read_text())["peers_after_harness"]
            self.assertEqual(peers, [slots["reg0"]])
        self.assertEqual(calls[0], ("neighbours", "up"))
        start = calls.index(("harness", "start"))
        for slot in slots:
            self.assertIn((slot, "getpeerinfo"), calls[:start])
            self.assertIn((slot, "getnetworkinfo"), calls[:start])
        self.assertLess(calls.index(("node0", "getpeerinfo"), start),
                        calls.index(("node0", "generatetoaddress")))

    def test_whole_chain_coverage(self):
        b.check_coverage([1, 2, 3, 4, 5], 5)
        for heights in ([], [4, 5], [1, 3, 4, 5], [1, 2, 2, 3, 4, 5], [1, 2, 3, 4]):
            with self.subTest(heights=heights), self.assertRaisesRegex(ValueError, "every height"):
                b.check_coverage(heights, 5)

    def test_funding(self):
        self.assertEqual(b.COLLATERAL, 68000)
        self.assertEqual(b.funding_height(7, gen.CONSENSUS), 176)
        with self.assertRaisesRegex(ValueError, "window"):
            b.funding_height(7, {**gen.CONSENSUS, "highsubsidyblocks": 175})

    def test_ready_before_sporks(self):
        registrations = {s: s + "-hash" for s in b.SLOTS}
        rows = {s: {"state": "READY", "proTxHash": h} for s, h in registrations.items()}
        b.ready_guard(rows, registrations)
        driver = object.__new__(b.Bootstrap)
        driver.registrations = registrations
        driver.rpc = Mock()
        for bad in ({}, {**rows, "reg3": {"state": "WAITING_FOR_PROTX"}},
                    {**rows, "evo2": rows["evo1"]}):
            driver.records = {"steps": {"ready": bad}}
            with self.assertRaisesRegex(ValueError, "READY"):
                driver.sporks()
            driver.rpc.assert_not_called()

    def test_consensus_state_and_confs(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            values = {"highsubsidyblocks": 154, "highsubsidyfactor": 900, "minimumdifficultyblocks": 1500}
            state = gen.state_for(gen.network("11.2.3.0/24"), {"node0": "dashd", "evo0": "dashd"},
                                  "x", dest, "a" * 32, values, {"git_head": "a" * 40,
                                  "mixnet-watch": "b" * 64, "mixnet-judge": "c" * 64})
            gen.write_json(dest / "state.json", state)
            self.assertEqual(lifecycle.state_at(dest)["consensus"], values)
            for slot in state["slots"]:
                conf = gen.config(state, slot, "u", "p").splitlines()
                for k, v in values.items():
                    self.assertEqual(conf.count(f"{k}={v}"), 1)
            service = gen.compose_for(state)["services"]["harness"]
            self.assertEqual(service["networks"]["devnet"]["ipv4_address"], "11.2.3.2")
            self.assertEqual(service["labels"], gen.labels(state))
            self.assertIn("profiles", service)
            for value in (0, -1, True, 2**31):
                with self.assertRaisesRegex(ValueError, "settings"):
                    gen.state_for(gen.network("11.2.3.0/24"), {}, "x", dest, "a" * 32,
                                  {**values, "highsubsidyfactor": value})

    def test_mnhf_serialization(self):
        self.assertEqual(b.hash256(b"\x04mnhf" + (28).to_bytes(8, "little")),
                         "a0eee872d7d3170dd20d5c5e8380c92b3aa887da5f63d8033289fafa35a90691")
        quorum = bytes(range(32))
        tx = b.mnhf_tx(14, quorum.hex(), bytes(96))
        self.assertEqual(tx[:13].hex(), "0300070000000000000082010e")
        self.assertEqual(tx[13:45], quorum[::-1])
        self.assertEqual(tx[45:], bytes(96))

    def test_down_passes_rehearsal_profile_for_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp).resolve()
            state = gen.state_for(gen.network("11.2.3.0/24"), {"node0": "dashd"}, "x", dest, "a" * 32,
                                  harness={"git_head": "a" * 40, "mixnet-watch": "b" * 64, "mixnet-judge": "c" * 64})
            commands = []
            current = {"container": ["c1"], "network": [], "volume": [], "image": []}
            with patch.object(lifecycle, "inventory", return_value=current), \
                    patch.object(lifecycle, "objects", return_value=[]), \
                    patch.object(lifecycle, "route_for", return_value=""), \
                    patch.object(lifecycle, "verify"), \
                    patch.object(lifecycle.subprocess, "run", side_effect=lambda cmd, **k: commands.append(cmd)):
                lifecycle.down(state, force=True)
            compose = next(cmd for cmd in commands if cmd[:2] == ["docker", "compose"])
            down_idx = compose.index("down")
            self.assertEqual(compose[down_idx - 2:down_idx], ["--profile", "rehearsal"])

    def test_inspect_block_rejects_gap_and_fork(self):
        driver = object.__new__(b.Bootstrap)
        driver.scanned = -1
        driver.registrations = {}
        driver.commitments = b.Commitments()
        driver.signals = {}
        driver.inspect_block({"height": 0, "hash": "h0", "tx": []})
        driver.inspect_block({"height": 1, "hash": "h1", "previousblockhash": "h0", "tx": []})
        with self.assertRaisesRegex(ValueError, "gap or fork at 3"):
            driver.inspect_block({"height": 3, "hash": "h3", "previousblockhash": "h1", "tx": []})
        with self.assertRaisesRegex(ValueError, "gap or fork at 2"):
            driver.inspect_block({"height": 2, "hash": "h2", "previousblockhash": "wrong", "tx": []})

    def test_start_harness_watermark_and_early_exit(self):
        for case, setup_obs, pattern in (
            ("height_4", lambda d: (d / "obs.jsonl").write_text('{"kind":"Watermark","height":4}\n'),
             "watcher missed devnet height 1"),
            ("watch_exit", lambda d: (d / "watch.exit").write_text("1\n"),
             "watcher exited before mining"),
            ("height_1", lambda d: (d / "obs.jsonl").write_text('{"kind":"Watermark","height":1}\n'), None),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp)
                obs = dest / "observations"
                obs.mkdir()
                (dest / "nodes.json").write_text(json.dumps({"coinbase": {}}))
                setup_obs(obs)
                state = {"run_dir": str(dest), "project": "o12b-devnet-" + "a" * 32}
                with patch.object(os, "mkfifo") as mkfifo, \
                        patch.object(lifecycle, "headroom"), \
                        patch.object(lifecycle, "docker"), \
                        patch.object(lifecycle, "install_neighbours"):
                    if pattern:
                        with self.assertRaisesRegex(ValueError, pattern):
                            lifecycle.start_harness(state, "miner-addr")
                    else:
                        lifecycle.start_harness(state, "miner-addr")
                        self.assertEqual(json.loads((dest / "nodes.json").read_text())["coinbase"],
                                         {"miner-addr": "node0"})
                    mkfifo.assert_called_once_with(obs / "watch.events", mode=0o600)


class RunKindTests(unittest.TestCase):
    def driver(self, tmp, runs, run_kind, rdashd):
        driver = object.__new__(b.Bootstrap)
        driver.directory = Path(tmp)
        driver.state = {"runs": {"node0": "dashd", "reg0": runs}}
        driver.records = {}
        rust = {"sha256": "d" * 64, "version": "v"} if rdashd else None
        (driver.directory / "nodes.json").write_text(json.dumps({"run_id": "e" * 32, "run": {
            "run_kind": run_kind, "context": "devnet", "preset": "devnet", "caps": ["mn", "qdata", "dkg"],
            "host": {"nproc": 1}, "clock": {"source": "monotonic", "offset_ms": 0},
            "binaries": {"dashd": {"sha256": "c" * 64, "version": "24.0.0"}, "rdashd": rust}}}))
        return driver

    def run_record(self, driver, **changes):
        nodes = json.loads((driver.directory / "nodes.json").read_text())
        return {"v": 1, "run": nodes["run_id"], "seq": 1, "src": "watch", "kind": "Run", **nodes["run"], **changes}

    def judged(self, driver, run_record, output):
        obs = driver.directory / "observations"
        obs.mkdir()
        (obs / "watch.exit").write_text("0\n")
        driver.obs = obs / "obs.jsonl"
        driver.obs.write_text("".join(json.dumps(r) + "\n" for r in (
            run_record, {"kind": "Block", "height": 1}, {"kind": "Block", "height": 2})))
        driver.harness = "h"
        driver.height = lambda: 2
        return patch.object(b.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, ""))

    def test_run_kind_follows_rust_slots(self):
        for runs, run_kind, rdashd, ok in (
            ("dashd", "devnet-rehearsal", False, True),
            ("rust", "soak", True, True),
            ("rust", "devnet-rehearsal", True, False),
            ("rust", "soak", False, False),
            ("dashd", "soak", False, False),
            ("dashd", "devnet-rehearsal", True, False),
        ):
            with self.subTest(runs=runs, run_kind=run_kind, rdashd=rdashd), tempfile.TemporaryDirectory() as tmp:
                driver = self.driver(tmp, runs, run_kind, rdashd)
                if ok:
                    self.assertEqual(driver.run_kind(), run_kind)
                else:
                    with self.assertRaisesRegex(ValueError, "expected a"):
                        driver.run_kind()

    def criteria_output(self):
        criteria = [{"criterion": c, "verdict": {"status": "pass"} if c in ("C1", "C2") else
                     {"status": "not-run", "detail": "x"}, "exemptions": []} for c in ("C1", "C2", "C3", "C4", "C5", "C6")]
        return json.dumps({"report": {"passed": True, "criteria": criteria}})

    def test_judge_accepts_the_soak_run_and_records_criteria(self):
        for runs, run_kind, ok in (("rust", "soak", True), ("dashd", "devnet-rehearsal", True),
                                   ("rust", "devnet-rehearsal", False)):
            with self.subTest(run_kind=run_kind, runs=runs), tempfile.TemporaryDirectory() as tmp:
                driver = self.driver(tmp, runs, "soak" if runs == "rust" else "devnet-rehearsal", runs == "rust")
                with self.judged(driver, self.run_record(driver, run_kind=run_kind), self.criteria_output()) as run:
                    if not ok:
                        with self.assertRaisesRegex(ValueError, "wrong Run record"):
                            driver.judge(close_events=False)
                        continue
                    record = driver.judge(close_events=False)
                self.assertEqual(run.call_args.args[0][-2:], ["--gate", "rehearsal"])
                self.assertEqual(record["run_kind"], run_kind)
                self.assertEqual(record["criteria"]["C1"], {"status": "pass"})
                self.assertEqual(record["criteria"]["C4"]["status"], "not-run")

    def test_judge_validates_running_daemons_against_recording_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = self.driver(tmp, "rust", "soak", True)
            record = self.run_record(driver)
            path = driver.directory / "nodes.json"
            nodes = json.loads(path.read_text())
            nodes["run"]["binaries"]["release_dashd"] = {"sha256": "e" * 64, "version": "24.0.0"}
            gen.write_nodes(path, nodes)
            with self.judged(driver, record, self.criteria_output()):
                self.assertTrue(driver.judge(close_events=False)["passed"])

    def test_judge_refuses_a_run_record_that_differs_from_nodes_json(self):
        rust = {"sha256": "f" * 64, "version": "v"}
        for name, changes in (
            ("rdashd sha256", {"binaries": {"dashd": {"sha256": "c" * 64, "version": "24.0.0"}, "rdashd": rust}}),
            ("rdashd version", {"binaries": {"dashd": {"sha256": "c" * 64, "version": "24.0.0"},
                                             "rdashd": {"sha256": "d" * 64, "version": "w"}}}),
            ("dashd sha256", {"binaries": {"dashd": {"sha256": "f" * 64, "version": "24.0.0"},
                                           "rdashd": {"sha256": "d" * 64, "version": "v"}}}),
            ("run_id", {"run": "f" * 32}),
            ("missing run_id", {"run": None}),
            ("caps", {"caps": ["mn", "qdata"]}),
            ("preset", {"preset": "full"}),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                driver = self.driver(tmp, "rust", "soak", True)
                with self.judged(driver, self.run_record(driver, **changes), self.criteria_output()):
                    with self.assertRaisesRegex(ValueError, "wrong Run record"):
                        driver.judge(close_events=False)


class EventTests(unittest.TestCase):
    def driver(self, tmp):
        driver = object.__new__(b.Bootstrap)
        driver.directory = Path(tmp)
        driver.records = {}
        driver.bindings = {}
        driver.state = {"slots": {"node0": "11.1.2.10", "reg0": "11.1.2.11", "evo0": "11.1.2.12"}}
        driver.keys = {"reg0": {"public": "p0"}, "evo0": {"public": "p1", "node_id": "n", "p2p": 1, "https": 2}}
        driver.registrations = {}
        driver.address = "miner"
        (driver.directory / "plan.json").write_text(json.dumps({"slots": [
            {"slot": "node0", "label": "dashd", "runs": "dashd", "twin": False},
            {"slot": "reg0", "label": "rust", "runs": "rust", "twin": False},
            {"slot": "evo0", "label": "dashd", "runs": "dashd", "twin": False}]}))
        (driver.directory / "nodes.json").write_text(json.dumps({"run": {"binaries": {
            "dashd": {"sha256": "c" * 64, "version": "24.0.0"}, "rdashd": {"sha256": "d" * 64, "version": "v"}}}}))
        txids = iter(["a" * 64, "e" * 64])
        heights = {"a" * 64: 177, "e" * 64: 178}
        driver.rpc = lambda *a, **k: next(txids) if a[0] == "protx" else "address"
        driver.data = lambda method, sub, txid: {"confirmations": 2, "state": {
            "registeredHeight": heights[txid],
            "addresses": {"core_p2p": [driver.state["slots"]["reg0" if txid == "a" * 64 else "evo0"] + ":19799"]}}}
        driver.mine = lambda n: None
        return driver

    def open(self, driver):
        driver.obs = driver.directory / "observations/obs.jsonl"
        with patch.object(b, "Events") as events:
            driver.open_events()
        events.return_value.mark.side_effect = [41, 42]
        return events.return_value

    def test_registration_binds_each_slot_at_its_mined_height(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = self.driver(tmp)
            events = self.open(driver)
            rows = driver.register()
        self.assertEqual({s: r["height"] for s, r in rows.items()}, {"reg0": 177, "evo0": 178})
        self.assertEqual([c.args for c in events.mark.call_args_list], [("binding/reg0/177",), ("binding/evo0/178",)])
        self.assertEqual([(c.args, c.kwargs) for c in events.write.call_args_list], [
            (("Binding",), {"slot": "reg0", "pro_tx": "a" * 64, "label": "rust", "runs": "rust",
                            "exe_sha256": "d" * 64, "from_height": 177, "from_seq": 41}),
            (("Binding",), {"slot": "evo0", "pro_tx": "e" * 64, "label": "dashd", "runs": "dashd",
                            "exe_sha256": "c" * 64, "from_height": 178, "from_seq": 42})])
        self.assertNotIn("deferred_events", driver.records)

    def test_pacing_starts_with_the_first_paced_cycle(self):
        driver = object.__new__(b.Bootstrap)
        order = []
        driver.events = Mock()
        driver.events.write.side_effect = lambda kind, **f: order.append((kind, f))
        heights = iter([383, 444, 452])
        driver.height = lambda: next(heights)
        def cycle():
            order.append("cycle")
            return 384 if order.count("cycle") == 1 else 432
        driver.dkg_cycle = cycle
        driver.dkg_round = lambda: order.append("round")
        driver.mine = lambda n: order.append(("mine", n))
        driver.commitments = Mock()
        driver.commitments.report.return_value = {"finals": {}}
        driver.dkgs()
        types = [101, 105, 107]
        self.assertEqual(order, [("DkgPacing", {"from_height": 384, "llmq_types": types}), "cycle", "round",
                                 ("mine", 13), "cycle", ("mine", 8), ("DkgPacingStop", {"to_height": 452, "llmq_types": types})])

    def test_a_deferred_bootstrap_hands_its_events_to_the_workload(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = self.driver(tmp)
            driver.height = lambda: 383
            driver.register()
            driver.pacing(driver.height() + 1, b.PACED)
            driver.pacing_stop(444, b.PACED)
            deferred = driver.records["deferred_events"]
            types = [101, 105, 107]
            self.assertEqual(deferred, [["binding", "reg0", 177], ["binding", "evo0", 178], ["pacing", 384, types],
                                        ["pacing_stop", 444, types]])
            events = self.open(driver)
            driver.replay(json.loads(json.dumps(deferred)))
        self.assertEqual([(c.args[0], c.kwargs.get("from_height", c.kwargs.get("to_height")), c.kwargs.get("llmq_types"))
                          for c in events.write.call_args_list],
                         [("Binding", 177, None), ("Binding", 178, None), ("DkgPacing", 384, types),
                          ("DkgPacingStop", 444, types)])

    def test_judge_closes_the_bootstrap_event_stream(self):
        driver = object.__new__(b.Bootstrap)
        driver.obs = Path("/nonexistent/obs.jsonl")
        events = driver.events = Mock()
        with patch.object(b.life, "eventually", side_effect=ValueError("stop")), patch.object(b.os, "open") as opened:
            with self.assertRaisesRegex(ValueError, "stop"):
                driver.judge()
        events.close.assert_called_once_with()
        opened.assert_not_called()
        self.assertIsNone(driver.events)

    def test_events_open_after_the_watch_step_unless_deferred(self):
        for defer, opened in ((False, ["watch", "open"]), (True, ["watch"])):
            with self.subTest(defer=defer):
                driver = object.__new__(b.Bootstrap)
                driver.state = {"harness": {}}
                order = []
                driver.step = lambda name, fn: order.append(name) if name == "watch" else None
                driver.open_events = lambda: order.append("open")
                driver.run(defer)
                self.assertEqual(order, opened)


class DigestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.d = object.__new__(b.Bootstrap)
        self.d.directory = self.root
        self.d.obs = self.root / "observations/obs.jsonl"
        self.d.obs.parent.mkdir()
        self.d.state = gen.state_for(gen.network("11.2.3.0/24"), {"node0": "dashd", "reg0": "rust"},
                                     "dg", self.root, "a" * 32, harness={"git_head": "b" * 40,
                                     **dict.fromkeys(("mixnet-watch", "mixnet-judge", "dash-conformance"), "c" * 64)})
        self.d.harness = "watcher"
        self.d.scanned, self.d.last_hash = 19, "f" * 64
        self.d.records = {"steps": {"watch": {"first_watermark": 1}}}
        self.d.events = Mock()

    def test_copy_restart_wait_and_cleanup(self):
        d = self.d
        name = d.state["project"] + "-node0"
        for fail in (False, True):
            ops = []
            def docker(op, *args, **kwargs):
                ops.append((op, *args))
                if op == "cp":
                    copied = Path(args[1])
                    self.assertEqual((copied.parent, copied.stat().st_mode & 0o777), (self.root, 0o700))
                    if fail:
                        raise OSError("copy failed")
                return subprocess.CompletedProcess([], 0, stdout="Loaded best chain: hashBestChain=" + d.last_hash)
            with self.subTest(fail=fail), patch.object(b.life, "docker", docker), \
                    patch.object(b.gen, "output", side_effect=["0", "started"]), \
                    patch.object(b.life, "install_neighbours", side_effect=lambda *_: ops.append(("neighbours",))), \
                    patch.object(d, "extract_digest", side_effect=lambda *_: ops.append(("extract",))):
                if fail:
                    with self.assertRaisesRegex(OSError, "copy failed"):
                        d.digest("node0", 2, 19)
                else:
                    self.assertEqual(d.digest("node0", 2, 19), "equal")
                self.assertEqual([op[0] for op in ops],
                                 ["stop", "cp", "start", "neighbours", "logs"] + ([] if fail else ["extract"]))
                self.assertEqual((ops[0][-1], ops[1][1], ops[2][-1], ops[4][1:]),
                                 (name, name + ":/data/.", name, ("--since", "started", name)))
                self.assertFalse(Path(ops[1][2]).exists())

    def test_unclean_stop_restarts_without_copying(self):
        d = self.d
        with patch.object(b.life, "docker") as docker, patch.object(gen, "output", return_value="137"), \
                patch.object(d, "restart_digest_node") as restart:
            with self.assertRaisesRegex(ValueError, "reg0 stopped with exit 137"):
                d.digest("reg0", 2, 19)
        self.assertEqual([c.args[0] for c in docker.call_args_list], ["stop"])
        restart.assert_called_once_with("reg0")

    def test_nonreference_compares_after_extract(self):
        d = self.d
        with patch.object(b.life, "docker"), patch.object(gen, "output", return_value="0"), \
                patch.object(d, "restart_digest_node"), patch.object(d, "extract_digest") as extract, \
                patch.object(b, "compare_goldens", side_effect=lambda *_: extract.call_count) as compare:
            self.assertEqual(d.digest("reg0", 2, 19), 1)
        compare.assert_called_once_with("watcher", "reg0", 2)

    def test_isolated_extract(self):
        d = self.d
        copy = self.root / "copy"
        copy.mkdir(mode=0o700)
        (copy / "digest.jsonl").touch()
        for slot, kind, cli in (("node0", "dashd", "dash-cli"), ("reg0", "rust", "rdash-cli")):
            name = f"{d.state['project']}-{slot}-digest"
            conf = self.root / "nodes" / slot / "dash.conf"
            conf.parent.mkdir(parents=True)
            conf.write_text(gen.config(d.state, slot, "user", "pass") + "masternodeblsprivkey=private\nsporkaddr=address\n")
            with self.subTest(slot=slot), patch.object(b.life, "docker") as docker, \
                    patch.object(b.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                d.extract_digest(slot, copy, self.root, 2, 19)
                create, start, probe, remove = [c.args for c in docker.call_args_list]
                self.assertEqual((create[0], start, remove), ("create", ("start", name), ("rm", "-fv", name)))
                self.assertIn("--network=none", create)
                self.assertIn(d.state["images"][kind], create)
                self.assertTrue({"-listen=0", "-connect=0", "-coinstatsindex=1", "-disablewallet",
                                 "-rpcbind=127.0.0.1", "-rpcdoccheck=0"}.issubset(create))
                self.assertEqual(probe, ("exec", name, cli, "-datadir=/data", "-conf=/etc/dash.conf",
                                         "-rpcport=19798", "getblockcount"))
                filtered = (copy / "extract.conf").read_text().splitlines()
                self.assertEqual(filtered, ["devnet=dg", "[devnet]", *[f"{k}={v}" for k, v in gen.CONSENSUS.items()],
                                            "txindex=1", "blockfilterindex=1", "deprecatedrpc=softforks", "sporkaddr=address"])
                flags = ["--skip-canonical-mnlist-check", "--check-log-coin-stats"] if kind == "rust" else []
                self.assertEqual(run.call_args.args[0], ["docker", "exec", name, "dash-conformance", "digest",
                                 "extract", "--dense", "--rpc-url", "http://127.0.0.1:19798",
                                 "--cookie", "/data/devnet-dg/.cookie", "--blocks-dir", "/data/devnet-dg/blocks",
                                 "--digest", "/data/digest.jsonl", "--from", "2", "--to", "19", "--out",
                                 f"/goldens/{slot}.golden", *flags])
                run.return_value = subprocess.CompletedProcess([], 2, "", "detail\nlast reason")
                with self.assertRaisesRegex(ValueError, "last reason"):
                    d.extract_digest(slot, copy, self.root, 2, 19)
                self.assertEqual(docker.call_args.args, ("rm", "-fv", name))

    def test_compare_results(self):
        for code, out, err, expected in (
            (0, "", "", "equal"),
            (1, "first mismatch at height 12 here", "", {"mismatch": {"height": 12}}),
            (1, "no height", "", {"mismatch": {"height": 2}}),
            (3, "header\nrange stops short here", "", {"incomplete": {"reason": "range stops short here"}}),
            (3, "header\nother", "", {"incomplete": {"reason": "header"}}),
            (3, "", "", {"incomplete": {"reason": "incomplete comparison"}}),
            (7, "ignored", "line\nlast", {"not-run": {"reason": "last"}}),
            (7, "", "", {"not-run": {"reason": "compare exited 7"}}),
        ):
            with self.subTest(code=code, out=out), patch.object(b.subprocess, "run",
                    return_value=subprocess.CompletedProcess([], code, out, err)) as run:
                self.assertEqual(b.compare_goldens("h", "reg0", 2), expected)
                self.assertEqual(run.call_args.args[0], ["docker", "exec", "h", "dash-conformance", "digest",
                                 "compare", "/observations/digests/node0.golden", "/observations/digests/reg0.golden", "--no-dump"])
        exc = subprocess.TimeoutExpired(["compare"], 300)
        with patch.object(b.subprocess, "run", side_effect=exc):
            self.assertEqual(b.compare_goldens("h", "reg0", 2), {"not-run": {"reason": str(exc)}})

    def test_timeout_stderr_is_a_serializable_event_reason(self):
        exc = subprocess.TimeoutExpired(["extract"], 900, stderr=b"detail\nextract timed out")
        with patch.object(self.d, "digest", side_effect=exc):
            self.d.digests()
        self.assertEqual(json.loads(json.dumps(self.d.events.write.call_args.kwargs["result"])),
                         {"not-run": {"reason": "node0: extract timed out"}})

    def test_records_before_judge(self):
        d = self.d
        for enabled, defer, failure in ((False, False, False), (True, True, False),
                                        (True, False, False), (True, False, True)):
            steps = []
            d.state["harness"] = {"dash-conformance": "sha"} if enabled else {}
            d.step = lambda name, fn: (steps.append(name), fn() if name == "digests" else None)
            d.open_events = Mock()
            d.events.reset_mock()
            second = {"mismatch": {"height": 12}}
            with self.subTest(enabled=enabled, defer=defer, failure=failure), patch.object(
                    d, "digest", side_effect=OSError("lost copy") if failure else ["equal", second]) as digest:
                d.run(defer)
                if not enabled or defer:
                    self.assertNotIn("digests", steps)
                    d.events.write.assert_not_called()
                    digest.assert_not_called()
                    continue
                self.assertEqual(steps[-2:], ["digests", "judge"])
                self.assertEqual(digest.call_args_list, [call("node0", 2, 19)] + ([] if failure else [call("reg0", 2, 19)]))
                expected = [{"not-run": {"reason": "lost copy"}}, {"not-run": {"reason": "node0: lost copy"}}] if failure else ["equal", second]
                self.assertEqual(d.events.write.call_args_list, [call("DigestCompare", node=slot, from_height=2,
                                 to_height=19, result=result) for slot, result in zip(("node0", "reg0"), expected)])


class CommitmentTests(unittest.TestCase):
    def setUp(self):
        self.audit = b.Commitments()
        self.evos = {str(n) for n in range(12)}

    def add(self, kind, base, index=0, valid=True, evos=None):
        count = b.SIZES[kind]
        qhash = f"{base:064x}"
        qc = {"llmqType": kind, "quorumHash": qhash, "validMembersCount": count, "signersCount": count}
        info = {"quorumHash": qhash, "type": b.TYPES[kind], "height": base, "quorumIndex": index,
                "members": [{"proTxHash": str(n), "valid": valid or n != 0} for n in range(count)]}
        self.audit.check(base + 12, qc, lambda *_: info, self.evos if evos is None else evos)

    def populate(self):
        for base in (240, 288):
            for k in b.SIZES:
                self.add(k, base)
            self.add(105, base + 1, 1)

    def test_complete_cycles(self):
        self.populate()
        self.audit.complete()
        for k in b.SIZES:
            rows = self.audit.finals[k]
            self.audit.finals[k] = rows[:1]
            with self.assertRaisesRegex(ValueError, b.TYPES[k]):
                self.audit.complete()
            self.audit.finals[k] = rows
        self.audit.finals[105].pop()
        with self.assertRaisesRegex(ValueError, "rotating cycles"):
            self.audit.complete()

    def test_member_and_platform_assertions(self):
        for k in b.SIZES:
            with self.subTest(k=k), self.assertRaisesRegex(ValueError, "invalid"):
                self.add(k, 240, valid=False)
        with self.assertRaisesRegex(ValueError, "non-EvoNode"):
            self.add(107, 240, evos={"0"})
        self.add(107, 240)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.add(107, 240)

    def test_commitment_validation_failures(self):
        qhash = f"{240:064x}"
        with self.assertRaisesRegex(ValueError, "unexpected quorum type 99"):
            self.audit.check(252, {"llmqType": 99, "quorumHash": qhash, "validMembersCount": 0,
                                   "signersCount": 0}, None, set())
        short_members = [{"proTxHash": str(n), "valid": True} for n in range(11)]
        qc_short = {"llmqType": 101, "quorumHash": qhash, "validMembersCount": 11, "signersCount": 11}
        info_short = {"quorumHash": qhash, "type": b.TYPES[101], "height": 240, "quorumIndex": 0,
                      "members": short_members}
        with self.assertRaisesRegex(ValueError, "incomplete or invalid llmq_devnet"):
            self.audit.check(252, qc_short, lambda *_: info_short, self.evos)
        dup_members = [{"proTxHash": "0", "valid": True}, *({"proTxHash": str(n), "valid": True} for n in range(11))]
        qc_full = {"llmqType": 101, "quorumHash": qhash, "validMembersCount": 12, "signersCount": 12}
        info_dup = {**info_short, "members": dup_members}
        with self.assertRaisesRegex(ValueError, "incomplete or invalid llmq_devnet"):
            self.audit.check(252, qc_full, lambda *_: info_dup, self.evos)
        good_members = [{"proTxHash": str(n), "valid": True} for n in range(12)]
        for field, bad_val in (("quorumHash", f"{241:064x}"), ("type", b.TYPES[105])):
            with self.subTest(mismatch=field):
                bad_info = {"quorumHash": qhash, "type": b.TYPES[101], "height": 240, "quorumIndex": 0,
                            "members": good_members, field: bad_val}
                with self.assertRaisesRegex(ValueError, "incomplete or invalid llmq_devnet"):
                    self.audit.check(252, qc_full, lambda *_: bad_info, self.evos)

    def test_five_types(self):
        for k in b.TYPES.keys() - b.SIZES.keys():
            qc = {"llmqType": k, "quorumHash": "0" * 64, "validMembersCount": 0, "signersCount": 0}
            qc.update(quorumPublicKey="0" * 96, quorumVvecHash="0" * 64, quorumSig="0" * 192,
                      membersSig="0" * 192)
            self.audit.check(15, qc, None, set())
            with self.assertRaisesRegex(ValueError, "non-null"):
                self.audit.check(16, {**qc, "quorumVvecHash": "f" * 64}, None, set())
            with self.subTest(k=k), self.assertRaisesRegex(ValueError, f"non-null {b.TYPES[k]}"):
                self.audit.check(16, {**qc, "signersCount": 1}, None, set())
        self.assertEqual(list(self.audit.report()["five_types"].values()), [{"non_null": 0, "null": 1}] * 5)


if __name__ == "__main__":
    unittest.main()
