import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import soak
from soak import gen, lifecycle, workload

SLOW = 60  # seconds that a step of the service may take on a loaded host


class SoakTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.net = self.root / "devnet"
        self.obs = self.net / "observations/obs.jsonl"
        self.obs.parent.mkdir(parents=True)
        self.config = dict(days=.25, report_hours=2, run_kind="devnet-rehearsal", page_cmd=[],
                           subnet="11.1.2.0/24", dashd="/bin/true", rdashd=None)
        gen.write_json(self.net / "nodes.json", {"run": {"binaries": {
            "dashd": {"sha256": "a" * 64}, "rdashd": None}}})
        self.argv = ["--dashd", "/bin/true", "--preset", "devnet", "--days", ".25",
                     "--subnet", self.config["subnet"]]

    def test_argument_refusals(self):
        for flags in (["--days", "nan"], ["--days", "0"], ["--report-every", "-1"],
                      ["--report-every", "inf"], ["--rdashd", "/does-not-exist"],
                      ["--preset", "modeb5"], ["--page-cmd", ""]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                soak.arguments(self.argv + flags)
        self.assertEqual(soak.arguments(self.argv).report_every, 24)

    def test_required_headroom(self):
        for gib, load, admit in ((189, 0, False), (190, 300, False), (190, 299.9, True)):
            with self.subTest(gib=gib, load=load), patch.object(shutil, "disk_usage",
                    return_value=SimpleNamespace(free=gib * 1024**3)) as disk, \
                    patch.object(gen, "output", side_effect=AssertionError("started planner")), \
                    patch.object(os, "getloadavg", return_value=(0, load, 0)):
                if admit:
                    soak.require_headroom()
                else:
                    with self.assertRaisesRegex(ValueError, "190 GiB"):
                        soak.launch(soak.arguments(self.argv))
                disk.assert_called_once_with("/work")

    def test_unit_run_kind_and_period(self):
        for rust in (False, True):
            root = self.root / str(rust)
            flags = self.argv + ["--run-dir", str(root), "--report-every", "2"]
            if rust:
                flags += ["--rdashd", "/bin/true"]
            plan = {"v": 1, "context": "devnet", "slots": [{"slot": "node0", "runs": "dashd"}],
                    "run_kinds": ["devnet-rehearsal", "soak"]}
            if rust:
                plan["slots"].append({"slot": "reg0", "runs": "rust"})
            enter = {"DEVNET_ENTER": "nsenter --net=/run/engine"} if rust else {}
            with patch.dict(os.environ, {"RDASHD_MN_CAPS": "mn,dkg", **enter}), \
                    patch.object(lifecycle, "has_headroom", return_value=True), \
                    patch.object(gen, "output", return_value=json.dumps(plan)) as planner, \
                    patch.object(subprocess, "run") as submit:
                soak.launch(soak.arguments(flags))
            self.assertIn("mn,dkg" if rust else "none", planner.call_args.args)
            config = soak.read(root / "soak.json")
            self.assertEqual(config["report_hours"], 2)
            self.assertEqual(config["run_kind"], "soak" if rust else "devnet-rehearsal")
            cmd = submit.call_args.args[0]
            self.assertEqual(cmd[:2], ["systemd-run", "--user"])
            self.assertIn("_service", cmd)
            self.assertEqual(cmd[-1], root)
            self.assertIn("--property=KillMode=mixed", cmd)
            self.assertIn("--property=RuntimeMaxSec=108000", cmd)
            before = cmd[cmd.index(sys.executable) - 2:cmd.index(sys.executable)]
            self.assertEqual(before == ["nsenter", "--net=/run/engine"], rust)
            self.assertEqual("--rdashd" in soak.up_command(root, config), rust)

    def test_digest_option_and_provenance(self):
        root = self.root / "record"
        args = soak.arguments(self.argv + ["--digest-dashd", "/bin/false", "--run-dir", str(root)])
        plan = {"v": 1, "context": "devnet", "slots": [{"slot": "node0", "runs": "dashd"}],
                "run_kinds": ["devnet-rehearsal"]}
        with patch.object(soak, "require_headroom"), patch.object(gen, "output", return_value=json.dumps(plan)), \
                patch.object(subprocess, "run"):
            soak.launch(args)
        config = soak.read(root / "soak.json")
        self.assertEqual(config["digest_dashd"], str(args.digest_dashd.resolve()))
        self.assertEqual(config["hashes"], {"dashd": gen.sha(args.digest_dashd), "release_dashd": gen.sha(args.dashd)})
        cmd = soak.up_command(root, config)
        self.assertEqual(cmd[cmd.index("--digest-dashd") + 1], config["digest_dashd"])
        self.assertNotIn("--digest-dashd", soak.up_command(root, self.config))

    def test_clock_offsets_and_unavailable(self):
        for chrony, timedate, want in (("Last offset : -0.0041 seconds", "", -4),
                                      ("Leap status : Not synchronised\nLast offset : 0.0 seconds",
                                       "Offset: +1620us", 2), (None, None, None)):
            def command(args, **_):
                result = chrony if args[0] == "chronyc" else timedate
                if result is None:
                    raise FileNotFoundError()
                return SimpleNamespace(stdout=result)
            with self.subTest(want=want), patch.object(subprocess, "run", side_effect=command), \
                    patch.object(Path, "read_text", autospec=True, return_value="kvm-clock\n") as source:
                self.assertEqual(gen.clock_record(), {"source": "kvm-clock", "offset_ms": want})
                self.assertEqual(str(source.call_args.args[0]),
                                 "/sys/devices/system/clocksource/clocksource0/current_clocksource")
        with patch.object(Path, "read_text", side_effect=OSError), \
                patch.object(subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(gen.clock_record(), {"source": "unavailable", "offset_ms": None})

    def records(self, rows, append=False):
        with self.obs.open("a" if append else "w") as f:
            for seq, kind, fields in rows:
                f.write(json.dumps(dict(seq=seq, kind=kind, **fields)) + "\n")

    def test_period_report_and_judge_page(self):
        self.records([(1, "Run", {}), (2, "LlmqParams", {"type": 1}), (3, "Watermark", {"height": 5}),
                      (4, "Block", {"height": 6}), (5, "Watermark", {"height": 6})])
        cmd = self.root / "owner"
        cmd.write_text('#!/bin/sh\nprintf "%s" "$2" > "$1"\n')
        cmd.chmod(0o700)
        received = self.root / "received"
        self.config.update(page_cmd=[str(cmd), str(received)], run_kind="soak")
        reports = soak.Reports(self.root, self.config)
        work = {"chaos": [{"action": "kill"}], "chaos_skipped": [{"action": "skew", "reason": "load"}]}
        inputs = []
        real_run = subprocess.run
        def command(args, **kwargs):
            if args[0] != self.net / "build/harness/mixnet-judge":
                return real_run(args, **kwargs)
            self.assertEqual(args[-1], "stage-a")
            inputs.append([json.loads(line)["seq"] for line in args[1].read_text().splitlines()])
            verdict = "fail" if len(inputs) == 1 else "pass"
            return SimpleNamespace(returncode=int(verdict == "fail"), stdout=json.dumps({
                "report": {"criteria": [{"criterion": "C2", "verdict": {"status": verdict}}]},
                "metrics": {"chainlocks": {"coverage": {"num": 7, "den": 9}}}, "metrics_error": None}))
        with patch.object(subprocess, "run", side_effect=command), \
                patch.object(lifecycle, "has_headroom", side_effect=[False, True]) as room:
            reports.write(0, 7200, work)
            self.assertTrue((self.root / "chaos-paused-load").exists())
            self.records([(6, "Block", {"height": 7}), (7, "Watermark", {"height": 7})], append=True)
            with self.obs.open("a") as f:
                f.write('{"unfinished":')
            reports.write(7200, 14400, work)
            self.assertFalse((self.root / "chaos-paused-load").exists())
            self.assertEqual([c.args for c in room.call_args_list], [(190,), (190,)])
        self.assertEqual(inputs, [[1, 2, 3, 4, 5], [1, 2, 4, 5, 6, 7]])
        text = (self.root / "period-1/report.md").read_text()
        for fact in ('5..6', '"fail"', '"chainlocks"', '"den": 9', '"kill"', '"reason": "load"',
                     "do not count", "a"*64, "Period: 0. Run total: 0."):
            self.assertIn(fact, text)
        second = (self.root / "period-2/report.md").read_text()
        self.assertIn("6..7", second)
        self.assertNotIn('"kill"', second)
        page = self.root / "PAGE-1.json"
        self.assertEqual(received.read_text(), str(page))
        self.assertEqual(soak.read(page), {"kind": "judge-fail-C2", "height": 6,
                                          "hashes": {"dashd": "a"*64}, "slot": None})
        self.assertEqual(list(self.root.glob("PAGE-*")), [page])

    def mark(self, kind, height, detail, seq):
        gen.write_json(self.obs.parent / f"MARK-{height}-{kind}.json",
                       {"run": "unit", "kind": kind, "height": height, "detail": detail, "seq": seq})

    def test_watcher_marker_pages_mid_period_once(self):
        gen.write_json(self.net / "state.json", {"slots": {"reg0": {}}})
        self.records([(1, "Run", {}), (2, "Watermark", {"height": 3}), (3, "Block", {"height": 4}),
                      (4, "Watermark", {"height": 4})])
        reports = soak.Reports(self.root, self.config)
        driver = object.__new__(workload.Workload)
        driver.directory, driver.state, driver.results = self.net, {"soak": True}, {}
        self.mark("digest-mismatch", 4, "reg0", 9)
        with patch.object(lifecycle, "has_headroom", return_value=True):
            reports.inspect()
            self.assertEqual(soak.read(self.root / "PAGE-1.json"), {
                "kind": "digest-mismatch", "height": 4, "hashes": {"dashd": "a"*64}, "slot": "reg0"})
            with patch.object(workload.chaos, "Executor", side_effect=AssertionError("started chaos")):
                driver.fault(workload.chaos.Fault(1, "kill", "reg0", "reg1", 0))
            self.assertEqual(driver.results["chaos_skipped"][-1]["reason"], "page")
            reports.inspect()
            judged = {"report": {"criteria": [{"criterion": "C1", "verdict": {"status": "pass"}}]},
                      "metrics": {"pages": [{"kind": "digest-mismatch", "height": 4, "detail": "reg0"},
                                            {"kind": "best-hash", "height": 4, "detail": "reg0"}]},
                      "metrics_error": None}
            with patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(judged))):
                reports.write(0, 7200, reports.inspect())
            self.mark("best-hash", 4, "reg0", 12)
            reports.inspect()
        self.assertEqual(sorted(p.name for p in self.root.glob("PAGE-*")), ["PAGE-1.json", "PAGE-2.json"])
        self.assertEqual(soak.read(self.root / "PAGE-2.json")["kind"], "best-hash")
        self.assertIn("Period: 0. Run total: 0.", (self.root / "period-1/report.md").read_text())

    def test_harness_errors_count_once(self):
        reports = soak.Reports(self.root, self.config)
        gen.write_json(self.net / "bootstrap.json", {"error": "step failed", "scanned_through": 4})
        (self.obs.parent / "watch.exit").write_text("2\n")
        with patch.object(lifecycle, "has_headroom", return_value=True):
            reports.inspect()
            reports.write(0, 10, reports.inspect())
            gen.write_json(self.net / "workload.json", {"error": "terminated by signal 15"})
            reports.write(10, 20, reports.inspect(stopping=True))
        self.assertEqual(soak.read(self.root / "PAGE-1.json")["kind"], "harness-error")
        self.assertEqual(len(list(self.root.glob("PAGE-*.json"))), 2)
        self.assertIn("Period: 2. Run total: 2.", (self.root / "period-1/report.md").read_text())
        self.assertIn("Period: 0. Run total: 2.", (self.root / "period-2/report.md").read_text())

    def test_a_slot_behind_at_the_end_is_an_error(self):
        reports = soak.Reports(self.root, self.config)
        gen.write_json(self.net / "workload.json", {"relay_wait": {
            "height": 4181, "tip": "tip", "slots": ["reg3"]}})
        reports.inspect()
        self.assertFalse(reports.errors)
        reports.inspect(stopping=True)
        self.assertEqual(reports.errors, {"a slot was still behind when the run ended"})

    HEADER = "digest compare (linear): 7 pairs, heights 0..=6: INCOMPLETE (exit 3)\n  left: node0\n"
    COVERAGE = "coverage (equal / differ / absent left, right, both):\n  C.s.prev 7 / 0 / 0, 0, 0\n"

    def compared(self, code, stdout, stderr=""):
        with patch.object(subprocess, "run", return_value=SimpleNamespace(
                returncode=code, stdout=stdout, stderr=stderr)):
            return soak.compare_records("tool", "node0", "reg0", 6)

    def test_compare_records_verdicts(self):
        whole = self.HEADER + self.COVERAGE + soak.COIN_STATISTICS + "\n"
        self.assertEqual(self.compared(3, whole), {"equal": 6})
        self.assertEqual(self.compared(0, self.HEADER + self.COVERAGE), {"equal": 6})
        mismatch = "first mismatch at height 4 block ab: keys C.s.nonce"
        self.assertEqual(self.compared(1, f"{self.HEADER}{mismatch}\n{self.COVERAGE}"),
                         {"mismatch": {"height": 4, "detail": mismatch}})
        gap = "first mismatch at height 5 block ab: gap: the right lacks this record"
        self.assertEqual(self.compared(1, f"{self.HEADER}{gap}\n"), {"incomplete": gap})
        for extra in ("unrecorded heights (uncovered): 3", "uncovered (never passed): C.s.mnl, C.s.muhash"):
            self.assertEqual(self.compared(3, f"{self.HEADER}{self.COVERAGE}{extra}\n"), {"incomplete": extra})
        for heights in ("0..=5", "1..=6"):
            self.assertEqual(self.compared(3, whole.replace("0..=6", heights)),
                             {"incomplete": f"heights {heights.replace('..=', ' to ')} of 0 to 6"})
        self.assertEqual(self.compared(2, "", "reading\nerror: bad line\n"), {"incomplete": "error: bad line"})
        for code in (1, 4):
            self.assertEqual(self.compared(code, whole), {"incomplete": f"compare exited {code}"})

    def test_records_of_a_disk_that_is_still_mounted(self):
        disk, data = self.net / "disk-data", self.net / "datadirs"
        disk.mkdir()
        (disk / soak.RECORDS).write_text("a\nb")
        with patch.object(Path, "is_mount", lambda path: path == disk):
            soak.copy_records(data, "reg19", self.root / "copy")
        self.assertEqual((self.root / "copy").read_text(), "a\n")
        with self.assertRaises(FileNotFoundError):
            soak.copy_records(data, "reg19", self.root / "copy")

    def test_last_report_compares_every_slot_with_node0(self):
        gen.write_json(self.net / "state.json", {"slots": dict.fromkeys(
            ("node0", "reg0", "reg1", "reg2", "reg19", gen.MIXER), "address")})
        self.records([(1, "Run", {}), (2, "Watermark", {"height": 5}), (3, "Watermark", {"height": 7})])
        for slot, text in (("node0", "a\nb\n"), ("reg0", "a\nb\nunfini"), ("reg1", "x\n")):
            (self.net / "datadirs" / slot).mkdir(parents=True)
            (self.net / "datadirs" / slot / soak.RECORDS).write_text(text)
        image = self.net / "datadirs/reg19.ext4"
        source = self.root / "records"
        source.write_text("a\nb\n")
        with image.open("wb") as f:
            f.truncate(4 << 20)
        subprocess.run(["mkfs.ext4", "-q", image], check=True)
        subprocess.run(["debugfs", "-w", "-R", f"write {source} {soak.RECORDS}", image], check=True, capture_output=True)
        tool = self.net / "build/harness/dash-conformance"
        tool.parent.mkdir(parents=True, exist_ok=True)
        tool.write_text(f"#!/bin/sh\nprintf '%s' '{self.HEADER}'\n[ \"$4 $5\" = '--to 6' ] || exit 2\ncmp -s \"$6\" \"$7\" && exit 0\n"
                        "echo 'first mismatch at height 2 block ab: keys C.s.nonce'; exit 1\n")
        tool.chmod(0o755)
        judge = tool.with_name("mixnet-judge")
        judge.write_text("""#!/bin/sh\necho '{"report": {"criteria": []}, "metrics": null, "metrics_error": null}'\n""")
        judge.chmod(0o755)
        with patch.object(lifecycle, "has_headroom", return_value=True):
            soak.Reports(self.root, self.config).write(0, 10, {}, compare=True)
        text = (self.root / "period-1/report.md").read_text()
        found = json.loads(text.split("## State records against node0's\n\n")[1].split("\n")[0])
        self.assertEqual({slot: next(iter(row)) for slot, row in found.items()},
                         {"reg0": "equal", "reg1": "mismatch", "reg2": "incomplete", "reg19": "equal"})
        pages = [soak.read(path) for path in sorted(self.root.glob("PAGE-*.json"))]
        self.assertEqual([(page["kind"], page["height"], page["slot"]) for page in pages],
                         [("digest-mismatch", 2, "reg1"), ("harness-error", 6, None)])
        self.assertIn("state records not compared to the end", text)

    def test_page_and_load_pause_chaos(self):
        driver = object.__new__(workload.Workload)
        driver.directory, driver.state, driver.results = self.net, {"soak": True}, {}
        fault = workload.chaos.Fault(1, "kill", "reg0", "reg1", 0)
        for marker, reason, room in ((None, "load", False), ("chaos-paused-load", "load", True),
                                     ("PAGE-1.json", "page", True)):
            if marker:
                (self.root / marker).touch()
            with patch.object(lifecycle, "has_headroom", return_value=room), \
                    patch.object(workload.chaos, "Executor", side_effect=AssertionError("started chaos")):
                driver.fault(fault)
            self.assertEqual(driver.results["chaos_skipped"][-1]["reason"], reason)
            self.assertEqual(driver.results.get("chaos", []), [])
            if marker:
                (self.root / marker).unlink()

        with patch.object(lifecycle, "has_headroom", return_value=True), patch.object(workload.chaos, "Executor") as make:
            make.return_value.prepare.side_effect = lambda: (self.root / "PAGE-1.json").touch()
            driver.fault(fault)
            make.return_value.execute.assert_not_called()
            self.assertEqual(driver.results["chaos_skipped"][-1]["reason"], "page")
        driver.tally, driver.not_run = {}, {"coinjoin": "stub"}
        driver.results.update(planned_blocks=48, records={}, chaos=[])
        with patch.object(workload.chaos, "ACTIONS", ("kill", "rolling")):
            driver.verdict()
        self.assertEqual(driver.results["verdict"], "incomplete: skipped kill")

    def stub_service(self, duration, report_hours=1 / 3600, driver="time.sleep(60)\n", halt="0"):
        self.records([(1, "Run", {})])
        tools = self.root / "tools"
        tools.mkdir()
        shutil.copy(soak.HERE / "up.sh", tools)
        (tools / "gen.py").write_text(
            'import json, os, pathlib\np=pathlib.Path(os.environ["DEVNET_RUN_DIR"])\n'
            '(p/"state.json").write_text(json.dumps(dict(run_id=os.environ["O12B_RUN_ID"])))\n')
        (tools / "lifecycle.py").write_text(
            'import os, pathlib, sys\nif sys.argv[1] == "halt":\n'
            f'    (pathlib.Path(os.environ["DEVNET_RUN_DIR"])/"halted").touch()\n    sys.exit({halt})\n')
        (tools / "driver.py").write_text(
            'import json, os, pathlib, sys, time\np=pathlib.Path(os.environ["DEVNET_RUN_DIR"])\n(p/"ready").touch()\n' + driver)
        for name, script in (("down.sh", 'echo "$@" > "$DEVNET_RUN_DIR/down"'), ("docker", "exit 0")):
            (tools / name).write_text("#!/bin/sh\n" + script + "\n")
            (tools / name).chmod(0o755)
        self.config.update(days=duration / 86400, report_hours=report_hours)
        gen.write_json(self.root / "soak.json", self.config)
        code = ('import sys; from pathlib import Path; import soak; '
                'soak.HERE=Path(sys.argv[1]); soak.__file__=str(soak.HERE/"driver.py"); '
                'soak.lifecycle.has_headroom=lambda n: True; sys.exit(soak.main(["_service",sys.argv[2]]))')
        proc = subprocess.Popen([sys.executable, "-c", code, tools, self.root], cwd=soak.HERE,
                                env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                                     "O12B_CHILD_TERM_GRACE": "1"})
        def finish():
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=SLOW)
        self.addCleanup(finish)
        return proc

    def test_sigterm_runs_down(self):
        proc = self.stub_service(60)
        deadline = time.monotonic() + SLOW
        while not (self.net / "ready").exists():
            self.assertIsNone(proc.poll())
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.02)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=SLOW), 0)
        self.assertEqual((self.net / "down").read_text().strip(), f"--force --run-dir {self.net}")

    def test_sigterm_during_owner_command(self):
        callback = self.root / "notify.py"
        callback.write_text("import pathlib, sys, time\nroot=pathlib.Path(sys.argv[1])\n"
                            "(root/'notifying').touch()\nend=time.monotonic()+30\n"
                            "while not (root/'devnet/down').exists() and time.monotonic()<end: time.sleep(.02)\n"
                            "if (root/'devnet/down').exists(): (root/'saw-down').touch()\n")
        self.config["page_cmd"] = [sys.executable, str(callback), str(self.root)]
        gen.write_json(self.net / "bootstrap.json", {"error": "stubbed page"})
        proc = self.stub_service(60)
        deadline = time.monotonic() + SLOW
        while not ((self.net / "ready").exists() and (self.root / "notifying").exists()):
            self.assertIsNone(proc.poll())
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.02)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=SLOW), 1)
        self.assertTrue((self.root / "saw-down").exists())

    def test_service_pages_watcher_marker_before_period_end(self):
        self.mark("cl-conflict", 1, "reg3", 2)
        proc = self.stub_service(60, report_hours=1)
        deadline = time.monotonic() + SLOW
        while not (self.root / "PAGE-1.json").exists():
            self.assertIsNone(proc.poll())
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.02)
        self.assertIsNone(proc.poll())
        self.assertFalse((self.root / "period-1").exists())
        self.assertEqual(soak.read(self.root / "PAGE-1.json")["kind"], "cl-conflict")
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=SLOW), 1)
        self.assertEqual(list(self.root.glob("PAGE-*.json")), [self.root / "PAGE-1.json"])

    def test_paged_service_retains_datadirs(self):
        data = self.net / "datadirs" / "node0"
        data.mkdir(parents=True, mode=0o700)
        gen.write_json(self.net / "bootstrap.json", {"error": "step failed"})
        proc = self.stub_service(2)
        self.assertEqual(proc.wait(timeout=SLOW), 1)
        self.assertTrue((self.root / "PAGE-1.json").exists())
        self.assertEqual(data.stat().st_mode & 0o777, 0o700)
        self.assertTrue((self.net / "down").exists())

    def test_recording_service_retains_datadirs(self):
        data = self.net / "datadirs"
        data.mkdir()
        self.config["digest_dashd"] = "/bin/true"
        self.assertEqual(self.stub_service(2).wait(timeout=SLOW), 1)
        self.assertTrue(data.exists())
        last = max(self.root.glob("period-*/report.md"), key=lambda path: int(path.parent.name[7:]))
        self.assertIn("no blocks to compare state records of", last.read_text())

    def test_a_failed_workload_is_kept(self):
        data = self.net / "datadirs"
        data.mkdir()
        self.config["digest_dashd"] = "/bin/true"
        for halted, error in (("0", "workload.json"), ("1", "the failed run's containers could not all be stopped")):
            with self.subTest(halted=halted):
                shutil.rmtree(self.root / "tools", ignore_errors=True)
                proc = self.stub_service(60, report_hours=1, driver='(p/"workload.json").write_text(json.dumps(dict(error="lost")))\nsys.exit(1)\n',
                                         halt=halted)
                self.assertEqual(proc.wait(timeout=SLOW), 1)
                self.assertTrue((self.net / "halted").exists() and data.exists())
                self.assertFalse((self.net / "down").exists())
                self.assertIn(error, (self.root / "period-1/report.md").read_text())
                shutil.rmtree(self.root / "period-1")
                for name in ("halted", "workload.json"):
                    (self.net / name).unlink()

    def test_deadline_uses_configured_period(self):
        data = self.net / "datadirs"
        data.mkdir()
        proc = self.stub_service(6, report_hours=2 / 3600)
        self.assertEqual(proc.wait(timeout=SLOW), 0)
        self.assertTrue((self.net / "down").exists())
        self.assertEqual(len(list(self.root.glob("period-*/report.md"))), 3)
        self.assertFalse(data.exists())
